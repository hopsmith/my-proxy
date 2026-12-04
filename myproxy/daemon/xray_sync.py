"""Служба, часть «работающий xray»: привести пул и резерв к нужному составу через API — без
перезапуска и обрыва соединений, сменить маршрут; запустить xray или подхватить уже
работающий (после перезапуска службы или обновления)."""
import json
import re
import time
from pathlib import Path

from ..config import active_exit
from ..const import HOME, POLICY, XRAY_JSON
from ..subscriptions import russian_nodes
from ..util import _alive, port_free, write_json
from ..xray import kill_pids, start_xray, xray_pids
from ..xray_config import build_prod, chain_parts, routing


def running_policy():
    """Тайм-ауты из конфига, с которым запущен рабочий xray (None — файла нет или он испорчен)."""
    try:
        return json.loads(XRAY_JSON.read_text(encoding="utf-8")).get("policy")
    except (OSError, ValueError, AttributeError):
        return None


class XraySyncMixin:
    """Пул, резерв и маршрут в работающем xray; запуск и подхват процесса xray."""

    # ---------------------------------------------------------------- применение
    def xray_running(self):
        if self.proc is not None:
            return self.proc.poll() is None
        return bool(self.xray_pid and _alive(self.xray_pid))

    @staticmethod
    def live_members(tags):
        members = {}
        for t in tags:
            m = re.match(r"p-([a-z0-9_]+)-([0-9a-f]{10})$", t)
            if m:
                members.setdefault(m.group(1), []).append(m.group(2))
        return members

    def apply(self, want, fb, reason=""):
        """Привести пул в xray к want/fb через API — без перезапуска xray, соединения не рвутся."""
        with self.lock:
            want = {ex: list(ids) for ex, ids in want.items() if ids}
            fb = list(fb) if fb else None
            cur = self.members
            add = [(ex, i) for ex, ids in want.items() for i in ids if i not in cur.get(ex, [])]
            rem = [(ex, i) for ex, ids in cur.items() for i in ids if i not in want.get(ex, [])]
            fb_changed = fb != (list(self.fb) if self.fb else None)
            if not (add or rem or fb_changed):
                return
            if not self.xray_running():
                self.members, self.fb = want, fb          # применится при запуске xray
                return
            old_exits, had_fb = set(cur), bool(self.fb)
            live = set(self.api.tags() or [])
            new = []

            def put(ex, i, tag):
                n = self.node(i)
                if n:
                    hop, ch = chain_parts(self.cfg, n, ex, tag)
                    if hop and hop["tag"] not in live:
                        new.append(hop)
                        live.add(hop["tag"])
                    new.append(ch)

            for ex, i in add:
                put(ex, i, f"p-{ex}-{i}")
            if fb_changed:
                if "fb" in live:
                    self.api.call("rmo", "fb")
                if fb:
                    put(fb[0], fb[1], "fb")
            if new:                                         # сначала добавить новые, потом убрать старые
                ok, out = self.api.call("ado", payload={"outbounds": new})
                if not ok:
                    self.event(f"API: добавилось не всё: {out.strip()[-160:]}")
            if rem:
                self.api.call("rmo", *[f"p-{ex}-{i}" for ex, i in rem])
            tags = self.api.tags() or []
            self.members = self.live_members(tags)          # правда — то, что реально стоит в xray
            self.fb = fb if "fb" in tags else None
            used = {i for ex, ids in self.members.items() if ex not in ("node", "direct") for i in ids}
            if self.fb and self.fb[0] not in ("node", "direct"):
                used.add(self.fb[1])
            stale = [t for t in tags if t.startswith("h-") and t[2:] not in used]
            if stale:
                self.api.call("rmo", *stale)
            if set(self.members) != old_exits or bool(self.fb) != had_fb:
                self.set_route(self.effective, "пул")       # балансировщики под новый набор выходов
            names = lambda pairs: ", ".join(f"{(self.node(i) or {}).get('name', i)}→{ex}" for ex, i in pairs)
            why = f" ({reason})" if reason else ""
            if add:
                self.event(f"пул +: {names(add)}{why}")
            if rem:
                self.event(f"пул −: {names(rem)}{why}")
            if fb_changed:
                self.event("резерв: " + (names([tuple(self.fb)]) if self.fb else "нет"))
            self.warn_long()
            self.save_state()

    def set_route(self, effective, reason):
        with self.lock:
            exits_present = sorted(set(self.members) | {effective, active_exit(self.cfg)})
            r = routing(self.cfg, exits_present, effective, bool(self.fb))
            ok, out = self.api.call("adrules", payload={"routing": r})
            if ok:
                if effective != self.effective:
                    self.event(f"выход: {self.effective} → {effective} ({reason})")
                self.effective = effective
            else:
                self.event(f"API: не удалось сменить маршрут: {out.strip()[-160:]}")

    # ---------------------------------------------------------------- xray
    def write_prod(self):
        conf = build_prod(self.cfg, self.nodes, self.members, self.fb, self.effective)
        write_json(XRAY_JSON, conf)

    def ensure_xray(self):
        if self.proc is not None and self.proc.poll() is None:
            return
        if self.proc is None and self.xray_pid and _alive(self.xray_pid):
            return
        if self.proc is not None:
            self.event(f"xray завершился (код {self.proc.returncode}) — запускаю снова")
        self.proc, self.xray_pid = None, None
        self.write_prod()
        kill_pids(xray_pids(XRAY_JSON))
        legacy = xray_pids(Path.home() / ".config" / "xray" / "config.json")
        if legacy and not port_free(self.cfg["http_port"]):
            # порт держит xray прежнего claude-proxy: он работал до последней секунды, теперь его сменяем
            self.event("останавливаю xray прежнего claude-proxy — порт переходит к my-proxy")
            kill_pids(legacy)
        for port in (self.cfg["http_port"], self.cfg["socks_port"]):
            if port and not port_free(port):
                self.event(f"порт {port} занят другой программой — xray не сможет его открыть")
        self.proc = start_xray(XRAY_JSON, HOME / "xray.stdout.log")
        self.xray_pid = self.proc.pid
        self.xray_started = time.time()
        time.sleep(1.0)
        if self.proc.poll() is not None:
            self.event(f"xray не запустился, см. {HOME / 'xray.stdout.log'}")
        else:
            self.event(f"xray запущен (PID {self.proc.pid}), выход {self.effective}, "
                       f"пул {sum(len(v) for v in self.members.values())}")

    def adopt_xray(self):
        """Подхватить уже работающий xray (после обновления/перезапуска службы) — без обрыва.
        Узлы в России, оставшиеся в нём от прежней версии, подхвату не мешают: первое же применение
        пула уберёт их через API, без перезапуска xray. Тайм-ауты (policy) через API не меняются: если xray
        запущен с прежними, его перезапускают — один раз, после обновления."""
        pids = xray_pids(XRAY_JSON)
        if pids and running_policy() != POLICY:
            self.event("у работающего xray прежние тайм-ауты соединений — перезапускаю его с новыми")
            kill_pids(pids)
            return False
        if len(pids) == 1 and self.api.alive():
            tags = self.api.tags() or []
            members = self.live_members(tags)
            known = {n["id"] for n in self.nodes}
            ru = russian_nodes(self.cfg)
            if all(i in known or i in ru for ids in members.values() for i in ids):
                self.members = members
                if "fb" not in tags:
                    self.fb = None
                self.xray_pid = pids[0]
                self.xray_started = time.time()
                self.event(f"подхватил работающий xray (PID {pids[0]}) без перезапуска")
                gone = sorted({ru[i] for ids in members.values() for i in ids if i in ru})
                if gone:
                    self.event("узлы в России уходят из пула: " + ", ".join(gone))
                return True
        if pids:
            kill_pids(pids)
        return False
