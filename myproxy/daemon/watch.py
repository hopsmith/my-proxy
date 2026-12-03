"""Служба, часть «наблюдение»: по журналу xray видно, через какой туннель шло каждое соединение
и какие оборвались; узел с частыми обрывами уходит на скамейку (срок растёт при повторах),
а если не отвечают все туннели активного выхода — трафик уходит на запасной и возвращается сам."""
import re
import time

from ..config import active_exit, fallback_exits
from ..const import HOME, XRAY_LOG


class WatchMixin:
    """Обрывы по журналу xray, карантин узлов, аварийная смена выхода."""

    # ---------------------------------------------------------------- журнал xray: обрывы по узлам
    RE_ID = re.compile(r"\] \[(\d+)\] ")
    RE_DETOUR = re.compile(r"taking detour \[(p-[a-z0-9_]+-[0-9a-f]{10}|fb)\]")
    RE_PING = re.compile(r"error ping \S+ with (p-[a-z0-9_]+-[0-9a-f]{10}|fb):")
    RE_HOST = re.compile(r"failed to (?:POST|GET) https?://([A-Za-z0-9.\-]+)|failed to dial to \(?(?:wss?://)?([A-Za-z0-9.\-]+)")
    RE_BAD = re.compile(r"timed out|timeout|reset by peer|connection lost|broken pipe|unexpected EOF|no route to host|"
                        r"connection refused|unrecognized name|handshake failure|websocket: close 1006")

    def tag_node(self, tag):
        if tag == "fb":
            return self.fb[1] if self.fb else None
        return tag.rsplit("-", 1)[1]

    def scan_log(self):
        """Читает новые строки xray.log: какое соединение через какой туннель пошло и какие оборвались."""
        try:
            st = XRAY_LOG.stat()
        except OSError:
            return
        if st.st_ino != self.log_ino or st.st_size < self.log_pos:
            self.log_ino, self.log_pos = st.st_ino, 0
        if st.st_size == self.log_pos:
            return
        with open(XRAY_LOG, "rb") as f:
            f.seek(self.log_pos)
            chunk = f.read(min(st.st_size - self.log_pos, 8 * 1024 * 1024))
        cut = chunk.rfind(b"\n") + 1
        self.log_pos += cut
        now = time.time()
        ev = self.node_events
        for line in chunk[:cut].decode("utf-8", "replace").splitlines():
            m = self.RE_ID.search(line)
            cid = m.group(1) if m else None
            d = self.RE_DETOUR.search(line)
            if d:
                nid = self.tag_node(d.group(1))
                if cid and nid:
                    self.conn_node[cid] = nid
                    ev.setdefault(nid, []).append((now, "c"))
                continue
            p = self.RE_PING.search(line)
            if p:
                nid = self.tag_node(p.group(1))
                if nid:
                    ev.setdefault(nid, []).append((now, "p"))
                continue
            if not self.RE_BAD.search(line):
                continue
            if cid and cid in self.conn_node:
                ev.setdefault(self.conn_node.pop(cid), []).append((now, "e"))
                continue
            h = self.RE_HOST.search(line)
            if h:
                for nid in self.host_index.get((h.group(1) or h.group(2) or "").lower(), ()):
                    ev.setdefault(nid, []).append((now, "e"))
        if len(self.conn_node) > 20000:
            self.conn_node = dict(list(self.conn_node.items())[-5000:])
        if st.st_size > 20 * 1024 * 1024:
            try:
                XRAY_LOG.replace(HOME / "xray.log.1")
                self.api.call("restartlogger")
            except OSError:
                pass
        self.judge_nodes()

    def judge_nodes(self):
        now = time.time()
        for nid, evs in list(self.node_events.items()):
            evs[:] = [e for e in evs if now - e[0] < 600]
            if not evs:
                del self.node_events[nid]
                continue
            conns = sum(1 for e in evs if e[1] == "c")
            errs = sum(1 for e in evs if e[1] == "e")
            pings = sum(1 for e in evs if e[1] == "p")
            why = None
            if errs >= 3 and errs >= 0.15 * max(conns, 1):
                why = f"{errs} обрывов на {conns} соединений за 10 мин"
            elif pings >= 6:
                why = f"{pings} неудачных проверок наблюдателя за 10 мин"
            if why:
                self.node_events.pop(nid, None)
                self.demote(nid, why)

    def demote(self, nid, why):
        """Убрать узел из пула на время (карантин растёт при повторах) и поставить замену."""
        now = time.time()
        with self.lock:
            hit = [(ex, i) for ex, ids in self.members.items() for i in ids if i == nid]
            if self.fb and self.fb[1] == nid:
                hit.append(tuple(self.fb))
            if not hit:
                return
            for ex, _ in hit:
                if len([t for e, t in self.demotions if e == ex and now - t < 600]) >= 3:
                    if self.demote_warned.get(ex, 0) < now - 600:
                        self.demote_warned[ex] = now
                        self.event(f"обрывы сразу на многих узлах до выхода {ex} — похоже, сбой у самого выхода "
                                   f"или в сети; узлы пока не трогаю")
                    return
            for ex, i in hit:
                r = self.res(ex, i)
                if now - r.get("q_until", 0) > 86400:
                    r["q_level"] = 0                          # сутки без происшествий — прощён
                r["q_level"] = min(r.get("q_level", 0) + 1, 6)
                r["q_until"] = now + 20 * 60 * 2 ** (r["q_level"] - 1)
                self.demotions.append((ex, now))
            self.demotions = self.demotions[-50:]
            want, fb = self.desired()
        self.apply(want, fb, reason=f"{(self.node(nid) or {}).get('name', nid)}: {why}")

    # ---------------------------------------------------------------- выход: аварийное переключение
    def watch_exits(self):
        if time.time() - self.xray_started < 90:
            return                                    # наблюдатель ещё не набрал замеров
        act = active_exit(self.cfg)
        sel = self.api.selects(f"bal-{act}")
        if sel is None:
            return
        self.last_selects[act] = sel
        if self.effective == act:
            self.down_checks = self.down_checks + 1 if not sel else 0
            if self.down_checks == 2:
                self.enqueue("quick")                 # подобрать новые туннели в пул
            if self.down_checks >= 3:
                for ex in fallback_exits(self.cfg):
                    s = self.api.selects(f"bal-{ex}")
                    if s:
                        self.set_route(ex, f"{act}: все туннели не отвечают")
                        break
        else:
            self.up_checks = self.up_checks + 1 if sel else 0
            if self.up_checks >= 6:
                self.set_route(act, f"{act} снова отвечает")
                self.up_checks = self.down_checks = 0
