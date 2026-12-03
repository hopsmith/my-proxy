"""Служба, часть «фоновые работы»: очередь в отдельном потоке — первичная и полная проверка, смена
выхода, обновление подписок, плановые проверки и переоценка, перечитывание настроек; сквозная
проверка связи через рабочий порт (сбои — EPISODE START/END в журнале)."""
import subprocess
import time

from ..config import active_exit, exit_label, fallback_exits, load_config
from ..const import XRAY_JSON
from ..subscriptions import refresh_subscriptions, sub_cache
from ..util import read_json
from ..xray import XrayAPI, kill_pids, xray_pids


class JobsMixin:
    """Очередь фоновых работ и сквозная проверка связи."""

    # ---------------------------------------------------------------- работы
    def enqueue(self, job):
        with self.job_cv:
            if job not in self.jobs:
                self.jobs.append(job)
                self.job_cv.notify()

    def worker(self):
        while not self.stop_flag:
            with self.job_cv:
                while not self.jobs and not self.stop_flag:
                    self.job_cv.wait(5)
                if self.stop_flag:
                    return
                job = self.jobs.pop(0)
            try:
                getattr(self, "job_" + job)()
            except Exception as e:                    # служба не должна падать из-за одной проверки
                self.event(f"ошибка в задаче {job}: {e!r}")

    def job_bootstrap(self):
        """Быстрая проверка всех узлов до активного выхода и временный пул; полная проверка — следом."""
        act = active_exit(self.cfg)
        self.load_nodes()
        if not self.nodes:
            self.event("нет узлов: добавьте подписку (my-proxy --sub-add) или сервер (my-proxy --setup --server …)")
            return
        todo = [(act, n) for n in self.nodes if not self.quick_ok(act, n["id"])]
        if todo:
            self.event(f"проверяю {len(todo)} туннелей до выхода {act}…")
            self.run_tests(todo, "quick", parallel=12)
        want, fb = self.desired()
        self.apply(want, fb, reason="быстрая проверка")
        self.enqueue("qualify")

    def job_qualify(self):
        act = active_exit(self.cfg)
        self.qualify(act, 12)
        for ex in fallback_exits(self.cfg):
            self.qualify(ex, 5, prefer=self.ranked(act, False))
        want, fb = self.desired()
        self.apply(want, fb, reason="полная проверка")

    def switch_exit(self, act):
        """Смена выхода без разрыва: поднять пул нового выхода, переключить маршрут, потом убрать старый."""
        self.event(f"выбран выход {act} ({exit_label(self.cfg, act)})")
        todo = [(act, n) for n in self.nodes if not self.quick_ok(act, n["id"])]
        if todo:
            self.event(f"проверяю {len(todo)} туннелей до выхода {act}…")
            self.run_tests(todo, "quick", parallel=12)
        want, fb = self.desired()
        both = {ex: list(ids) for ex, ids in self.members.items()}
        for ex, ids in want.items():
            both[ex] = list(dict.fromkeys(both.get(ex, []) + ids))
        self.apply(both, fb or self.fb, reason=f"выход {act}")
        self.set_route(act, "выбран пользователем")
        self.apply(want, fb, reason=f"выход {act}")
        self.enqueue("qualify")

    def qualify(self, ex, top, prefer=None):
        """Полная проверка лучших по быстрой проверке (или по чужому рейтингу) кандидатов."""
        if prefer:
            missing = [(ex, n) for n in self.nodes if n["id"] in prefer[:top * 2] and not self.quick_ok(ex, n["id"])]
            self.run_tests(missing, "quick", parallel=10)
        cand = [i for i in self.ranked(ex, False) if not self.full_ok(ex, i)][:top]
        if cand:
            self.run_tests([(ex, self.node(i)) for i in cand], "full", parallel=6)
            ok = sum(1 for i in cand if self.full_ok(ex, i))
            self.event(f"полная проверка {ex}: годны {ok} из {len(cand)}")

    def absorb_nodes(self, reason):
        """Подхватить изменения списка узлов: новые проверить, пропавшие убрать из пула."""
        before = {n["id"] for n in self.nodes}
        self.load_nodes()
        new = [n for n in self.nodes if n["id"] not in before]
        act = active_exit(self.cfg)
        if new:
            self.run_tests([(act, n) for n in new], "quick", parallel=12)
            self.qualify(act, 8)
        want, fb = self.desired()
        self.apply(want, fb, reason=reason)

    def job_refresh(self):
        res = refresh_subscriptions(self.cfg)
        self.subs.update(res)
        for name, s in res.items():
            if not s["ok"]:
                self.sub_fail[name] = self.sub_fail.get(name, 0) + 1
                if self.sub_fail[name] in (1, 6, 48):
                    self.event(f"подписка {name} не обновилась ({s['error']}) — работаю по сохранённой копии")
                continue
            if self.sub_fail.pop(name, 0):
                self.event(f"подписка {name} снова обновляется")
            upd = set(s["added"]) & set(s["removed"])        # тот же узел с новыми параметрами
            add = [x for x in s["added"] if x not in upd]
            rem = [x for x in s["removed"] if x not in upd]
            if (add or rem) and not s["first"]:
                parts = ([f"+{len(add)} новых: {', '.join(add[:4])}"] if add else []) + \
                        ([f"−{len(rem)} убрано: {', '.join(rem[:4])} (поработают ещё до 6 ч, если живы)"] if rem else []) + \
                        ([f"у {len(upd)} обновились параметры"] if upd else [])
                self.event(f"подписка {name}: " + "; ".join(parts))
        self.check_sub_limits()
        self.absorb_nodes("обновление подписок")

    def check_sub_limits(self):
        """Предупредить в журнале, если подписка скоро истекает или кончается трафик."""
        now = time.time()
        for s in self.cfg["subscriptions"]:
            info = (read_json(sub_cache(s), {}) or {}).get("info") or {}
            msgs = []
            exp = info.get("expire") or 0
            if exp and exp - now < 3 * 86400:
                msgs.append("срок истёк" if exp < now else f"истекает через {int((exp - now) / 3600)} ч")
            total = info.get("total") or 0
            used = (info.get("upload") or 0) + (info.get("download") or 0)
            if total and used >= 0.9 * total:
                msgs.append(f"израсходовано {int(100 * used / total)}% трафика")
            if msgs and now - self.sub_warned.get(s["name"], 0) > 12 * 3600:
                self.sub_warned[s["name"]] = now
                self.event(f"⚠ подписка {s['name']}: " + ", ".join(msgs))

    def job_quick(self):
        """Плановая быстрая проверка пула и резерва; упавшие заменяются."""
        self.load_nodes()
        items = [(ex, self.node(i)) for ex, ids in self.members.items() for i in ids if self.node(i)]
        if self.fb and self.node(self.fb[1]):
            items.append((self.fb[0], self.node(self.fb[1])))
        act = active_exit(self.cfg)
        spare = [i for i in self.ranked(act, True) if i not in self.members.get(act, []) and not self.long_bad(i)][:4]
        items += [(act, self.node(i)) for i in spare]
        self.run_tests(items, "quick", parallel=10)
        dead = [(ex, n["id"]) for ex, n in items if not self.quick_ok(ex, n["id"])]
        for ex, i in dead:
            r = self.res(ex, i)
            r["fails"] = r.get("fails", 0) + 1
            if r["fails"] >= 2:
                r["fails"] = 0
                r["q_level"] = min(r.get("q_level", 0) + 1, 6)
                r["q_until"] = time.time() + 10 * 60 * 2 ** (r["q_level"] - 1)
        if len([i for i in self.members.get(act, []) if self.quick_ok(act, i)]) < 2:
            self.qualify(act, 8)
        want, fb = self.desired()
        self.apply(want, fb, reason="плановая проверка")

    def job_requalify(self):
        """Раз в 6 часов: быстрая проверка всех, полная — лучших; заменить заметно худших в пуле."""
        act = active_exit(self.cfg)
        self.load_nodes()
        self.run_tests([(act, n) for n in self.nodes], "quick", parallel=10)
        self.qualify(act, 12)
        with self.lock:
            cur = list(self.members.get(act, []))
            best = [i for i in self.ranked(act, True) if i not in cur and not self.long_bad(i)]
            if cur and best:
                worst = max(cur, key=lambda i: self.score(act, i))
                if self.score(act, best[0]) < 0.6 * self.score(act, worst):
                    self.members[act] = [i for i in cur if i != worst]
        want, fb = self.desired()
        self.apply(want, fb, reason="переоценка")

    def job_reload(self):
        """Изменился config.json или подписки (команды exit, sub, set, …)."""
        old_act = active_exit(self.cfg)
        old_ports = (self.cfg["http_port"], self.cfg["socks_port"], self.cfg["api_port"])
        self.cfg = load_config()
        self.api = XrayAPI(self.cfg)
        if (self.cfg["http_port"], self.cfg["socks_port"], self.cfg["api_port"]) != old_ports:
            self.event("сменились порты — перезапускаю xray")
            kill_pids(xray_pids(XRAY_JSON))
            self.proc, self.xray_pid = None, None
            self.load_nodes()
            self.ensure_xray()
        act = active_exit(self.cfg)
        if act != old_act:
            self.load_nodes()
            self.switch_exit(act)
        else:
            self.absorb_nodes("изменены настройки")
            self.set_route(self.effective if self.effective in fallback_exits(self.cfg) else act, "настройки")

    def e2e(self):
        try:
            r = subprocess.run(["curl", "-sS", "-o", "/dev/null", "-w", "%{http_code} %{time_total}", "--max-time", "12",
                                "-x", f"http://127.0.0.1:{self.cfg['http_port']}", self.cfg["check_url"]],
                               capture_output=True, text=True, timeout=20)
        except subprocess.TimeoutExpired:
            return False, "timeout"
        ok = r.returncode == 0 and not r.stdout.startswith("000")
        return ok, (r.stdout.strip() if ok else (r.stderr.strip()[-80:] or r.stdout.strip()))

    def checker(self):
        """Сквозная проверка через рабочий порт каждые 30 с. Сбои пишутся в журнал как EPISODE START/END."""
        fails, ep_start, last_fail = 0, None, 0.0
        while not self.stop_flag:
            if self.xray_running() and time.time() - self.xray_started > 20:
                ok, out = self.e2e()
                now = time.time()
                self.last_check = {"t": now, "ok": ok, "out": out}
                if not ok:
                    fails += 1
                    last_fail = now
                    if fails == 2 and ep_start is None:
                        ep_start = now - 15
                        self.event(f"EPISODE START: запросы через прокси не проходят ({out})")
                else:
                    fails = 0
                    if ep_start and now - last_fail >= 60:
                        self.event(f"EPISODE END: связь была нарушена ~{int(last_fail - ep_start) + 15} с")
                        self.episodes = (self.episodes + [[ep_start, last_fail]])[-200:]
                        ep_start = None
            for _ in range(15 if fails else 30):
                if self.stop_flag:
                    return
                time.sleep(1)
