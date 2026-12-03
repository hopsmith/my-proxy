"""Служба, часть «долгие ответы»: фоновый поток проверяет, держат ли цепочки дольше 5 минут соединение,
где клиент после запроса молчит (проверка — в longcheck). Не больше трёх проверок сразу и двух до одного выхода, запуск вразбивку; сначала
участники пулов и резерв, потом ближайшие кандидаты; каждый узел — раз в сутки (и сразу, если у него сменились
параметры: это уже другой узел). Узел, который рвёт долгие ответы, уходит из пула без спешки — как после
неудачной быстрой проверки; остаётся, только если других рабочих туннелей нет, и тогда в журнале предупреждение."""
import random
import threading
import time

from ..config import active_exit, fallback_exits
from ..const import LONG_GAP, LONG_PER_EXIT, LONG_RETRY, LONG_SLOTS, LONG_TTL
from ..longcheck import kill_long_xrays, run_long


class LongWatchMixin:
    """Проверки долгих ответов в отдельном потоке; данные — в атрибутах Manager (results, long_running, …)."""

    def long_candidates(self):
        """Кого проверять, по порядку: пулы и резерв, потом ближайшие кандидаты активного выхода.
        Узлы, которые рвут долгие ответы, тоже среди кандидатов: раз в сутки их проверяют снова."""
        act = active_exit(self.cfg)
        order = []
        for ex in [act] + fallback_exits(self.cfg):
            order += [(ex, i) for i in self.members.get(ex, [])]
        if self.fb:
            order.append((self.fb[0], self.fb[1]))
        used = set(self.members.get(act, []))
        spare = [i for i in self.ranked(act, True) + self.ranked(act, False) if i not in used]
        order += [(act, i) for i in list(dict.fromkeys(spare))[:self.cfg["pool_size"] + 3]]
        seen, todo = set(), []
        for ex, i in order:
            if i not in seen and self.node(i) and self.long_due(i, LONG_TTL, LONG_RETRY):
                todo.append((ex, i))
            seen.add(i)
        return todo

    def long_loop(self):
        """Поток проверок: раз в 5 с — не пора ли начать следующую."""
        kill_long_xrays()                                   # остались от прежнего запуска службы
        while not self.stop_flag:
            time.sleep(5)
            try:
                self.long_tick()
            except Exception as e:                          # поток не должен умирать из-за одной ошибки
                self.event(f"ошибка в проверке долгих ответов: {e!r}")
                time.sleep(60)

    def long_tick(self):
        now = time.time()
        if now - self.started < 120 or now < self.long_next or not self.cfg.get("long_urls"):
            return                                          # сначала служба собирает пул
        with self.lock:                                     # результаты меняют другие потоки
            running = dict(self.long_running)
            todo = self.long_candidates() if len(running) < LONG_SLOTS else []
        busy = {slot for _ex, slot in running.values()}
        for ex, nid in todo:
            if nid in running or sum(1 for e, _s in running.values() if e == ex) >= LONG_PER_EXIT:
                continue
            slot = min(set(range(LONG_SLOTS)) - busy)
            with self.lock:
                self.long_running[nid] = (ex, slot)
            first, self.long_turn = self.long_turn, self.long_turn + 1     # источники — по очереди
            threading.Thread(target=self.long_one, args=(ex, nid, slot, first), daemon=True).start()
            self.long_next = now + LONG_GAP + random.uniform(0, 30)        # вразбивку, не пачкой
            return

    def long_one(self, ex, nid, slot, first):
        try:
            n = self.node(nid)
            r = run_long(self.cfg, n, ex, slot, first) if n else None
            if r and not self.stop_flag:                    # при остановке проверку оборвали мы сами
                with self.lock:
                    self.res(ex, nid)["long"] = r
                self.long_report(ex, nid, r)
        except Exception as e:
            self.event(f"ошибка в проверке долгих ответов: {e!r}")
        finally:
            with self.lock:
                self.long_running.pop(nid, None)

    def long_report(self, ex, nid, r):
        name = (self.node(nid) or {}).get("name", nid)
        if r["ok"] is False:
            with self.lock:
                used = any(nid in ids for ids in self.members.values()) or bool(self.fb and self.fb[1] == nid)
            self.event(f"{name}: рвёт долгие ответы ({r['why']}) — " + ("уходит из пула" if used else "в пул не берётся"))
            if used:
                self.enqueue("repool")
        elif r["ok"] is None and time.time() - self.long_src_warned > 3600:
            self.long_src_warned = time.time()
            self.event(f"проверка долгих ответов: {r['why']} — повторю позже")

    def job_repool(self):
        """Узел из пула рвёт долгие ответы: заменить без спешки (как после неудачной быстрой проверки)."""
        want, fb = self.desired()
        self.apply(want, fb, reason="долгие ответы")
        self.warn_long()

    def warn_long(self):
        """Узел, который рвёт долгие ответы, остался в пуле или резерве — значит, других рабочих нет: предупредить."""
        with self.lock:
            now = {(ex, i) for ex, ids in self.members.items() for i in ids if self.long_bad(i)}
            if self.fb and self.long_bad(self.fb[1]):
                now.add((self.fb[0], self.fb[1]))
            new = sorted(now - self.long_warned)
            self.long_warned = now
        for ex, i in new:
            self.event(f"⚠ {(self.node(i) or {}).get('name', i)}→{ex} рвёт долгие ответы, но других рабочих туннелей "
                       f"до {ex} нет — оставлен на крайний случай")
