"""Служба, часть «пул»: список узлов (без тех, что не понимает установленный xray), проверки через
временный xray, рейтинг по результатам и выбор пула: лучшие, каждый сервер один раз, от одной
подписки — не больше своей доли; сначала узлы, которые держат долгие ответы, а те, что их рвут, —
только если других нет; резервный туннель на крайний случай."""
import re
import time
from concurrent.futures import ThreadPoolExecutor

from ..config import active_exit, exit_names, fallback_exits
from ..const import FULL_TTL, QUICK_TTL
from ..links import node_names
from ..longcheck import long_last, long_verdict
from ..probe import Bench, test_full, test_quick
from ..subscriptions import all_nodes
from ..util import deep
from ..xray import xray_config_ok
from ..xray_config import direct_nodes


class PoolMixin:
    """Узлы и выбор пула; данные — в атрибутах Manager (nodes, results, members, fb)."""

    # ---------------------------------------------------------------- узлы
    def load_nodes(self):
        nodes = all_nodes(self.cfg) + direct_nodes(self.cfg)
        unknown = [n for n in nodes if n["id"] not in self.valid and n["id"] not in self.invalid]
        if unknown:
            self.validate(unknown)
        self.nodes = [n for n in nodes if n["id"] not in self.invalid]
        idx = {}
        for n in self.nodes:
            for h in node_names(n["outbound"]):
                idx.setdefault(h.lower(), []).append(n["id"])
        self.host_index = idx
        return self.nodes

    def validate(self, nodes):
        """Узлы, которые этот xray не понимает, отсекаются заранее, чтобы не ронять общий конфиг."""
        def conf(ns):
            return {"log": {"loglevel": "none"}, "outbounds": [dict(deep(n["outbound"]), tag=f"v{i}") for i, n in enumerate(ns)]}
        if xray_config_ok(conf(nodes)):
            self.valid.update(n["id"] for n in nodes)
            return
        for n in nodes:
            (self.valid if xray_config_ok(conf([n])) else self.invalid).add(n["id"])
        bad = [n["name"] for n in nodes if n["id"] in self.invalid]
        if bad:
            self.event(f"узлы, которые xray не понимает, пропущены: {', '.join(bad[:6])}")

    def node(self, nid):
        return next((n for n in self.nodes if n["id"] == nid), None)

    def res(self, ex, nid):
        return self.results.setdefault(f"{ex}|{nid}", {})

    # ---------------------------------------------------------------- проверки
    def run_tests(self, items, level, parallel=6):
        """items: [(exit, node)]; level: quick|full. Пишет результаты в self.results."""
        if not items:
            return
        batch = list({f"{ex}|{n['id']}": (f"{ex}|{n['id']}", n, ex) for ex, n in items if n}.values())
        try:
            with Bench(self.cfg, batch) as b:
                def one(item):
                    key, node, ex = item
                    port = b.ports[key]
                    if level == "quick":
                        return key, test_quick(self.cfg, port), None
                    q, f = test_full(self.cfg, port)
                    return key, q, f
                with ThreadPoolExecutor(parallel) as pool:
                    for key, q, f in pool.map(one, batch):
                        with self.lock:
                            r = self.results.setdefault(key, {})
                            r["quick"] = q
                            if f is not None:
                                r["full"] = f
        except RuntimeError as e:
            self.event(f"проверка не удалась: {e}")

    def quarantined(self, ex, nid):
        return self.results.get(f"{ex}|{nid}", {}).get("q_until", 0) > time.time()

    def quick_ok(self, ex, nid):
        q = self.results.get(f"{ex}|{nid}", {}).get("quick") or {}
        return q.get("ok") and time.time() - q.get("t", 0) < QUICK_TTL * 2

    def full_ok(self, ex, nid):
        f = self.results.get(f"{ex}|{nid}", {}).get("full") or {}
        return f.get("ok") and time.time() - f.get("t", 0) < FULL_TTL

    def score(self, ex, nid):
        r = self.results.get(f"{ex}|{nid}", {})
        s = (r.get("quick") or {}).get("rtt") or 5.0
        speed = (r.get("full") or {}).get("speed") or 0
        if speed:
            s += max(0.0, (400_000 - speed) / 400_000)       # медленнее 400 КБ/с — штраф
        s += 0.5 * r.get("q_level", 0)                       # были обрывы — ниже в очереди
        return s

    def ranked(self, ex, need_full):
        ids = [n["id"] for n in self.nodes if not self.quarantined(ex, n["id"])
               and (self.full_ok(ex, n["id"]) if need_full else self.quick_ok(ex, n["id"]))]
        return sorted(ids, key=lambda i: self.score(ex, i))

    # ---------------------------------------------------------------- долгие ответы: свойство узла, не выхода
    def long_exits(self):
        return exit_names(self.cfg) + ["node", "direct"]

    def long_bad(self, nid):
        """Узел рвёт долгие ответы (последняя проверка до любого выхода)."""
        v = long_verdict(self.results, nid, self.long_exits())
        return bool(v) and v.get("ok") is False

    def long_good(self, nid):
        v = long_verdict(self.results, nid, self.long_exits())
        return bool(v) and v.get("ok") is True

    def long_due(self, nid, ttl, retry):
        """Пора проверить долгие ответы: не проверялся, вердикт старше ttl, источник не отдал файл раньше retry."""
        r = long_last(self.results, nid, self.long_exits())
        if not r:
            return True
        return time.time() - r.get("t", 0) >= (retry if r.get("ok") is None else ttl)

    def long_first(self, ids):
        """Проверенные на долгие ответы — вперёд, остальные — за ними; внутри групп порядок прежний."""
        return sorted(ids, key=lambda i: 0 if self.long_good(i) else 1)

    def full_failed(self, ex, nid):
        f = self.results.get(f"{ex}|{nid}", {}).get("full") or {}
        return bool(f) and not f.get("ok") and time.time() - f.get("t", 0) < FULL_TTL

    @staticmethod
    def server_key(n):
        """Один и тот же сервер подписка отдаёт под разными параметрами и именами вида «Имя», «Имя #2»."""
        return n["sub"], re.sub(r"\s*#\d+$", "", n["name"]).strip().lower()

    def pick(self, ex, size, keep=(), avoid=()):
        """Пул: лучшие по проверкам; каждый сервер — один раз; от одной подписки — не больше своей доли,
        пока есть узлы других (если у провайдера сбой, в пуле остаются туннели другого). Текущие участники
        остаются, пока не стали заметно хуже лучших, — меньше лишних перестановок."""
        full = self.ranked(ex, True)
        quick = [i for i in self.ranked(ex, False) if i not in full and not self.full_failed(ex, i)]
        bad = {i for i in full + quick if self.long_bad(i)}       # рвут долгие ответы: только если других нет
        full_bad, quick_bad = [i for i in full if i in bad], [i for i in quick if i in bad]
        full = self.long_first([i for i in full if i not in bad])
        quick = self.long_first([i for i in quick if i not in bad])
        chosen, hosts, keys, per_sub = [], set(), set(), {}
        subs = {self.node(i)["sub"] for i in full + quick}
        quota = -(-size // max(1, len(subs)))
        avoid_keys = {self.server_key(self.node(i)) for i in avoid if self.node(i)}

        def take(i, limit=True):
            n = self.node(i)
            if not n or i in chosen or len(chosen) >= size or n["host"] in hosts or self.server_key(n) in keys:
                return False
            if limit and per_sub.get(n["sub"], 0) >= quota:
                return False
            chosen.append(i)
            hosts.add(n["host"])
            keys.add(self.server_key(n))
            per_sub[n["sub"]] = per_sub.get(n["sub"], 0) + 1
            return True

        pref = (self.cfg.get("node") or "auto").lower()
        if pref != "auto":
            for i in full + quick:
                if pref in self.node(i)["name"].lower() and take(i, limit=False):
                    break
        if full:
            bar = sorted(self.score(ex, i) for i in full)[min(size, len(full)) - 1] + 0.3
            for i in keep:
                if i in full and self.score(ex, i) <= bar:
                    take(i)
        for pool, skip_avoid, limit in ((full, True, True), (full, False, True), (quick, True, True),
                                        (quick, False, True), (full, False, False), (quick, False, False)):
            by_sub = {}
            for i in pool:
                if i not in chosen and not (skip_avoid and self.server_key(self.node(i)) in avoid_keys):
                    by_sub.setdefault(self.node(i)["sub"], []).append(i)
            while len(chosen) < size and any(by_sub.values()):
                for sub in list(by_sub):
                    while by_sub[sub] and not take(by_sub[sub].pop(0), limit):
                        pass
                    if len(chosen) >= size:
                        break
        if not chosen:          # годных нет совсем: лучше туннель, который рвёт долгие ответы, чем никакого
            for i in full_bad + quick_bad:
                take(i, limit=False)
        return chosen

    def desired(self):
        act = active_exit(self.cfg)
        want = {act: self.pick(act, self.cfg["pool_size"], self.members.get(act, []))}
        for ex in fallback_exits(self.cfg):
            want[ex] = self.pick(ex, self.cfg["fallback_pool"], self.members.get(ex, []), avoid=want[act])
        cur = list(self.fb) if self.fb else None
        fb = None
        if cur and cur[0] != act and cur[1] in want.get(cur[0], []):
            fb = cur                                     # текущий резерв ещё годен — не трогаем
        for ex in fallback_exits(self.cfg):
            if not fb and want.get(ex):
                fb = [ex, want[ex][0]]
        if not fb:
            spare = [i for i in self.ranked(act, True) + self.ranked(act, False) if i not in want[act]]
            good = [i for i in spare if not self.long_bad(i)]
            for group in (good, spare):                  # узел, который рвёт долгие ответы, — только если других нет
                if cur and cur[0] == act and cur[1] in group:
                    fb = cur
                elif group:
                    fb = [act, group[0]]
                if fb:
                    break
        return want, fb
