"""Выбор пула службой (myproxy.daemon): рейтинг узлов, состав пула и резерва — на выдуманных проверках,
без xray и сети."""
import json
import time
import unittest
from unittest import mock

from support import clean_home, outbound, ss

from myproxy import const, links
from myproxy.daemon import xray_sync
from myproxy.daemon.manager import Manager
from myproxy.subscriptions import sub_cache


def node(i, sub="alpha", name=None, host=None):
    host = host or f"192.0.2.{10 + i}"
    return {"id": f"{i:010x}", "name": name or f"Узел {i}", "sub": sub, "host": f"{host}:443",
            "outbound": outbound(host)}


class Pool(unittest.TestCase):
    def setUp(self):
        clean_home()
        cfg = {"subscriptions": [{"name": "alpha", "url": "https://sub.example.com/a"},
                                 {"name": "beta", "url": "https://sub.example.net/b"}],
               "exits": [{"name": "usa", "link": ss(host="198.51.100.1")}, {"name": "ge", "link": ss(host="198.51.100.2")}],
               "exit": "usa", "exit_fallback": ["ge"], "pool_size": 3, "fallback_pool": 1,
               "http_port": 12809, "socks_port": 12808, "api_port": 12812, "test_port": 12900}
        const.CONFIG.write_text(json.dumps(cfg), encoding="utf-8")
        self.m = Manager()
        self.now = time.time()

    def tearDown(self):
        clean_home()

    def check(self, ex, n, rtt, full=True, speed=1_000_000, ok=True):
        r = {"quick": {"ok": ok, "t": self.now, "rtt": rtt}}
        if full:
            r["full"] = {"ok": ok, "t": self.now, "speed": speed}
        self.m.results[f"{ex}|{n['id']}"] = r

    def test_server_key_and_live_members(self):
        self.assertEqual(Manager.server_key({"sub": "a", "name": "Нидерланды #2"}), ("a", "нидерланды"))
        self.assertEqual(Manager.live_members(["p-usa-0000000001", "p-ge-0000000002", "p-usa-00000000zz", "fb",
                                               "h-0000000003", "block"]),
                         {"usa": ["0000000001"], "ge": ["0000000002"]})

    def test_pick_best_unique_servers_and_share_between_subscriptions(self):
        a = [node(i) for i in range(4)]
        b = [node(10 + i, sub="beta") for i in range(2)]
        twin = node(20, name="Узел 0 #2", host="192.0.2.10")          # тот же сервер, что a[0]
        self.m.nodes = a + b + [twin]
        for k, n in enumerate(a):
            self.check("usa", n, 0.1 + k / 100)
        for k, n in enumerate(b):
            self.check("usa", n, 0.5 + k / 100)
        self.check("usa", twin, 0.05)
        pool = self.m.pick("usa", 3)
        self.assertEqual(len(pool), 3)
        self.assertEqual(len({self.m.node(i)["host"] for i in pool}), 3)               # каждый сервер один раз
        self.assertEqual(sorted(self.m.node(i)["sub"] for i in pool), ["alpha", "alpha", "beta"])
        self.assertIn(twin["id"], pool)                                              # самый быстрый из близнецов

    def test_preferred_node_and_quarantine(self):
        ns = [node(i) for i in range(5)]
        self.m.nodes = ns
        for k, n in enumerate(ns):
            self.check("usa", n, 0.1 + k / 10)
        self.m.cfg["node"] = "узел 4"
        self.assertIn(ns[4]["id"], self.m.pick("usa", 2))
        self.m.results[f"usa|{ns[0]['id']}"]["q_until"] = self.now + 600          # на скамейке
        self.assertNotIn(ns[0]["id"], self.m.ranked("usa", True))

    def test_desired_with_fallback_exit(self):
        ns = [node(i) for i in range(6)]
        self.m.nodes = ns
        for k, n in enumerate(ns):
            self.check("usa", n, 0.1 + k / 10)
            self.check("ge", n, 0.1 + k / 10)
        want, fb = self.m.desired()
        self.assertEqual(want["usa"], [ns[0]["id"], ns[1]["id"], ns[2]["id"]])
        self.assertEqual(want["ge"], [ns[3]["id"]])          # запасной выход — на других серверах, если они есть
        self.assertEqual(fb, ["ge", ns[3]["id"]])

    def test_failed_full_check_is_last_resort(self):
        ns = [node(i) for i in range(3)]
        self.m.nodes = ns
        self.check("usa", ns[0], 0.1, ok=True)
        self.check("usa", ns[1], 0.05, full=False)                                   # только быстрая проверка
        self.m.results[f"usa|{ns[2]['id']}"] = {"quick": {"ok": True, "t": self.now, "rtt": 0.01},
                                                 "full": {"ok": False, "t": self.now, "why": "оборвалось"}}
        self.assertEqual(self.m.pick("usa", 2), [ns[0]["id"], ns[1]["id"]])


class Adopt(unittest.TestCase):
    """Подхват работающего xray после обновления: туннели через узлы в России, оставшиеся от прежней версии,
    подхвату не мешают (их уберёт первое применение пула), а совсем неизвестные — как раньше: xray заново."""

    def setUp(self):
        clean_home()
        self.ok = {"name": "🇩🇪 Узел 1", "outbound": outbound("de1.example.com")}
        self.ru = {"name": "🇷🇺→🇩🇪 Узел 2", "outbound": outbound("ru2.example.com")}
        cfg = {"subscriptions": [{"name": "alpha", "url": "https://sub.example.com/a"}],
               "exits": [{"name": "vps1", "link": ss(host="vps1.example.net")}], "exit": "vps1",
               "http_port": 12809, "socks_port": 0, "api_port": 12812, "test_port": 12900}
        const.CONFIG.write_text(json.dumps(cfg), encoding="utf-8")
        cache = sub_cache({"name": "alpha"})
        cache.parent.mkdir(parents=True, exist_ok=True)
        cache.write_text(json.dumps({"name": "alpha", "nodes": [self.ok, self.ru]}), encoding="utf-8")
        self.m = Manager()
        self.ok_id, self.ru_id = (links.node_id(n["outbound"]) for n in (self.ok, self.ru))
        self.m.nodes = [{"id": self.ok_id, "name": self.ok["name"], "sub": "alpha", "host": "de1.example.com:443",
                         "outbound": self.ok["outbound"]}]
        self.killed = []

    def tearDown(self):
        clean_home()

    def adopt(self, tags):
        with mock.patch.object(xray_sync, "xray_pids", return_value=[4242]), \
                mock.patch.object(xray_sync, "kill_pids", side_effect=self.killed.append), \
                mock.patch.object(self.m.api, "alive", return_value=True), \
                mock.patch.object(self.m.api, "tags", return_value=tags):
            return self.m.adopt_xray()

    def test_leftover_russian_tunnels_do_not_block_adoption(self):
        ok = self.adopt(["block", f"h-{self.ok_id}", f"p-vps1-{self.ok_id}", f"h-{self.ru_id}", f"p-vps1-{self.ru_id}"])
        self.assertTrue(ok)
        self.assertEqual(self.killed, [])
        self.assertEqual(self.m.members, {"vps1": [self.ok_id, self.ru_id]})
        log = const.LOG_FILE.read_text(encoding="utf-8")
        self.assertIn("подхватил работающий xray (PID 4242) без перезапуска", log)
        self.assertIn("узлы в России уходят из пула: 🇷🇺→🇩🇪 Узел 2", log)

    def test_unknown_tunnels_still_restart_xray(self):
        self.assertFalse(self.adopt(["block", f"p-vps1-{self.ok_id}", "p-vps1-00000000ff"]))
        self.assertEqual(self.killed, [[4242]])


if __name__ == "__main__":
    unittest.main()
