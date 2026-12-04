"""Выбор пула службой (myproxy.daemon): рейтинг узлов, состав пула и резерва — на выдуманных проверках,
без xray и сети."""
import json
import time
import unittest
from unittest import mock

from support import clean_home, outbound, ss

from myproxy import const, links, longcheck, xray_config
from myproxy.config import load_config
from myproxy.daemon import longwatch, xray_sync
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
               "exits": [{"name": "de", "link": ss(host="198.51.100.1")}, {"name": "fi", "link": ss(host="198.51.100.2")}],
               "exit": "de", "exit_fallback": ["fi"], "pool_size": 3, "fallback_pool": 1,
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
        self.assertEqual(Manager.live_members(["p-de-0000000001", "p-fi-0000000002", "p-de-00000000zz", "fb",
                                               "h-0000000003", "block"]),
                         {"de": ["0000000001"], "fi": ["0000000002"]})

    def test_pick_best_unique_servers_and_share_between_subscriptions(self):
        a = [node(i) for i in range(4)]
        b = [node(10 + i, sub="beta") for i in range(2)]
        twin = node(20, name="Узел 0 #2", host="192.0.2.10")          # тот же сервер, что a[0]
        self.m.nodes = a + b + [twin]
        for k, n in enumerate(a):
            self.check("de", n, 0.1 + k / 100)
        for k, n in enumerate(b):
            self.check("de", n, 0.5 + k / 100)
        self.check("de", twin, 0.05)
        pool = self.m.pick("de", 3)
        self.assertEqual(len(pool), 3)
        self.assertEqual(len({self.m.node(i)["host"] for i in pool}), 3)               # каждый сервер один раз
        self.assertEqual(sorted(self.m.node(i)["sub"] for i in pool), ["alpha", "alpha", "beta"])
        self.assertIn(twin["id"], pool)                                              # самый быстрый из близнецов

    def test_preferred_node_and_quarantine(self):
        ns = [node(i) for i in range(5)]
        self.m.nodes = ns
        for k, n in enumerate(ns):
            self.check("de", n, 0.1 + k / 10)
        self.m.cfg["node"] = "узел 4"
        self.assertIn(ns[4]["id"], self.m.pick("de", 2))
        self.m.results[f"de|{ns[0]['id']}"]["q_until"] = self.now + 600          # на скамейке
        self.assertNotIn(ns[0]["id"], self.m.ranked("de", True))

    def test_desired_with_fallback_exit(self):
        ns = [node(i) for i in range(6)]
        self.m.nodes = ns
        for k, n in enumerate(ns):
            self.check("de", n, 0.1 + k / 10)
            self.check("fi", n, 0.1 + k / 10)
        want, fb = self.m.desired()
        self.assertEqual(want["de"], [ns[0]["id"], ns[1]["id"], ns[2]["id"]])
        self.assertEqual(want["fi"], [ns[3]["id"]])          # запасной выход — на других серверах, если они есть
        self.assertEqual(fb, ["fi", ns[3]["id"]])

    def test_failed_full_check_is_last_resort(self):
        ns = [node(i) for i in range(3)]
        self.m.nodes = ns
        self.check("de", ns[0], 0.1, ok=True)
        self.check("de", ns[1], 0.05, full=False)                                   # только быстрая проверка
        self.m.results[f"de|{ns[2]['id']}"] = {"quick": {"ok": True, "t": self.now, "rtt": 0.01},
                                                 "full": {"ok": False, "t": self.now, "why": "оборвалось"}}
        self.assertEqual(self.m.pick("de", 2), [ns[0]["id"], ns[1]["id"]])


class LongAnswers(Pool):
    """Долгие ответы: узел, который их рвёт, в пул не берётся, пока есть другие; проверенные — вперёд;
    вердикт — свойство узла, а не выхода."""

    def long(self, ex, n, ok, age=0, secs=300, how=longcheck.LONG_HOW):
        r = {"ok": ok, "t": self.now - age, "secs": secs, "why": "" if ok else f"обрыв на {secs} с", "how": how}
        self.m.results.setdefault(f"{ex}|{n['id']}", {})["long"] = r

    def test_results_of_the_old_method_do_not_count(self):
        ns = [node(i) for i in range(3)]
        self.m.nodes = ns
        for n in ns:
            self.check("de", n, 0.1)
        self.long("de", ns[0], True, how=None)              # проверка Range из сборки до выпуска: слепа к обрыву
        self.long("de", ns[1], False, how=None)
        self.assertFalse(self.m.long_good(ns[0]["id"]) or self.m.long_bad(ns[1]["id"]))
        self.assertTrue(self.m.long_due(ns[0]["id"], const.LONG_TTL, const.LONG_RETRY))
        self.long("de", ns[1], False, age=-1)               # новая проверка — в счёт
        self.assertTrue(self.m.long_bad(ns[1]["id"]))

    def test_no_long_results_change_nothing(self):
        ns = [node(i) for i in range(5)]
        self.m.nodes = ns
        for k, n in enumerate(ns):
            self.check("de", n, 0.1 + k / 10)
        self.assertEqual(self.m.pick("de", 3), [n["id"] for n in ns[:3]])

    def test_cutter_is_skipped_while_others_work(self):
        ns = [node(i) for i in range(5)]
        self.m.nodes = ns
        for k, n in enumerate(ns):
            self.check("de", n, 0.1 + k / 10)
        self.long("fi", ns[0], False)                       # рвёт до другого выхода — значит, рвёт сам узел
        self.long("de", ns[3], None)                        # брокер не ответил: не вина узла
        pool = self.m.pick("de", 3)
        self.assertNotIn(ns[0]["id"], pool)
        self.assertEqual(pool, [ns[1]["id"], ns[2]["id"], ns[3]["id"]])
        self.m.cfg["node"] = "узел 0"                       # даже «держать в пуле» не берёт его, пока есть другие
        self.assertNotIn(ns[0]["id"], self.m.pick("de", 3))

    def test_cutters_only_as_last_resort(self):
        ns = [node(i) for i in range(3)]
        self.m.nodes = ns
        for k, n in enumerate(ns):
            self.check("de", n, 0.1 + k / 10)
            self.long("de", n, False)
        self.assertEqual(self.m.pick("de", 2), [ns[0]["id"], ns[1]["id"]])     # лучше такие, чем никаких
        self.long("de", ns[2], True)
        self.assertEqual(self.m.pick("de", 2), [ns[2]["id"]])                  # есть годный — только он

    def test_tested_chains_go_first_and_latest_verdict_wins(self):
        ns = [node(i) for i in range(4)]
        self.m.nodes = ns
        for k, n in enumerate(ns):
            self.check("de", n, 0.1 + k / 10)
        self.long("de", ns[2], True, age=50)
        self.assertEqual(self.m.pick("de", 2), [ns[2]["id"], ns[0]["id"]])
        self.long("fi", ns[2], False, age=100)              # старый вердикт до другого выхода — не в счёт
        self.assertTrue(self.m.long_good(ns[2]["id"]))
        self.long("fi", ns[2], False)                       # новый — рвёт
        self.assertTrue(self.m.long_bad(ns[2]["id"]))

    def test_current_member_that_cuts_is_replaced(self):
        ns = [node(i) for i in range(4)]
        self.m.nodes = ns
        for k, n in enumerate(ns):
            self.check("de", n, 0.1 + k / 10)
        keep = [ns[0]["id"], ns[1]["id"]]
        self.assertEqual(self.m.pick("de", 2, keep), keep)
        self.long("de", ns[0], False)
        self.assertEqual(self.m.pick("de", 2, keep), [ns[1]["id"], ns[2]["id"]])

    def test_reserve_avoids_cutters(self):
        self.m.cfg["exit_fallback"] = []
        ns = [node(i) for i in range(4)]
        self.m.nodes = ns
        for k, n in enumerate(ns):
            self.check("de", n, 0.1 + k / 10)
        self.m.cfg["pool_size"] = 2
        self.long("de", ns[2], False)
        want, fb = self.m.desired()
        self.assertEqual(want["de"], [ns[0]["id"], ns[1]["id"]])
        self.assertEqual(fb, ["de", ns[3]["id"]])

    def test_what_to_check_and_when(self):
        ns = [node(i) for i in range(8)]
        self.m.nodes = ns
        for k, n in enumerate(ns):
            self.check("de", n, 0.1 + k / 10)
        self.m.members = {"de": [ns[2]["id"], ns[1]["id"]], "fi": [ns[5]["id"]]}
        self.m.fb = ["fi", ns[6]["id"]]
        self.m.cfg["pool_size"] = 2
        self.long("de", ns[1], True, age=3600)              # проверен час назад — рано
        self.long("de", ns[0], False, age=25 * 3600)        # рвал больше суток назад — пора снова
        self.long("de", ns[3], None, age=600)               # брокер не ответил 10 мин назад — рано
        self.long("de", ns[4], None, age=2 * 3600)          # … 2 часа назад — пора
        todo = self.m.long_candidates()
        self.assertEqual([(ex, i) for ex, i in todo],
                         [("de", ns[2]["id"]), ("fi", ns[5]["id"]), ("fi", ns[6]["id"]),
                          ("de", ns[0]["id"]), ("de", ns[4]["id"])])

    def test_warning_when_a_cutter_stays_and_report_moves_it_out(self):
        ns = [node(i) for i in range(2)]
        self.m.nodes = ns
        for n in ns:
            self.check("de", n, 0.1)
            self.long("de", n, False)
        self.m.members = {"de": [ns[0]["id"]]}
        self.m.warn_long()
        self.m.warn_long()                                  # предупреждает один раз
        log = const.LOG_FILE.read_text(encoding="utf-8")
        self.assertEqual(log.count("рвёт долгие ответы, но других рабочих туннелей до de нет"), 1)
        self.m.long_report("de", ns[0]["id"], {"ok": False, "t": self.now, "secs": 300, "why": "обрыв на 300 с"})
        self.assertIn("Узел 0: рвёт долгие ответы (обрыв на 300 с) — уходит из пула",
                      const.LOG_FILE.read_text(encoding="utf-8"))
        self.assertEqual(self.m.jobs, ["repool"])

    def test_exit_that_cuts_everyone_is_named_once(self):
        ns = [node(i) for i in range(4)]
        self.m.nodes = ns
        report = {"ok": False, "t": self.now, "secs": 300, "why": "обрыв на 300 с тишины"}
        for n in ns[:2]:
            self.long("de", n, False)
        self.m.long_report("de", ns[1]["id"], report)
        self.assertNotIn("похоже, рвёт сам выход", const.LOG_FILE.read_text(encoding="utf-8"))   # двух мало
        self.long("de", ns[2], False)
        self.m.long_report("de", ns[2]["id"], report)
        self.long("de", ns[3], False)
        self.m.long_report("de", ns[3]["id"], report)
        log = const.LOG_FILE.read_text(encoding="utf-8")
        self.assertEqual(log.count("до выхода de молчащее соединение рвётся на всех проверенных узлах (3) — похоже, "
                                   "рвёт сам выход"), 1)                     # раз в сутки, а не на каждый узел
        self.m.long_exit_warned = {}
        self.long("de", ns[0], True)                        # один узел держит — значит, выход ни при чём
        self.m.long_report("de", ns[3]["id"], report)
        self.assertEqual(const.LOG_FILE.read_text(encoding="utf-8").count("похоже, рвёт сам выход"), 1)

    def test_ss2022_exit_is_not_checked_and_named_once(self):
        self.m.cfg["exits"][1]["link"] = ss(method="2022-blake3-aes-256-gcm", password="QUJD", host="198.51.100.2")
        ns = [node(i) for i in range(4)]
        self.m.nodes = ns
        for n in ns:
            self.check("de", n, 0.1)
            self.check("fi", n, 0.1)
        self.m.members = {"de": [ns[0]["id"]], "fi": [ns[1]["id"]]}
        self.m.fb = ["fi", ns[2]["id"]]
        todo = self.m.long_candidates()
        self.assertEqual({ex for ex, _i in todo}, {"de"})               # до fi — нет: исход известен заранее
        self.assertEqual(todo[0], ("de", ns[0]["id"]))
        self.m.started = self.now - 600
        self.m.cfg["long_urls"] = []                        # о выходе — даже если проверки выключены
        self.m.long_tick()
        self.m.long_tick()
        log = const.LOG_FILE.read_text(encoding="utf-8")
        self.assertEqual(log.count("выход fi — Shadowsocks-2022: xray закрывает его соединения после 5 минут"), 1)
        self.assertNotIn("выход de —", log)
        self.assertEqual(self.m.long_running, {})

    def test_tick_spreads_checks_and_limits_them(self):
        ns = [node(i) for i in range(6)]
        self.m.nodes = ns
        for k, n in enumerate(ns):
            self.check("de", n, 0.1 + k / 10)
        self.m.members = {"de": [n["id"] for n in ns[:4]]}
        self.m.cfg["pool_size"] = 4
        started = []
        with mock.patch.object(longwatch.threading, "Thread",
                               side_effect=lambda target, args, daemon: mock.Mock(start=lambda: started.append(args))):
            self.m.started = self.now - 60
            self.m.long_tick()
            self.assertEqual(started, [])                       # первые 2 минуты служба собирает пул
            self.m.started = self.now - 600
            self.m.long_tick()
            self.m.long_tick()                                  # следующая — не сразу, а через LONG_GAP+
            self.assertEqual(started, [("de", ns[0]["id"], 0, 0)])
            for _ in range(3):
                self.m.long_next = 0
                self.m.long_tick()
        self.assertEqual(started[1], ("de", ns[1]["id"], 1, 1))  # брокеры — по очереди
        self.assertEqual(len(started), 2)                       # до одного выхода — не больше двух сразу
        self.assertEqual(self.m.long_running, {ns[0]["id"]: ("de", 0), ns[1]["id"]: ("de", 1)})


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

    def adopt(self, tags, policy=None):
        """Подхват xray, запущенного с конфигом, где тайм-ауты = policy (по умолчанию — нынешние)."""
        const.XRAY_JSON.write_text(json.dumps({"policy": const.POLICY if policy is None else policy}), encoding="utf-8")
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

    def test_old_timeouts_restart_xray_once(self):
        # xray прежней версии (connIdle 300 рвал долгие ответы): тайм-ауты через API не меняются — перезапуск
        old = {"levels": {"0": {"handshake": 8, "connIdle": 300, "uplinkOnly": 5, "downlinkOnly": 10}}}
        self.assertFalse(self.adopt(["block", f"h-{self.ok_id}", f"p-vps1-{self.ok_id}"], policy=old))
        self.assertEqual(self.killed, [[4242]])
        self.assertIn("прежние тайм-ауты соединений", const.LOG_FILE.read_text(encoding="utf-8"))

    def test_policy_waits_longer_than_claude_code(self):
        # Claude Code с поднятым пределом ждёт тишину до 30 минут — xray должен ждать дольше
        idle = const.POLICY["levels"]["0"]["connIdle"]
        self.assertGreater(idle, 1800)
        conf = xray_config.build_prod(load_config(), self.m.nodes, {}, None, "vps1")
        self.assertEqual(conf["policy"], const.POLICY)


if __name__ == "__main__":
    unittest.main()
