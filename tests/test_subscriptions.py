"""Подписки (myproxy.subscriptions): заголовки, сохранённые копии, общий список узлов, обновление без сети."""
import json
import time
import unittest
from unittest import mock

from support import HOME, b64, clean_home, outbound

from myproxy import config, const, links, subscriptions


class Headers(unittest.TestCase):
    def test_parse_userinfo(self):
        self.assertEqual(subscriptions.parse_userinfo("upload=1; Download=2.9; total=; expire=1767225600; bad=x; n"),
                         {"upload": 1, "download": 2, "total": 0, "expire": 1767225600})

    def test_sub_meta_takes_last_response(self):
        hdr = ("HTTP/1.1 302 Found\r\nprofile-title: Редирект\r\n\r\n"
               "HTTP/2 200\r\nSubscription-Userinfo: upload=10; download=20; total=1000; expire=99\r\n"
               "profile-title: base64:" + b64("Мой провайдер") + "\r\nprofile-update-interval: 12\r\n\r\n")
        self.assertEqual(subscriptions.sub_meta(hdr), {
            "info": {"upload": 10, "download": 20, "total": 1000, "expire": 99},
            "title": "Мой провайдер", "interval_h": 12.0})

    def test_sub_meta_tolerates_junk(self):
        meta = subscriptions.sub_meta("HTTP/2 200\nprofile-title: " + "x" * 80 + "\nprofile-update-interval: soon\n")
        self.assertEqual(meta, {"title": "x" * 60})
        self.assertEqual(subscriptions.sub_meta(""), {})


class Cache(unittest.TestCase):
    def setUp(self):
        clean_home()
        self.now = time.time()
        self.a = [{"name": f"Узел {i}", "outbound": outbound(f"192.0.2.{i}")} for i in range(1, 5)]
        self.cfg = dict(const.DEFAULTS, subscriptions=[
            {"name": "alpha", "url": "https://sub.example.com/a"},
            {"name": "beta", "url": "https://sub.example.net/b"},
            {"name": "off", "url": "https://sub.example.org/c", "enabled": False}])

    def tearDown(self):
        clean_home()

    def write_cache(self, name, **data):
        path = subscriptions.sub_cache({"name": name})
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(dict(data, name=name)), encoding="utf-8")

    def test_sub_cache_path(self):
        self.assertEqual(subscriptions.sub_cache({"name": "Alpha Beta"}), HOME / "subs" / "alpha-beta.json")

    def test_all_nodes(self):
        self.write_cache("alpha", nodes=self.a[:3], recent={"x": {"name": "Пропавший", "outbound": outbound("192.0.2.9"),
                                                                  "seen": self.now}})
        self.write_cache("beta", nodes=[self.a[0], {"name": "Торрент", "outbound": outbound("192.0.2.8")}])
        self.write_cache("off", nodes=[self.a[3]])
        nodes = subscriptions.all_nodes(dict(self.cfg, exclude=["торрент", ""]))
        self.assertEqual([(n["sub"], n["name"]) for n in nodes],
                         [("alpha", "Узел 1"), ("alpha", "Узел 2"), ("alpha", "Узел 3"), ("alpha", "Пропавший")])
        self.assertEqual(nodes[0]["id"], links.node_id(self.a[0]["outbound"]))
        self.assertEqual(nodes[0]["host"], "192.0.2.1:443")

    def test_refresh_keeps_vanished_nodes_for_a_while(self):
        old_recent = {"gone": {"name": "Давно", "outbound": outbound("192.0.2.70"), "seen": self.now - 7 * 3600},
                      "keep": {"name": "Недавно", "outbound": outbound("192.0.2.71"), "seen": self.now - 3600}}
        self.write_cache("alpha", nodes=self.a[:3], fetched_t=self.now - 600, recent=old_recent)
        answers = {"alpha": (self.a[1:4], {"title": "T", "info": {"total": 5}}, ""),
                   "beta": (None, {}, "timeout")}
        with mock.patch.object(subscriptions, "fetch_subscription", lambda s, cfg, via_proxy=True: answers[s["name"]]):
            res = subscriptions.refresh_subscriptions(self.cfg)
        self.assertEqual(res["alpha"], {"ok": True, "count": 3, "error": "", "first": False,
                                        "added": ["Узел 4"], "removed": ["Узел 1"]})
        self.assertEqual(res["beta"], {"ok": False, "count": 0, "error": "timeout", "first": False,
                                       "added": [], "removed": []})
        self.assertNotIn("off", res)
        saved = json.loads(subscriptions.sub_cache({"name": "alpha"}).read_text(encoding="utf-8"))
        self.assertEqual(saved["title"], "T")
        self.assertEqual([n["name"] for n in saved["nodes"]], ["Узел 2", "Узел 3", "Узел 4"])
        recent = {r["name"]: r["seen"] for r in saved["recent"].values()}
        self.assertEqual(set(recent), {"Недавно", "Узел 1"})       # старше GRACE — забыт
        self.assertAlmostEqual(recent["Узел 1"], self.now - 600, delta=1)
        self.assertFalse(subscriptions.sub_cache({"name": "beta"}).exists())

    def test_refresh_failure_keeps_copy(self):
        self.write_cache("alpha", nodes=self.a, fetched_t=self.now - 60)
        with mock.patch.object(subscriptions, "fetch_subscription", lambda s, cfg, via_proxy=True: (None, {}, "403")):
            res = subscriptions.refresh_subscriptions(self.cfg, only="alpha")
        self.assertEqual(list(res), ["alpha"])
        self.assertEqual((res["alpha"]["ok"], res["alpha"]["count"]), (False, 4))
        saved = json.loads(subscriptions.sub_cache({"name": "alpha"}).read_text(encoding="utf-8"))
        self.assertEqual((saved["last_error"], len(saved["nodes"])), ("403", 4))


class SubscriptionName(unittest.TestCase):
    def test_sub_name_from_url(self):
        self.assertEqual(config.sub_name_from_url("https://sub.example.com/abc"), "example")
        self.assertEqual(config.sub_name_from_url("https://api.provider.example.net/x?token=1"), "example")
        self.assertEqual(config.sub_name_from_url("https://localhost/x"), "localhost")
        self.assertEqual(config.sub_name_from_url("https://www.example.org/"), "example")


if __name__ == "__main__":
    unittest.main()
