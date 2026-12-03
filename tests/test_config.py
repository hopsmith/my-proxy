"""Настройки (myproxy.config): перенос старых форматов, сохранение, активный и запасные выходы."""
import json
import os
import stat
import unittest

from support import UUID, clean_home, ss

from myproxy import config, const

SUB = {"name": "alpha", "url": "https://sub.example.com/a"}
USA = {"name": "usa", "label": "США", "link": ss(host="192.0.2.20")}
GE = {"name": "ge", "link": ss(host="192.0.2.21")}
RELAY = {"address": "198.51.100.1", "port": 20443, "method": "2022-blake3-aes-256-gcm", "password": "FAKE"}


def cfg(**kw):
    return dict(const.DEFAULTS, **kw)


class Migrate(unittest.TestCase):
    def test_claude_proxy_flat_format(self):
        c = config.migrate_config(cfg(address="192.0.2.1", port=443, uuid=UUID, sni="www.example.com", pbk="PBK",
                                      sid="0a", fp="chrome", name="srv", local_http_port="13819",
                                      local_socks_port=None, subscription="https://sub.example.com/x", relay=RELAY,
                                      auto_filter=["x"], auto_exclude=[], auto_networks=[]))
        self.assertEqual(c["server"], {"name": "srv", "address": "192.0.2.1", "port": 443, "uuid": UUID,
                                       "sni": "www.example.com", "pbk": "PBK", "sid": "0a", "fp": "chrome"})
        for k in ("address", "uuid", "local_http_port", "local_socks_port", "subscription", "relay", "auto_filter"):
            self.assertNotIn(k, c)
        self.assertEqual((c["http_port"], c["socks_port"]), (13819, 0))
        self.assertEqual(c["subscriptions"], [{"name": "example", "url": "https://sub.example.com/x"}])
        self.assertEqual(c["exits"], [dict({"name": "vps", "label": "VPS", "type": "shadowsocks"}, **RELAY)])

    def test_no_duplicates(self):
        c = config.migrate_config(cfg(subscriptions=[SUB], subscription=SUB["url"],
                                      exits=[{"name": "vps", "link": "ss://x"}], relay=RELAY))
        self.assertEqual(c["subscriptions"], [SUB])
        self.assertEqual(c["exits"], [{"name": "vps", "link": "ss://x"}])

    def test_existing_server_wins(self):
        c = config.migrate_config(cfg(server={"address": "192.0.2.2"}, address="192.0.2.3", uuid=UUID))
        self.assertEqual(c["server"], {"address": "192.0.2.2"})


class SaveLoad(unittest.TestCase):
    def setUp(self):
        clean_home()

    def tearDown(self):
        clean_home()

    def test_only_changes_are_saved(self):
        c = config.load_config()
        self.assertEqual(c, cfg())
        c["pool_size"] = 7
        c["subscriptions"] = [SUB]
        config.save_config(c)
        saved = json.loads(const.CONFIG.read_text(encoding="utf-8"))
        self.assertEqual(saved, {"pool_size": 7, "subscriptions": [SUB], "exits": [], "exit": "",
                                 "exit_fallback": [], "node": "auto", "server": None})
        self.assertEqual(stat.S_IMODE(os.stat(const.CONFIG).st_mode), 0o600)
        self.assertEqual(config.load_config(), c)


class Exits(unittest.TestCase):
    def test_direct_without_subscriptions(self):
        c = cfg(exits=[USA], exit="usa", exit_fallback=["ge"])
        self.assertEqual(config.active_exit(c), "direct")
        self.assertEqual(config.fallback_exits(c), [])
        self.assertEqual(config.exit_label(c, "direct"), "свой сервер напрямую")

    def test_node_when_no_exits_or_chosen(self):
        self.assertEqual(config.active_exit(cfg(subscriptions=[SUB])), "node")
        self.assertEqual(config.active_exit(cfg(subscriptions=[SUB], exits=[USA], exit="node")), "node")
        self.assertEqual(config.exit_label(cfg(), "node"), "прямо с узла")

    def test_active_and_fallback(self):
        c = cfg(subscriptions=[SUB], exits=[USA, GE, {"label": "без имени"}], exit="ge",
                exit_fallback=["usa", "node", "zz", "ge"])
        self.assertEqual(config.exit_names(c), ["usa", "ge"])
        self.assertEqual(config.active_exit(c), "ge")
        self.assertEqual(config.fallback_exits(c), ["usa"])
        self.assertEqual(config.active_exit(dict(c, exit="zz")), "usa")      # неизвестный — первый из списка
        self.assertEqual(config.exit_label(c, "usa"), "США")
        self.assertEqual(config.exit_label(c, "ge"), "ge")
        self.assertEqual(config.exit_label(c, "unknown"), "unknown")


if __name__ == "__main__":
    unittest.main()
