"""Оформление (myproxy.ui), скрытие секретов и проверка настроек (myproxy.commands.settings), подсветка журнала."""
import contextlib
import copy
import io
import os
import unittest
from unittest import mock

from support import UUID, clean_home, ss

from myproxy import const, ui
from myproxy.commands import logs, settings
from myproxy.config import load_config


class Format(unittest.TestCase):
    def test_fmt_dur(self):
        cases = {0: "0 с", 89: "89 с", 90: "1 мин", 5399: "89 мин", 5400: "1 ч", 2 * 86400 - 1: "47 ч",
                 2 * 86400: "2 дн.", -5: "0 с"}
        for d, text in cases.items():
            self.assertEqual(ui.fmt_dur(d), text)
        self.assertEqual(ui.fmt_age(0), "—")

    def test_fmt_bytes(self):
        cases = {0: "0 Б", None: "0 Б", 1023: "1023 Б", 1024: "1 КБ", 1536: "2 КБ", 10 ** 6: "977 КБ",
                 10 ** 9: "953.7 МБ", 5 * 1024 ** 4: "5.0 ТБ"}
        for n, text in cases.items():
            self.assertEqual(ui.fmt_bytes(n), text)

    def test_short(self):
        self.assertEqual(ui.short("hello", 10), "hello")
        self.assertEqual(ui.short("hello", 4), "hel…")
        self.assertEqual(ui.short(12345, 1), "1…")

    def test_paint(self):
        with mock.patch.object(ui, "_color_on", return_value=False):
            self.assertEqual(ui.paint("x", "ok"), "x")
        with mock.patch.object(ui, "_color_on", return_value=True):
            self.assertEqual(ui.paint("x", "bad"), "\033[31mx\033[0m")
            self.assertEqual(ui.dot(True), "\033[32m●\033[0m")

    def test_color_only_in_terminal(self):
        class Tty(io.StringIO):
            def isatty(self):
                return True
        env = {k: v for k, v in os.environ.items() if k not in ("NO_COLOR", "TERM")}
        with mock.patch.dict(os.environ, env, clear=True):
            with mock.patch.object(ui.sys, "stdout", io.StringIO()):
                self.assertFalse(ui._color_on())
            with mock.patch.object(ui.sys, "stdout", Tty()):
                self.assertTrue(ui._color_on())
                os.environ["TERM"] = "dumb"
                self.assertFalse(ui._color_on())
                os.environ["TERM"] = "xterm"
                os.environ["NO_COLOR"] = "1"
                self.assertFalse(ui._color_on())

    def test_plural(self):
        words = ("узел", "узла", "узлов")
        got = {n: ui.plural(n, *words) for n in (0, 1, 2, 4, 5, 11, 12, 14, 21, 22, 25, 101, 111, 112)}
        self.assertEqual(got, {0: "узлов", 1: "узел", 2: "узла", 4: "узла", 5: "узлов", 11: "узлов", 12: "узлов",
                               14: "узлов", 21: "узел", 22: "узла", 25: "узлов", 101: "узел", 111: "узлов", 112: "узлов"})

    def test_need_and_fail(self):
        self.assertEqual(ui.need(["a", "b"], 1, "usage"), "b")
        for args in (["a"], ["a", ""]):
            with self.assertRaisesRegex(ui.UserError, "usage"):
                ui.need(args, 1, "usage")


SUB = {"name": "alpha", "url": "https://sub.example.com/a/SECRET-TOKEN"}
EXITS = [{"name": "de", "label": "Германия", "link": ss(host="192.0.2.20", password="SECRETPW")},
         {"name": "fi", "address": "198.51.100.5", "port": 20443, "method": "aes-128-gcm", "password": "SECRETPW"},
         {"name": "ob", "outbound": {"protocol": "vless", "settings": {
             "vnext": [{"address": "192.0.2.71", "port": 443, "users": [{"id": "OTHER-ID"}]}]}}}]
SRV = {"name": "my", "address": "203.0.113.9", "port": 443, "uuid": UUID, "sni": "www.example.com", "pbk": "PBK",
       "sid": "0a"}


class Settings(unittest.TestCase):
    def test_masked_hides_secrets(self):
        cfg = dict(const.DEFAULTS, subscriptions=[SUB], exits=copy.deepcopy(EXITS), server=dict(SRV))
        before = copy.deepcopy(cfg)
        out = settings.masked(cfg)
        self.assertEqual(cfg, before)
        text = repr(out)
        for secret in ("SECRET-TOKEN", "SECRETPW", UUID, "PBK"):
            self.assertNotIn(secret, text)
        self.assertEqual(out["subscriptions"][0]["url"], "https://sub.example.com/…")
        self.assertEqual(out["exits"][0]["link"], "ss://…@192.0.2.20:8388")
        self.assertEqual(out["server"]["address"], "203.0.113.9")

    def test_validate_config_ok(self):
        self.assertEqual(settings.validate_config({"subscriptions": [SUB], "exits": EXITS, "exit": "fi",
                                                   "exit_fallback": ["de"], "pool_size": 6}), [])
        self.assertEqual(settings.validate_config({"exits": EXITS, "exit": "node"}), [])

    def test_validate_config_errors(self):
        self.assertEqual(settings.validate_config([]), ["ожидается объект { … }"])
        errs = settings.validate_config({
            "pool_size": 0, "http_port": True, "probe_url": "ftp://x",
            "subscriptions": [SUB, SUB, {"name": "n"}],
            "exits": [EXITS[0], {"name": "node"}, {"name": "x"}, "str"], "exit": "nope", "exit_fallback": ["zz"]})
        joined = "\n".join(errs)
        for part in ("pool_size: нужно число от 1 до 20", "http_port: нужно число", "probe_url: нужна ссылка",
                     "имя alpha повторяется", 'нужен {"name": "…", "url": "https://…"}', "имена node и direct заняты",
                     "x: выход x: нет link/address", "exit: нет выхода nope", "exit_fallback: нет выхода zz"):
            self.assertIn(part, joined)
        self.assertEqual(settings.validate_config({"subscriptions": "x", "exits": {}}),
                         ["subscriptions: нужен список [ … ]", "exits: нужен список [ … ]"])

    def test_settable_keys_exist_in_defaults(self):
        self.assertLessEqual(set(settings.SETTABLE), set(const.DEFAULTS))

    def test_long_answer_settings(self):
        clean_home()
        out = io.StringIO()
        with mock.patch.object(settings, "notify_daemon"), contextlib.redirect_stdout(out):
            settings.cmd_set(["long_urls", "mqtt://a.example.com,", "mqtt://b.example.net:1884"])
            settings.cmd_set(["long_secs", "600"])
            for bad, msg in ((["long_urls", "https://x.example.com"], "нужны адреса брокеров"),
                             (["long_urls", ","], "нужны адреса брокеров"),
                             (["long_secs", "59"], "от 60 до 1800"), (["long_secs", "1801"], "от 60 до 1800")):
                with self.assertRaisesRegex(ui.UserError, msg):
                    settings.cmd_set(bad)
            settings.cmd_set([])
        cfg = load_config()
        self.assertEqual(cfg["long_urls"], ["mqtt://a.example.com", "mqtt://b.example.net:1884"])
        self.assertEqual(cfg["long_secs"], 600)
        self.assertIn("mqtt://a.example.com, mqtt://b.example.net:1884", out.getvalue())
        self.assertEqual(settings.validate_config({"long_secs": 330, "long_urls": const.DEFAULTS["long_urls"]}), [])
        errs = "\n".join(settings.validate_config({"long_secs": 30, "long_urls": "mqtt://x.example.com"}))
        self.assertIn("long_secs: нужно число от 60 до 1800", errs)
        self.assertIn("long_urls: нужен список адресов", errs)
        self.assertTrue(settings.validate_config({"long_urls": []}))
        self.assertTrue(settings.validate_config({"long_urls": ["https://ntfy.sh/{topic}/json"]}))
        clean_home()


class LogColors(unittest.TestCase):
    def test_color_log(self):
        with mock.patch.object(ui, "_color_on", return_value=True):
            self.assertTrue(logs.color_log("EPISODE START: x").startswith("\033[31m"))
            self.assertTrue(logs.color_log("EPISODE END: x").startswith("\033[32m"))
            self.assertTrue(logs.color_log("выход: a → b").startswith("\033[33m"))
            self.assertEqual(logs.color_log("обычная строка"), "обычная строка")


if __name__ == "__main__":
    unittest.main()
