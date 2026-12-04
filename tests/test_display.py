"""Вывод status и nodes на выдуманных узлах с эмодзи: столбцы ровные в клетках терминала, узлы в России
не берутся и посчитаны. Службы нет (daemon_pid подменён) — ни curl, ни xray не запускаются."""
import contextlib
import io
import json
import os
import time
import unicodedata
import unittest
from unittest import mock

from support import clean_home, outbound, ss

from myproxy import const, links
from myproxy.commands import exits as exits_cmd
from myproxy.commands import nodes as nodes_cmd
from myproxy.commands import status
from myproxy.subscriptions import all_nodes, russian_nodes, sub_cache
from myproxy.xray_config import direct_nodes

VS16 = chr(0xFE0F)
NAMES = ["🇩🇪Германия", "Auto 🇪🇺→ [🚀 Быстрый]", "🇬🇧⚡Лондон-7 PLUS", "🇳🇱 Нидерланды #2",
         "Russia 🇷🇺→ [🏛" + VS16 + "Сервисы]", "🇷🇺→🇩🇪 Германия 2", "Rubin 🇩🇪", "Peru 🇵🇪"]
RU = {"Russia 🇷🇺→ [🏛" + VS16 + "Сервисы]", "🇷🇺→🇩🇪 Германия 2"}


def cells(text):
    """Сколько клеток терминала займёт строка (эмодзи и широкие — 2, невидимые — 0)."""
    n = 0
    for c in text:
        if unicodedata.category(c) in ("Mn", "Me", "Cf"):
            continue
        wide = unicodedata.east_asian_width(c) in ("W", "F") or 0x1F000 <= ord(c) <= 0x1FAFF
        n += 2 if wide and not 0x1F1E6 <= ord(c) <= 0x1F1FF else 1     # флаг — пара букв по клетке
    return n


class Screen(unittest.TestCase):
    def setUp(self):
        clean_home()
        now = time.time()
        subnodes = [{"name": n, "outbound": outbound(f"n{k}.example.com")} for k, n in enumerate(NAMES)]
        cfg = {"subscriptions": [{"name": "alpha", "url": "https://sub.example.com/a"}],
               "exits": [{"name": "vps1", "label": "Мой VPS", "link": ss(host="vps1.example.net")}], "exit": "vps1",
               "http_port": 12809, "socks_port": 0, "api_port": 12812, "test_port": 12900}
        const.CONFIG.write_text(json.dumps(cfg), encoding="utf-8")
        cache = sub_cache({"name": "alpha"})
        cache.parent.mkdir(parents=True, exist_ok=True)
        cache.write_text(json.dumps({"name": "alpha", "title": "🚀 Провайдер", "fetched_t": now, "nodes": subnodes}),
                         encoding="utf-8")
        ids = {n["name"]: links.node_id(n["outbound"]) for n in subnodes}
        st = {"started": now - 60, "effective_exit": "vps1", "members": {"vps1": [ids[n] for n in NAMES[:6]]},
              "nodes": {ids[n]: {"name": n, "sub": "alpha"} for n in NAMES},
              "results": {f"vps1|{ids[n]}": {"quick": {"ok": True, "t": now, "rtt": 0.12},
                                            "full": {"ok": True, "t": now, "speed": 2_500_000}} for n in NAMES},
              "fb": ["vps1", ids["🇩🇪Германия"]], "last_check": {"t": now, "ok": True, "out": "200 0.1"}}
        const.STATE.write_text(json.dumps(st), encoding="utf-8")

    def tearDown(self):
        clean_home()

    def run_cmd(self, fn):
        out = io.StringIO()
        with mock.patch.object(status, "daemon_pid", return_value=None), \
                mock.patch("shutil.get_terminal_size", return_value=os.terminal_size((100, 24))), \
                contextlib.redirect_stdout(out):
            fn()
        return out.getvalue().splitlines()

    def test_status_rows_align(self):
        lines = self.run_cmd(status.cmd_status)
        rows = [x for x in lines if x.startswith("  ● ")]
        self.assertEqual(len(rows), 6)
        self.assertEqual(len({cells(r) for r in rows}), 1, "\n".join(rows))      # столбцы ровные
        self.assertEqual(len({cells(r[:r.index(" с ")]) for r in rows}), 1)
        for r in rows:
            self.assertEqual(cells(r), len(r))                                    # клетка — символ
        self.assertIn("  ●    alpha · GB Лондон-7 PLUS", "\n".join(rows))
        self.assertIn("Резерв на крайний случай: DE Германия → vps1", lines)
        sub = next(x for x in lines if x.startswith("Подписка alpha:"))
        self.assertIn("«Провайдер» · 8 узлов · не используются: 2 узла в России", sub)

    def test_nodes_skips_russia_and_says_so(self):
        lines = self.run_cmd(nodes_cmd.cmd_nodes)
        rows = [x for x in lines if " alpha · " in x]
        self.assertEqual(len(rows), 6)                                            # 8 узлов, 2 — в России
        self.assertFalse(any("Russia" in r or "RU→" in r for r in rows))
        self.assertEqual(len({cells(r[:r.index("годен")]) for r in rows}), 1, "\n".join(rows))
        self.assertIn("не используются: 2 узла в России", lines)

    def test_long_answers_are_marked_and_counted(self):
        st = json.loads(const.STATE.read_text(encoding="utf-8"))
        ids = {v["name"]: k for k, v in st["nodes"].items()}
        now = time.time()
        st["results"][f"vps1|{ids['🇬🇧⚡Лондон-7 PLUS']}"]["long"] = {"ok": False, "t": now, "secs": 300,
                                                                     "why": "обрыв на 300 с тишины, дважды", "how": "idle"}
        st["results"][f"vps1|{ids['🇩🇪Германия']}"]["long"] = {"ok": True, "t": now, "secs": 330, "why": "", "how": "idle"}
        st["results"][f"vps1|{ids['Auto 🇪🇺→ [🚀 Быстрый]']}"]["long"] = {"ok": None, "t": now, "secs": 0,
                                                                         "why": "брокер не принял вход (код 2)", "how": "idle"}
        st["long_running"] = [ids["🇳🇱 Нидерланды #2"]]
        const.STATE.write_text(json.dumps(st), encoding="utf-8")
        lines = self.run_cmd(status.cmd_status)
        row = next(x for x in lines if "GB Лондон-7 PLUS" in x)
        self.assertTrue(row.endswith("  рвёт долгие ответы (300 с)"), row)
        self.assertNotIn("рвёт", next(x for x in lines if "DE Германия " in x and x.startswith("  ● ")))
        self.assertIn("Долгие ответы: проверено 2 узла, держат 1 · рвут: 1 · сейчас проверяются: 1", lines)
        rows = [x for x in lines if x.startswith("  ● ")]
        self.assertEqual(len({cells(r[:r.index(" с ")]) for r in rows}), 1)       # столбцы по-прежнему ровные
        lines = self.run_cmd(nodes_cmd.cmd_nodes)
        self.assertTrue(any("GB Лондон-7 PLUS" in x and "рвёт долгие ответы (300 с)" in x for x in lines))
        self.assertIn("долгие ответы (дольше 5 мин): проверено 2 узла, держат 1", lines)

    def test_ss2022_exit_is_flagged(self):
        self.assertFalse(any("Shadowsocks-2022" in x for x in self.run_cmd(status.cmd_status)))
        cfg = json.loads(const.CONFIG.read_text(encoding="utf-8"))
        cfg["exits"][0]["link"] = ss(method="2022-blake3-aes-256-gcm", password="QUJD", host="vps1.example.net")
        const.CONFIG.write_text(json.dumps(cfg), encoding="utf-8")
        lines = self.run_cmd(status.cmd_status)
        k = next(i for i, x in enumerate(lines) if x.startswith("Выход:"))
        self.assertTrue(lines[k + 1].startswith("  ▲ выход vps1 — Shadowsocks-2022: xray закрывает"), lines[k + 1])
        self.assertIn("Как перевести выход: server/README.md", lines[k + 1])
        lines = self.run_cmd(exits_cmd.cmd_exits)
        self.assertTrue(any("vps1" in x and "Shadowsocks-2022: рвёт долгие ответы" in x for x in lines), lines)
        out = io.StringIO()
        with mock.patch.object(exits_cmd, "notify_daemon"), contextlib.redirect_stdout(out):
            exits_cmd.cmd_exit_add("vps2", ss(method="2022-blake3-aes-256-gcm", password="QUJD", host="vps2.example.net"))
            exits_cmd.cmd_exit_add("vps3", ss(method="aes-256-gcm", host="vps3.example.net"))
        self.assertEqual(out.getvalue().count("это Shadowsocks-2022"), 1, out.getvalue())

    def test_all_nodes_and_count(self):
        cfg = {"subscriptions": [{"name": "alpha", "url": "x"}], "exclude": ["peru"]}
        self.assertEqual([n["name"] for n in all_nodes(cfg)], [n for n in NAMES if n not in RU and "Peru" not in n])
        self.assertEqual(sorted(russian_nodes(cfg).values()), sorted(RU))
        self.assertEqual(russian_nodes({"subscriptions": [{"name": "alpha", "url": "x", "enabled": False}]}), {})

    def test_own_exits_are_never_filtered(self):
        # режим без подписок: свой сервер и свои выходы — узлы «напрямую», даже с российским названием
        cfg = dict(const.DEFAULTS, subscriptions=[],
                   exits=[{"name": "msk", "label": "Москва RU", "link": ss(host="vps2.example.net")}])
        self.assertEqual([n["name"] for n in direct_nodes(cfg)], ["Москва RU"])


if __name__ == "__main__":
    unittest.main()
