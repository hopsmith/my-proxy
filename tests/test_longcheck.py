"""Проверка долгих ответов (myproxy.longcheck) на выдуманном MQTT-брокере, без xray и без сети: вход, полная
тишина, ping. Брокер записывает всё, что клиент прислал после входа: кроме одного PINGREQ в самом конце, ничего
быть не должно — так ведёт себя долгий ответ Claude, пока сервер думает, и только такое соединение рвут узлы,
которые закрывают его после ~300 с тишины."""
import json
import socket
import socketserver
import struct
import threading
import time
import unittest
from unittest import mock

from support import clean_home, outbound, ss

from myproxy import const, longcheck, probe

CONNACK, PINGREQ, PINGRESP = b"\x20\x02\x00\x00", b"\xc0\x00", b"\xd0\x00"


class Broker(socketserver.BaseRequestHandler):
    """Поведение — у сервера (kind, at): ok — принять вход и отвечать на ping; close/rst — после входа закрыть
    через at с (FIN или RST); deaf — на ping не отвечать (путь «умер» молча); mute — не отвечать на вход;
    refuse — отказать во входе; chatty — прислать байт через at с; odd — ответить на ping не по правилам."""

    def handle(self):
        srv, s = self.server, self.request
        try:
            head = s.recv(2)
            if len(head) < 2 or head[0] != 0x10:
                return
            body = b""
            while len(body) < head[1]:
                body += s.recv(head[1] - len(body))
            srv.hellos.append(body)
            if srv.kind == "mute":
                time.sleep(3)
                return
            if srv.kind == "refuse":
                s.sendall(b"\x20\x02\x00\x02")
                return
            s.sendall(CONNACK)
            t0 = time.monotonic()
            if srv.kind in ("close", "rst"):
                time.sleep(srv.at)
                if srv.kind == "rst":
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                return
            s.settimeout(0.1)
            sent = False
            while time.monotonic() - t0 < 15:
                if srv.kind == "chatty" and not sent and time.monotonic() - t0 >= srv.at:
                    s.sendall(b"\x00")
                    sent = True
                try:
                    d = s.recv(64)
                except socket.timeout:
                    continue
                if not d:
                    return
                srv.after.append((time.monotonic() - t0, d))
                if d == PINGREQ and srv.kind in ("ok", "odd"):
                    s.sendall(PINGRESP if srv.kind == "ok" else b"\xff\x00")
        except OSError:
            pass


class Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, kind, at=99.0):
        super().__init__(("127.0.0.1", 0), Broker)
        self.kind, self.at, self.hellos, self.after = kind, at, [], []
        threading.Thread(target=self.serve_forever, daemon=True).start()
        self.url = f"mqtt://127.0.0.1:{self.server_address[1]}"


class Probe(unittest.TestCase):
    def setUp(self):
        self.servers = []

    def tearDown(self):
        for srv in self.servers:
            srv.shutdown()
            srv.server_close()

    def broker(self, kind, at=99.0):
        srv = Server(kind, at)
        self.servers.append(srv)
        return srv

    def probe(self, srv, secs=1.5, answer=1):
        return longcheck.probe_long(srv.url, secs, timeout=1, tick=0.25, answer=answer)

    def test_silent_connection_holds(self):
        srv = self.broker("ok")
        r = self.probe(srv, secs=2)
        self.assertEqual(r, {"ok": True, "secs": 2, "why": ""})
        self.assertEqual(len(srv.hellos), 1)
        time.sleep(0.2)
        self.assertEqual([d for _t, d in srv.after], [PINGREQ])          # после входа — только ping в конце
        self.assertGreaterEqual(srv.after[0][0], 1.9)                    # и только когда тишина кончилась
        keepalive = struct.unpack(">H", srv.hellos[0][8:10])[0]
        self.assertGreater(keepalive, 2)                                 # брокер не закроет сам раньше срока

    def test_close_during_silence_is_a_cut(self):
        for kind in ("close", "rst"):
            t = time.monotonic()
            r = self.probe(self.broker(kind, at=1), secs=3)
            self.assertEqual(r, {"ok": False, "secs": 1, "why": "обрыв на 1 с тишины"}, kind)
            self.assertLess(time.monotonic() - t, 2)                     # обрыв виден сразу

    def test_path_that_died_silently_is_a_cut(self):
        r = self.probe(self.broker("deaf"), secs=1, answer=0.5)
        self.assertEqual(r, {"ok": False, "secs": 1, "why": "после 1 с тишины путь не отвечает"})

    def test_broker_trouble_is_not_the_nodes_fault(self):
        t = time.monotonic()
        r = self.probe(self.broker("mute"))
        self.assertEqual(r["ok"], None)
        self.assertTrue(r["why"].startswith("брокер не ответил"), r["why"])
        self.assertLess(time.monotonic() - t, 2)                         # не дольше timeout
        self.assertEqual(self.probe(self.broker("refuse"))["why"], "брокер не принял вход (код 2)")
        r = self.probe(self.broker("chatty", at=0.5), secs=2)
        self.assertEqual((r["ok"], r["why"]), (None, "брокер прислал данные во время тишины"))
        r = self.probe(self.broker("odd"), secs=1)
        self.assertEqual((r["ok"], r["why"]), (None, "брокер ответил на ping не по правилам MQTT"))
        free = socket.socket()
        free.bind(("127.0.0.1", 0))
        port = free.getsockname()[1]
        free.close()
        r = longcheck.probe_long(f"mqtt://127.0.0.1:{port}", 1, timeout=1)
        self.assertEqual(r["ok"], None)
        self.assertIn("брокер не ответил", r["why"])
        r = longcheck.probe_long("https://ntfy.example.com/x", 1, timeout=1)
        self.assertEqual((r["ok"], r["why"]), (None, "не адрес брокера: https://ntfy.example.com/x (нужен mqtt://…)"))

    def test_each_probe_is_a_new_client(self):
        srv = self.broker("refuse")
        self.probe(srv)
        self.probe(srv)
        ids = [h[12:] for h in srv.hellos]
        self.assertEqual(len(set(ids)), 2)

    def test_broker_addresses(self):
        self.assertEqual(longcheck.broker("mqtt://test.mosquitto.org"), ("test.mosquitto.org", 1883))
        self.assertEqual(longcheck.broker("mqtt://b.example.net:8883"), ("b.example.net", 8883))
        for bad in ("https://a.example.com", "mqtt://", "mqtt://a.example.com:x", "ftp://a"):
            self.assertIsNone(longcheck.broker(bad), bad)

    def check(self, *urls, secs=2, **kw):
        kw.setdefault("timeout", 1)
        kw.setdefault("tick", 0.25)
        kw.setdefault("answer", 1)
        return longcheck.check_long(list(urls), secs, **kw)

    def test_verdict_needs_a_repeated_cut(self):
        cut = self.broker("close", at=1)
        r = self.check(cut.url, secs=3)                              # брокер один — второй раз заново
        self.assertEqual(r, {"ok": False, "secs": 1, "why": "обрыв на 1 с тишины, дважды"})
        self.assertEqual(len(cut.hellos), 2)
        self.assertEqual(self.check(cut.url, self.broker("ok").url)["ok"], True)     # не повторился — держит
        mute, cut2 = self.broker("mute"), self.broker("close", at=1)
        r = self.check(cut2.url, mute.url, secs=3)                   # второй не ответил — снова первый
        self.assertEqual(r["ok"], False)
        self.assertEqual((len(cut2.hellos), len(mute.hellos)), (2, 1))
        r = self.check(self.broker("close", at=0.5).url, self.broker("close", at=3.5).url, secs=5, slack=1)
        self.assertEqual((r["ok"], r["why"]), (None, "обрывы на 0 и 3 с — на узел не похоже"))
        r = self.check(self.broker("refuse").url, self.broker("refuse").url)
        self.assertEqual((r["ok"], r["why"]), (None, "брокер не принял вход (код 2)"))
        r = self.check(cut.url, secs=3, alive=lambda: False)
        self.assertEqual((r["ok"], r["why"]), (None, "временный xray проверки завершился"))
        r = self.check(self.broker("deaf").url, secs=1, answer=0.5)
        self.assertEqual(r["why"], "после 1 с тишины путь не отвечает, дважды")


class Bench(unittest.TestCase):
    """Свой временный xray на цепочку: файл, порт test_port+200+N, связь узел → выход; Bench эти порты не берёт."""

    def setUp(self):
        clean_home()
        self.cfg = dict(const.DEFAULTS, subscriptions=[{"name": "alpha", "url": "https://sub.example.com/a"}],
                        exits=[{"name": "de", "link": ss(host="vps1.example.net")}], exit="de", test_port=12900)
        self.node = {"id": "00000000aa", "name": "Узел", "sub": "alpha", "outbound": outbound("n1.example.com"),
                     "host": "n1.example.com:443"}

    def tearDown(self):
        clean_home()

    def test_long_bench_config(self):
        proc = mock.Mock()
        proc.poll.return_value = None
        with mock.patch.object(longcheck, "start_xray", return_value=proc) as start, \
                mock.patch.object(longcheck, "port_free", return_value=True), \
                mock.patch.object(longcheck, "port_open", return_value=True), \
                mock.patch.object(longcheck, "xray_pids", return_value=[]):
            with longcheck.LongBench(self.cfg, self.node, "de", 1) as b:
                self.assertEqual(b.port, 13101)
                conf = json.loads(longcheck.long_json(1).read_text(encoding="utf-8"))
        self.assertEqual(start.call_args[0][0], const.HOME / "xray-long-1.json")
        proc.terminate.assert_called_once()
        self.assertEqual(conf["inbounds"][0]["port"], 13101)
        self.assertEqual(conf["policy"]["levels"]["0"]["connIdle"], 3600)
        tags = {o["tag"]: o for o in conf["outbounds"]}
        rule = conf["routing"]["rules"][0]
        chain = tags[rule["outboundTag"]]
        self.assertEqual(chain["streamSettings"]["sockopt"]["dialerProxy"], "h-00000000aa")
        self.assertIn("h-00000000aa", tags)

    def test_run_long_rotates_sources_and_survives_bench_errors(self):
        cfg = dict(self.cfg, long_urls=["mqtt://a.example.com", "mqtt://b.example.net:1884"], long_secs=90)
        bench = mock.MagicMock()
        bench.__enter__.return_value = mock.Mock(port=13100)
        with mock.patch.object(longcheck, "LongBench", return_value=bench), \
                mock.patch.object(longcheck, "check_long", return_value={"ok": True, "secs": 90, "why": ""}) as chk:
            r = longcheck.run_long(cfg, self.node, "de", 0, first=3)           # 3-я проверка — со второго
        self.assertEqual(chk.call_args[0], (["mqtt://b.example.net:1884", "mqtt://a.example.com"], 90, 13100))
        self.assertEqual((r["ok"], r["how"]), (True, longcheck.LONG_HOW))
        self.assertAlmostEqual(r["t"], time.time(), delta=5)
        bench.__enter__.side_effect = RuntimeError("порт 13100 занят")
        with mock.patch.object(longcheck, "LongBench", return_value=bench):
            r = longcheck.run_long(cfg, self.node, "de", 0)
        self.assertEqual((r["ok"], r["why"]), (None, "порт 13100 занят"))          # не вина узла
        self.assertIsNone(longcheck.run_long(dict(cfg, long_urls=[]), self.node, "de", 0))

    def test_cleanup_finds_only_long_xrays(self):
        with mock.patch.object(longcheck, "xray_pids", return_value=[11, 12]) as pids, \
                mock.patch.object(longcheck, "kill_pids") as kill:
            longcheck.kill_long_xrays()
        self.assertTrue(str(pids.call_args[0][0]).endswith("xray-long-"))
        kill.assert_called_once_with([11, 12])

    def test_bench_skips_long_ports(self):
        lo = 12900 + const.LONG_PORT_OFFSET
        self.assertEqual(list(probe.long_ports(self.cfg)), [lo, lo + 1, lo + 2])
        proc = mock.Mock()
        proc.poll.return_value = None
        items = [("de|00000000aa", self.node, "de")]
        with mock.patch.object(probe, "port_free", side_effect=lambda p: p >= lo), \
                mock.patch.object(probe, "start_xray", return_value=proc), \
                mock.patch.object(probe, "port_open", return_value=True), \
                mock.patch.object(probe, "xray_pids", return_value=[]):
            with probe.Bench(self.cfg, items) as b:
                self.assertEqual(b.ports["de|00000000aa"], lo + 3)


if __name__ == "__main__":
    unittest.main()
