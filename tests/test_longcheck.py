"""Проверка долгих ответов (myproxy.longcheck) на локальном веб-сервере, без xray и без сети: одно соединение
keep-alive, по нему раз в долю секунды — запрос 1 КБ (Range). Режимы сервера: отдаёт как надо; рвёт соединение
через N с; отвечает 429; не понимает Range; просит закрыть соединение."""
import json
import socket
import threading
import time
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

from support import clean_home, outbound, ss

from myproxy import const, longcheck, probe


class Source(BaseHTTPRequestHandler):
    """Источник: /file — «файл» в 1 ГБ кусками по Range; /cut?after=N — то же, но соединение рвётся,
    когда ему N с; /busy — 429; /norange — 200 и весь «файл»; /close — 206 с Connection: close."""
    protocol_version = "HTTP/1.1"
    requests = 0

    def log_message(self, *a):
        pass

    def setup(self):
        super().setup()
        self.born = time.monotonic()

    def do_GET(self):
        Source.requests += 1
        u = urllib.parse.urlsplit(self.path)
        after = float(urllib.parse.parse_qs(u.query).get("after", ["0"])[0])
        if u.path == "/cut" and time.monotonic() - self.born >= after:
            self.connection.shutdown(socket.SHUT_RDWR)          # узел-«резак»: соединению N с — обрыв
            self.close_connection = True
            return
        if u.path == "/busy":
            return self.reply(429, b"slow down\n")
        if u.path == "/norange":
            self.send_response(200)
            self.send_header("Content-Length", str(10 ** 9))
            self.end_headers()
            self.close_connection = True                        # тело не шлём: клиент не должен его ждать
            return
        a, b = (int(x) for x in self.headers.get("Range", "bytes=0-1023")[6:].split("-"))
        self.reply(206, b"\0" * (b - a + 1), [("Content-Range", f"bytes {a}-{b}/1000000000")] +
                   ([("Connection", "close")] if u.path == "/close" else []))

    def reply(self, code, body, headers=()):
        self.send_response(code)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class QuietServer(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        pass                                                    # обрывы здесь — нарочно


class Probe(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = QuietServer(("127.0.0.1", 0), Source)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.srv.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def probe(self, path, secs=1.5):
        return longcheck.probe_long(self.base + path, secs, every=0.25, timeout=3)

    def test_holds(self):
        before = Source.requests
        r = self.probe("/file")
        self.assertEqual(r["ok"], True)
        self.assertGreaterEqual(r["secs"], 1)
        self.assertGreaterEqual(Source.requests - before, 6)        # все запросы — по одному соединению

    def test_cut_mid_way(self):
        t = time.monotonic()
        r = self.probe("/cut?after=1", secs=3)
        self.assertEqual(r["ok"], False)
        self.assertEqual(r["secs"], 1)                               # запрос на 1-й секунде уже не прошёл
        self.assertEqual(r["why"], "обрыв между 0 и 1 с")
        self.assertLess(time.monotonic() - t, 2.5)                   # обрыв виден сразу, без ожидания

    def test_source_trouble_is_not_the_nodes_fault(self):
        r = self.probe("/busy")
        self.assertEqual((r["ok"], r["why"]), (None, "источник ответил HTTP 429"))
        t = time.monotonic()
        r = self.probe("/norange")
        self.assertEqual((r["ok"], r["why"]), (None, "источник ответил HTTP 200 без Range"))
        self.assertLess(time.monotonic() - t, 2)                     # гигабайт не читаем
        self.assertEqual(self.probe("/close")["ok"], None)
        port = socket.socket()
        port.bind(("127.0.0.1", 0))
        free = port.getsockname()[1]
        port.close()
        r = longcheck.probe_long(f"http://127.0.0.1:{free}/file", 1, every=0.25, timeout=2)
        self.assertEqual(r["ok"], None)
        self.assertIn("источник не ответил", r["why"])

    def check(self, paths, secs=1.5):
        return longcheck.check_long([self.base + p for p in paths], secs, every=0.25, timeout=3)

    def test_verdict_needs_a_repeated_cut(self):
        r = self.check(["/cut?after=1", "/cut?after=1"], secs=3)
        self.assertEqual((r["ok"], r["why"]), (False, f"обрыв на {r['secs']} с, дважды"))
        self.assertEqual(self.check(["/cut?after=1"], secs=3)["ok"], False)    # источник один — с него дважды
        self.assertEqual(self.check(["/busy", "/file"])["ok"], True)           # не отдал — берём следующий
        before = Source.requests
        r = self.check(["/cut?after=1", "/busy"], secs=3)                     # второй не ответил — снова первый
        self.assertEqual((r["ok"], r["why"]), (False, "обрыв на 1 с, дважды"))
        self.assertEqual(Source.requests - before, 5 + 1 + 5)
        r = self.check(["/cut?after=1", "/busy", "/cut?after=1.5&n=2"], secs=3)
        self.assertEqual(r["ok"], False)                                      # третий источник подтвердил
        r = self.check(["/busy", "/cut?after=1", "/busy"], secs=3)
        self.assertEqual(r["ok"], False)
        r = self.check(["/cut?after=0.5", "/cut?after=2.5"], secs=4)
        self.assertEqual(r["ok"], None)                                       # обрывы на разных секундах
        self.assertIn("на узел не похоже", r["why"])
        self.assertEqual(self.check(["/busy", "/busy"])["ok"], None)
        r = longcheck.check_long([self.base + "/cut?after=1"] * 2, 3, every=0.25, timeout=3, alive=lambda: False)
        self.assertEqual((r["ok"], r["why"]), (None, "временный xray проверки завершился"))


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
        cfg = dict(self.cfg, long_urls=["https://a.example.com/1", "https://b.example.net/2"], long_secs=90)
        bench = mock.MagicMock()
        bench.__enter__.return_value = mock.Mock(port=13100)
        with mock.patch.object(longcheck, "LongBench", return_value=bench), \
                mock.patch.object(longcheck, "check_long", return_value={"ok": True, "secs": 90, "why": ""}) as chk:
            r = longcheck.run_long(cfg, self.node, "de", 0, first=3)           # 3-я проверка — со второго
        self.assertEqual(chk.call_args[0], (["https://b.example.net/2", "https://a.example.com/1"], 90, 13100))
        self.assertEqual(r["ok"], True)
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
