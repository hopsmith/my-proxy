"""Проверка долгих ответов (myproxy.longcheck) на локальном сервере, без xray и без сети: один GET к потоку
событий, дальше клиент только читает. Сервер после заголовков шлёт короткую строку раз в 0.2 с и следит, чтобы
клиент после запроса не прислал ни байта (иначе тест не пройдёт): так ведёт себя долгий ответ Claude, и только
такое соединение рвут узлы, которые закрывают его после ~300 с тишины от клиента."""
import json
import re
import select
import socket
import socketserver
import struct
import threading
import time
import unittest
import urllib.parse
from unittest import mock

from support import clean_home, outbound, ss

from myproxy import const, longcheck, probe

LINE = b'{"event":"keepalive"}\n'
CHUNK = f"{len(LINE):x}\r\n".encode() + LINE + b"\r\n"


class Stream(socketserver.BaseRequestHandler):
    """/ТЕМА/json — поток без конца; close?at=N[&rst=1] — оборвать на N-й секунде (FIN или RST); silent —
    одна строка и тишина (close?at… — и оборвать); end?at=N — закончить ответ по правилам и не закрывать;
    len — короткий ответ с Content-Length; file — Content-Length 1 ГБ; flood — много данных сразу;
    busy — HTTP 429; mute — не отвечать."""
    paths, extra, eof_at = [], [], {}

    def handle(self):
        s, req = self.request, b""
        while b"\r\n\r\n" not in req:
            part = s.recv(4096)
            if not part:
                return
            req += part
        head, _, more = req.partition(b"\r\n\r\n")
        path = head.split(b" ")[1].decode()
        Stream.paths.append(path)
        if more:
            Stream.extra.append((path, more))
        u = urllib.parse.urlsplit(path)
        kind, q = u.path.rsplit("/", 1)[-1], urllib.parse.parse_qs(u.query)
        at = float(q.get("at", ["99"])[0])
        try:
            self.serve(s, path, kind, at, "rst" in q, "silent" in q)
        except OSError:
            pass

    def serve(self, s, path, kind, at, rst, silent):
        t0 = time.monotonic()
        if kind == "mute":
            return self.watch(s, path, t0, 3)
        if kind == "busy":
            s.sendall(b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\n\r\n")
            return self.watch(s, path, t0, 1)
        if kind in ("len", "file"):
            size = b"5" if kind == "len" else b"1000000000"
            s.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: " + size + b"\r\n\r\nhello")
            return self.watch(s, path, t0, 3)
        s.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nTransfer-Encoding: chunked\r\n\r\n")
        n = 0
        while True:
            el = time.monotonic() - t0
            if kind == "close" and el >= at:            # узел-«резак»: соединение рвётся
                if rst:
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                    s.close()
                else:
                    s.shutdown(socket.SHUT_RDWR)
                return None
            if kind == "end" and el >= at:              # источник сам закончил ответ, соединение живо
                s.sendall(b"0\r\n\r\n")
                return self.watch(s, path, t0, 3)
            if kind == "flood":
                s.sendall(CHUNK * 200)
            elif not (silent and n):
                s.sendall(CHUNK)
            n += 1
            if self.watch(s, path, t0, 0.2):
                return None

    @staticmethod
    def watch(s, path, t0, secs):
        """Ждать secs, следя за клиентом: прислал байт — ошибка теста; закрыл — запомнить когда. -> закрыл ли."""
        end = time.monotonic() + secs
        while time.monotonic() < end:
            if select.select([s], [], [], max(0.0, end - time.monotonic()))[0]:
                data = s.recv(4096)
                if not data:
                    Stream.eof_at[path] = time.monotonic() - t0
                    return True
                Stream.extra.append((path, data))
        return False


class Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True


class Probe(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = Server(("127.0.0.1", 0), Stream)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.srv.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def setUp(self):
        Stream.paths, Stream.extra, Stream.eof_at = [], [], {}

    def tearDown(self):
        time.sleep(0.3)                                          # сервер успевает заметить лишние байты
        self.assertEqual(Stream.extra, [], "клиент прислал что-то после запроса")

    def url(self, kind, **q):
        return f"{self.base}/{{topic}}/{kind}" + ("?" + urllib.parse.urlencode(q) if q else "")

    def probe(self, kind, secs=1.5, quiet=120, **q):
        return longcheck.probe_long(self.url(kind, **q), secs, timeout=1, tick=0.25, quiet=quiet)

    def test_endless_stream_holds(self):
        r = self.probe("json", secs=2)
        self.assertEqual((r["ok"], r["secs"], r["why"]), (True, 2, ""))
        self.assertEqual(len(Stream.paths), 1)                       # один запрос, без повторов
        time.sleep(0.3)
        self.assertGreaterEqual(Stream.eof_at[Stream.paths[0]], 1.9)  # и закрыл, только когда время вышло

    def test_abrupt_close_is_a_cut(self):
        for rst in (False, True):
            t = time.monotonic()
            r = self.probe("close", secs=3, at=1, **({"rst": 1} if rst else {}))
            self.assertEqual((r["ok"], r["secs"], r["why"]), (False, 1, "обрыв на 1 с"), f"rst={rst}")
            self.assertLess(time.monotonic() - t, 2)                 # обрыв виден сразу

    def test_source_trouble_is_not_the_nodes_fault(self):
        self.assertEqual(self.probe("busy")["why"], "источник ответил HTTP 429")
        t = time.monotonic()
        r = self.probe("mute")
        self.assertEqual(r["ok"], None)
        self.assertTrue(r["why"].startswith("источник не ответил"), r["why"])
        self.assertLess(time.monotonic() - t, 2)                     # не дольше timeout
        r = self.probe("file")
        self.assertEqual((r["ok"], r["why"]), (None, "источник отдаёт файл, а не поток событий"))
        with mock.patch.object(longcheck, "MAX_BODY", 1000):
            r = self.probe("flood")
        self.assertEqual((r["ok"], r["why"]), (None, "источник шлёт много данных — это не поток событий"))
        free = socket.socket()
        free.bind(("127.0.0.1", 0))
        port = free.getsockname()[1]
        free.close()
        r = longcheck.probe_long(f"http://127.0.0.1:{port}/x", 1, timeout=1)
        self.assertEqual(r["ok"], None)
        self.assertIn("источник не ответил", r["why"])

    def test_proper_end_is_not_a_cut(self):
        r = self.probe("end", secs=3, at=1)
        self.assertEqual((r["ok"], r["secs"], r["why"]), (None, 1, "источник сам закончил ответ на 1 с"))
        r = self.probe("len", secs=3)
        self.assertEqual((r["ok"], r["why"]), (None, "источник сам закончил ответ на 0 с"))

    def test_long_silence_is_noted(self):
        r = self.probe("json", secs=2, quiet=1, silent=1)
        self.assertEqual((r["ok"], r["why"]), (True, "данных не было 2 с"))
        r = self.probe("close", secs=3, quiet=0.5, at=1, silent=1)
        self.assertEqual((r["ok"], r["why"]), (False, "обрыв на 1 с; данных не было 1 с"))

    def test_each_probe_gets_a_fresh_topic(self):
        self.probe("busy")
        self.probe("busy")
        topics = [p.split("/")[1] for p in Stream.paths]
        self.assertEqual(len(set(topics)), 2)
        self.assertTrue(all(re.fullmatch(r"t[0-9a-f]{16}", t) for t in topics), topics)

    def check(self, *urls, secs=2, **kw):
        kw.setdefault("timeout", 1)
        kw.setdefault("tick", 0.25)
        return longcheck.check_long(list(urls), secs, **kw)

    def test_verdict_needs_a_repeated_cut(self):
        cut = self.url("close", at=1)
        r = self.check(cut, secs=3)                                  # источник один — второй раз на новую тему
        self.assertEqual(r, {"ok": False, "secs": 1, "why": "обрыв на 1 с, дважды"})
        self.assertEqual(len(set(Stream.paths)), 2)
        self.assertEqual(self.check(cut, self.url("json"))["ok"], True)          # не повторился — держит
        Stream.paths = []
        r = self.check(cut, self.url("busy"), secs=3)               # второй не ответил — снова первый
        self.assertEqual(r["ok"], False)
        self.assertEqual([p.split("?")[0].rsplit("/", 1)[1] for p in Stream.paths], ["close", "busy", "close"])
        r = self.check(self.url("close", at=0.5), self.url("close", at=3.5), secs=5, slack=1)
        self.assertEqual((r["ok"], r["why"]), (None, "обрывы на 0 и 3 с — на узел не похоже"))
        r = self.check(self.url("busy"), self.url("busy"))
        self.assertEqual((r["ok"], r["why"]), (None, "источник ответил HTTP 429"))
        r = self.check(cut, secs=3, alive=lambda: False)
        self.assertEqual((r["ok"], r["why"]), (None, "временный xray проверки завершился"))
        r = self.check(self.url("close", at=1, silent=1), secs=3, quiet=0.5)
        self.assertEqual(r["why"], "обрыв на 1 с, дважды; данных не было 1 с")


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
