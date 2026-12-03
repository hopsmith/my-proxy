"""Долгие ответы: держит ли цепочка узел → выход соединение дольше 5 минут, когда клиент после запроса молчит,
а сервер изредка что-то присылает, — так выглядит долгий ответ Claude. Некоторые узлы обрывают такое соединение
примерно через 300 с тишины со стороны клиента.

Проверка: через свой временный xray на одну цепочку — одно соединение и один запрос к потоку событий
(по умолчанию ntfy.sh на случайную тему: сервис раз в ~45 с присылает короткое «на связи»); после запроса
клиент не отправляет ничего, только читает. Продержалось long_secs — «держит»; оборвалось раньше — «рвёт», если
обрыв повторился примерно на той же секунде (второй раз — на новую тему); источник не ответил или сам закончил
ответ — «неизвестно»: это не вина узла. Итог — {"ok": True | False | None, "t", "secs", "why", "how"}.
Свой xray — потому что проверки Bench перезапускают xray-test и такую долгую проверку оборвали бы."""

import hashlib
import secrets
import socket
import ssl
import subprocess
import time
import urllib.parse

from . import VERSION
from .const import HOME, LONG_LOG
from .probe import long_ports
from .util import port_free, port_open, write_json
from .xray import kill_pids, start_xray, xray_pids
from .xray_config import chain_parts


def long_json(slot):
    return HOME / f"xray-long-{slot}.json"


def kill_long_xrays():
    """Временные xray проверок долгих ответов — все (при остановке службы и перед первой проверкой)."""
    kill_pids(xray_pids(HOME / "xray-long-"))


class LongBench:
    """Свой временный xray на одну цепочку: отдельные файл, журнал и порт. Проверки Bench перед каждой
    работой убивают xray-test — долгую проверку они бы оборвали."""

    def __init__(self, cfg, node, ex, slot):
        self.cfg, self.node, self.ex = cfg, node, ex
        self.path, self.port, self.proc = long_json(slot), long_ports(cfg)[slot], None

    def __enter__(self):
        tag = "l" + hashlib.sha1(f"{self.ex}|{self.node['id']}".encode()).hexdigest()[:10]
        hop, ch = chain_parts(self.cfg, self.node, self.ex, tag)
        conf = {"log": {"loglevel": "warning", "error": str(LONG_LOG), "access": "none"},
                # connIdle с запасом: обрывать соединение должен узел, а не наш xray
                "policy": {"levels": {"0": {"handshake": 8, "connIdle": 3600}}},
                "inbounds": [{"tag": "in", "listen": "127.0.0.1", "port": self.port, "protocol": "socks",
                              "settings": {"auth": "noauth", "udp": False}}],
                "outbounds": [{"tag": "block", "protocol": "blackhole"}] + ([hop] if hop else []) + [ch],
                "routing": {"rules": [{"type": "field", "inboundTag": ["in"], "outboundTag": tag}]}}
        kill_pids(xray_pids(self.path))                # остался от прерванной проверки
        if not port_free(self.port):
            raise RuntimeError(f"порт {self.port} занят")
        if LONG_LOG.exists() and LONG_LOG.stat().st_size > 5 * 1024 * 1024:
            LONG_LOG.write_text("")
        write_json(self.path, conf)
        self.proc = start_xray(self.path, HOME / "xray-long.stdout.log")
        for _ in range(60):
            if self.proc.poll() is not None or port_open(self.port):
                break
            time.sleep(0.1)
        if self.proc.poll() is not None:
            raise RuntimeError("временный xray проверки долгих ответов не запустился")
        return self

    def __exit__(self, *a):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(5)
            except subprocess.TimeoutExpired:
                self.proc.kill()


# ---------------------------------------------------------------- проверка
TIMEOUT = 30            # начало: ответ HTTP 200 с заголовками — не дольше
TICK = 5                # recv ждёт не дольше: нет данных — посмотреть на часы и ждать дальше
QUIET = 120             # пауза без данных дольше — отметить в why («данных не было N с»)
SLACK = 5               # обрывы «на той же секунде»: разница не больше max(SLACK, 10 %)
MAX_BODY = 256 * 1024   # поток событий — сотни байт; больше — источник шлёт файл, а не поток
LONG_HOW = "stream"     # способ проверки; результаты другого способа (Range, сборка 2.1.0 до выпуска) не в счёт


def _socks5(sock, host, port):
    sock.sendall(b"\x05\x01\x00")
    if _exact(sock, 2) != b"\x05\x00":
        raise ConnectionError("SOCKS: вход не принял")
    name = host.encode("idna")
    sock.sendall(b"\x05\x01\x00\x03" + bytes([len(name)]) + name + port.to_bytes(2, "big"))
    rep = _exact(sock, 4)
    if rep[1] != 0:
        raise ConnectionError(f"SOCKS: отказ {rep[1]}")
    _exact(sock, {1: 4, 4: 16}.get(rep[3], 0) or _exact(sock, 1)[0])
    _exact(sock, 2)


def _exact(sock, n):
    buf = b""
    while len(buf) < n:
        part = sock.recv(n - len(buf))
        if not part:
            raise ConnectionError("соединение закрыто")
        buf += part
    return buf


def _left(deadline):
    left = deadline - time.monotonic()
    if left <= 0:
        raise socket.timeout("нет ответа")
    return left


def _connect(url, proxy_port, deadline):
    """Соединение с источником: через вход временного xray (SOCKS5, имя сервера — на той стороне)
    или напрямую (тесты)."""
    u = urllib.parse.urlsplit(url)
    host, port = u.hostname or "", u.port or (443 if u.scheme == "https" else 80)
    sock = socket.create_connection(("127.0.0.1", proxy_port) if proxy_port else (host, port), timeout=_left(deadline))
    try:
        if proxy_port:
            _socks5(sock, host, port)
        if u.scheme == "https":
            ctx = ssl.create_default_context()
            ctx.set_alpn_protocols(["http/1.1"])
            sock.settimeout(_left(deadline))
            sock = ctx.wrap_socket(sock, server_hostname=host)
    except BaseException:
        sock.close()
        raise
    return sock, host, (u.path or "/") + (f"?{u.query}" if u.query else "")


def _start(sock, deadline):
    """Строка статуса и заголовки -> (код, {заголовок: значение}, начало тела)."""
    buf = b""
    while b"\r\n\r\n" not in buf:
        sock.settimeout(_left(deadline))
        part = sock.recv(16384)
        if not part:
            raise ConnectionError("соединение закрыто")
        buf += part
        if len(buf) > 65536:
            raise ValueError("слишком длинные заголовки")
    head, _, rest = buf.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    parts = lines[0].split()
    code = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
    hdr = {}
    for h in lines[1:]:
        k, _, v = h.partition(":")
        hdr[k.strip().lower()] = v.strip().lower()
    return code, hdr, rest


class _Chunks:
    """Разметка chunked: закончил ли источник ответ (кусок нулевой длины и пустая строка после него)."""

    def __init__(self):
        self.buf, self.left, self.state, self.done = b"", 0, "size", False

    def feed(self, data):
        self.buf += data
        while not self.done:
            if self.state == "data":
                take = min(self.left, len(self.buf))
                self.buf, self.left = self.buf[take:], self.left - take
                if self.left:
                    return
                self.state = "size"
                continue
            i = self.buf.find(b"\r\n")
            if i < 0:
                if len(self.buf) > 4096:
                    raise ValueError("ответ не по правилам HTTP")
                return
            line, self.buf = self.buf[:i], self.buf[i + 2:]
            if self.state == "size":
                n = int(line.split(b";")[0].strip() or b"x", 16)      # не число — ValueError
                self.state, self.left = ("trailer", 0) if n == 0 else ("data", n + 2)
            elif not line:                                           # trailer: пустая строка — конец
                self.done = True


def probe_long(url, secs, proxy_port=None, timeout=TIMEOUT, tick=TICK, quiet=QUIET):
    """Один GET к потоку событий и только чтение: клиент после запроса не отправляет ничего (как при долгом
    ответе Claude). {topic} в адресе — новая случайная тема. -> {"ok": True | False | None, "secs", "why",
    "quiet"}: secs — сколько продержалось соединение (при обрыве — на какой секунде), quiet — самая долгая
    пауза без данных, с."""
    url = url.replace("{topic}", "t" + secrets.token_hex(8))
    deadline = time.monotonic() + timeout
    sock = None
    try:
        try:
            sock, host, path = _connect(url, proxy_port, deadline)
            sock.settimeout(_left(deadline))
            sock.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: my-proxy/{VERSION}\r\n"
                         "Accept: */*\r\n\r\n".encode())
            code, hdr, rest = _start(sock, deadline)
        except (OSError, ValueError) as e:
            return {"ok": None, "secs": 0, "why": f"источник не ответил ({_why(e)})", "quiet": 0}
        if code != 200:
            return {"ok": None, "secs": 0, "why": f"источник ответил HTTP {code}", "quiet": 0}
        return _follow(sock, hdr, rest, secs, tick, quiet)
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def _follow(sock, hdr, rest, secs, tick, quiet):
    """Начало есть (200 и заголовки): читать, что придёт, до secs; сами — ничего не отправлять."""
    t0 = last = time.monotonic()
    gap, got = 0.0, 0
    chunks = _Chunks() if "chunked" in hdr.get("transfer-encoding", "") else None
    length = int(hdr["content-length"]) if hdr.get("content-length", "").isdigit() and not chunks else None
    if length is not None and length > MAX_BODY:
        return {"ok": None, "secs": 0, "why": "источник отдаёт файл, а не поток событий", "quiet": 0}

    def result(ok, why, now):
        q = int(max(gap, now - last))
        note = f"данных не было {q} с" if q > quiet else ""
        return {"ok": ok, "secs": int(now - t0), "why": "; ".join(x for x in (why, note) if x), "quiet": q}

    part = rest
    while True:
        now = time.monotonic()
        if part:
            gap, last, got = max(gap, now - last), now, got + len(part)
            if got > MAX_BODY:
                return result(None, "источник шлёт много данных — это не поток событий", now)
            try:
                if chunks:
                    chunks.feed(part)
            except ValueError:
                return result(None, "источник ответил не по правилам HTTP", now)
            if (chunks and chunks.done) or (length is not None and got >= length):
                return result(None, f"источник сам закончил ответ на {int(now - t0)} с", now)
        if now - t0 >= secs:
            return result(True, "", now)
        sock.settimeout(max(0.05, min(tick, secs - (now - t0))))
        try:
            part = sock.recv(16384)
        except socket.timeout:                                      # данных пока нет — ждать дальше
            part = b""
            continue
        except OSError:
            part = None
        if not part:                                                # обрыв или EOF до конца ответа
            now = time.monotonic()
            return result(False, f"обрыв на {int(now - t0)} с", now)


def _why(e):
    text = str(e) or type(e).__name__
    return text if len(text) <= 60 else text[:59] + "…"


def check_long(urls, secs, proxy_port=None, timeout=TIMEOUT, tick=TICK, quiet=QUIET, slack=SLACK,
               alive=lambda: True):
    """Итог по источникам urls по очереди. «Рвёт» — только если обрыв повторился примерно на той же секунде:
    со следующего источника, а если он не ответил (или источник один) — с того же, на новую тему. Случайный
    обрыв, сон компьютера, сбой сети так не повторяются. Источник не ответил — следующий; никто — «неизвестно»."""
    todo, cut, why = list(urls), None, "нет источников"
    while todo:
        url = todo.pop(0)
        r = probe_long(url, secs, proxy_port, timeout, tick, quiet)
        if r["ok"] is False and not alive():
            return {"ok": None, "secs": r["secs"], "why": "временный xray проверки завершился"}
        if r["ok"] is True:
            return {k: r[k] for k in ("ok", "secs", "why")}
        if r["ok"] is None:
            why = r["why"]
            continue
        if cut is None:                          # подтвердить: с других источников, в конце — с этого же
            cut = r
            todo = [u for u in todo if u != url] + [url]
            continue
        a, b = sorted((cut["secs"], r["secs"]))
        if b - a <= max(slack, b // 10):
            q = max(cut["quiet"], r["quiet"])
            return {"ok": False, "secs": a,
                    "why": f"обрыв на {a} с, дважды" + (f"; данных не было {q} с" if q > quiet else "")}
        return {"ok": None, "secs": a, "why": f"обрывы на {a} и {b} с — на узел не похоже"}
    if cut:
        return {"ok": None, "secs": cut["secs"], "why": f"обрыв на {cut['secs']} с не подтвердился: {why}"}
    return {"ok": None, "secs": 0, "why": why}


def run_long(cfg, node, ex, slot, first=0):
    """Проверка одной цепочки в своём временном xray; источники — по кругу, начиная с first."""
    urls = list(cfg.get("long_urls") or [])
    if not urls:
        return None
    k = first % len(urls)
    try:
        with LongBench(cfg, node, ex, slot) as b:
            r = check_long(urls[k:] + urls[:k], int(cfg["long_secs"]), b.port,
                           alive=lambda: b.proc.poll() is None)
    except RuntimeError as e:                    # порт занят, xray не запустился — не вина узла
        r = {"ok": None, "secs": 0, "why": str(e)}
    r["t"], r["how"] = time.time(), LONG_HOW
    return r


# ---------------------------------------------------------------- итоги: свойство узла, а не выхода
def long_last(results, nid, exits):
    """Последний результат проверки долгих ответов узла до любого из выходов (или None); результаты
    прежнего способа (Range) не в счёт — такие узлы проверяются заново."""
    best = None
    for ex in exits:
        r = (results.get(f"{ex}|{nid}") or {}).get("long")
        if r and r.get("how") == LONG_HOW and (best is None or r.get("t", 0) > best.get("t", 0)):
            best = r
    return best


def long_verdict(results, nid, exits):
    """Последний вердикт: держит (ok True) или рвёт (ok False). «Неизвестно» (источник не отдал файл) его
    не отменяет. Узел, который рвёт долгие ответы, рвёт их до любого выхода: обрывает сам узел."""
    best = None
    for ex in exits:
        r = (results.get(f"{ex}|{nid}") or {}).get("long")
        if r and r.get("how") == LONG_HOW and r.get("ok") is not None and (best is None or r.get("t", 0) > best.get("t", 0)):
            best = r
    return best


def long_note(v):
    """Пометка для status и nodes: «рвёт долгие ответы (300 с)» или пусто."""
    if v and v.get("ok") is False:
        return f"рвёт долгие ответы ({v.get('secs', 0)} с)"
    return ""


def long_summary(results, nids, exits):
    """-> (проверено узлов, из них держат долгие ответы)."""
    vs = [long_verdict(results, i, exits) for i in nids]
    return sum(1 for v in vs if v), sum(1 for v in vs if v and v.get("ok"))
