"""Долгие ответы: держит ли цепочка узел → выход одно соединение дольше 5 минут. Ответы Claude бывают такими
долгими, а некоторые узлы обрывают любое соединение ровно через 300 с.

Проверка: одно соединение с источником (большой файл из long_urls) через свой временный xray на одну цепочку;
раз в 15 с по этому соединению — запрос 1 КБ (Range), последний — не раньше чем через long_secs. Данные почти
не идут, поэтому обрыв виден сразу; при медленном скачивании его прятали бы буферы по пути (минутами).
Чаще 15 с нельзя: proof.ovh.net при запросе раз в 5 с отвечает 429 уже через полминуты.
Итог — {"ok": True | False | None, "t", "secs", "why"}: держит / рвёт (обрыв повторился на той же секунде —
со второго источника, а если он не ответил, с того же) / неизвестно (источник не отдал файл, обрыв
не повторился — это не вина узла).
Свой xray — потому что проверки Bench перезапускают xray-test и такую долгую проверку оборвали бы."""

import hashlib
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
EVERY = 15              # с между запросами по соединению (два сразу через один выход — 8 в минуту)
TIMEOUT = 30            # ответа ждать не дольше: дольше — соединение мертво (или источник не отвечает)
CHUNK = 1024            # байт на запрос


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


def _connect(url, proxy_port, timeout):
    """Соединение с источником: через вход временного xray (SOCKS5, имя сервера — на той стороне)
    или напрямую (тесты)."""
    u = urllib.parse.urlsplit(url)
    host, port = u.hostname or "", u.port or (443 if u.scheme == "https" else 80)
    if proxy_port:
        sock = socket.create_connection(("127.0.0.1", proxy_port), timeout=timeout)
        _socks5(sock, host, port)
    else:
        sock = socket.create_connection((host, port), timeout=timeout)
    if u.scheme == "https":
        sock = ssl.create_default_context().wrap_socket(sock, server_hostname=host)
    sock.settimeout(timeout)
    return sock, host, (u.path or "/") + (f"?{u.query}" if u.query else "")


def _head(f):
    """Строка статуса и заголовки ответа -> (код, длина тела или None, просит ли закрыть соединение)."""
    line = f.readline(8192)
    if not line:
        raise ConnectionError("соединение закрыто")
    parts = line.split()
    code = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
    length, close = None, False
    while True:
        h = f.readline(8192)
        if not h:
            raise ConnectionError("соединение закрыто")
        if h in (b"\r\n", b"\n"):
            return code, length, close
        k, _, v = h.decode("latin-1").partition(":")
        k, v = k.strip().lower(), v.strip().lower()
        if k == "content-length" and v.isdigit():
            length = int(v)
        elif k == "connection" and "close" in v:
            close = True


def _why(e):
    text = str(e) or type(e).__name__
    return text if len(text) <= 60 else text[:59] + "…"


def probe_long(url, secs, proxy_port=None, every=EVERY, timeout=TIMEOUT):
    """Держится ли одно соединение с источником secs секунд: раз в every секунд — запрос CHUNK байт.
    -> {"ok": True | False | None, "secs", "why"}; secs — сколько продержалось соединение, а при обрыве —
    на какой секунде он уже был виден (запрос не прошёл)."""
    try:
        sock, host, path = _connect(url, proxy_port, timeout)
    except (OSError, ValueError) as e:
        return {"ok": None, "secs": 0, "why": f"источник не ответил ({_why(e)})"}
    t0, n, last = time.monotonic(), 0, 0.0
    f = sock.makefile("rb")
    try:
        while True:
            el = time.monotonic() - t0
            req = (f"GET {path} HTTP/1.1\r\nHost: {host}\r\nRange: bytes={n * CHUNK}-{(n + 1) * CHUNK - 1}\r\n"
                   f"User-Agent: my-proxy/{VERSION}\r\nAccept: */*\r\n\r\n")
            try:
                sock.sendall(req.encode())
                code, length, close = _head(f)
                if code == 206 and length is not None and length <= 64 * 1024:
                    if len(f.read(length)) < length:
                        raise ConnectionError("соединение закрыто")
            except (OSError, ValueError) as e:
                if not n:
                    return {"ok": None, "secs": 0, "why": f"источник не ответил ({_why(e)})"}
                return {"ok": False, "secs": int(el), "why": f"обрыв между {int(last)} и {int(el)} с"}
            if code != 206 or length is None or length > 64 * 1024:
                # 200 — источник не понимает Range и шлёт весь файл: его не читаем
                why = {200: "источник ответил HTTP 200 без Range", 206: "источник ответил на Range не так"}
                return {"ok": None, "secs": int(el), "why": why.get(code, f"источник ответил HTTP {code}")}
            n, last = n + 1, el
            if el >= secs:
                return {"ok": True, "secs": int(el), "why": ""}
            if close:
                return {"ok": None, "secs": int(el), "why": "источник закрывает соединение (Connection: close)"}
            time.sleep(max(0.0, t0 + min(n * every, secs) - time.monotonic()))
    finally:
        try:
            f.close()
            sock.close()
        except OSError:
            pass


def check_long(urls, secs, proxy_port=None, every=EVERY, timeout=TIMEOUT, alive=lambda: True):
    """Итог по источникам urls по очереди. «Рвёт» — только если обрыв повторился примерно на той же секунде:
    со следующего источника, а если он не ответил (или источник один) — с того же. Случайный обрыв, сон
    компьютера, сбой сети так не повторяются. Источник не отдал файл — следующий; не отдал никто — «неизвестно»."""
    todo, cut, why = list(urls), None, "нет источников"
    while todo:
        url = todo.pop(0)
        r = probe_long(url, secs, proxy_port, every, timeout)
        if r["ok"] is False and not alive():
            return {"ok": None, "secs": r["secs"], "why": "временный xray проверки завершился"}
        if r["ok"] is True:
            return r
        if r["ok"] is None:
            why = r["why"]
            continue
        if cut is None:                          # подтвердить: с других источников, в конце — с этого же
            cut = r
            todo = [u for u in todo if u != url] + [url]
            continue
        a, b = sorted((cut["secs"], r["secs"]))
        if b - a <= max(2 * every, b // 10):
            return {"ok": False, "secs": a, "why": f"обрыв на {a} с, дважды"}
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
    r["t"] = time.time()
    return r


# ---------------------------------------------------------------- итоги: свойство узла, а не выхода
def long_last(results, nid, exits):
    """Последний результат проверки долгих ответов узла до любого из выходов (или None)."""
    best = None
    for ex in exits:
        r = (results.get(f"{ex}|{nid}") or {}).get("long")
        if r and (best is None or r.get("t", 0) > best.get("t", 0)):
            best = r
    return best


def long_verdict(results, nid, exits):
    """Последний вердикт: держит (ok True) или рвёт (ok False). «Неизвестно» (источник не отдал файл) его
    не отменяет. Узел, который рвёт долгие ответы, рвёт их до любого выхода: обрывает сам узел."""
    best = None
    for ex in exits:
        r = (results.get(f"{ex}|{nid}") or {}).get("long")
        if r and r.get("ok") is not None and (best is None or r.get("t", 0) > best.get("t", 0)):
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
