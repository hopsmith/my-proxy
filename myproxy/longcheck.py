"""Долгие ответы: держит ли цепочка узел → выход соединение, по которому дольше 5 минут не идёт ни байта ни в одну
сторону. Так выглядит долгий ответ Claude, пока сервер думает (например, вызов советника): запрос отправлен,
клиент ждёт, сервер молчит. Такое соединение рвут многие узлы и серверы — часто ровно через 300 с.

Проверка: через свой временный xray на одну цепочку — соединение с MQTT-брокером (по умолчанию публичные тестовые
test.mosquitto.org и broker.emqx.io): вход (CONNECT с keepalive дольше проверки, чтобы брокер не закрыл сам),
ответ брокера, потом long_secs полной тишины, потом PINGREQ — и ждём PINGRESP. Пришёл — «держит»; соединение
закрыли во время тишины или после неё путь не отвечает — «рвёт», если это повторилось примерно на той же
секунде (второй раз — следующий брокер или тот же заново); брокер не принял вход — «неизвестно»: это не вина
узла. Итог — {"ok": True | False | None, "t", "secs", "why", "how"}.
Свой xray — потому что проверки Bench перезапускают xray-test и такую долгую проверку оборвали бы."""

import hashlib
import secrets
import socket
import subprocess
import time
import urllib.parse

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
TIMEOUT = 30            # вход: соединение и ответ брокера (CONNACK) — не дольше
TICK = 5                # recv ждёт не дольше: посмотреть на часы и молчать дальше
ANSWER = 20             # после тишины: ответ на ping (PINGRESP) — не дольше
SLACK = 5               # обрывы «на той же секунде»: разница не больше max(SLACK, 10 %)
LONG_HOW = "idle"       # способ проверки; результаты прежних способов (2.1.0 — поток ntfy) не в счёт
PINGREQ, PINGRESP = b"\xc0\x00", b"\xd0\x00"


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


def broker(url):
    """mqtt://ИМЯ[:ПОРТ] -> (имя, порт) или None, если это не адрес брокера."""
    u = urllib.parse.urlsplit(url)
    try:
        port = u.port or 1883
    except ValueError:
        return None
    return (u.hostname, port) if u.scheme == "mqtt" and u.hostname else None


def _hello(sock, keepalive, deadline):
    """MQTT 3.1.1: CONNECT (чистая сессия, случайный id) -> код из CONNACK (0 — вход принят)."""
    cid = secrets.token_hex(8).encode()
    body = b"\x00\x04MQTT\x04\x02" + keepalive.to_bytes(2, "big") + len(cid).to_bytes(2, "big") + cid
    sock.settimeout(_left(deadline))
    sock.sendall(b"\x10" + bytes([len(body)]) + body)
    ack = _exact(sock, 4)
    if ack[:2] != b"\x20\x02":
        raise ValueError("ответ не по правилам MQTT")
    return ack[3]


def probe_long(url, secs, proxy_port=None, timeout=TIMEOUT, tick=TICK, answer=ANSWER):
    """Вход к брокеру, secs полной тишины, ping. -> {"ok": True | False | None, "secs", "why"}: secs — сколько
    продержалось молчащее соединение (при обрыве — на какой секунде тишины)."""
    where = broker(url)
    if not where:
        return {"ok": None, "secs": 0, "why": f"не адрес брокера: {url[:40]} (нужен mqtt://…)"}
    host, port = where
    deadline = time.monotonic() + timeout
    sock = None
    try:
        try:
            sock = socket.create_connection(("127.0.0.1", proxy_port) if proxy_port else (host, port),
                                            timeout=_left(deadline))
            if proxy_port:
                sock.settimeout(_left(deadline))
                _socks5(sock, host, port)
            code = _hello(sock, min(65535, int(secs) * 2 + 60), deadline)
        except (OSError, ValueError) as e:
            return {"ok": None, "secs": 0, "why": f"брокер не ответил ({_why(e)})"}
        if code:
            return {"ok": None, "secs": 0, "why": f"брокер не принял вход (код {code})"}
        return _silence(sock, secs, tick, answer)
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def _silence(sock, secs, tick, answer):
    """Вход принят: secs ничего не отправлять (и ничего не должно прийти); потом PINGREQ — и ждать PINGRESP."""
    t0 = time.monotonic()
    while True:
        now = time.monotonic()
        if now - t0 >= secs:
            break
        sock.settimeout(max(0.05, min(tick, secs - (now - t0))))
        try:
            part = sock.recv(64)
        except socket.timeout:                                      # тишина — так и надо
            continue
        except OSError:
            part = b""
        held = int(time.monotonic() - t0)
        if not part:
            return {"ok": False, "secs": held, "why": f"обрыв на {held} с тишины"}
        return {"ok": None, "secs": held, "why": "брокер прислал данные во время тишины"}
    held = int(time.monotonic() - t0)
    try:
        sock.settimeout(answer)
        sock.sendall(PINGREQ)
        got = _exact(sock, 2)
    except socket.timeout:
        return {"ok": False, "secs": held, "why": f"после {held} с тишины путь не отвечает"}
    except OSError:
        return {"ok": False, "secs": held, "why": f"обрыв на {held} с тишины"}
    if got != PINGRESP:
        return {"ok": None, "secs": held, "why": "брокер ответил на ping не по правилам MQTT"}
    return {"ok": True, "secs": held, "why": ""}


def _why(e):
    text = str(e) or type(e).__name__
    return text if len(text) <= 60 else text[:59] + "…"


def check_long(urls, secs, proxy_port=None, timeout=TIMEOUT, tick=TICK, answer=ANSWER, slack=SLACK,
               alive=lambda: True):
    """Итог по брокерам urls по очереди. «Рвёт» — только если обрыв повторился примерно на той же секунде:
    со следующего брокера, а если он не ответил (или брокер один) — с того же заново. Случайный обрыв, сон
    компьютера, сбой сети так не повторяются. Брокер не ответил — следующий; никто — «неизвестно»."""
    todo, cut, why = list(urls), None, "нет брокеров"
    while todo:
        url = todo.pop(0)
        r = probe_long(url, secs, proxy_port, timeout, tick, answer)
        if r["ok"] is False and not alive():
            return {"ok": None, "secs": r["secs"], "why": "временный xray проверки завершился"}
        if r["ok"] is True:
            return r
        if r["ok"] is None:
            why = r["why"]
            continue
        if cut is None:                          # подтвердить: с других брокеров, в конце — с этого же
            cut = r
            todo = [u for u in todo if u != url] + [url]
            continue
        a, b = sorted((cut["secs"], r["secs"]))
        if b - a <= max(slack, b // 10):
            return {"ok": False, "secs": a, "why": cut["why"] + ", дважды"}
        return {"ok": None, "secs": a, "why": f"обрывы на {a} и {b} с — на узел не похоже"}
    if cut:
        return {"ok": None, "secs": cut["secs"], "why": f"обрыв на {cut['secs']} с не подтвердился: {why}"}
    return {"ok": None, "secs": 0, "why": why}


def run_long(cfg, node, ex, slot, first=0):
    """Проверка одной цепочки в своём временном xray; брокеры — по кругу, начиная с first."""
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
    прежних способов не в счёт — такие узлы проверяются заново."""
    best = None
    for ex in exits:
        r = (results.get(f"{ex}|{nid}") or {}).get("long")
        if r and r.get("how") == LONG_HOW and (best is None or r.get("t", 0) > best.get("t", 0)):
            best = r
    return best


def long_verdict(results, nid, exits):
    """Последний вердикт: держит (ok True) или рвёт (ok False). «Неизвестно» (брокер не ответил) его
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
