"""Проверка туннелей: временный xray с отдельным входом на каждую проверяемую цепочку (Bench) и проверки
через curl — быстрая (задержка) и полная (1 МБ и медленный поток ~20 с через всю цепочку). Порты проверок
долгих ответов (long_ports) Bench не занимает: у тех свой временный xray."""
import hashlib
import re
import subprocess
import time

from .const import HOME, LONG_PORT_OFFSET, LONG_SLOTS, TEST_JSON, TEST_LOG
from .util import port_free, port_open, write_json
from .xray import kill_pids, start_xray, xray_pids
from .xray_config import chain_parts


def long_ports(cfg):
    """Входы временных xray проверки долгих ответов: test_port+200…"""
    lo = cfg["test_port"] + LONG_PORT_OFFSET
    return range(lo, lo + LONG_SLOTS)


def curl_via(port, url, max_time, extra=()):
    try:
        r = subprocess.run(["curl", "-sS", "-o", "/dev/null", "-w", "%{http_code} %{time_total} %{size_download} %{speed_download}",
                            "--max-time", str(max_time), "-x", f"socks5h://127.0.0.1:{port}", *extra, url],
                           capture_output=True, text=True, timeout=max_time + 10)
    except subprocess.TimeoutExpired:
        return {"ok": False, "code": "000", "time": max_time, "size": 0, "speed": 0, "err": "timeout"}
    p = (r.stdout.split() + ["000", "0", "0", "0"])[:4]
    return {"ok": r.returncode == 0 and p[0] != "000", "code": p[0], "time": float(p[1]),
            "size": int(float(p[2])), "speed": float(p[3]), "err": (r.stderr or "").strip()[-100:]}


def expected_bytes(url):
    m = re.search(r"bytes=(\d+)", url)
    return int(m.group(1)) if m else 0


def test_quick(cfg, port):
    rtts = []
    for _ in range(2):
        r = curl_via(port, cfg["probe_url"], 10)
        if not (r["ok"] and r["code"] in ("200", "204")):
            return {"ok": False, "t": time.time(), "why": r["err"] or f"HTTP {r['code']}"}
        rtts.append(r["time"])
    return {"ok": True, "t": time.time(), "rtt": round(min(rtts), 3)}


def test_full(cfg, port):
    """Быстрые запросы + скачивание 1 МБ + медленный поток ~20 с через всю цепочку."""
    q = test_quick(cfg, port)
    if not q["ok"]:
        return q, {"ok": False, "t": time.time(), "why": "quick: " + q.get("why", "")}
    need = expected_bytes(cfg["speed_url"])
    r = curl_via(port, cfg["speed_url"], 30)
    if not (r["ok"] and r["code"] == "200" and (not need or r["size"] >= need)):
        return q, {"ok": False, "t": time.time(), "why": f"скачивание оборвалось: {r['size']} Б {r['err']}"}
    speed = r["speed"]
    need = expected_bytes(cfg["slow_url"])
    s = curl_via(port, cfg["slow_url"], 60, extra=("--limit-rate", cfg["slow_rate"]))
    if not (s["ok"] and s["code"] == "200" and (not need or s["size"] >= need)):
        return q, {"ok": False, "t": time.time(), "why": f"долгий поток оборвался на {s['size']} Б {s['err']}"}
    return q, {"ok": True, "t": time.time(), "speed": round(speed), "slow": round(s["time"], 1)}


class Bench:
    """Временный xray с отдельным входом на каждую проверяемую цепочку."""

    def __init__(self, cfg, items):
        self.cfg, self.items, self.proc, self.ports = cfg, items, None, {}

    def __enter__(self):
        hops, obs, inb, rules = {}, [], [], []
        port = self.cfg["test_port"]
        busy = long_ports(self.cfg)
        for key, node, ex in self.items:
            while port in busy or not port_free(port):
                port += 1
            tag = "t" + hashlib.sha1(key.encode()).hexdigest()[:10]
            hop, ch = chain_parts(self.cfg, node, ex, tag)
            if hop:
                hops[hop["tag"]] = hop
            obs.append(ch)
            inb.append({"tag": "in-" + tag, "listen": "127.0.0.1", "port": port, "protocol": "socks",
                        "settings": {"auth": "noauth", "udp": False}})
            rules.append({"type": "field", "inboundTag": ["in-" + tag], "outboundTag": tag})
            self.ports[key] = port
            port += 1
        conf = {"log": {"loglevel": "warning", "error": str(TEST_LOG), "access": "none"},
                "policy": {"levels": {"0": {"handshake": 8, "connIdle": 120}}},
                "inbounds": inb, "outbounds": [{"tag": "block", "protocol": "blackhole"}] + list(hops.values()) + obs,
                "routing": {"rules": rules}}
        write_json(TEST_JSON, conf)
        if TEST_LOG.exists() and TEST_LOG.stat().st_size > 5 * 1024 * 1024:
            TEST_LOG.write_text("")
        kill_pids(xray_pids(TEST_JSON))
        self.proc = start_xray(TEST_JSON, HOME / "xray-test.stdout.log")
        first = next(iter(self.ports.values()), None)
        for _ in range(60):
            if self.proc.poll() is not None or first is None or port_open(first):
                break
            time.sleep(0.1)
        if self.proc.poll() is not None:
            raise RuntimeError("тестовый xray не запустился")
        return self

    def __exit__(self, *a):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
