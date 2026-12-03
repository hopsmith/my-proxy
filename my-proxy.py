#!/usr/bin/env python3
"""
my-proxy — локальный прокси на xray-core, который любой ценой держит связь.

  программа → 127.0.0.1:13809 (HTTP) / :13808 (SOCKS5) → узел подписки → выходная точка → интернет

Каждый день:
  my-proxy                  коротко: работает ли, через что, есть ли связь
  my-proxy status           подробно: пул туннелей, проверки, подписки, внешний IP
  my-proxy exit [ИМЯ]       выходные точки / переключиться на другую
  my-proxy restart          перезапуск службы (xray и соединения не трогаются)
  my-proxy logs [-f] [N]    журнал: переключения, подписки, сбои связи (-f — следить)
  my-proxy menu             меню настроек: стрелки ↑↓, Enter, q — назад

Подписки (служба сама обновляет их и следит за трафиком и сроком действия):
  my-proxy sub                     список: узлы, трафик, срок, когда обновлены
  my-proxy sub add URL [ИМЯ]       добавить подписку
  my-proxy sub update [ИМЯ]        обновить сейчас
  my-proxy sub rm|on|off ИМЯ       удалить / включить / выключить
  my-proxy sub rename ИМЯ НОВОЕ    переименовать

Выходные точки (свои серверы: сайты видят их IP):
  my-proxy exit add ИМЯ ССЫЛКА [ПОДПИСЬ]   ss://… или vless://…
  my-proxy exit rm ИМЯ
  my-proxy exit fallback ИМЯ[,ИМЯ…]|none   запасные: включаются, если активный не отвечает
  my-proxy exit node                       без своего сервера: выход прямо с узлов подписки

Узлы (пул собирается сам из того, что сейчас есть в подписках, по результатам проверок):
  my-proxy nodes                   все узлы и результаты проверок
  my-proxy prefer ТЕКСТ|auto       держать в пуле узел с таким названием / только автовыбор
  my-proxy exclude [add|rm ТЕКСТ]  не брать узлы, в названии которых есть ТЕКСТ

Настройки и служба:
  my-proxy set [КЛЮЧ ЗНАЧЕНИЕ]     порты, размер пула, частота обновления подписок
  my-proxy config [edit|path]      файл настроек (edit — открыть в редакторе, с проверкой)
  my-proxy start | stop
  my-proxy version
  my-proxy update [latest|vX.Y.Z]  обновиться на следующую подверсию (или на указанную)
"""
import base64
import gzip
import hashlib
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

VERSION = "2.0.0"
REPO = "hopsmith/my-proxy"

HOME = Path(os.environ.get("MY_PROXY_HOME") or (Path.home() / ".config" / "my-proxy"))
CONFIG = HOME / "config.json"
STATE = HOME / "state.json"
SUBS_DIR = HOME / "subs"
XRAY_JSON = HOME / "xray.json"
TEST_JSON = HOME / "xray-test.json"
XRAY_LOG = HOME / "xray.log"
TEST_LOG = HOME / "xray-test.log"
LOG_FILE = HOME / "my-proxy.log"
LOCK_FILE = HOME / "daemon.lock"
PID_FILE = HOME / "daemon.pid"
KEEP_XRAY = HOME / "keep-xray"
LAUNCHD_LABEL = os.environ.get("MY_PROXY_LABEL", "com.user.my-proxy")
SYSTEMD_UNIT = "my-proxy.service"

DEFAULTS = {
    "http_port": 13809,          # HTTP-прокси (Claude Code, curl, браузер через PAC)
    "socks_port": 13808,         # SOCKS5 (Telegram и т.п.); 0 — выключить
    "pac_port": 0,               # PAC-файл для браузера; 0 — выключить (у автора 13810)
    "api_port": 13812,           # API xray, только 127.0.0.1
    "test_port": 14100,          # с этого порта — временные входы для проверки узлов
    "subscriptions": [],         # [{"name": "...", "url": "https://..."}]
    "exits": [],                 # [{"name": "usa", "label": "США", "link": "ss://..."}]
    "exit": "",                  # активный выход: имя из exits или "node"; пусто — первый из exits
    "exit_fallback": [],         # запасные выходы, по порядку ("node" сюда не ставится)
    "node": "auto",              # auto или часть названия узла, который всегда держать в пуле
    "exclude": [],               # части названий узлов, которые не брать вообще
    "server": None,              # свой сервер VLESS-REALITY напрямую (режим без подписок, как в V1)
    "pool_size": 5,            # туннелей в горячем пуле активного выхода
    "fallback_pool": 2,          # туннелей в пуле каждого запасного выхода
    "probe_url": "http://www.gstatic.com/generate_204",
    "check_url": "https://api.anthropic.com/",
    "speed_url": "https://speed.cloudflare.com/__down?bytes=1000000",
    "slow_url": "https://speed.cloudflare.com/__down?bytes=300000",
    "slow_rate": "15k",          # медленный поток ~20 с: ловит узлы, которые рвут длинные ответы
    "user_agent": "v2rayN/7.13.8",
    "refresh_minutes": 30,
    "pac_domains": ["claude.ai", "claude.com", "anthropic.com", "claudeusercontent.com", "clau.de"],
}

KEEPALIVE = {"tcpKeepAliveIdle": 10, "tcpKeepAliveInterval": 3}
SKIP_PROTOCOLS = {"freedom", "blackhole", "dns", "loopback"}
STRATEGY = {"type": "leastLoad", "settings": {
    "expected": 2, "maxRTT": "3s", "tolerance": 0.34, "baselines": ["1s", "2s"]}}
GRACE = 6 * 3600             # столько держим узел, пропавший из подписки (если он работает)
QUICK_TTL = 15 * 60          # результат быстрой проверки считается свежим
FULL_TTL = 12 * 3600         # результат полной проверки считается свежим


# ======================================================================= утилиты

def ts(t=None):
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(t or time.time()))


_log_lock = threading.Lock()


def log(msg):
    line = f"{ts()} {msg}\n"
    with _log_lock:
        try:
            HOME.mkdir(parents=True, exist_ok=True)
            if LOG_FILE.exists() and LOG_FILE.stat().st_size > 5 * 1024 * 1024:
                LOG_FILE.replace(HOME / "my-proxy.log.1")
            with open(LOG_FILE, "a", encoding="utf-8") as f:
                f.write(line)
        except OSError:
            pass
    if os.environ.get("MY_PROXY_VERBOSE"):
        sys.stderr.write(line)


def read_json(path, default=None):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def write_json(path, data, mode=0o600):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
        f.write("\n")
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def deep(o):
    return json.loads(json.dumps(o))


def slug(s, allow_dash=True):
    pat = r"[^a-z0-9_-]+" if allow_dash else r"[^a-z0-9_]+"
    return re.sub(pat, "-" if allow_dash else "_", str(s).lower()).strip("-_")[:24] or "x"


def port_open(port, host="127.0.0.1", timeout=0.3):
    s = socket.socket()
    s.settimeout(timeout)
    try:
        s.connect((host, port))
        return True
    except OSError:
        return False
    finally:
        s.close()


def port_free(port):
    s = socket.socket()
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", port))
        return True
    except OSError:
        return False
    finally:
        s.close()


def xray_bin():
    extra = ":".join(["/opt/homebrew/bin", "/usr/local/bin", str(Path.home() / ".local/share/my-proxy/bin")])
    return shutil.which("xray") or shutil.which("xray", path=extra)


def _b64(s):
    s = s.strip().replace("-", "+").replace("_", "/")
    return base64.b64decode(s + "=" * (-len(s) % 4)).decode("utf-8", "replace")


# ======================================================================= конфиг

LEGACY_SERVER_KEYS = ("name", "address", "port", "uuid", "flow", "sni", "pbk", "sid", "fp")


def sub_name_from_url(url):
    host = urllib.parse.urlsplit(url).hostname or "sub"
    parts = [p for p in host.split(".") if p not in ("sub", "www", "api")]
    return slug(parts[-2] if len(parts) >= 2 else parts[0])


def migrate_config(cfg):
    """Старый формат (claude-proxy, my-proxy 1.x–2.1) -> 2.2. Ничего не теряет."""
    if cfg.get("address") and cfg.get("uuid") and not cfg.get("server"):
        cfg["server"] = {k: cfg[k] for k in LEGACY_SERVER_KEYS if k in cfg}
    for k in LEGACY_SERVER_KEYS:
        cfg.pop(k, None)
    if cfg.get("local_http_port"):
        cfg["http_port"] = int(cfg.pop("local_http_port"))
    if "local_socks_port" in cfg:
        cfg["socks_port"] = int(cfg.pop("local_socks_port") or 0)
    cfg["subscriptions"] = list(cfg.get("subscriptions") or [])
    cfg["exits"] = list(cfg.get("exits") or [])
    url = cfg.pop("subscription", None)
    if url and not any(s.get("url") == url for s in cfg["subscriptions"]):
        cfg["subscriptions"].append({"name": sub_name_from_url(url), "url": url})
    relay = cfg.pop("relay", None)
    if relay and not any(e.get("name") == "vps" for e in cfg["exits"]):
        cfg["exits"].append(dict({"name": "vps", "label": "VPS", "type": "shadowsocks"}, **relay))
    for k in ("auto_filter", "auto_exclude", "auto_networks"):
        cfg.pop(k, None)   # списки имён больше не нужны: пул собирается по проверкам
    return cfg


def load_config():
    cfg = dict(DEFAULTS)
    cfg.update(read_json(CONFIG, {}) or {})
    return migrate_config(cfg)


def save_config(cfg):
    keep = ("subscriptions", "exits", "exit", "exit_fallback", "node", "server")
    out = {k: v for k, v in cfg.items() if k in keep or k not in DEFAULTS or v != DEFAULTS[k]}
    write_json(CONFIG, out)


def exit_names(cfg):
    return [e["name"] for e in cfg["exits"] if e.get("name")]


def active_exit(cfg):
    """Без подписок — режим direct: свой сервер и выходы напрямую, без узлов."""
    if not cfg["subscriptions"]:
        return "direct"
    x = cfg.get("exit") or ""
    names = exit_names(cfg)
    if x == "node" or not names:
        return "node"
    return x if x in names else names[0]


def fallback_exits(cfg):
    act = active_exit(cfg)
    if act == "direct":
        return []
    return [x for x in (cfg.get("exit_fallback") or []) if x in exit_names(cfg) and x != act]


def exit_label(cfg, name):
    if name == "node":
        return "прямо с узла"
    if name == "direct":
        return "свой сервер напрямую"
    for e in cfg["exits"]:
        if e.get("name") == name:
            return e.get("label") or name
    return name


# ======================================================================= ссылки и подписки

def _q(u):
    return dict(urllib.parse.parse_qsl(u.query, keep_blank_values=True))


def _stream(q, host):
    net = q.get("type") or "tcp"
    if net == "raw":
        net = "tcp"
    sec = q.get("security") or "none"
    ss = {"network": net, "security": sec}
    fp = q.get("fp") or "chrome"
    if sec == "reality":
        rs = {"serverName": q.get("sni", ""), "fingerprint": fp,
              "publicKey": q.get("pbk", ""), "shortId": q.get("sid", "")}
        if q.get("spx"):
            rs["spiderX"] = q["spx"]
        if q.get("pqv"):
            rs["mldsa65Verify"] = q["pqv"]
        ss["realitySettings"] = rs
    elif sec == "tls":
        tl = {"serverName": q.get("sni") or q.get("host") or host, "fingerprint": fp}
        if q.get("alpn"):
            tl["alpn"] = q["alpn"].split(",")
        if q.get("allowInsecure") in ("1", "true"):
            tl["allowInsecure"] = True
        ss["tlsSettings"] = tl
    if net == "xhttp":
        xs = {"path": q.get("path", "/"), "mode": q.get("mode", "auto")}
        if q.get("host"):
            xs["host"] = q["host"]
        if q.get("extra"):
            try:
                xs["extra"] = json.loads(q["extra"])
            except ValueError:
                pass
        ss["xhttpSettings"] = xs
    elif net == "ws":
        ws = {"path": q.get("path", "/")}
        if q.get("host"):
            ws["host"] = q["host"]
        ss["wsSettings"] = ws
    elif net == "grpc":
        ss["grpcSettings"] = {"serviceName": q.get("serviceName", ""), "multiMode": q.get("mode") == "multi"}
    elif net == "httpupgrade":
        hu = {"path": q.get("path", "/")}
        if q.get("host"):
            hu["host"] = q["host"]
        ss["httpupgradeSettings"] = hu
    elif net == "tcp" and q.get("headerType") == "http":
        ss["tcpSettings"] = {"header": {"type": "http", "request": {
            "headers": {"Host": [q.get("host", "")]}, "path": [q.get("path", "/")]}}}
    # только IPv4 до узлов: по IPv6 провайдера соединения рвутся (особенно с корпоративным VPN)
    ss["sockopt"] = dict(KEEPALIVE, domainStrategy="UseIPv4")
    return ss


def parse_vless(link):
    u = urllib.parse.urlsplit(link)
    q = _q(u)
    user = {"id": urllib.parse.unquote(u.username or ""), "encryption": q.get("encryption") or "none"}
    if q.get("flow"):
        user["flow"] = q["flow"]
    return {"protocol": "vless",
            "settings": {"vnext": [{"address": u.hostname, "port": u.port or 443, "users": [user]}]},
            "streamSettings": _stream(q, u.hostname)}


def parse_trojan(link):
    u = urllib.parse.urlsplit(link)
    q = _q(u)
    q.setdefault("security", "tls")
    return {"protocol": "trojan",
            "settings": {"servers": [{"address": u.hostname, "port": u.port or 443,
                                      "password": urllib.parse.unquote(u.username or "")}]},
            "streamSettings": _stream(q, u.hostname)}


def parse_ss(link):
    body = link[5:]
    body = body.split("#", 1)[0]
    query = ""
    if "?" in body:
        body, query = body.split("?", 1)
    if "plugin=" in query:
        raise ValueError("ss с plugin не поддерживается")
    body = body.rstrip("/")
    if "@" in body:
        userinfo, hostport = body.rsplit("@", 1)
        userinfo = urllib.parse.unquote(userinfo)
        if ":" not in userinfo:
            userinfo = _b64(userinfo)
    else:
        userinfo, hostport = _b64(body).rsplit("@", 1)
    method, password = userinfo.split(":", 1)
    host, port = hostport.rsplit(":", 1)
    return {"protocol": "shadowsocks",
            "settings": {"servers": [{"address": host.strip("[]"), "port": int(port),
                                      "method": method, "password": password}]},
            "streamSettings": {"sockopt": dict(KEEPALIVE, domainStrategy="UseIPv4")}}


def parse_vmess(link):
    j = json.loads(_b64(link[8:]))
    q = {"type": j.get("net") or "tcp", "security": "tls" if j.get("tls") == "tls" else "none",
         "sni": j.get("sni", ""), "host": j.get("host", ""), "path": j.get("path", "/"),
         "fp": j.get("fp", ""), "alpn": j.get("alpn", ""), "headerType": j.get("type", "")}
    q = {k: v for k, v in q.items() if v}
    return {"protocol": "vmess",
            "settings": {"vnext": [{"address": j["add"], "port": int(j["port"]),
                                    "users": [{"id": j["id"], "alterId": int(j.get("aid") or 0),
                                               "security": j.get("scy") or "auto"}]}]},
            "streamSettings": _stream(q, j["add"])}


def parse_link(link):
    s = link.strip()
    scheme = s.split("://", 1)[0].lower()
    parser = {"vless": parse_vless, "trojan": parse_trojan, "ss": parse_ss, "vmess": parse_vmess}.get(scheme)
    if not parser:
        raise ValueError(f"не поддерживается: {scheme}://")
    return parser(s)


def link_name(link):
    if link.startswith("vmess://"):
        try:
            return json.loads(_b64(link[8:])).get("ps", "")
        except ValueError:
            return ""
    return urllib.parse.unquote(link.rsplit("#", 1)[1]).strip() if "#" in link else ""


def decode_subscription(raw):
    """Тело подписки -> [{"name", "outbound"}]. Понимает: список ссылок (в т.ч. base64, gzip)
    и JSON-конфиги xray (так отдают подписки клиентам v2rayN/Happ)."""
    if raw[:2] == b"\x1f\x8b":
        raw = gzip.decompress(raw)
    text = raw.decode("utf-8", "replace").strip().lstrip("\ufeff")
    nodes = []
    if text[:1] in "[{":
        try:
            data = json.loads(text)
        except ValueError:
            data = None
        if data is not None:
            for c in (data if isinstance(data, list) else [data]):
                if not isinstance(c, dict):
                    continue
                remark = str(c.get("remarks") or c.get("remark") or "").strip()
                obs = [o for o in (c.get("outbounds") or [])
                       if isinstance(o, dict) and o.get("protocol") not in SKIP_PROTOCOLS]
                for k, o in enumerate(obs):
                    ob = deep(o)
                    ob.pop("tag", None)
                    ob.pop("sendThrough", None)
                    so = (ob.get("streamSettings") or {}).get("sockopt") or {}
                    if so.get("dialerProxy"):
                        continue          # узел-цепочка внутри чужого конфига — не переносим
                    if ob.get("streamSettings") is not None:
                        ob["streamSettings"].setdefault("sockopt", {}).setdefault("domainStrategy", "UseIPv4")
                    name = remark if len(obs) == 1 else f"{remark} #{k + 1}"
                    nodes.append({"name": name or o.get("tag") or "?", "outbound": ob})
            return nodes
    if "://" not in text:
        try:
            text = _b64(text)
        except ValueError:
            return []
    for line in text.splitlines():
        line = line.strip()
        if "://" not in line:
            continue
        try:
            ob = parse_link(line)
        except (ValueError, KeyError, IndexError, TypeError):
            continue
        nodes.append({"name": link_name(line) or line.split("@")[-1][:40], "outbound": ob})
    return nodes


def node_id(ob):
    return hashlib.sha1(json.dumps(ob, sort_keys=True, ensure_ascii=False).encode()).hexdigest()[:10]


def node_host(ob):
    s = ob.get("settings") or {}
    for key in ("vnext", "servers"):
        if s.get(key):
            v = s[key][0]
            return f"{v.get('address')}:{v.get('port')}"
    if s.get("address"):
        return f"{s['address']}:{s.get('port')}"
    return "?"


def node_names(ob):
    """Имена, под которыми узел встречается в журнале xray (адрес, SNI, host для ws/xhttp)."""
    names = {node_host(ob).rsplit(":", 1)[0]}
    ss = ob.get("streamSettings") or {}
    names.add((ss.get("tlsSettings") or {}).get("serverName") or "")
    for k in ("wsSettings", "xhttpSettings", "httpupgradeSettings"):
        names.add((ss.get(k) or {}).get("host") or "")
    return {n for n in names if n and n != "?"}


def sub_cache(sub):
    return SUBS_DIR / f"{slug(sub['name'])}.json"


def parse_userinfo(value):
    out = {}
    for part in value.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            try:
                out[k.strip().lower()] = int(float(v.strip() or 0))
            except ValueError:
                pass
    return out


def sub_meta(headers):
    """Заголовки ответа подписки: трафик и срок (subscription-userinfo), название, интервал обновления."""
    blocks = [b for b in headers.replace("\r", "").split("\n\n") if b.strip()]
    meta = {}
    for line in (blocks[-1] if blocks else "").split("\n"):
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        k, v = k.strip().lower(), v.strip()
        if k == "subscription-userinfo":
            meta["info"] = parse_userinfo(v)
        elif k == "profile-title":
            if v.startswith("base64:"):
                try:
                    v = base64.b64decode(v[7:]).decode("utf-8", "replace")
                except ValueError:
                    pass
            meta["title"] = v.strip()[:60]
        elif k == "profile-update-interval":
            try:
                meta["interval_h"] = float(v)
            except ValueError:
                pass
    return meta


def fetch_subscription(sub, cfg, via_proxy=True):
    """Скачать подписку: через свой прокси (если поднят), напрямую, через окружение, через другие VPN.
    -> (узлы или None, заголовки, ошибка)"""
    attempts = []
    if via_proxy and port_open(cfg["http_port"]):
        attempts.append(["-x", f"http://127.0.0.1:{cfg['http_port']}"])
    attempts += [["--noproxy", "*"], []]
    # сайты подписок бывают заблокированы: пробуем и через другие VPN-клиенты на этом компьютере
    # (10808 — Happ/v2rayN, 7890 — Clash/mihomo), если они запущены
    attempts += [["-x", f"socks5h://127.0.0.1:{p}"] for p in (10808, 7890) if p != cfg["socks_port"] and port_open(p)]
    err = ""
    fd, hdr = tempfile.mkstemp(prefix="hdr-")
    os.close(fd)
    try:
        for extra in attempts:
            try:
                r = subprocess.run(["curl", "-sS", "-L", "--connect-timeout", "8", "--max-time", "25", "-D", hdr,
                                    "-A", cfg["user_agent"], *extra, sub["url"]], capture_output=True, timeout=40)
            except subprocess.TimeoutExpired:
                err = "timeout"
                continue
            if r.returncode == 0 and r.stdout:
                nodes = decode_subscription(r.stdout)
                if nodes:
                    return nodes, sub_meta(Path(hdr).read_text("latin-1")), ""
                err = "пустая или непонятная подписка"
            else:
                err = (r.stderr or b"").decode("utf-8", "replace").strip()[-120:] or f"curl rc={r.returncode}"
    finally:
        os.unlink(hdr)
    return None, {}, err


def refresh_subscriptions(cfg, via_proxy=True, only=None):
    """Обновить сохранённые копии подписок. -> {имя: {"ok", "count", "error", "added", "removed", "first"}}"""
    out = {}
    for s in cfg["subscriptions"]:
        if s.get("enabled", True) is False or (only and s["name"] != only):
            continue
        path = sub_cache(s)
        old = read_json(path, {}) or {}
        nodes, meta, err = fetch_subscription(s, cfg, via_proxy)
        if nodes:
            t = time.time()
            was = {node_id(n["outbound"]): n for n in old.get("nodes", [])}
            now = {node_id(n["outbound"]): n["name"] for n in nodes}
            # узлы, пропавшие из подписки, держим ещё GRACE часов, пока проходят проверки:
            # некоторые подписки отдают каждый раз другую часть узлов, а серверы при этом живы
            recent = {i: r for i, r in (old.get("recent") or {}).items()
                      if i not in now and t - r.get("seen", 0) < GRACE}
            for i, n in was.items():
                if i not in now:
                    recent[i] = {"name": n["name"], "outbound": n["outbound"], "seen": old.get("fetched_t") or t}
            write_json(path, dict(meta, name=s["name"], fetched=ts(), fetched_t=t, nodes=nodes, recent=recent))
            out[s["name"]] = {"ok": True, "count": len(nodes), "error": "", "first": not old,
                              "added": [now[i] for i in now if i not in was and i not in (old.get("recent") or {})],
                              "removed": [was[i]["name"] for i in was if i not in now]}
        else:
            if old:
                old.update(last_error=err, error_t=time.time())
                write_json(path, old)
            out[s["name"]] = {"ok": False, "count": len(old.get("nodes", [])), "error": err,
                              "first": False, "added": [], "removed": []}
    return out


def all_nodes(cfg):
    out, seen = [], set()
    excl = [x.lower() for x in (cfg.get("exclude") or []) if x]
    for s in cfg["subscriptions"]:
        if s.get("enabled", True) is False:
            continue
        cache = read_json(sub_cache(s), {}) or {}
        for n in cache.get("nodes", []) + list((cache.get("recent") or {}).values()):
            ob = n["outbound"]
            nid = node_id(ob)
            if nid in seen or any(x in n["name"].lower() for x in excl):
                continue
            seen.add(nid)
            out.append({"id": nid, "name": n["name"], "sub": s["name"], "outbound": ob, "host": node_host(ob)})
    return out


# ======================================================================= конфиги xray

def exit_outbound(e):
    if e.get("outbound"):
        ob = deep(e["outbound"])
    elif e.get("link"):
        ob = parse_link(e["link"])
    elif e.get("address"):
        ob = {"protocol": "shadowsocks", "settings": {"servers": [{
            "address": e["address"], "port": int(e["port"]), "method": e["method"], "password": e["password"]}]}}
    else:
        raise ValueError(f"выход {e.get('name')}: нет link/address")
    ob.pop("tag", None)
    return ob


def server_outbound(srv):
    """Режим V1: свой сервер VLESS-REALITY напрямую."""
    return {"protocol": "vless",
            "settings": {"vnext": [{"address": srv["address"], "port": int(srv["port"]),
                                    "users": [{"id": srv["uuid"], "encryption": "none",
                                               "flow": srv.get("flow", "xtls-rprx-vision")}]}]},
            "streamSettings": {"network": "tcp", "security": "reality",
                               "realitySettings": {"serverName": srv["sni"], "fingerprint": srv.get("fp") or "safari",
                                                   "publicKey": srv["pbk"], "shortId": srv.get("sid", "")},
                               "sockopt": dict(KEEPALIVE)}}


def chain_parts(cfg, node, exit_name, tag):
    """Исходящие для цепочки узел -> выход. -> (hop или None, chain)."""
    if exit_name == "node":
        ob = deep(node["outbound"])
        ob["tag"] = tag
        return None, ob
    if exit_name == "direct":
        ob = deep(node["outbound"])
        ob["tag"] = tag
        return None, ob
    ex = next(e for e in cfg["exits"] if e.get("name") == exit_name)
    ob = exit_outbound(ex)
    ob["tag"] = tag
    hop = deep(node["outbound"])
    hop["tag"] = f"h-{node['id']}"
    so = ob.setdefault("streamSettings", {}).setdefault("sockopt", {})
    so["dialerProxy"] = hop["tag"]
    return hop, ob


def direct_nodes(cfg):
    """Режим без подписок: свой сервер и выходы как «узлы» напрямую, без цепочек."""
    out = []
    if cfg["subscriptions"]:
        return out
    if cfg.get("server"):
        ob = server_outbound(cfg["server"])
        out.append({"id": node_id(ob), "name": cfg["server"].get("name") or "server", "sub": "direct",
                    "outbound": ob, "host": node_host(ob)})
    for e in cfg["exits"]:
        try:
            ob = exit_outbound(e)
        except ValueError:
            continue
        ob.setdefault("streamSettings", {}).setdefault("sockopt", dict(KEEPALIVE))
        out.append({"id": node_id(ob), "name": e.get("label") or e["name"], "sub": "direct",
                    "outbound": ob, "host": node_host(ob)})
    return out


def routing(cfg, exits_present, effective, has_fb):
    inb = ["http-in"] + (["socks-in"] if cfg["socks_port"] else [])
    balancers = []
    for ex in exits_present:
        b = {"tag": f"bal-{ex}", "selector": [f"p-{ex}-"], "strategy": STRATEGY}
        if has_fb:
            b["fallbackTag"] = "fb"
        balancers.append(b)
    rule = {"ruleTag": "main", "type": "field", "inboundTag": inb}
    if effective in exits_present:
        rule["balancerTag"] = f"bal-{effective}"
    else:
        rule["outboundTag"] = "fb" if has_fb else "block"
    return {"domainStrategy": "AsIs", "balancers": balancers, "rules": [rule]}


def build_prod(cfg, nodes, members, fb, effective):
    """members: {exit: [node_id]}, fb: [exit, node_id] | None."""
    by_id = {n["id"]: n for n in nodes}
    hops, chains = {}, []
    for ex, ids in members.items():
        for nid in ids:
            if nid in by_id:
                hop, ch = chain_parts(cfg, by_id[nid], ex, f"p-{ex}-{nid}")
                if hop:
                    hops[hop["tag"]] = hop
                chains.append(ch)
    has_fb = False
    if fb and fb[1] in by_id:
        hop, ch = chain_parts(cfg, by_id[fb[1]], fb[0], "fb")
        if hop:
            hops[hop["tag"]] = hop
        chains.append(ch)
        has_fb = True
    exits_present = sorted(set(members) | {effective})
    inbounds = [{"tag": "http-in", "listen": "127.0.0.1", "port": cfg["http_port"], "protocol": "http"}]
    if cfg["socks_port"]:
        inbounds.append({"tag": "socks-in", "listen": "127.0.0.1", "port": cfg["socks_port"], "protocol": "socks",
                         # только TCP: цепочка узел -> выход UDP не несёт
                         "settings": {"auth": "noauth", "udp": False}})
    return {
        # info: xray пишет причину каждого обрыва; по этим строкам служба выкидывает плохие узлы
        "log": {"loglevel": "info", "error": str(XRAY_LOG), "access": "none"},
        "api": {"tag": "api", "listen": f"127.0.0.1:{cfg['api_port']}",
                "services": ["HandlerService", "RoutingService", "ObservatoryService", "LoggerService"]},
        # connIdle 300: 10 с убивали долгие ответы API; мёртвый путь ловит keepalive и наблюдатель
        "policy": {"levels": {"0": {"handshake": 8, "connIdle": 300, "uplinkOnly": 5, "downlinkOnly": 10}}},
        "inbounds": inbounds,
        # первый исходящий — запасной маршрут по умолчанию: block, чтобы ничего не ушло мимо туннеля
        "outbounds": [{"tag": "block", "protocol": "blackhole"}] + list(hops.values()) + chains,
        "burstObservatory": {"subjectSelector": ["p-"], "pingConfig": {
            "destination": cfg["probe_url"], "interval": "15s", "sampling": 3, "timeout": "8s"}},
        "routing": routing(cfg, exits_present, effective, has_fb),
    }


# ======================================================================= xray: процесс и API

class XrayAPI:
    def __init__(self, cfg):
        self.addr = f"127.0.0.1:{cfg['api_port']}"
        self.lock = threading.Lock()

    def call(self, cmd, *args, payload=None, timeout=10):
        argv = [xray_bin(), "api", cmd, "-s", self.addr, *args]
        tmp = None
        if payload is not None:
            fd, tmp = tempfile.mkstemp(prefix="api-", suffix=".json", dir=str(HOME))
            with os.fdopen(fd, "w") as f:
                json.dump(payload, f)
            argv.append(tmp)
        try:
            with self.lock:
                r = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
            return r.returncode == 0, (r.stdout or "") + (r.stderr or "")
        except (subprocess.TimeoutExpired, OSError) as e:
            return False, str(e)
        finally:
            if tmp:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass

    def alive(self):
        return self.call("lso", timeout=4)[0]

    def tags(self):
        ok, out = self.call("lso", timeout=6)
        return re.findall(r'"tag":\s*"([^"]+)"', out) if ok else None

    def selects(self, balancer):
        """Какие туннели балансировщик считает годными сейчас (пусто — все упали)."""
        ok, out = self.call("bi", balancer, timeout=5)
        if not ok:
            return None
        sel, on = [], False
        for line in out.splitlines():
            if "Selects:" in line:
                on = True
                continue
            if on:
                if line.strip().startswith("-"):
                    break
                parts = line.split()
                if len(parts) >= 2 and parts[1].startswith(("p-", "fb")):
                    sel.append(parts[1])
        return sel


def xray_pids(config_path):
    r = subprocess.run(["pgrep", "-f", f"xray run -c {config_path}"], capture_output=True, text=True)
    return [int(p) for p in r.stdout.split() if p.isdigit()]


def kill_pids(pids, wait=5.0):
    for p in pids:
        try:
            os.kill(p, signal.SIGTERM)
        except OSError:
            pass
    end = time.time() + wait
    while time.time() < end and any(_alive(p) for p in pids):
        time.sleep(0.1)
    for p in pids:
        if _alive(p):
            try:
                os.kill(p, signal.SIGKILL)
            except OSError:
                pass


def _alive(pid):
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def start_xray(config_path, out_path):
    out = open(out_path, "ab")
    try:
        return subprocess.Popen([xray_bin(), "run", "-c", str(config_path)], stdout=out, stderr=out,
                                stdin=subprocess.DEVNULL, start_new_session=True)
    finally:
        out.close()


def xray_config_ok(cfg_dict):
    """xray -test: годится ли конфиг (для отсева узлов, которые этот xray не понимает)."""
    fd, path = tempfile.mkstemp(prefix="chk-", suffix=".json", dir=str(HOME))
    with os.fdopen(fd, "w") as f:
        json.dump(cfg_dict, f)
    try:
        r = subprocess.run([xray_bin(), "run", "-test", "-c", path], capture_output=True, text=True, timeout=20)
        return r.returncode == 0
    except subprocess.TimeoutExpired:
        return False
    finally:
        os.unlink(path)


# ======================================================================= проверка туннелей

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
        for key, node, ex in self.items:
            while not port_free(port):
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


# ======================================================================= служба

class Manager:
    def __init__(self):
        self.cfg = load_config()
        self.api = XrayAPI(self.cfg)
        self.lock = threading.RLock()
        st = read_json(STATE, {}) or {}
        self.results = st.get("results", {})        # "exit|node_id" -> {"quick", "full", "q_until", "q_level"}
        self.members = st.get("members", {})        # exit -> [node_id]
        self.fb = st.get("fb")                      # [exit, node_id] | None
        self.effective = st.get("effective_exit") or active_exit(self.cfg)
        self.subs = st.get("subs", {})
        self.events = st.get("events", [])[-40:]
        self.valid = set(st.get("valid", []))
        self.invalid = set(st.get("invalid", []))
        self.nodes = []
        self.proc = None
        self.xray_pid = None
        self.started = time.time()
        self.xray_started = 0
        self.jobs = []
        self.job_cv = threading.Condition()
        self.stop_flag = False
        self.reload_flag = False
        self.refresh_flag = False
        self.requalify_flag = False
        self.down_checks = 0
        self.up_checks = 0
        self.last_selects = {}
        self.node_events = {}                       # node_id -> [(t, "c"|"e"|"p")]
        self.conn_node = {}                         # id соединения xray -> node_id
        self.host_index = {}                        # имя хоста -> [node_id]
        self.demotions = []
        self.demote_warned = {}
        self.episodes = st.get("episodes", [])[-200:]
        self.sub_fail = {}
        self.sub_warned = {}
        self.log_pos = 0
        self.log_ino = None
        self.last_check = {}
        self.timers = {"refresh": time.time() + 120, "quick": time.time() + 300,
                       "requalify": time.time() + 6 * 3600, "check": time.time() + 60, "state": 0}

    # ---------------------------------------------------------------- события
    def event(self, msg):
        log(msg)
        with self.lock:
            self.events.append(f"{ts()} {msg}")
            self.events = self.events[-40:]

    # ---------------------------------------------------------------- узлы
    def load_nodes(self):
        nodes = all_nodes(self.cfg) + direct_nodes(self.cfg)
        unknown = [n for n in nodes if n["id"] not in self.valid and n["id"] not in self.invalid]
        if unknown:
            self.validate(unknown)
        self.nodes = [n for n in nodes if n["id"] not in self.invalid]
        idx = {}
        for n in self.nodes:
            for h in node_names(n["outbound"]):
                idx.setdefault(h.lower(), []).append(n["id"])
        self.host_index = idx
        return self.nodes

    def validate(self, nodes):
        """Узлы, которые этот xray не понимает, отсекаются заранее, чтобы не ронять общий конфиг."""
        def conf(ns):
            return {"log": {"loglevel": "none"}, "outbounds": [dict(deep(n["outbound"]), tag=f"v{i}") for i, n in enumerate(ns)]}
        if xray_config_ok(conf(nodes)):
            self.valid.update(n["id"] for n in nodes)
            return
        for n in nodes:
            (self.valid if xray_config_ok(conf([n])) else self.invalid).add(n["id"])
        bad = [n["name"] for n in nodes if n["id"] in self.invalid]
        if bad:
            self.event(f"узлы, которые xray не понимает, пропущены: {', '.join(bad[:6])}")

    def node(self, nid):
        return next((n for n in self.nodes if n["id"] == nid), None)

    def res(self, ex, nid):
        return self.results.setdefault(f"{ex}|{nid}", {})

    # ---------------------------------------------------------------- проверки
    def run_tests(self, items, level, parallel=6):
        """items: [(exit, node)]; level: quick|full. Пишет результаты в self.results."""
        if not items:
            return
        batch = list({f"{ex}|{n['id']}": (f"{ex}|{n['id']}", n, ex) for ex, n in items if n}.values())
        try:
            with Bench(self.cfg, batch) as b:
                def one(item):
                    key, node, ex = item
                    port = b.ports[key]
                    if level == "quick":
                        return key, test_quick(self.cfg, port), None
                    q, f = test_full(self.cfg, port)
                    return key, q, f
                with ThreadPoolExecutor(parallel) as pool:
                    for key, q, f in pool.map(one, batch):
                        with self.lock:
                            r = self.results.setdefault(key, {})
                            r["quick"] = q
                            if f is not None:
                                r["full"] = f
        except RuntimeError as e:
            self.event(f"проверка не удалась: {e}")

    def quarantined(self, ex, nid):
        return self.results.get(f"{ex}|{nid}", {}).get("q_until", 0) > time.time()

    def quick_ok(self, ex, nid):
        q = self.results.get(f"{ex}|{nid}", {}).get("quick") or {}
        return q.get("ok") and time.time() - q.get("t", 0) < QUICK_TTL * 2

    def full_ok(self, ex, nid):
        f = self.results.get(f"{ex}|{nid}", {}).get("full") or {}
        return f.get("ok") and time.time() - f.get("t", 0) < FULL_TTL

    def score(self, ex, nid):
        r = self.results.get(f"{ex}|{nid}", {})
        s = (r.get("quick") or {}).get("rtt") or 5.0
        speed = (r.get("full") or {}).get("speed") or 0
        if speed:
            s += max(0.0, (400_000 - speed) / 400_000)       # медленнее 400 КБ/с — штраф
        s += 0.5 * r.get("q_level", 0)                       # были обрывы — ниже в очереди
        return s

    def ranked(self, ex, need_full):
        ids = [n["id"] for n in self.nodes if not self.quarantined(ex, n["id"])
               and (self.full_ok(ex, n["id"]) if need_full else self.quick_ok(ex, n["id"]))]
        return sorted(ids, key=lambda i: self.score(ex, i))

    def full_failed(self, ex, nid):
        f = self.results.get(f"{ex}|{nid}", {}).get("full") or {}
        return bool(f) and not f.get("ok") and time.time() - f.get("t", 0) < FULL_TTL

    @staticmethod
    def server_key(n):
        """Один и тот же сервер подписка отдаёт под разными параметрами и именами вида «Имя», «Имя #2»."""
        return n["sub"], re.sub(r"\s*#\d+$", "", n["name"]).strip().lower()

    def pick(self, ex, size, keep=(), avoid=()):
        """Пул: лучшие по проверкам; каждый сервер — один раз; от одной подписки — не больше своей доли,
        пока есть узлы других (если у провайдера сбой, в пуле остаются туннели другого). Текущие участники
        остаются, пока не стали заметно хуже лучших, — меньше лишних перестановок."""
        full = self.ranked(ex, True)
        quick = [i for i in self.ranked(ex, False) if i not in full and not self.full_failed(ex, i)]
        chosen, hosts, keys, per_sub = [], set(), set(), {}
        subs = {self.node(i)["sub"] for i in full + quick}
        quota = -(-size // max(1, len(subs)))
        avoid_keys = {self.server_key(self.node(i)) for i in avoid if self.node(i)}

        def take(i, limit=True):
            n = self.node(i)
            if not n or i in chosen or len(chosen) >= size or n["host"] in hosts or self.server_key(n) in keys:
                return False
            if limit and per_sub.get(n["sub"], 0) >= quota:
                return False
            chosen.append(i)
            hosts.add(n["host"])
            keys.add(self.server_key(n))
            per_sub[n["sub"]] = per_sub.get(n["sub"], 0) + 1
            return True

        pref = (self.cfg.get("node") or "auto").lower()
        if pref != "auto":
            for i in full + quick:
                if pref in self.node(i)["name"].lower() and take(i, limit=False):
                    break
        if full:
            bar = self.score(ex, full[min(size, len(full)) - 1]) + 0.3
            for i in keep:
                if i in full and self.score(ex, i) <= bar:
                    take(i)
        for pool, skip_avoid, limit in ((full, True, True), (full, False, True), (quick, True, True),
                                        (quick, False, True), (full, False, False), (quick, False, False)):
            by_sub = {}
            for i in pool:
                if i not in chosen and not (skip_avoid and self.server_key(self.node(i)) in avoid_keys):
                    by_sub.setdefault(self.node(i)["sub"], []).append(i)
            while len(chosen) < size and any(by_sub.values()):
                for sub in list(by_sub):
                    while by_sub[sub] and not take(by_sub[sub].pop(0), limit):
                        pass
                    if len(chosen) >= size:
                        break
        return chosen

    def desired(self):
        act = active_exit(self.cfg)
        want = {act: self.pick(act, self.cfg["pool_size"], self.members.get(act, []))}
        for ex in fallback_exits(self.cfg):
            want[ex] = self.pick(ex, self.cfg["fallback_pool"], self.members.get(ex, []), avoid=want[act])
        cur = list(self.fb) if self.fb else None
        fb = None
        if cur and cur[0] != act and cur[1] in want.get(cur[0], []):
            fb = cur                                     # текущий резерв ещё годен — не трогаем
        for ex in fallback_exits(self.cfg):
            if not fb and want.get(ex):
                fb = [ex, want[ex][0]]
        if not fb:
            spare = [i for i in self.ranked(act, True) + self.ranked(act, False) if i not in want[act]]
            if cur and cur[0] == act and cur[1] in spare:
                fb = cur
            elif spare:
                fb = [act, spare[0]]
        return want, fb

    # ---------------------------------------------------------------- применение
    def xray_running(self):
        if self.proc is not None:
            return self.proc.poll() is None
        return bool(self.xray_pid and _alive(self.xray_pid))

    @staticmethod
    def live_members(tags):
        members = {}
        for t in tags:
            m = re.match(r"p-([a-z0-9_]+)-([0-9a-f]{10})$", t)
            if m:
                members.setdefault(m.group(1), []).append(m.group(2))
        return members

    def apply(self, want, fb, reason=""):
        """Привести пул в xray к want/fb через API — без перезапуска xray, соединения не рвутся."""
        with self.lock:
            want = {ex: list(ids) for ex, ids in want.items() if ids}
            fb = list(fb) if fb else None
            cur = self.members
            add = [(ex, i) for ex, ids in want.items() for i in ids if i not in cur.get(ex, [])]
            rem = [(ex, i) for ex, ids in cur.items() for i in ids if i not in want.get(ex, [])]
            fb_changed = fb != (list(self.fb) if self.fb else None)
            if not (add or rem or fb_changed):
                return
            if not self.xray_running():
                self.members, self.fb = want, fb          # применится при запуске xray
                return
            old_exits, had_fb = set(cur), bool(self.fb)
            live = set(self.api.tags() or [])
            new = []

            def put(ex, i, tag):
                n = self.node(i)
                if n:
                    hop, ch = chain_parts(self.cfg, n, ex, tag)
                    if hop and hop["tag"] not in live:
                        new.append(hop)
                        live.add(hop["tag"])
                    new.append(ch)

            for ex, i in add:
                put(ex, i, f"p-{ex}-{i}")
            if fb_changed:
                if "fb" in live:
                    self.api.call("rmo", "fb")
                if fb:
                    put(fb[0], fb[1], "fb")
            if new:                                         # сначала добавить новые, потом убрать старые
                ok, out = self.api.call("ado", payload={"outbounds": new})
                if not ok:
                    self.event(f"API: добавилось не всё: {out.strip()[-160:]}")
            if rem:
                self.api.call("rmo", *[f"p-{ex}-{i}" for ex, i in rem])
            tags = self.api.tags() or []
            self.members = self.live_members(tags)          # правда — то, что реально стоит в xray
            self.fb = fb if "fb" in tags else None
            used = {i for ex, ids in self.members.items() if ex not in ("node", "direct") for i in ids}
            if self.fb and self.fb[0] not in ("node", "direct"):
                used.add(self.fb[1])
            stale = [t for t in tags if t.startswith("h-") and t[2:] not in used]
            if stale:
                self.api.call("rmo", *stale)
            if set(self.members) != old_exits or bool(self.fb) != had_fb:
                self.set_route(self.effective, "пул")       # балансировщики под новый набор выходов
            names = lambda pairs: ", ".join(f"{(self.node(i) or {}).get('name', i)}→{ex}" for ex, i in pairs)
            why = f" ({reason})" if reason else ""
            if add:
                self.event(f"пул +: {names(add)}{why}")
            if rem:
                self.event(f"пул −: {names(rem)}{why}")
            if fb_changed:
                self.event("резерв: " + (names([tuple(self.fb)]) if self.fb else "нет"))
            self.save_state()

    def set_route(self, effective, reason):
        with self.lock:
            exits_present = sorted(set(self.members) | {effective, active_exit(self.cfg)})
            r = routing(self.cfg, exits_present, effective, bool(self.fb))
            ok, out = self.api.call("adrules", payload={"routing": r})
            if ok:
                if effective != self.effective:
                    self.event(f"выход: {self.effective} → {effective} ({reason})")
                self.effective = effective
            else:
                self.event(f"API: не удалось сменить маршрут: {out.strip()[-160:]}")

    # ---------------------------------------------------------------- xray
    def write_prod(self):
        conf = build_prod(self.cfg, self.nodes, self.members, self.fb, self.effective)
        write_json(XRAY_JSON, conf)

    def ensure_xray(self):
        if self.proc is not None and self.proc.poll() is None:
            return
        if self.proc is None and self.xray_pid and _alive(self.xray_pid):
            return
        if self.proc is not None:
            self.event(f"xray завершился (код {self.proc.returncode}) — запускаю снова")
        self.proc, self.xray_pid = None, None
        self.write_prod()
        kill_pids(xray_pids(XRAY_JSON))
        legacy = xray_pids(Path.home() / ".config" / "xray" / "config.json")
        if legacy and not port_free(self.cfg["http_port"]):
            # порт держит xray прежнего claude-proxy: он работал до последней секунды, теперь его сменяем
            self.event("останавливаю xray прежнего claude-proxy — порт переходит к my-proxy")
            kill_pids(legacy)
        for port in (self.cfg["http_port"], self.cfg["socks_port"]):
            if port and not port_free(port):
                self.event(f"порт {port} занят другой программой — xray не сможет его открыть")
        self.proc = start_xray(XRAY_JSON, HOME / "xray.stdout.log")
        self.xray_pid = self.proc.pid
        self.xray_started = time.time()
        time.sleep(1.0)
        if self.proc.poll() is not None:
            self.event(f"xray не запустился, см. {HOME / 'xray.stdout.log'}")
        else:
            self.event(f"xray запущен (PID {self.proc.pid}), выход {self.effective}, "
                       f"пул {sum(len(v) for v in self.members.values())}")

    def adopt_xray(self):
        """Подхватить уже работающий xray (после обновления/перезапуска службы) — без обрыва."""
        pids = xray_pids(XRAY_JSON)
        if len(pids) == 1 and self.api.alive():
            tags = self.api.tags() or []
            members = self.live_members(tags)
            known = {n["id"] for n in self.nodes}
            if all(i in known for ids in members.values() for i in ids):
                self.members = members
                if "fb" not in tags:
                    self.fb = None
                self.xray_pid = pids[0]
                self.xray_started = time.time()
                self.event(f"подхватил работающий xray (PID {pids[0]}) без перезапуска")
                return True
        if pids:
            kill_pids(pids)
        return False

    # ---------------------------------------------------------------- журнал xray: обрывы по узлам
    RE_ID = re.compile(r"\] \[(\d+)\] ")
    RE_DETOUR = re.compile(r"taking detour \[(p-[a-z0-9_]+-[0-9a-f]{10}|fb)\]")
    RE_PING = re.compile(r"error ping \S+ with (p-[a-z0-9_]+-[0-9a-f]{10}|fb):")
    RE_HOST = re.compile(r"failed to (?:POST|GET) https?://([A-Za-z0-9.\-]+)|failed to dial to \(?(?:wss?://)?([A-Za-z0-9.\-]+)")
    RE_BAD = re.compile(r"timed out|timeout|reset by peer|connection lost|broken pipe|unexpected EOF|no route to host|"
                        r"connection refused|unrecognized name|handshake failure|websocket: close 1006")

    def tag_node(self, tag):
        if tag == "fb":
            return self.fb[1] if self.fb else None
        return tag.rsplit("-", 1)[1]

    def scan_log(self):
        """Читает новые строки xray.log: какое соединение через какой туннель пошло и какие оборвались."""
        try:
            st = XRAY_LOG.stat()
        except OSError:
            return
        if st.st_ino != self.log_ino or st.st_size < self.log_pos:
            self.log_ino, self.log_pos = st.st_ino, 0
        if st.st_size == self.log_pos:
            return
        with open(XRAY_LOG, "rb") as f:
            f.seek(self.log_pos)
            chunk = f.read(min(st.st_size - self.log_pos, 8 * 1024 * 1024))
        cut = chunk.rfind(b"\n") + 1
        self.log_pos += cut
        now = time.time()
        ev = self.node_events
        for line in chunk[:cut].decode("utf-8", "replace").splitlines():
            m = self.RE_ID.search(line)
            cid = m.group(1) if m else None
            d = self.RE_DETOUR.search(line)
            if d:
                nid = self.tag_node(d.group(1))
                if cid and nid:
                    self.conn_node[cid] = nid
                    ev.setdefault(nid, []).append((now, "c"))
                continue
            p = self.RE_PING.search(line)
            if p:
                nid = self.tag_node(p.group(1))
                if nid:
                    ev.setdefault(nid, []).append((now, "p"))
                continue
            if not self.RE_BAD.search(line):
                continue
            if cid and cid in self.conn_node:
                ev.setdefault(self.conn_node.pop(cid), []).append((now, "e"))
                continue
            h = self.RE_HOST.search(line)
            if h:
                for nid in self.host_index.get((h.group(1) or h.group(2) or "").lower(), ()):
                    ev.setdefault(nid, []).append((now, "e"))
        if len(self.conn_node) > 20000:
            self.conn_node = dict(list(self.conn_node.items())[-5000:])
        if st.st_size > 20 * 1024 * 1024:
            try:
                XRAY_LOG.replace(HOME / "xray.log.1")
                self.api.call("restartlogger")
            except OSError:
                pass
        self.judge_nodes()

    def judge_nodes(self):
        now = time.time()
        for nid, evs in list(self.node_events.items()):
            evs[:] = [e for e in evs if now - e[0] < 600]
            if not evs:
                del self.node_events[nid]
                continue
            conns = sum(1 for e in evs if e[1] == "c")
            errs = sum(1 for e in evs if e[1] == "e")
            pings = sum(1 for e in evs if e[1] == "p")
            why = None
            if errs >= 3 and errs >= 0.15 * max(conns, 1):
                why = f"{errs} обрывов на {conns} соединений за 10 мин"
            elif pings >= 6:
                why = f"{pings} неудачных проверок наблюдателя за 10 мин"
            if why:
                self.node_events.pop(nid, None)
                self.demote(nid, why)

    def demote(self, nid, why):
        """Убрать узел из пула на время (карантин растёт при повторах) и поставить замену."""
        now = time.time()
        with self.lock:
            hit = [(ex, i) for ex, ids in self.members.items() for i in ids if i == nid]
            if self.fb and self.fb[1] == nid:
                hit.append(tuple(self.fb))
            if not hit:
                return
            for ex, _ in hit:
                if len([t for e, t in self.demotions if e == ex and now - t < 600]) >= 3:
                    if self.demote_warned.get(ex, 0) < now - 600:
                        self.demote_warned[ex] = now
                        self.event(f"обрывы сразу на многих узлах до выхода {ex} — похоже, сбой у самого выхода "
                                   f"или в сети; узлы пока не трогаю")
                    return
            for ex, i in hit:
                r = self.res(ex, i)
                if now - r.get("q_until", 0) > 86400:
                    r["q_level"] = 0                          # сутки без происшествий — прощён
                r["q_level"] = min(r.get("q_level", 0) + 1, 6)
                r["q_until"] = now + 20 * 60 * 2 ** (r["q_level"] - 1)
                self.demotions.append((ex, now))
            self.demotions = self.demotions[-50:]
            want, fb = self.desired()
        self.apply(want, fb, reason=f"{(self.node(nid) or {}).get('name', nid)}: {why}")

    # ---------------------------------------------------------------- выход: аварийное переключение
    def watch_exits(self):
        if time.time() - self.xray_started < 90:
            return                                    # наблюдатель ещё не набрал замеров
        act = active_exit(self.cfg)
        sel = self.api.selects(f"bal-{act}")
        if sel is None:
            return
        self.last_selects[act] = sel
        if self.effective == act:
            self.down_checks = self.down_checks + 1 if not sel else 0
            if self.down_checks == 2:
                self.enqueue("quick")                 # подобрать новые туннели в пул
            if self.down_checks >= 3:
                for ex in fallback_exits(self.cfg):
                    s = self.api.selects(f"bal-{ex}")
                    if s:
                        self.set_route(ex, f"{act}: все туннели не отвечают")
                        break
        else:
            self.up_checks = self.up_checks + 1 if sel else 0
            if self.up_checks >= 6:
                self.set_route(act, f"{act} снова отвечает")
                self.up_checks = self.down_checks = 0

    # ---------------------------------------------------------------- работы
    def enqueue(self, job):
        with self.job_cv:
            if job not in self.jobs:
                self.jobs.append(job)
                self.job_cv.notify()

    def worker(self):
        while not self.stop_flag:
            with self.job_cv:
                while not self.jobs and not self.stop_flag:
                    self.job_cv.wait(5)
                if self.stop_flag:
                    return
                job = self.jobs.pop(0)
            try:
                getattr(self, "job_" + job)()
            except Exception as e:                    # служба не должна падать из-за одной проверки
                self.event(f"ошибка в задаче {job}: {e!r}")

    def job_bootstrap(self):
        """Быстрая проверка всех узлов до активного выхода и временный пул; полная проверка — следом."""
        act = active_exit(self.cfg)
        self.load_nodes()
        if not self.nodes:
            self.event("нет узлов: добавьте подписку (my-proxy --sub-add) или сервер (my-proxy --setup --server …)")
            return
        todo = [(act, n) for n in self.nodes if not self.quick_ok(act, n["id"])]
        if todo:
            self.event(f"проверяю {len(todo)} туннелей до выхода {act}…")
            self.run_tests(todo, "quick", parallel=12)
        want, fb = self.desired()
        self.apply(want, fb, reason="быстрая проверка")
        self.enqueue("qualify")

    def job_qualify(self):
        act = active_exit(self.cfg)
        self.qualify(act, 12)
        for ex in fallback_exits(self.cfg):
            self.qualify(ex, 5, prefer=self.ranked(act, False))
        want, fb = self.desired()
        self.apply(want, fb, reason="полная проверка")

    def switch_exit(self, act):
        """Смена выхода без разрыва: поднять пул нового выхода, переключить маршрут, потом убрать старый."""
        self.event(f"выбран выход {act} ({exit_label(self.cfg, act)})")
        todo = [(act, n) for n in self.nodes if not self.quick_ok(act, n["id"])]
        if todo:
            self.event(f"проверяю {len(todo)} туннелей до выхода {act}…")
            self.run_tests(todo, "quick", parallel=12)
        want, fb = self.desired()
        both = {ex: list(ids) for ex, ids in self.members.items()}
        for ex, ids in want.items():
            both[ex] = list(dict.fromkeys(both.get(ex, []) + ids))
        self.apply(both, fb or self.fb, reason=f"выход {act}")
        self.set_route(act, "выбран пользователем")
        self.apply(want, fb, reason=f"выход {act}")
        self.enqueue("qualify")

    def qualify(self, ex, top, prefer=None):
        """Полная проверка лучших по быстрой проверке (или по чужому рейтингу) кандидатов."""
        if prefer:
            missing = [(ex, n) for n in self.nodes if n["id"] in prefer[:top * 2] and not self.quick_ok(ex, n["id"])]
            self.run_tests(missing, "quick", parallel=10)
        cand = [i for i in self.ranked(ex, False) if not self.full_ok(ex, i)][:top]
        if cand:
            self.run_tests([(ex, self.node(i)) for i in cand], "full", parallel=6)
            ok = sum(1 for i in cand if self.full_ok(ex, i))
            self.event(f"полная проверка {ex}: годны {ok} из {len(cand)}")

    def absorb_nodes(self, reason):
        """Подхватить изменения списка узлов: новые проверить, пропавшие убрать из пула."""
        before = {n["id"] for n in self.nodes}
        self.load_nodes()
        new = [n for n in self.nodes if n["id"] not in before]
        act = active_exit(self.cfg)
        if new:
            self.run_tests([(act, n) for n in new], "quick", parallel=12)
            self.qualify(act, 8)
        want, fb = self.desired()
        self.apply(want, fb, reason=reason)

    def job_refresh(self):
        res = refresh_subscriptions(self.cfg)
        self.subs.update(res)
        for name, s in res.items():
            if not s["ok"]:
                self.sub_fail[name] = self.sub_fail.get(name, 0) + 1
                if self.sub_fail[name] in (1, 6, 48):
                    self.event(f"подписка {name} не обновилась ({s['error']}) — работаю по сохранённой копии")
                continue
            if self.sub_fail.pop(name, 0):
                self.event(f"подписка {name} снова обновляется")
            upd = set(s["added"]) & set(s["removed"])        # тот же узел с новыми параметрами
            add = [x for x in s["added"] if x not in upd]
            rem = [x for x in s["removed"] if x not in upd]
            if (add or rem) and not s["first"]:
                parts = ([f"+{len(add)} новых: {', '.join(add[:4])}"] if add else []) + \
                        ([f"−{len(rem)} убрано: {', '.join(rem[:4])} (поработают ещё до 6 ч, если живы)"] if rem else []) + \
                        ([f"у {len(upd)} обновились параметры"] if upd else [])
                self.event(f"подписка {name}: " + "; ".join(parts))
        self.check_sub_limits()
        self.absorb_nodes("обновление подписок")

    def check_sub_limits(self):
        """Предупредить в журнале, если подписка скоро истекает или кончается трафик."""
        now = time.time()
        for s in self.cfg["subscriptions"]:
            info = (read_json(sub_cache(s), {}) or {}).get("info") or {}
            msgs = []
            exp = info.get("expire") or 0
            if exp and exp - now < 3 * 86400:
                msgs.append("срок истёк" if exp < now else f"истекает через {int((exp - now) / 3600)} ч")
            total = info.get("total") or 0
            used = (info.get("upload") or 0) + (info.get("download") or 0)
            if total and used >= 0.9 * total:
                msgs.append(f"израсходовано {int(100 * used / total)}% трафика")
            if msgs and now - self.sub_warned.get(s["name"], 0) > 12 * 3600:
                self.sub_warned[s["name"]] = now
                self.event(f"⚠ подписка {s['name']}: " + ", ".join(msgs))

    def job_quick(self):
        """Плановая быстрая проверка пула и резерва; упавшие заменяются."""
        self.load_nodes()
        items = [(ex, self.node(i)) for ex, ids in self.members.items() for i in ids if self.node(i)]
        if self.fb and self.node(self.fb[1]):
            items.append((self.fb[0], self.node(self.fb[1])))
        act = active_exit(self.cfg)
        spare = [i for i in self.ranked(act, True) if i not in self.members.get(act, [])][:4]
        items += [(act, self.node(i)) for i in spare]
        self.run_tests(items, "quick", parallel=10)
        dead = [(ex, n["id"]) for ex, n in items if not self.quick_ok(ex, n["id"])]
        for ex, i in dead:
            r = self.res(ex, i)
            r["fails"] = r.get("fails", 0) + 1
            if r["fails"] >= 2:
                r["fails"] = 0
                r["q_level"] = min(r.get("q_level", 0) + 1, 6)
                r["q_until"] = time.time() + 10 * 60 * 2 ** (r["q_level"] - 1)
        if len([i for i in self.members.get(act, []) if self.quick_ok(act, i)]) < 2:
            self.qualify(act, 8)
        want, fb = self.desired()
        self.apply(want, fb, reason="плановая проверка")

    def job_requalify(self):
        """Раз в 6 часов: быстрая проверка всех, полная — лучших; заменить заметно худших в пуле."""
        act = active_exit(self.cfg)
        self.load_nodes()
        self.run_tests([(act, n) for n in self.nodes], "quick", parallel=10)
        self.qualify(act, 12)
        with self.lock:
            cur = list(self.members.get(act, []))
            best = [i for i in self.ranked(act, True) if i not in cur]
            if cur and best:
                worst = max(cur, key=lambda i: self.score(act, i))
                if self.score(act, best[0]) < 0.6 * self.score(act, worst):
                    self.members[act] = [i for i in cur if i != worst]
        want, fb = self.desired()
        self.apply(want, fb, reason="переоценка")

    def job_reload(self):
        """Изменился config.json или подписки (команды exit, sub, set, …)."""
        old_act = active_exit(self.cfg)
        old_ports = (self.cfg["http_port"], self.cfg["socks_port"], self.cfg["api_port"])
        self.cfg = load_config()
        self.api = XrayAPI(self.cfg)
        if (self.cfg["http_port"], self.cfg["socks_port"], self.cfg["api_port"]) != old_ports:
            self.event("сменились порты — перезапускаю xray")
            kill_pids(xray_pids(XRAY_JSON))
            self.proc, self.xray_pid = None, None
            self.load_nodes()
            self.ensure_xray()
        act = active_exit(self.cfg)
        if act != old_act:
            self.load_nodes()
            self.switch_exit(act)
        else:
            self.absorb_nodes("изменены настройки")
            self.set_route(self.effective if self.effective in fallback_exits(self.cfg) else act, "настройки")

    def e2e(self):
        try:
            r = subprocess.run(["curl", "-sS", "-o", "/dev/null", "-w", "%{http_code} %{time_total}", "--max-time", "12",
                                "-x", f"http://127.0.0.1:{self.cfg['http_port']}", self.cfg["check_url"]],
                               capture_output=True, text=True, timeout=20)
        except subprocess.TimeoutExpired:
            return False, "timeout"
        ok = r.returncode == 0 and not r.stdout.startswith("000")
        return ok, (r.stdout.strip() if ok else (r.stderr.strip()[-80:] or r.stdout.strip()))

    def checker(self):
        """Сквозная проверка через рабочий порт каждые 30 с. Сбои пишутся в журнал как EPISODE START/END."""
        fails, ep_start, last_fail = 0, None, 0.0
        while not self.stop_flag:
            if self.xray_running() and time.time() - self.xray_started > 20:
                ok, out = self.e2e()
                now = time.time()
                self.last_check = {"t": now, "ok": ok, "out": out}
                if not ok:
                    fails += 1
                    last_fail = now
                    if fails == 2 and ep_start is None:
                        ep_start = now - 15
                        self.event(f"EPISODE START: запросы через прокси не проходят ({out})")
                else:
                    fails = 0
                    if ep_start and now - last_fail >= 60:
                        self.event(f"EPISODE END: связь была нарушена ~{int(last_fail - ep_start) + 15} с")
                        self.episodes = (self.episodes + [[ep_start, last_fail]])[-200:]
                        ep_start = None
            for _ in range(15 if fails else 30):
                if self.stop_flag:
                    return
                time.sleep(1)

    # ---------------------------------------------------------------- состояние
    def save_state(self):
        with self.lock:
            nodes = {n["id"]: {"name": n["name"], "sub": n["sub"], "host": n["host"]} for n in self.nodes}
            write_json(STATE, {
                "version": VERSION, "pid": os.getpid(), "started": self.started,
                "xray_pid": self.proc.pid if self.proc else self.xray_pid, "xray_started": self.xray_started,
                "active_exit": active_exit(self.cfg), "effective_exit": self.effective,
                "fallback": fallback_exits(self.cfg), "members": self.members, "fb": self.fb,
                "selects": self.last_selects, "subs": self.subs, "nodes": nodes,
                "results": {k: v for k, v in self.results.items() if k.split("|", 1)[1] in nodes},
                "valid": sorted(self.valid), "invalid": sorted(self.invalid),
                "last_check": self.last_check, "events": self.events, "episodes": self.episodes,
                "saved": time.time()})

    # ---------------------------------------------------------------- PAC
    def serve_pac(self):
        port = self.cfg.get("pac_port") or 0
        if not port:
            return
        domains = self.cfg.get("pac_domains") or []
        proxy = f"PROXY 127.0.0.1:{self.cfg['http_port']}"
        body = ("// my-proxy: эти домены через прокси, остальное напрямую.\n"
                "function FindProxyForURL(url, host) {\n"
                f"  var domains = {json.dumps(domains)};\n"
                "  host = host.toLowerCase();\n"
                "  for (var i = 0; i < domains.length; i++) {\n"
                "    if (host === domains[i] || dnsDomainIs(host, \".\" + domains[i])) {\n"
                f"      return \"{proxy}\";\n"
                "    }\n  }\n  return \"DIRECT\";\n}\n").encode()

        class H(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Type", "application/x-ns-proxy-autoconfig")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass

        try:
            srv = ThreadingHTTPServer(("127.0.0.1", port), H)
        except OSError as e:
            self.event(f"PAC: порт {port} занят ({e})")
            return
        threading.Thread(target=srv.serve_forever, daemon=True).start()

    # ---------------------------------------------------------------- главный цикл
    def run(self):
        HOME.mkdir(parents=True, exist_ok=True)
        import fcntl
        lock = open(LOCK_FILE, "w")
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            print("my-proxy: служба уже работает")
            return
        PID_FILE.write_text(str(os.getpid()))

        def flag(name):
            return lambda *a: setattr(self, name, True)
        signal.signal(signal.SIGTERM, flag("stop_flag"))
        signal.signal(signal.SIGINT, flag("stop_flag"))
        signal.signal(signal.SIGHUP, flag("reload_flag"))
        signal.signal(signal.SIGUSR1, flag("refresh_flag"))
        signal.signal(signal.SIGUSR2, flag("requalify_flag"))
        log(f"служба my-proxy {VERSION} запускается (PID {os.getpid()})")
        if not xray_bin():
            self.event("xray не найден — поставьте его (install.sh) и перезапустите службу")
        self.load_nodes()
        if not self.nodes and self.cfg["subscriptions"]:
            self.subs = refresh_subscriptions(self.cfg)
            self.load_nodes()
        act = active_exit(self.cfg)
        exits = [act] + fallback_exits(self.cfg)
        if self.effective not in exits:
            self.effective = act
        known = {n["id"] for n in self.nodes}
        self.members = {ex: [i for i in ids if i in known] for ex, ids in self.members.items() if ex in exits}
        if self.fb and (self.fb[1] not in known or self.fb[0] not in exits):
            self.fb = None
        if self.adopt_xray():
            self.set_route(self.effective, "после перезапуска службы")
        else:
            if not any(self.members.values()) and self.nodes:
                self.job_bootstrap()                  # синхронно: без пула xray нечего запускать
            self.ensure_xray()
        KEEP_XRAY.unlink(missing_ok=True)
        if XRAY_LOG.exists():
            st = XRAY_LOG.stat()
            self.log_ino, self.log_pos = st.st_ino, st.st_size
        self.serve_pac()
        threading.Thread(target=self.worker, daemon=True).start()
        threading.Thread(target=self.checker, daemon=True).start()
        self.enqueue("quick")
        self.enqueue("refresh")
        now = time.time()
        self.timers = {"refresh": now + self.cfg["refresh_minutes"] * 60, "quick": now + 300,
                       "requalify": now + 6 * 3600, "state": 0}
        tick = 0
        while not self.stop_flag:
            time.sleep(1)
            tick += 1
            if self.reload_flag:
                self.reload_flag = False
                self.enqueue("reload")
            if self.refresh_flag:
                self.refresh_flag = False
                self.enqueue("refresh")
            if self.requalify_flag:
                self.requalify_flag = False
                self.enqueue("refresh")
                self.enqueue("requalify")
            if tick % 3 == 0:
                self.ensure_xray()
                self.scan_log()
            if tick % 10 == 0:
                self.watch_exits()
            now = time.time()
            for job, period in (("refresh", self.cfg["refresh_minutes"] * 60), ("quick", 300), ("requalify", 6 * 3600)):
                if now >= self.timers[job]:
                    self.timers[job] = now + period
                    self.enqueue(job)
            if now >= self.timers["state"]:
                self.timers["state"] = now + 5
                self.save_state()
        # остановка
        self.save_state()
        with self.job_cv:
            self.job_cv.notify_all()
        if KEEP_XRAY.exists():
            KEEP_XRAY.unlink()
            log("служба остановлена, xray оставлен работать (обновление/перезапуск службы)")
        else:
            kill_pids(xray_pids(XRAY_JSON) + xray_pids(TEST_JSON))
            log("служба остановлена вместе с xray")
        PID_FILE.unlink(missing_ok=True)


# ======================================================================= управление службой

def daemon_pid():
    try:
        pid = int(PID_FILE.read_text().strip())
    except (OSError, ValueError):
        return None
    if not _alive(pid):
        return None
    r = subprocess.run(["ps", "-p", str(pid), "-o", "command="], capture_output=True, text=True)
    return pid if "my-proxy" in r.stdout and "--daemon" in r.stdout else None


def launchd_plist():
    return Path.home() / "Library" / "LaunchAgents" / f"{LAUNCHD_LABEL}.plist"


def systemd_unit():
    return Path.home() / ".config" / "systemd" / "user" / SYSTEMD_UNIT


def service_kind():
    if os.environ.get("MY_PROXY_HOME") and not os.environ.get("MY_PROXY_LABEL"):
        return "manual"                       # отдельный экземпляр (тесты): системную службу не трогаем
    if sys.platform == "darwin" and launchd_plist().exists():
        return "launchd"
    if shutil.which("systemctl") and systemd_unit().exists():
        return "systemd"
    return "manual"


def svc(action):
    kind = service_kind()
    uid = os.getuid()
    if kind == "launchd":
        dom, target = f"gui/{uid}", f"gui/{uid}/{LAUNCHD_LABEL}"
        if action == "start":
            subprocess.run(["launchctl", "bootstrap", dom, str(launchd_plist())], capture_output=True)
            subprocess.run(["launchctl", "kickstart", target], capture_output=True)
        elif action == "stop":
            subprocess.run(["launchctl", "bootout", target], capture_output=True)
        elif action == "restart":
            r = subprocess.run(["launchctl", "kickstart", "-k", target], capture_output=True)
            if r.returncode != 0:
                subprocess.run(["launchctl", "bootstrap", dom, str(launchd_plist())], capture_output=True)
    elif kind == "systemd":
        subprocess.run(["systemctl", "--user", action, SYSTEMD_UNIT], capture_output=True)
    else:
        pid = daemon_pid()
        if action in ("stop", "restart") and pid:
            os.kill(pid, signal.SIGTERM)
            for _ in range(100):
                if not _alive(pid):
                    break
                time.sleep(0.1)
        if action in ("start", "restart") and not daemon_pid():
            HOME.mkdir(parents=True, exist_ok=True)
            out = open(HOME / "daemon.out.log", "ab")
            subprocess.Popen([sys.executable, str(Path(__file__).resolve()), "--daemon"], stdout=out, stderr=out,
                             stdin=subprocess.DEVNULL, start_new_session=True)


def signal_daemon(sig):
    pid = daemon_pid()
    if pid:
        os.kill(pid, sig)
        return True
    return False


# ======================================================================= оформление

class UserError(Exception):
    pass


def fail(msg):
    raise UserError(msg)


def _color_on():
    return sys.stdout.isatty() and not os.environ.get("NO_COLOR") and os.environ.get("TERM") != "dumb"


def paint(text, style):
    if not _color_on():
        return str(text)
    code = {"ok": "32", "bad": "31", "warn": "33", "b": "1", "dim": "2", "acc": "36"}[style]
    return f"\033[{code}m{text}\033[0m"


def dot(ok):
    return paint("●", "ok" if ok else "bad")


def width():
    return shutil.get_terminal_size((100, 24)).columns


def short(s, n):
    s = str(s)
    return s if len(s) <= n else s[:max(1, n - 1)] + "…"


def fmt_dur(d):
    d = int(max(0, d))
    if d < 90:
        return f"{d} с"
    if d < 5400:
        return f"{d // 60} мин"
    if d < 2 * 86400:
        return f"{d // 3600} ч"
    return f"{d // 86400} дн."


def fmt_age(t):
    return fmt_dur(time.time() - t) if t else "—"


def fmt_bytes(n):
    n = float(n or 0)
    for unit in ("Б", "КБ", "МБ", "ГБ"):
        if n < 1024:
            return f"{n:.0f} {unit}" if unit in ("Б", "КБ") else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} ТБ"


def need(args, i, usage):
    if len(args) <= i or not args[i]:
        fail(usage)
    return args[i]


# ======================================================================= статус

def sub_line(s, color=True):
    p = paint if color else (lambda t, _style: t)
    cache = read_json(sub_cache(s), {}) or {}
    parts = []
    if s.get("enabled", True) is False:
        parts.append(p("выключена", "dim"))
    parts.append(f"{len(cache.get('nodes', []))} узлов" if cache else p("ещё не скачана", "warn"))
    if cache.get("fetched_t"):
        parts.append(f"обновлена {fmt_age(cache['fetched_t'])} назад")
    info = cache.get("info") or {}
    used = (info.get("upload") or 0) + (info.get("download") or 0)
    if info.get("total"):
        t = f"трафик {fmt_bytes(used)} из {fmt_bytes(info['total'])}"
        parts.append(p(t, "warn") if used >= 0.9 * info["total"] else t)
    elif "total" in info:
        parts.append("трафик без лимита")
    if info.get("expire"):
        days = (info["expire"] - time.time()) / 86400
        t = "до " + time.strftime("%d.%m.%Y", time.localtime(info["expire"]))
        t += f" (ещё {int(days)} дн.)" if days >= 1 else (" — истекает" if days > 0 else " — ИСТЕКЛА")
        parts.append(p(t, "warn") if days < 3 else t)
    if cache.get("last_error") and cache.get("error_t", 0) > cache.get("fetched_t", 0):
        parts.append(p(f"не обновляется: {short(cache['last_error'], 60)}", "bad"))
    title = cache.get("title") or ""
    return (f"«{title}» · " if title and title.lower() != s["name"] else "") + " · ".join(parts)


def check_line(st):
    lc = st.get("last_check") or {}
    eps = [e for e in st.get("episodes", []) if time.time() - e[0] < 86400]
    if not lc:
        txt = "связь ещё не проверялась"
    elif lc.get("ok"):
        txt = paint("связь есть", "ok") + f" (проверено {fmt_age(lc.get('t'))} назад)"
    else:
        txt = paint(f"СВЯЗИ НЕТ: {lc.get('out')}", "bad")
    return txt + f" · сбоев за сутки: {len(eps)}" + (f" (~{fmt_dur(sum(b - a + 15 for a, b in eps))})" if eps else "")


def cmd_short():
    if not daemon_pid():
        if not CONFIG.exists():
            fail("нет настроек: my-proxy setup --interactive (или запустите install.sh)")
        print("служба не работает — запускаю…")
        svc("start")
        for _ in range(40):
            if daemon_pid():
                break
            time.sleep(0.25)
    cfg = load_config()
    st = read_json(STATE, {}) or {}
    pid = daemon_pid()
    act = active_exit(cfg)
    eff = st.get("effective_exit") or act
    pool = len((st.get("members") or {}).get(act, []))
    if not pid:
        print(f"{dot(False)} my-proxy {VERSION}: служба не запустилась — my-proxy logs")
        return
    print(f"{dot(True)} my-proxy {VERSION} · выход {paint(act, 'b')} ({exit_label(cfg, act)}) · пул {pool}")
    if eff != act:
        print(paint(f"  ▲ {act} сейчас не отвечает — трафик идёт через {eff} ({exit_label(cfg, eff)})", "warn"))
    print("  " + check_line(st))
    subs = [f"{s['name']} {len((read_json(sub_cache(s), {}) or {}).get('nodes', []))}"
            for s in cfg["subscriptions"] if s.get("enabled", True) is not False]
    if subs:
        print("  подписки: " + ", ".join(subs) + " узлов")
    print(paint("  my-proxy status — подробно · my-proxy menu — настройки · my-proxy help — команды", "dim"))


def cmd_status():
    cfg = load_config()
    st = read_json(STATE, {}) or {}
    pid = daemon_pid()
    if pid:
        print(f"{dot(True)} {paint('my-proxy ' + VERSION, 'b')} — служба работает {fmt_age(st.get('started'))} "
              f"(PID {pid}, xray {st.get('xray_pid')})")
    else:
        print(f"{dot(False)} {paint('my-proxy ' + VERSION, 'b')} — служба НЕ работает: my-proxy start · журнал: my-proxy logs")
    act = active_exit(cfg)
    eff = st.get("effective_exit") or act
    fbx = fallback_exits(cfg)
    print(f"Выход: {paint(act, 'b')} — {exit_label(cfg, act)}" + (f" · запасные: {', '.join(fbx)}" if fbx else ""))
    if pid and eff != act:
        print(paint(f"  ▲ сейчас через {eff}: туннели до {act} не отвечают", "warn"))
    nodes, res = st.get("nodes", {}), st.get("results", {})
    sel = set(sum((st.get("selects") or {}).values(), []))
    w = max(20, min(40, width() - 44))
    for ex, ids in (st.get("members") or {}).items():
        print(f"Пул → {ex}: {len(ids)}" + ("" if ex == act else " (запасной выход)"))
        for i in ids:
            n = nodes.get(i, {"name": i, "sub": "?"})
            r = res.get(f"{ex}|{i}", {})
            q, f = r.get("quick") or {}, r.get("full") or {}
            live = (f"p-{ex}-{i}" in sel) if ex == act and sel else True
            speed = f"{f['speed'] / 1e6:.1f} МБ/с" if f.get("speed") else "—"
            tail = "" if f.get("ok") else paint("  пока только быстрая проверка", "dim")
            print(f"  {dot(live)} {short(n['sub'], 8):>8} · {short(n['name'], w):<{w}} {q.get('rtt', 0):5.2f} с {speed:>9}{tail}")
    if st.get("fb"):
        ex, i = st["fb"]
        print(f"Резерв на крайний случай: {nodes.get(i, {}).get('name', i)} → {ex}")
    print(check_line(st))
    for s in cfg["subscriptions"]:
        print(f"Подписка {s['name']}: {sub_line(s)}")
    if pid:
        proxy = ["-x", f"http://127.0.0.1:{cfg['http_port']}"]
        r = subprocess.run(["curl", "-sS", "-o", "/dev/null", "-w", "%{http_code} %{time_total}", "--max-time", "15",
                            *proxy, cfg["check_url"]], capture_output=True, text=True)
        ok = r.returncode == 0 and not r.stdout.startswith("000")
        print(f"Сейчас: {cfg['check_url']} → " + (paint("HTTP " + r.stdout.split()[0], "ok") + f" за {float(r.stdout.split()[1]):.2f} с"
                                                  if ok else paint("FAIL " + r.stderr.strip()[-80:], "bad")))
        ip = subprocess.run(["curl", "-sS", "--max-time", "15", *proxy, "https://api.ipify.org"], capture_output=True, text=True)
        if ip.returncode == 0:
            print(f"Внешний IP: {ip.stdout.strip()}")
    print(paint(f"Порты: HTTP 127.0.0.1:{cfg['http_port']}"
                + (f" · SOCKS5 127.0.0.1:{cfg['socks_port']}" if cfg["socks_port"] else "")
                + (f" · PAC http://127.0.0.1:{cfg['pac_port']}/proxy.pac" if cfg.get("pac_port") else ""), "dim"))


def cmd_nodes():
    cfg = load_config()
    st = read_json(STATE, {}) or {}
    act = active_exit(cfg)
    res = st.get("results", {})
    members = set((st.get("members") or {}).get(act, []))
    rows = []
    for n in all_nodes(cfg) + direct_nodes(cfg):
        r = res.get(f"{act}|{n['id']}", {})
        q, f = r.get("quick") or {}, r.get("full") or {}
        if f.get("ok"):
            state, rank = paint(f"годен {q.get('rtt', 0):.2f} с · {f.get('speed', 0) / 1e6:.1f} МБ/с", "ok"), 1
        elif f:
            state, rank = paint("не годен: " + short(f.get("why", ""), 50), "bad"), 3
        elif q.get("ok"):
            state, rank = f"отвечает {q.get('rtt', 0):.2f} с", 2
        elif q:
            state, rank = paint("не отвечает", "bad"), 4
        else:
            state, rank = paint("ещё не проверен", "dim"), 5
        if r.get("q_until", 0) > time.time():
            state += paint(f" · на скамейке ещё {fmt_dur(r['q_until'] - time.time())}", "warn")
            rank = 3.5
        rows.append((0 if n["id"] in members else rank, q.get("rtt", 9), n, state))
    rows.sort(key=lambda x: (x[0], x[1]))
    print(f"Узлы до выхода {act} ({exit_label(cfg, act)}); {paint('●', 'ok')} — в пуле сейчас")
    w = max(20, min(40, width() - 60))
    for rank, _, n, state in rows:
        mark = paint("●", "ok") if rank == 0 else " "
        print(f" {mark} {short(n['sub'], 8):>8} · {short(n['name'], w):<{w}} {state}")
    if st.get("invalid"):
        print(paint(f"(пропущено узлов, которые не понимает установленный xray: {len(st['invalid'])})", "dim"))
    excl = cfg.get("exclude") or []
    if excl:
        print(paint("не берутся узлы с текстом: " + ", ".join(excl), "dim"))


# ======================================================================= выходы

def cmd_exits():
    cfg = load_config()
    act, fb = active_exit(cfg), fallback_exits(cfg)
    direct = act == "direct"
    if direct:
        # без подписок работают все сразу: свой сервер и выходные точки — каждый как отдельный туннель
        print("Подписок нет — режим «напрямую»: свой сервер и выходные точки работают без промежуточных узлов.")
        srv = cfg.get("server")
        if srv:
            where = f"{srv.get('address')}:{srv.get('port')}"
            print(f" {paint('●', 'ok')} {'server':<10} свой сервер {srv.get('name') or ''}  {paint(where, 'dim')}")
    for e in cfg["exits"]:
        try:
            host = node_host(exit_outbound(e))
        except (ValueError, KeyError, IndexError):
            host = "?"
        role = "" if direct else (" (активный)" if e["name"] == act else (" (запасной)" if e["name"] in fb else ""))
        mark = paint("●", "ok") if direct or e["name"] == act else (paint("○", "acc") if e["name"] in fb else " ")
        print(f" {mark} {e['name']:<10} {e.get('label') or ''}{role}  {paint(host, 'dim')}")
    if direct:
        print(paint("my-proxy exit add ИМЯ ССЫЛКА — добавить выходную точку · my-proxy sub add https://… — подключить подписку",
                    "dim"))
        return
    mark = paint("●", "ok") if act == "node" else " "
    print(f" {mark} {'node':<10} выход прямо с узлов подписки (сайты видят IP узла)" + (" (активный)" if act == "node" else ""))
    print(paint("my-proxy exit ИМЯ — выбрать · exit add ИМЯ ССЫЛКА — добавить · exit fallback ИМЯ,… — запасные", "dim"))


def notify_daemon(what="применяет изменения"):
    if signal_daemon(signal.SIGHUP):
        print(paint(f"служба {what} (my-proxy logs -f — посмотреть)", "dim"))
    else:
        print(paint("служба не работает — изменения применятся при запуске (my-proxy start)", "dim"))


def cmd_set_exit(name):
    cfg = load_config()
    if name != "node" and name not in exit_names(cfg):
        fail(f"нет выхода '{name}'. Есть: {', '.join(exit_names(cfg) + ['node'])}")
    if not cfg["subscriptions"]:
        fail("подписок нет — выход выбирать не из чего: работают все выходные точки напрямую")
    cfg["exit"] = name
    cfg["exit_fallback"] = [x for x in cfg.get("exit_fallback") or [] if x != name]
    save_config(cfg)
    print(f"выход: {name} ({exit_label(cfg, name)})")
    notify_daemon("поднимает туннели до нового выхода и переключит трафик без обрыва")


def cmd_exit_add(name, link, label=""):
    cfg = load_config()
    name = slug(name, allow_dash=False)
    if name in ("node", "direct"):
        fail("имена node и direct заняты")
    try:
        ob = parse_link(link)
    except (ValueError, KeyError, IndexError, TypeError) as e:
        fail(f"не понял ссылку: {e}")
    cfg["exits"] = [e for e in cfg["exits"] if e.get("name") != name]
    cfg["exits"].append({"name": name, "label": label or link_name(link) or name, "link": link.strip()})
    if not cfg.get("exit"):
        cfg["exit"] = name
    save_config(cfg)
    print(f"выход {name} добавлен ({node_host(ob)})" + ("" if cfg["exit"] != name else " и выбран"))
    notify_daemon()


def cmd_exit_del(name):
    cfg = load_config()
    if name not in exit_names(cfg):
        fail(f"нет выхода '{name}'")
    cfg["exits"] = [e for e in cfg["exits"] if e.get("name") != name]
    cfg["exit_fallback"] = [x for x in cfg.get("exit_fallback") or [] if x != name]
    if cfg.get("exit") == name:
        cfg["exit"] = ""
    save_config(cfg)
    print(f"выход {name} удалён; активный теперь: {active_exit(cfg)}")
    notify_daemon()


def cmd_exit_label(name, label):
    cfg = load_config()
    for e in cfg["exits"]:
        if e.get("name") == name:
            e["label"] = label
    save_config(cfg)


def cmd_fallback(arg):
    cfg = load_config()
    names = [] if arg in ("none", "-", "") else [slug(x, allow_dash=False) for x in arg.split(",") if x.strip()]
    bad = [x for x in names if x not in exit_names(cfg)]
    if bad:
        fail(f"нет выходов: {', '.join(bad)} (node запасным быть не может)")
    cfg["exit_fallback"] = names
    save_config(cfg)
    print(f"запасные выходы: {', '.join(names) or 'нет'}")
    notify_daemon()


# ======================================================================= подписки

def find_sub(cfg, name):
    s = next((s for s in cfg["subscriptions"] if s.get("name") == name), None)
    if not s:
        fail(f"нет подписки '{name}'. Есть: {', '.join(x['name'] for x in cfg['subscriptions']) or 'нет'}")
    return s


def cmd_subs():
    cfg = load_config()
    if not cfg["subscriptions"]:
        print("Подписок нет. Добавить: my-proxy sub add https://…")
        return
    for s in cfg["subscriptions"]:
        print(f" {paint(s['name'], 'b'):<10} {sub_line(s)}")
    print(paint(f"служба обновляет подписки каждые {cfg['refresh_minutes']} мин и сама проверяет новые узлы; "
                "my-proxy sub update — сейчас", "dim"))


def cmd_sub_add(*args):
    args = [x for x in args if x]
    url = next((x for x in args if x.startswith(("http://", "https://"))), None)
    if not url:
        fail("my-proxy sub add https://… [ИМЯ]")
    name = next((x for x in args if x != url), "")
    cfg = load_config()
    print("скачиваю подписку…")
    nodes, meta, err = fetch_subscription({"name": "new", "url": url}, cfg)
    if not name:
        name = slug(meta.get("title") or "x")
        if name == "x":
            name = sub_name_from_url(url)
    name = slug(name)
    taken = {s["name"] for s in cfg["subscriptions"] if s.get("url") != url}
    base, k = name, 2
    while name in taken:
        name, k = f"{base}{k}", k + 1
    cfg["subscriptions"] = [s for s in cfg["subscriptions"] if s.get("url") != url] + [{"name": name, "url": url}]
    save_config(cfg)
    if nodes:
        write_json(sub_cache({"name": name}), dict(meta, name=name, fetched=ts(), fetched_t=time.time(), nodes=nodes))
        print(f"{dot(True)} подписка {name}: {len(nodes)} узлов" + (f" («{meta['title']}»)" if meta.get("title") else ""))
    else:
        print(paint(f"подписка {name} добавлена, но пока не скачалась ({err}) — служба будет пробовать сама", "warn"))
    notify_daemon("проверит новые узлы и возьмёт лучшие в пул")


def cmd_sub_update(name=None, requalify=False):
    cfg = load_config()
    if name:
        find_sub(cfg, name)
    res = refresh_subscriptions(cfg, only=name)
    if not res:
        print("нечего обновлять (подписок нет или все выключены)")
    for n, r in res.items():
        if r["ok"]:
            ch = f" (+{len(r['added'])} −{len(r['removed'])})" if (r["added"] or r["removed"]) and not r["first"] else ""
            print(f"{dot(True)} {n}: {r['count']} узлов{ch}")
        else:
            print(f"{dot(False)} {n}: не скачалась ({r['error']}) — остаётся сохранённая копия, {r['count']} узлов")
    if signal_daemon(signal.SIGHUP):
        if requalify:
            signal_daemon(signal.SIGUSR2)
        print(paint("служба подхватит изменения: новые узлы проверит, пропавшие уберёт из пула (my-proxy logs -f)", "dim"))


def cmd_sub_del(name):
    cfg = load_config()
    find_sub(cfg, name)
    cfg["subscriptions"] = [s for s in cfg["subscriptions"] if s.get("name") != name]
    save_config(cfg)
    sub_cache({"name": name}).unlink(missing_ok=True)
    print(f"подписка {name} удалена")
    notify_daemon()


def cmd_sub_toggle(name, on):
    cfg = load_config()
    s = find_sub(cfg, name)
    if on:
        s.pop("enabled", None)
    else:
        s["enabled"] = False
    save_config(cfg)
    print(f"подписка {name} " + ("включена" if on else "выключена: её узлы уйдут из пула"))
    notify_daemon()


def cmd_sub_rename(name, new):
    cfg = load_config()
    s = find_sub(cfg, name)
    new = slug(new)
    if new == name:
        return
    if any(x.get("name") == new for x in cfg["subscriptions"]):
        fail(f"имя {new} уже занято")
    old_cache = sub_cache(s)
    s["name"] = new
    if old_cache.exists():
        data = read_json(old_cache, {}) or {}
        data["name"] = new
        write_json(sub_cache(s), data)
        old_cache.unlink()
    save_config(cfg)
    print(f"подписка {name} → {new}")
    notify_daemon()


# ======================================================================= узлы и параметры

def cmd_use(arg):
    cfg = load_config()
    cfg["node"] = "auto" if arg == "auto" else arg
    save_config(cfg)
    print("только автовыбор" if arg == "auto" else f"узел с «{arg}» в названии будет всегда в пуле, пока проходит проверки")
    notify_daemon()


def cmd_exclude(args):
    cfg = load_config()
    ex = list(cfg.get("exclude") or [])
    if not args:
        print("Не брать узлы, в названии которых есть: " + (", ".join(ex) if ex else "— (ничего не исключено)"))
        print(paint("my-proxy exclude add ТЕКСТ · my-proxy exclude rm ТЕКСТ", "dim"))
        return
    op, text = args[0], " ".join(args[1:]).strip()
    if op == "add" and text:
        if text not in ex:
            ex.append(text)
    elif op in ("rm", "del") and text:
        if text not in ex:
            fail(f"такого исключения нет: {text}")
        ex.remove(text)
    else:
        fail("my-proxy exclude [add|rm ТЕКСТ]")
    cfg["exclude"] = ex
    save_config(cfg)
    print("не берутся узлы с текстом: " + (", ".join(ex) or "—"))
    notify_daemon()


SETTABLE = {
    "pool_size": (int, 1, 20, "туннелей в горячем пуле активного выхода"),
    "fallback_pool": (int, 0, 10, "туннелей у каждого запасного выхода"),
    "refresh_minutes": (int, 5, 1440, "как часто обновлять подписки, мин"),
    "http_port": (int, 1, 65535, "порт HTTP-прокси"),
    "socks_port": (int, 0, 65535, "порт SOCKS5 (0 — выключить)"),
    "pac_port": (int, 0, 65535, "порт PAC-файла для браузера (0 — выключить)"),
    "api_port": (int, 1, 65535, "порт API xray (только 127.0.0.1)"),
    "test_port": (int, 1024, 65000, "с этого порта — временные входы для проверок"),
    "probe_url": (str, None, None, "адрес для проверки туннелей"),
    "check_url": (str, None, None, "адрес для сквозной проверки связи"),
}


def restart_keep_xray():
    HOME.mkdir(parents=True, exist_ok=True)
    KEEP_XRAY.touch()
    svc("restart")
    for _ in range(40):
        time.sleep(0.25)
        if daemon_pid():
            break


def cmd_set(args):
    cfg = load_config()
    if not args:
        for k, (_t, _lo, _hi, label) in SETTABLE.items():
            print(f"  {k:<16} {str(cfg[k]):<34} {paint(label, 'dim')}")
        print(paint("my-proxy set КЛЮЧ ЗНАЧЕНИЕ", "dim"))
        return
    if len(args) < 2 or args[0] not in SETTABLE:
        fail("my-proxy set КЛЮЧ ЗНАЧЕНИЕ; ключи: " + ", ".join(SETTABLE))
    key, raw = args[0], args[1]
    typ, lo, hi, _label = SETTABLE[key]
    if typ is int:
        if not raw.isdigit() or not lo <= int(raw) <= hi:
            fail(f"{key}: нужно число от {lo} до {hi}")
        val = int(raw)
    else:
        if not raw.startswith(("http://", "https://")):
            fail(f"{key}: нужна ссылка http(s)://…")
        val = raw
    old = cfg[key]
    if old == val:
        print(f"{key} и так {val}")
        return
    cfg[key] = val
    save_config(cfg)
    print(f"{key}: {old} → {val}")
    if key == "pac_port" and daemon_pid():
        restart_keep_xray()
        print(paint("служба перезапущена (xray не трогали)", "dim"))
    else:
        notify_daemon()
    if key == "http_port":
        print(paint("не забудьте указать новый порт программам, которые ходят через прокси "
                    "(Claude Code: ~/.claude/settings.json, браузер: PAC)", "warn"))


def masked(cfg):
    out = json.loads(json.dumps(cfg))
    for s in out.get("subscriptions", []):
        u = urllib.parse.urlsplit(s.get("url", ""))
        s["url"] = f"{u.scheme}://{u.netloc}/…" if u.netloc else "…"
    for e in out.get("exits", []):
        try:
            host = node_host(exit_outbound(e))
        except (ValueError, KeyError, IndexError, TypeError):
            host = "?"
        if e.get("link"):
            e["link"] = f"{e['link'].split('://', 1)[0]}://…@{host}"
        for k in ("password", "uuid", "id"):
            if k in e:
                e[k] = "…"
    if isinstance(out.get("server"), dict):
        for k in ("uuid", "pbk", "sid"):
            if k in out["server"]:
                out["server"][k] = "…"
    return out


def validate_config(data):
    if not isinstance(data, dict):
        return ["ожидается объект { … }"]
    errs = []
    for k, (typ, lo, hi, _l) in SETTABLE.items():
        if k in data:
            v = data[k]
            if typ is int and (not isinstance(v, int) or isinstance(v, bool) or not lo <= v <= hi):
                errs.append(f"{k}: нужно число от {lo} до {hi}")
            if typ is str and not str(v).startswith(("http://", "https://")):
                errs.append(f"{k}: нужна ссылка http(s)://…")
    subs = data.get("subscriptions", [])
    if not isinstance(subs, list):
        errs.append("subscriptions: нужен список [ … ]")
        subs = []
    names = set()
    for s in subs:
        if not isinstance(s, dict) or not s.get("name") or not str(s.get("url", "")).startswith(("http://", "https://")):
            errs.append(f'subscriptions: нужен {{"name": "…", "url": "https://…"}}, а не {short(s, 50)}')
        elif s["name"] in names:
            errs.append(f"subscriptions: имя {s['name']} повторяется")
        else:
            names.add(s["name"])
    exits = data.get("exits", [])
    if not isinstance(exits, list):
        errs.append("exits: нужен список [ … ]")
        exits = []
    enames = set()
    for e in exits:
        try:
            if not isinstance(e, dict) or not e.get("name"):
                raise ValueError("нет name")
            if e["name"] in ("node", "direct"):
                raise ValueError("имена node и direct заняты")
            exit_outbound(e)
            enames.add(e["name"])
        except (ValueError, KeyError, IndexError, TypeError, AttributeError) as x:
            errs.append(f"exits: {short(e.get('name') if isinstance(e, dict) else e, 20)}: {x}")
    if data.get("exit") and data["exit"] not in enames | {"node"}:
        errs.append(f"exit: нет выхода {data['exit']}")
    for x in data.get("exit_fallback") or []:
        if x not in enames:
            errs.append(f"exit_fallback: нет выхода {x}")
    return errs


def cmd_config(args):
    if args and args[0] == "edit":
        cmd_config_edit()
    elif args and args[0] == "path":
        print(CONFIG)
    else:
        print(paint(str(CONFIG), "dim"))
        print(json.dumps(masked(read_json(CONFIG, {}) or {}), indent=2, ensure_ascii=False))
        print(paint("секреты скрыты · my-proxy config edit — изменить · my-proxy set — все параметры", "dim"))


def cmd_config_edit():
    import shlex
    editor = os.environ.get("VISUAL") or os.environ.get("EDITOR") or ("nano" if shutil.which("nano") else "vi")
    HOME.mkdir(parents=True, exist_ok=True)
    tmp = HOME / "config.edit.json"
    before = read_json(CONFIG, {}) or {}
    write_json(tmp, before)
    try:
        while True:
            subprocess.call([*shlex.split(editor), str(tmp)])
            try:
                data = json.loads(tmp.read_text(encoding="utf-8"))
                errs = validate_config(data)
            except ValueError as e:
                data, errs = None, [f"не JSON: {e}"]
            if not errs:
                break
            print(paint("В настройках ошибки:", "bad"))
            for e in errs:
                print("  - " + e)
            if not confirm("Исправить в редакторе?", default=True):
                print("изменения не сохранены")
                return
        if data == before:
            print("без изменений")
            return
        write_json(CONFIG, data)
        print("сохранено")
        notify_daemon()
    finally:
        tmp.unlink(missing_ok=True)


def color_log(line):
    if "EPISODE START" in line or "не прошла" in line or "не запустился" in line:
        return paint(line, "bad")
    if "EPISODE END" in line or "снова" in line:
        return paint(line, "ok")
    if "⚠" in line or "не обновилась" in line or "не удалось" in line or "выход:" in line:
        return paint(line, "warn")
    return line


def cmd_logs(args):
    n = next((int(x) for x in args if x.isdigit()), 40)
    try:
        lines = LOG_FILE.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        lines = []
    for line in lines[-n:]:
        print(color_log(line))
    if not lines:
        print("журнал пуст")
    if "-f" in args or "--follow" in args:
        pos = LOG_FILE.stat().st_size if LOG_FILE.exists() else 0
        try:
            while True:
                time.sleep(1)
                if not LOG_FILE.exists():
                    continue
                size = LOG_FILE.stat().st_size
                if size < pos:
                    pos = 0
                if size > pos:
                    with open(LOG_FILE, encoding="utf-8", errors="replace") as f:
                        f.seek(pos)
                        chunk = f.read()
                        pos = f.tell()
                    for line in chunk.splitlines():
                        print(color_log(line), flush=True)
        except KeyboardInterrupt:
            print()


# ======================================================================= служба: команды

def cmd_start(quiet=False):
    if daemon_pid():
        if not quiet:
            cmd_short()
        return
    if not CONFIG.exists():
        fail("нет настроек: my-proxy setup --interactive (или запустите install.sh)")
    svc("start")
    for _ in range(40):
        if daemon_pid():
            break
        time.sleep(0.25)
    if not daemon_pid():
        fail(f"служба не запустилась — см. my-proxy logs и {HOME / 'service.log'}")
    if not quiet:
        print("служба запущена; первая проверка узлов займёт до минуты (my-proxy logs -f)")


def cmd_stop():
    KEEP_XRAY.unlink(missing_ok=True)
    svc("stop")
    for _ in range(40):
        if not daemon_pid():
            break
        time.sleep(0.25)
    kill_pids(xray_pids(XRAY_JSON) + xray_pids(TEST_JSON))
    print("остановлено" + (" (снова запустится при входе в систему или по my-proxy start)" if service_kind() != "manual" else ""))


def cmd_restart():
    if not daemon_pid():
        cmd_start()
        return
    restart_keep_xray()
    cmd_short()


# ======================================================================= меню

def ask(prompt, default=""):
    try:
        v = input(f"{prompt}" + (f" [{default}]" if default else "") + ": ").strip()
    except EOFError:
        return default
    return v or default


def confirm(prompt, default=False):
    v = ask(prompt + (" [Y/n]" if default else " [y/N]")).lower()
    return default if not v else v in ("y", "yes", "д", "да")


def pause():
    if sys.stdin.isatty():
        ask(paint("Enter — назад", "dim"))


def choose(title, items, pos=0):
    """Выбор из списка: ↑↓ и Enter, 1–9 — сразу, q/Esc/← — назад. -> индекс или None."""
    if not items:
        return None
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        print(title)
        for k, it in enumerate(items, 1):
            print(f"  {k}. {it}")
        a = ask("номер (Enter — назад)")
        return int(a) - 1 if a.isdigit() and 0 < int(a) <= len(items) else None
    import select
    import termios
    import tty
    fd = sys.stdin.fileno()
    old = termios.tcgetattr(fd)
    w = width() - 6
    drawn = 0
    pos = max(0, min(pos, len(items) - 1))

    def draw():
        nonlocal drawn
        rows = [paint(short(title, w + 4), "b")]
        for k, it in enumerate(items):
            line = short((f"{k + 1}. " if k < 9 else "   ") + it, w)
            rows.append(paint("› " + line, "acc") if k == pos else "  " + line)
        rows.append(paint("↑↓ и Enter — выбрать · 1–9 — сразу · q — назад", "dim"))
        sys.stdout.write((f"\033[{drawn}F" if drawn else "") + "\033[J" + "\n".join(rows) + "\n")
        sys.stdout.flush()
        drawn = len(rows)

    def key():
        ch = os.read(fd, 1)
        if ch == b"\x1b" and select.select([fd], [], [], 0.05)[0]:
            ch += os.read(fd, 2)
        return ch

    try:
        tty.setcbreak(fd)
        sys.stdout.write("\033[?25l")
        draw()
        while True:
            k = key()
            if k in (b"\x1b[A", b"k"):
                pos = (pos - 1) % len(items)
            elif k in (b"\x1b[B", b"j"):
                pos = (pos + 1) % len(items)
            elif k in (b"\r", b"\n", b"\x1b[C", b" "):
                return pos
            elif k in (b"q", b"Q", b"\x1b", b"\x1b[D", b"\x04"):
                return None
            elif k.isdigit() and 0 < int(k) <= min(9, len(items)):
                return int(k) - 1
            draw()
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old)
        sys.stdout.write((f"\033[{drawn}F\033[J" if drawn else "") + "\033[?25h")
        sys.stdout.flush()


def menu_exits():
    pos = 0
    while True:
        cfg = load_config()
        act, fb = active_exit(cfg), fallback_exits(cfg)
        names = exit_names(cfg) + (["node"] if cfg["subscriptions"] else [])
        items = [f"{n} — {exit_label(cfg, n)}" + (" ● активный" if n == act else " ○ запасной" if n in fb else "")
                 for n in names]
        items += ["+ Добавить выходную точку", "Порядок запасных выходов…"]
        k = choose("Выходные точки — откуда трафик выходит в интернет", items, pos)
        if k is None:
            return
        pos = k
        if k < len(names):
            n = names[k]
            acts = ["Сделать активным"] + ([] if n == "node" else [
                "Убрать из запасных" if n in fb else "Сделать запасным", "Изменить подпись", "Удалить"])
            a = choose(f"Выход {n} — {exit_label(cfg, n)}", acts)
            if a == 0:
                cmd_set_exit(n)
            elif a == 1:
                cmd_fallback(",".join([x for x in fb if x != n] if n in fb else fb + [n]) or "none")
            elif a == 2:
                cmd_exit_label(n, ask("Подпись", exit_label(cfg, n)))
            elif a == 3 and confirm(f"Удалить выход {n}?"):
                cmd_exit_del(n)
            if a is not None:
                pause()
        elif k == len(names):
            print("Ссылка на свою выходную точку: ss://… (Shadowsocks, в т.ч. 2022) или vless://…")
            link = ask("Ссылка (Enter — отмена)")
            if link:
                name = ask("Короткое имя латиницей", slug(link_name(link) or "exit", allow_dash=False))
                cmd_exit_add(name, link, ask("Подпись", link_name(link) or name))
                pause()
        else:
            print("Запасные выходы включаются, когда все туннели до активного не отвечают; в порядке перечисления.")
            cmd_fallback(ask("Имена через запятую (none — без запасных)", ",".join(fb) or "none"))
            pause()


def menu_subs():
    pos = 0
    while True:
        cfg = load_config()
        subs = cfg["subscriptions"]
        items = [f"{s['name']} — {sub_line(s, color=False)}" for s in subs]
        items += ["+ Добавить подписку", "Обновить все сейчас и перепроверить узлы"]
        k = choose(f"Подписки — служба обновляет их каждые {cfg['refresh_minutes']} мин", items, pos)
        if k is None:
            return
        pos = k
        if k < len(subs):
            s = subs[k]
            on = s.get("enabled", True) is not False
            a = choose(f"Подписка {s['name']}", ["Обновить сейчас", "Выключить" if on else "Включить",
                                                  "Переименовать", "Показать адрес", "Удалить"])
            if a == 0:
                cmd_sub_update(s["name"])
            elif a == 1:
                cmd_sub_toggle(s["name"], not on)
            elif a == 2:
                cmd_sub_rename(s["name"], ask("Новое имя", s["name"]))
            elif a == 3:
                print(s["url"])
            elif a == 4 and confirm(f"Удалить подписку {s['name']}?"):
                cmd_sub_del(s["name"])
            if a is not None:
                pause()
        elif k == len(subs):
            url = ask("Ссылка на подписку https://… (Enter — отмена)")
            if url:
                cmd_sub_add(url, ask("Имя (Enter — взять из подписки)"))
                pause()
        else:
            cmd_sub_update(requalify=True)
            pause()


def menu_nodes():
    while True:
        cmd_nodes()
        cfg = load_config()
        pref = cfg.get("node") or "auto"
        excl = cfg.get("exclude") or []
        items = ["Обновить список",
                 "Держать в пуле узел… (сейчас: " + ("автовыбор" if pref == "auto" else pref) + ")",
                 "Не брать узлы с текстом в названии… (" + (", ".join(excl) or "ничего не исключено") + ")"]
        if pref != "auto":
            items.append("Вернуть чистый автовыбор")
        if excl:
            items.append("Убрать исключение…")
        k = choose("Узлы", items)
        if k is None:
            return
        label = items[k]
        if label.startswith("Держать"):
            v = ask("Часть названия узла (auto — автовыбор)")
            if v:
                cmd_use(v)
        elif label.startswith("Не брать"):
            v = ask("Текст (например: Торрент)")
            if v:
                cmd_exclude(["add", v])
        elif label.startswith("Вернуть"):
            cmd_use("auto")
        elif label.startswith("Убрать"):
            j = choose("Какое исключение убрать", excl)
            if j is not None:
                cmd_exclude(["rm", excl[j]])


def menu_params():
    pos = 0
    keys = ["pool_size", "fallback_pool", "refresh_minutes", "http_port", "socks_port", "pac_port"]
    while True:
        cfg = load_config()
        k = choose("Параметры", [f"{SETTABLE[x][3]}: {cfg[x]}" for x in keys], pos)
        if k is None:
            return
        pos = k
        v = ask(SETTABLE[keys[k]][3], str(cfg[keys[k]]))
        try:
            cmd_set([keys[k], v])
        except UserError as e:
            print(paint(str(e), "bad"))
        pause()


def menu_service():
    pid = daemon_pid()
    acts = ["Перезапустить (соединения не рвутся)", "Остановить"] if pid else ["Запустить"]
    a = choose("Служба " + ("работает" if pid else "не работает"), acts)
    if a is None:
        return
    if not pid:
        cmd_start()
    elif a == 0:
        cmd_restart()
    elif confirm("Остановить прокси? Программы, которые через него ходят, потеряют связь"):
        cmd_stop()
    pause()


def menu_update():
    cmd_version()
    if confirm("Обновиться на следующую подверсию?"):
        cmd_update(None)
    pause()


def cmd_menu():
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        fail("меню работает только в терминале; команды — my-proxy help")
    pos = 0
    while True:
        cfg = load_config()
        st = read_json(STATE, {}) or {}
        pid = daemon_pid()
        act = active_exit(cfg)
        eff = st.get("effective_exit") or act
        lc = st.get("last_check") or {}
        head = (f"my-proxy {VERSION} · " + ("работает" if pid else "НЕ работает")
                + f" · выход {act}" + (f" (сейчас {eff})" if eff != act else "")
                + f" · пул {len((st.get('members') or {}).get(act, []))}"
                + (" · связь есть" if lc.get("ok") else " · связи нет" if lc else ""))
        items = ["Статус",
                 f"Выходные точки: {act} — {exit_label(cfg, act)}",
                 f"Подписки: {len(cfg['subscriptions'])}",
                 "Узлы и проверки",
                 "Служба: " + ("перезапустить / остановить" if pid else "запустить"),
                 "Журнал",
                 "Параметры: порты, размер пула, частота обновления",
                 "Открыть config.json в редакторе",
                 "Версия и обновление"]
        k = choose(head, items, pos)
        if k is None:
            return
        pos = k
        try:
            if k == 0:
                cmd_status()
                pause()
            elif k == 5:
                cmd_logs(["30"])
                pause()
            else:
                [None, menu_exits, menu_subs, menu_nodes, menu_service, None, menu_params, cmd_config_edit,
                 menu_update][k]()
        except UserError as e:
            print(paint(str(e), "bad"))
            pause()


# ======================================================================= первичная настройка

def cmd_setup(args):
    """my-proxy setup [--sub [ИМЯ=]URL]… [--exit ИМЯ=ССЫЛКА]… [--server vless://…] [--interactive]"""
    cfg = load_config() if CONFIG.exists() else migrate_config(dict(DEFAULTS))
    legacy = Path.home() / ".config" / "xray" / "tunnel.json"
    if not CONFIG.exists() and legacy.exists():
        old = migrate_config(dict(DEFAULTS, **(read_json(legacy, {}) or {})))
        for k in ("server", "subscriptions", "exits", "http_port", "socks_port", "node", "exit"):
            if old.get(k):
                cfg[k] = old[k]
        print(f"перенёс настройки старого claude-proxy из {legacy}")

    def add_sub(val):
        name, url = val.split("=", 1) if "=" in val and not val.startswith("http") else ("", val)
        name = slug(name) if name else sub_name_from_url(url)
        cfg["subscriptions"] = [s for s in cfg["subscriptions"] if s["name"] != name and s["url"] != url]
        cfg["subscriptions"].append({"name": name, "url": url})

    def add_exit(val):
        name, link = val.split("=", 1) if "=" in val.split("://", 1)[0] else ("", val)
        parse_link(link)
        name = slug(name or link_name(link) or "vps", allow_dash=False)
        cfg["exits"] = [e for e in cfg["exits"] if e["name"] != name]
        cfg["exits"].append({"name": name, "label": link_name(link) or name, "link": link})
        cfg["exit"] = cfg.get("exit") or name

    def set_server(val):
        parse_vless(val)
        u = urllib.parse.urlsplit(val)
        q = _q(u)
        cfg["server"] = {"name": link_name(val) or u.hostname, "address": u.hostname, "port": u.port or 443,
                         "uuid": urllib.parse.unquote(u.username or ""), "flow": q.get("flow", "xtls-rprx-vision"),
                         "sni": q.get("sni", ""), "pbk": q.get("pbk", ""), "sid": q.get("sid", ""),
                         "fp": q.get("fp") or "safari"}

    i = 0
    while i < len(args):
        a, val = args[i], (args[i + 1] if i + 1 < len(args) else "")
        try:
            if a == "--sub" and val:
                add_sub(val)
                i += 1
            elif a == "--exit" and val:
                add_exit(val)
                i += 1
            elif a == "--server" and val:
                set_server(val)
                i += 1
        except (ValueError, KeyError, IndexError, TypeError) as e:
            fail(f"{a}: не понял ссылку ({e})")
        i += 1
    if "--interactive" in args and not (cfg["subscriptions"] or cfg.get("server") or cfg["exits"]):
        print("Настройка my-proxy. Нужна подписка (с узлами) и/или свой сервер. Enter — пропустить вопрос.")
        while True:
            url = ask("Ссылка на подписку https://…")
            if not url:
                break
            add_sub(url)
            print("  добавлена; можно добавить ещё одну")
        while True:
            link = ask("Своя выходная точка ss://… или vless://… (сайты увидят её IP)")
            if not link:
                break
            try:
                add_exit(link)
                print("  добавлена; можно добавить ещё одну")
            except (ValueError, KeyError, IndexError, TypeError) as e:
                print(paint(f"  не понял ссылку: {e}", "bad"))
        if not cfg["subscriptions"] and not cfg["exits"]:
            link = ask("Свой сервер vless://… с REALITY")
            if link:
                set_server(link)
    save_config(cfg)
    has = bool(cfg["subscriptions"] or cfg.get("server") or cfg["exits"])
    print(f"настройки: {CONFIG}" + ("" if has else "  (пусто: добавьте подписку — my-proxy sub add https://…)"))


def cmd_link():
    """Ссылка vless:// на свой сервер (если он настроен) — для телефона и других клиентов."""
    srv = load_config().get("server")
    if not srv:
        fail("свой сервер не настроен (my-proxy setup --server 'vless://…')")
    q = {"encryption": "none", "flow": srv.get("flow", "xtls-rprx-vision"), "security": "reality", "type": "tcp",
         "sni": srv.get("sni", ""), "fp": srv.get("fp") or "safari", "pbk": srv.get("pbk", ""), "sid": srv.get("sid", "")}
    print(f"vless://{srv['uuid']}@{srv['address']}:{srv['port']}?{urllib.parse.urlencode(q)}"
          f"#{urllib.parse.quote(srv.get('name') or 'my-proxy')}")


def cmd_service_spec():
    print(json.dumps({"mode": "daemon", "args": ["--daemon"]}))


# ======================================================================= версии и обновление

def parse_ver(s):
    m = re.match(r"v?(\d+)\.(\d+)\.(\d+)$", str(s).strip())
    return tuple(int(x) for x in m.groups()) if m else None


def vstr(v):
    return "v%d.%d.%d" % v


def github(path, binary=False, timeout=30):
    """Запрос к GitHub: напрямую, потом через свой прокси."""
    cfg = load_config()
    url = path if path.startswith("http") else f"https://api.github.com/repos/{REPO}/{path}"
    tries = [["--noproxy", "*"]]
    if port_open(cfg["http_port"]):
        tries.append(["-x", f"http://127.0.0.1:{cfg['http_port']}"])
    for extra in tries:
        r = subprocess.run(["curl", "-fsSL", "--connect-timeout", "10", "--max-time", str(timeout),
                            "-A", f"my-proxy/{VERSION}", *extra, url], capture_output=True)
        if r.returncode == 0:
            return r.stdout if binary else r.stdout.decode()
    return None


def remote_versions():
    raw = github("tags?per_page=100")
    if not raw:
        return None
    try:
        return sorted({parse_ver(t["name"]) for t in json.loads(raw) if parse_ver(t.get("name", ""))})
    except (ValueError, TypeError, KeyError):
        return None


UPDATE_CMD = "my-proxy update"


def _die(msg):
    fail(msg)


def cmd_version():
    print(f"my-proxy {VERSION}")
    vs = remote_versions()
    if not vs:
        print("не удалось проверить обновления (GitHub недоступен)")
        return
    cur = parse_ver(VERSION)
    nxt = [v for v in vs if v[0] == cur[0] and v > cur]
    newer = [v for v in vs if v[0] > cur[0]]
    print(f"доступна следующая подверсия {vstr(nxt[0])}: {UPDATE_CMD}" if nxt else f"это последняя подверсия V{cur[0]}")
    if newer:
        print(f"есть новая версия V{newer[-1][0]} ({vstr(newer[-1])}) — крупное обновление, многое меняется.\n"
              f"  перейти: {UPDATE_CMD} {vstr(newer[-1])} (сначала покажу, что изменится, и спрошу подтверждение)")


def changelog_section(src, ver):
    """Раздел CHANGELOG.md скачанной версии про неё саму."""
    try:
        text = (src / "CHANGELOG.md").read_text(encoding="utf-8")
    except OSError:
        return ""
    m = re.search(r"(?ms)^## " + re.escape(vstr(ver)) + r"\b.*?(?=^## v|\Z)", text)
    return m.group(0).strip() if m else ""


def confirm_major(cur, want, src, yes):
    """Переход между версиями (V1 ↔ V2) — только осознанно: показать, что изменится, и спросить."""
    print()
    if want[0] > cur[0]:
        print(f"Это переход с V{cur[0]} на V{want[0]} — крупное обновление, многое изменится.")
        sec = changelog_section(src, want)
        if sec:
            print()
            print(sec)
    else:
        print(f"Это переход на старую версию V{want[0]}: возможности V{cur[0]} пропадут, настройки сохранятся.")
    print()
    print(f"Вернуться можно так же: {UPDATE_CMD} {vstr(cur)}")
    if yes:
        return True
    if not sys.stdin.isatty():
        print(f"нужно подтверждение: {UPDATE_CMD} {vstr(want)} --yes")
        return False
    try:
        ans = input(f"Чтобы перейти на V{want[0]}, введите v{want[0]} (Enter — отмена): ").strip().lower()
    except EOFError:
        ans = ""
    return ans in (f"v{want[0]}", str(want[0]))


def cmd_update(target=None, yes=False):
    """Без аргумента — следующая подверсия той же версии. Другая версия — только явно и с подтверждением."""
    cur = parse_ver(VERSION)
    vs = remote_versions()
    if not vs:
        _die("не удалось получить список версий с GitHub")
    if target in (None, "", "next"):
        nxt = [v for v in vs if v[0] == cur[0] and v > cur]
        if not nxt:
            newer = [v for v in vs if v[0] > cur[0]]
            print(f"у вас последняя подверсия V{cur[0]} ({VERSION}).")
            if newer:
                print(f"Есть V{newer[-1][0]} — крупное обновление: {UPDATE_CMD} {vstr(newer[-1])} "
                      f"(сначала покажу, что изменится, и спрошу подтверждение)")
            return
        want = nxt[0]
    elif target == "latest":
        want = vs[-1]
    else:
        want = parse_ver(target)
        if want not in vs:
            _die(f"нет версии {target}. Есть: {', '.join(vstr(v) for v in vs)}")
    if want == cur:
        print(f"уже стоит {VERSION}")
        return
    tag = vstr(want)
    data = github(f"https://codeload.github.com/{REPO}/tar.gz/refs/tags/{tag}", binary=True, timeout=120)
    if not data:
        _die("не удалось скачать архив версии")
    tmp = Path(tempfile.mkdtemp(prefix="my-proxy-update-"))
    try:
        arc = tmp / "src.tar.gz"
        arc.write_bytes(data)
        with tarfile.open(arc) as t:
            for m in t.getmembers():
                if m.name.startswith("/") or ".." in Path(m.name).parts or m.issym() or m.islnk():
                    _die("подозрительный архив — обновление отменено")
            t.extractall(tmp)
        src = next(p for p in tmp.iterdir() if p.is_dir())
        if want[0] != cur[0] and not confirm_major(cur, want, src, yes):
            print("отменено, ничего не менял")
            return
        print(f"обновляю {VERSION} → {tag} …")
        r = subprocess.run(["bash", str(src / "install.sh"), "--upgrade", "--from-dir", str(src)])
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    sys.exit(r.returncode)


# ======================================================================= main

LEGACY_FLAGS = {
    "--status": ["status"], "--nodes": ["nodes"], "--list": ["nodes"], "--subs": ["sub"],
    "--refresh": ["sub", "update", "--all"], "--exits": ["exit"], "--start": ["start"], "--ensure": ["ensure"],
    "--stop": ["stop"], "--restart": ["restart"], "--logs": ["logs"], "--version": ["version"], "-V": ["version"],
    "--update": ["update"], "--setup": ["setup"], "--service-spec": ["service-spec"], "--daemon": ["daemon"],
    "--sub-add": ["sub", "add"], "--sub-del": ["sub", "rm"], "--exit-add": ["exit", "add"], "--exit-del": ["exit", "rm"],
    "--exit": ["exit"], "--fallback": ["exit", "fallback"], "--use": ["prefer"], "--menu": ["menu"],
    "--link": ["link"], "-h": ["help"], "--help": ["help"],
}


def dispatch(cmd, rest):
    if cmd == "":
        cmd_short()
    elif cmd == "help":
        print(__doc__.strip("\n"))
    elif cmd == "daemon":
        Manager().run()
    elif cmd == "status":
        cmd_status()
    elif cmd in ("menu", "settings", "m"):
        cmd_menu()
    elif cmd in ("exit", "exits"):
        op = rest[0] if rest else ""
        if not op:
            cmd_exits()
        elif op == "add":
            if len(rest) < 3:
                fail("my-proxy exit add ИМЯ ССЫЛКА [ПОДПИСЬ]")
            cmd_exit_add(rest[1], rest[2], " ".join(rest[3:]))
        elif op in ("rm", "del", "remove"):
            cmd_exit_del(need(rest, 1, "my-proxy exit rm ИМЯ"))
        elif op == "fallback":
            cmd_fallback(need(rest, 1, "my-proxy exit fallback ИМЯ[,ИМЯ…]|none"))
        else:
            cmd_set_exit(op)
    elif cmd in ("sub", "subs"):
        op = rest[0] if rest else ""
        if not op:
            cmd_subs()
        elif op == "add":
            cmd_sub_add(*rest[1:])
        elif op in ("update", "refresh"):
            arg = rest[1] if len(rest) > 1 else None
            cmd_sub_update(None if arg in (None, "--all") else arg, requalify=arg == "--all")
        elif op in ("rm", "del", "remove"):
            cmd_sub_del(need(rest, 1, "my-proxy sub rm ИМЯ"))
        elif op in ("on", "off"):
            cmd_sub_toggle(need(rest, 1, f"my-proxy sub {op} ИМЯ"), op == "on")
        elif op == "rename":
            cmd_sub_rename(need(rest, 1, "my-proxy sub rename ИМЯ НОВОЕ"), need(rest, 2, "my-proxy sub rename ИМЯ НОВОЕ"))
        else:
            fail("my-proxy sub [add|update|rm|on|off|rename] …")
    elif cmd == "nodes":
        cmd_nodes()
    elif cmd in ("prefer", "use"):
        cmd_use(need(rest, 0, "my-proxy prefer ТЕКСТ|auto"))
    elif cmd == "exclude":
        cmd_exclude(rest)
    elif cmd == "set":
        cmd_set(rest)
    elif cmd == "config":
        cmd_config(rest)
    elif cmd == "start":
        cmd_start()
    elif cmd == "ensure":
        cmd_start(quiet=True)
    elif cmd == "stop":
        cmd_stop()
    elif cmd == "restart":
        cmd_restart()
    elif cmd in ("logs", "log"):
        cmd_logs(rest)
    elif cmd == "setup":
        cmd_setup(rest)
    elif cmd == "service-spec":
        cmd_service_spec()
    elif cmd == "version":
        cmd_version()
    elif cmd == "update":
        args = [x for x in rest if x not in ("--yes", "-y")]
        cmd_update(args[0] if args else None, yes=len(args) != len(rest))
    elif cmd == "link":
        cmd_link()
    else:
        fail(f"неизвестная команда: {cmd}. Список команд: my-proxy help")


def main():
    a = sys.argv[1:]
    if a and a[0] in LEGACY_FLAGS:
        a = LEGACY_FLAGS[a[0]] + a[1:]
    try:
        dispatch(a[0] if a else "", a[1:])
    except UserError as e:
        print(paint(str(e), "bad"), file=sys.stderr)
        sys.exit(1)
    except KeyboardInterrupt:
        print()
        sys.exit(130)


if __name__ == "__main__":
    main()
