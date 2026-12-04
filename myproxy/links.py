"""Ссылки vless://, trojan://, ss://, vmess:// и тело подписки (список ссылок, base64, gzip, JSON-конфиги
xray) → исходящие xray. Здесь же id узла (хеш его исходящего), адрес и имена, под которыми он виден
в журнале xray."""
import base64
import gzip
import hashlib
import json
import urllib.parse

from .const import KEEPALIVE, SKIP_PROTOCOLS
from .util import deep


def ss2022(ob):
    """Shadowsocks-2022 (методы 2022-…). В xray он работает через common/singbridge, а там чтение ждёт данных
    не дольше 300 с — это зашито в код, настройки policy на него не действуют. Соединение, по которому 5 минут
    ничего не пришло от программы (у клиента) или от сайта (у сервера), закрывается. Долгий ответ Claude молчит
    дольше, пока сервер думает (например, вызов советника), — через такой выход или узел он обрывается."""
    if not isinstance(ob, dict) or ob.get("protocol") != "shadowsocks":
        return False
    servers = (ob.get("settings") or {}).get("servers") or [{}]
    return str(servers[0].get("method") or "").startswith("2022-")


def _b64(s):
    s = s.strip().replace("-", "+").replace("_", "/")
    return base64.b64decode(s + "=" * (-len(s) % 4)).decode("utf-8", "replace")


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
