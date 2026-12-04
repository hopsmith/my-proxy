"""Конфиги xray: исходящие выходных точек и своего сервера, цепочка узел → выход (dialerProxy), узлы
режима без подписок, балансировщики с маршрутом и рабочий конфиг службы целиком."""
from .const import KEEPALIVE, POLICY, STRATEGY, XRAY_LOG
from .links import node_host, node_id, parse_link, ss2022
from .util import deep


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


def ss2022_exits(cfg):
    """Имена выходов на Shadowsocks-2022: они рвут соединение после 5 минут тишины (см. links.ss2022)."""
    out = []
    for e in cfg["exits"]:
        try:
            if ss2022(exit_outbound(e)):
                out.append(e["name"])
        except (ValueError, KeyError, IndexError, TypeError):
            pass
    return out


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
        # тайм-ауты — см. POLICY; мёртвый путь ловят keepalive и наблюдатель, а не connIdle
        "policy": deep(POLICY),
        "inbounds": inbounds,
        # первый исходящий — запасной маршрут по умолчанию: block, чтобы ничего не ушло мимо туннеля
        "outbounds": [{"tag": "block", "protocol": "blackhole"}] + list(hops.values()) + chains,
        "burstObservatory": {"subjectSelector": ["p-"], "pingConfig": {
            "destination": cfg["probe_url"], "interval": "15s", "sampling": 3, "timeout": "8s"}},
        "routing": routing(cfg, exits_present, effective, has_fb),
    }
