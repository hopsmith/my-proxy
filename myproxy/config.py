"""Файл настроек config.json: чтение поверх настроек по умолчанию, перенос старых форматов (claude-proxy,
1.x), сохранение только того, что отличается от умолчаний; активный выход, запасные выходы, подписи."""
import urllib.parse

from .const import CONFIG, DEFAULTS
from .util import read_json, slug, write_json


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
