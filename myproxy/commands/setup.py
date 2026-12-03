"""Команды my-proxy setup (первичная настройка; её вызывает install.sh), link (ссылка vless://
на свой сервер) и service-spec (какая служба нужна — для установщика)."""
import json
import urllib.parse
from pathlib import Path

from ..config import load_config, migrate_config, save_config, sub_name_from_url
from ..const import CONFIG, DEFAULTS
from ..links import _q, link_name, parse_link, parse_vless
from ..ui import ask, fail, paint
from ..util import read_json, slug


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
