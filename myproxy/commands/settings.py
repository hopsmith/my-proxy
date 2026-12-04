"""Команды my-proxy set (параметры с проверкой значений) и config (config.json со скрытыми
секретами; config edit — правка в редакторе с проверкой перед сохранением)."""
import json
import os
import re
import shlex
import shutil
import subprocess
import urllib.parse

from ..config import load_config, save_config
from ..const import CONFIG, HOME
from ..links import node_host
from ..longcheck import broker
from ..service import daemon_pid, notify_daemon, restart_keep_xray
from ..ui import confirm, fail, paint, short
from ..util import read_json, write_json
from ..xray_config import exit_outbound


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
    "long_secs": (int, 60, 1800, "долгие ответы: сколько секунд должно продержаться соединение"),
    "long_urls": (list, None, None, "долгие ответы: MQTT-брокеры mqtt://имя[:порт] (через запятую)"),
}


def shown(v):
    return ", ".join(v) if isinstance(v, list) else str(v)


def is_url(v):
    return isinstance(v, str) and v.startswith(("http://", "https://"))


def is_broker(v):
    return isinstance(v, str) and broker(v) is not None


def cmd_set(args):
    cfg = load_config()
    if not args:
        for k, (_t, _lo, _hi, label) in SETTABLE.items():
            print(f"  {k:<16} {shown(cfg[k]):<34} {paint(label, 'dim')}")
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
    elif typ is list:
        val = [u for u in re.split(r"[,\s]+", " ".join(args[1:])) if u]
        if not val or not all(is_broker(u) for u in val):
            fail(f"{key}: нужны адреса брокеров mqtt://имя[:порт] через запятую")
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
    print(f"{key}: {shown(old)} → {shown(val)}")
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
            if typ is list and not (isinstance(v, list) and v and all(is_broker(u) for u in v)):
                errs.append(f'{k}: нужен список адресов ["mqtt://…", …]')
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
