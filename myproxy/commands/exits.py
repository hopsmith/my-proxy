"""Команда my-proxy exit …: выходные точки — список, выбор активной, добавление, удаление, подпись,
запасные."""
from ..config import active_exit, exit_label, exit_names, fallback_exits, load_config, save_config
from ..links import link_name, node_host, parse_link, ss2022
from ..service import notify_daemon
from ..ui import fail, paint
from ..util import slug
from ..xray_config import exit_outbound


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
            ob = exit_outbound(e)
            host = node_host(ob)
        except (ValueError, KeyError, IndexError):
            ob, host = None, "?"
        role = "" if direct else (" (активный)" if e["name"] == act else (" (запасной)" if e["name"] in fb else ""))
        mark = paint("●", "ok") if direct or e["name"] == act else (paint("○", "acc") if e["name"] in fb else " ")
        warn = paint("  Shadowsocks-2022: рвёт долгие ответы (server/README.md)", "warn") if ss2022(ob) else ""
        print(f" {mark} {e['name']:<10} {e.get('label') or ''}{role}  {paint(host, 'dim')}{warn}")
    if direct:
        print(paint("my-proxy exit add ИМЯ ССЫЛКА — добавить выходную точку · my-proxy sub add https://… — подключить подписку",
                    "dim"))
        return
    mark = paint("●", "ok") if act == "node" else " "
    print(f" {mark} {'node':<10} выход прямо с узлов подписки (сайты видят IP узла)" + (" (активный)" if act == "node" else ""))
    print(paint("my-proxy exit ИМЯ — выбрать · exit add ИМЯ ССЫЛКА — добавить · exit fallback ИМЯ,… — запасные", "dim"))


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
    if ss2022(ob):
        print(paint("  ▲ это Shadowsocks-2022: xray закрывает такие соединения после 5 минут без данных, и долгие "
                    "ответы Claude (вызовы советника) будут обрываться. Лучше VLESS с шифрованием — "
                    "см. server/README.md", "warn"))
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
