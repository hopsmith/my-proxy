"""Команда my-proxy menu: меню настроек со стрелками поверх тех же команд."""
import sys

from .. import VERSION
from ..config import active_exit, exit_label, exit_names, fallback_exits, load_config
from ..const import STATE
from ..links import link_name
from ..service import daemon_pid
from ..ui import UserError, ask, choose, confirm, fail, paint, pause
from ..util import read_json, slug
from .control import cmd_restart, cmd_start, cmd_stop
from .exits import cmd_exit_add, cmd_exit_del, cmd_exit_label, cmd_fallback, cmd_set_exit
from .logs import cmd_logs
from .nodes import cmd_exclude, cmd_nodes, cmd_use
from .settings import SETTABLE, cmd_config_edit, cmd_set
from .status import cmd_status, sub_line
from .subs import cmd_sub_add, cmd_sub_del, cmd_sub_rename, cmd_sub_toggle, cmd_sub_update
from .update import cmd_update, cmd_version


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
            print("Ссылка на свою выходную точку: vless://… (лучше VLESS с шифрованием, см. server/README.md) "
                  "или ss://… — но не Shadowsocks-2022: он рвёт долгие ответы")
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
