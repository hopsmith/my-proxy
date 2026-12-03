"""Команда my-proxy sub …: подписки — список, добавление, обновление сейчас, удаление, включение
и выключение, переименование."""
import signal
import time

from ..config import load_config, save_config, sub_name_from_url
from ..service import notify_daemon, signal_daemon
from ..subscriptions import fetch_subscription, refresh_subscriptions, sub_cache
from ..ui import dot, fail, paint
from ..util import read_json, slug, ts, write_json
from .status import sub_line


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
