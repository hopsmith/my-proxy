"""Команды my-proxy nodes (все узлы и результаты проверок, в том числе долгих ответов), prefer (какой узел
держать в пуле) и exclude (какие узлы не брать). Узлы в России не берутся никогда — nodes говорит, сколько их."""
import time

from ..config import active_exit, exit_label, exit_names, load_config, save_config
from ..const import STATE
from ..longcheck import long_note, long_summary, long_verdict
from ..names import safe_name
from ..service import notify_daemon
from ..subscriptions import all_nodes, russian_nodes
from ..ui import fail, fmt_dur, paint, plural, short, width
from ..util import read_json
from ..xray_config import direct_nodes


def cmd_nodes():
    cfg = load_config()
    st = read_json(STATE, {}) or {}
    act = active_exit(cfg)
    res = st.get("results", {})
    members = set((st.get("members") or {}).get(act, []))
    exits = exit_names(cfg) + ["node", "direct"]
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
        note = long_note(long_verdict(res, n["id"], exits))
        if note:
            state += paint(f" · {note}", "bad")
            rank = max(rank, 2.5)
        rows.append((0 if n["id"] in members else rank, q.get("rtt", 9), n, state))
    rows.sort(key=lambda x: (x[0], x[1]))
    print(f"Узлы до выхода {act} ({exit_label(cfg, act)}); {paint('●', 'ok')} — в пуле сейчас")
    w = max(20, min(40, width() - 60))
    for rank, _, n, state in rows:
        mark = paint("●", "ok") if rank == 0 else " "
        print(f" {mark} {short(n['sub'], 8):>8} · {short(safe_name(n['name']), w):<{w}} {state}")
    if st.get("invalid"):
        print(paint(f"(пропущено узлов, которые не понимает установленный xray: {len(st['invalid'])})", "dim"))
    excl = cfg.get("exclude") or []
    if excl:
        print(paint("не берутся узлы с текстом: " + ", ".join(excl), "dim"))
    ids = [n["id"] for _, _, n, _ in rows]
    checked, good = long_summary(res, ids, exits)
    if checked:
        print(paint(f"долгие ответы (дольше 5 мин): проверено {checked} {plural(checked, 'узел', 'узла', 'узлов')}, "
                    f"держат {good}", "dim"))
    ru = len(russian_nodes(cfg))
    if ru:
        print(paint(f"не используются: {ru} {plural(ru, 'узел', 'узла', 'узлов')} в России", "dim"))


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
