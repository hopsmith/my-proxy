"""Команды my-proxy (коротко: работает ли, через что, есть ли связь) и my-proxy status (подробно:
пул, проверки, долгие ответы, подписки, внешний IP)."""
import subprocess
import time

from .. import VERSION
from ..config import active_exit, exit_label, exit_names, fallback_exits, load_config
from ..const import CONFIG, STATE
from ..longcheck import long_note, long_summary, long_verdict
from ..names import in_russia, safe_name
from ..service import daemon_pid, svc
from ..subscriptions import sub_cache
from ..ui import dot, fail, fmt_age, fmt_bytes, fmt_dur, paint, plural, short, width
from ..util import read_json
from ..xray_config import ss2022_exits


def sub_line(s, color=True):
    p = paint if color else (lambda t, _style: t)
    cache = read_json(sub_cache(s), {}) or {}
    parts = []
    if s.get("enabled", True) is False:
        parts.append(p("выключена", "dim"))
    parts.append(f"{len(cache.get('nodes', []))} узлов" if cache else p("ещё не скачана", "warn"))
    ru = sum(1 for n in cache.get("nodes", []) if in_russia(n["name"]))
    if ru:
        parts.append(f"не используются: {ru} {plural(ru, 'узел', 'узла', 'узлов')} в России")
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
    return (f"«{safe_name(title)}» · " if title and title.lower() != s["name"] else "") + " · ".join(parts)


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


def ss2022_line(cfg):
    """Используемые выходы на Shadowsocks-2022: долгие ответы через них обрываются (см. links.ss2022)."""
    act = active_exit(cfg)
    used = exit_names(cfg) if act == "direct" else [act] + fallback_exits(cfg)
    cut = [x for x in ss2022_exits(cfg) if x in used]
    if not cut:
        return ""
    return paint(f"  ▲ {plural(len(cut), 'выход', 'выходы', 'выходы')} {', '.join(cut)} — Shadowsocks-2022: xray "
                 "закрывает такие соединения после 5 минут без данных, долгие ответы (вызовы советника) обрываются. "
                 "Как перевести выход: server/README.md", "warn")


def long_line(cfg, st):
    """Долгие ответы (дольше 5 минут): сколько узлов проверено и сколько их держат."""
    if not cfg.get("long_urls"):
        return "Долгие ответы: не проверяются (список long_urls пуст)"
    nodes, res = st.get("nodes", {}), st.get("results", {})
    checked, good = long_summary(res, list(nodes), exit_names(cfg) + ["node", "direct"])
    running = len(st.get("long_running") or [])
    txt = (f"Долгие ответы: проверено {checked} {plural(checked, 'узел', 'узла', 'узлов')}, держат {good}"
           if checked else "Долгие ответы: ещё не проверялись")
    if checked > good:
        txt += " · " + paint(f"рвут: {checked - good}", "warn")
    return txt + (f" · сейчас проверяются: {running}" if running else "")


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
    if ss2022_line(cfg):
        print(ss2022_line(cfg))
    nodes, res = st.get("nodes", {}), st.get("results", {})
    sel = set(sum((st.get("selects") or {}).values(), []))
    exits = exit_names(cfg) + ["node", "direct"]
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
            note = long_note(long_verdict(res, i, exits))
            if note:
                tail += paint(f"  {note}", "bad")             # в пуле только потому, что других нет
            name = short(safe_name(n["name"]), w)      # без эмодзи: иначе в терминале съезжают столбцы
            print(f"  {dot(live)} {short(n['sub'], 8):>8} · {name:<{w}} {q.get('rtt', 0):5.2f} с {speed:>9}{tail}")
    if st.get("fb"):
        ex, i = st["fb"]
        note = long_note(long_verdict(res, i, exits))
        print(f"Резерв на крайний случай: {safe_name(nodes.get(i, {}).get('name', i))} → {ex}"
              + (paint(f"  {note}", "bad") if note else ""))
    print(check_line(st))
    print(long_line(cfg, st))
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
