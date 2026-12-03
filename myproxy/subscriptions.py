"""Подписки: скачивание (через свой прокси, напрямую, через другие VPN-клиенты), заголовки о трафике
и сроке, сохранённые копии в subs/ (пропавшие узлы держатся ещё GRACE) и общий список узлов
из всех подписок (узлы в России в него не попадают никогда)."""
import base64
import os
import subprocess
import tempfile
import time
from pathlib import Path

from .const import GRACE, SUBS_DIR
from .links import decode_subscription, node_host, node_id
from .names import in_russia
from .util import port_open, read_json, slug, ts, write_json


def sub_cache(sub):
    return SUBS_DIR / f"{slug(sub['name'])}.json"


def parse_userinfo(value):
    out = {}
    for part in value.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            try:
                out[k.strip().lower()] = int(float(v.strip() or 0))
            except ValueError:
                pass
    return out


def sub_meta(headers):
    """Заголовки ответа подписки: трафик и срок (subscription-userinfo), название, интервал обновления."""
    blocks = [b for b in headers.replace("\r", "").split("\n\n") if b.strip()]
    meta = {}
    for line in (blocks[-1] if blocks else "").split("\n"):
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        k, v = k.strip().lower(), v.strip()
        if k == "subscription-userinfo":
            meta["info"] = parse_userinfo(v)
        elif k == "profile-title":
            if v.startswith("base64:"):
                try:
                    v = base64.b64decode(v[7:]).decode("utf-8", "replace")
                except ValueError:
                    pass
            meta["title"] = v.strip()[:60]
        elif k == "profile-update-interval":
            try:
                meta["interval_h"] = float(v)
            except ValueError:
                pass
    return meta


def fetch_subscription(sub, cfg, via_proxy=True):
    """Скачать подписку: через свой прокси (если поднят), напрямую, через окружение, через другие VPN.
    -> (узлы или None, заголовки, ошибка)"""
    attempts = []
    if via_proxy and port_open(cfg["http_port"]):
        attempts.append(["-x", f"http://127.0.0.1:{cfg['http_port']}"])
    attempts += [["--noproxy", "*"], []]
    # сайты подписок бывают заблокированы: пробуем и через другие VPN-клиенты на этом компьютере
    # (10808 — Happ/v2rayN, 7890 — Clash/mihomo), если они запущены
    attempts += [["-x", f"socks5h://127.0.0.1:{p}"] for p in (10808, 7890) if p != cfg["socks_port"] and port_open(p)]
    err = ""
    fd, hdr = tempfile.mkstemp(prefix="hdr-")
    os.close(fd)
    try:
        for extra in attempts:
            try:
                r = subprocess.run(["curl", "-sS", "-L", "--connect-timeout", "8", "--max-time", "25", "-D", hdr,
                                    "-A", cfg["user_agent"], *extra, sub["url"]], capture_output=True, timeout=40)
            except subprocess.TimeoutExpired:
                err = "timeout"
                continue
            if r.returncode == 0 and r.stdout:
                nodes = decode_subscription(r.stdout)
                if nodes:
                    return nodes, sub_meta(Path(hdr).read_text("latin-1")), ""
                err = "пустая или непонятная подписка"
            else:
                err = (r.stderr or b"").decode("utf-8", "replace").strip()[-120:] or f"curl rc={r.returncode}"
    finally:
        os.unlink(hdr)
    return None, {}, err


def refresh_subscriptions(cfg, via_proxy=True, only=None):
    """Обновить сохранённые копии подписок. -> {имя: {"ok", "count", "error", "added", "removed", "first"}}"""
    out = {}
    for s in cfg["subscriptions"]:
        if s.get("enabled", True) is False or (only and s["name"] != only):
            continue
        path = sub_cache(s)
        old = read_json(path, {}) or {}
        nodes, meta, err = fetch_subscription(s, cfg, via_proxy)
        if nodes:
            t = time.time()
            was = {node_id(n["outbound"]): n for n in old.get("nodes", [])}
            now = {node_id(n["outbound"]): n["name"] for n in nodes}
            # узлы, пропавшие из подписки, держим ещё GRACE часов, пока проходят проверки:
            # некоторые подписки отдают каждый раз другую часть узлов, а серверы при этом живы
            recent = {i: r for i, r in (old.get("recent") or {}).items()
                      if i not in now and t - r.get("seen", 0) < GRACE}
            for i, n in was.items():
                if i not in now:
                    recent[i] = {"name": n["name"], "outbound": n["outbound"], "seen": old.get("fetched_t") or t}
            write_json(path, dict(meta, name=s["name"], fetched=ts(), fetched_t=t, nodes=nodes, recent=recent))
            out[s["name"]] = {"ok": True, "count": len(nodes), "error": "", "first": not old,
                              "added": [now[i] for i in now if i not in was and i not in (old.get("recent") or {})],
                              "removed": [was[i]["name"] for i in was if i not in now]}
        else:
            if old:
                old.update(last_error=err, error_t=time.time())
                write_json(path, old)
            out[s["name"]] = {"ok": False, "count": len(old.get("nodes", [])), "error": err,
                              "first": False, "added": [], "removed": []}
    return out


def sub_nodes(cfg):
    """Узлы включённых подписок по порядку, с недавно пропавшими: (подписка, узел, id)."""
    for s in cfg["subscriptions"]:
        if s.get("enabled", True) is False:
            continue
        cache = read_json(sub_cache(s), {}) or {}
        for n in cache.get("nodes", []) + list((cache.get("recent") or {}).values()):
            yield s, n, node_id(n["outbound"])


def all_nodes(cfg):
    """Узлы, из которых служба выбирает: без своих исключений (exclude) и без узлов в России."""
    out, seen = [], set()
    excl = [x.lower() for x in (cfg.get("exclude") or []) if x]
    for s, n, nid in sub_nodes(cfg):
        if nid in seen or in_russia(n["name"]) or any(x in n["name"].lower() for x in excl):
            continue
        seen.add(nid)
        ob = n["outbound"]
        out.append({"id": nid, "name": n["name"], "sub": s["name"], "outbound": ob, "host": node_host(ob)})
    return out


def russian_nodes(cfg):
    """Узлы включённых подписок, которые в России, — {id: название}: служба их не берёт никуда."""
    return {nid: n["name"] for _s, n, nid in sub_nodes(cfg) if in_russia(n["name"])}
