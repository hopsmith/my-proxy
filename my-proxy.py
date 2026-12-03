#!/usr/bin/env python3
"""
my-proxy — локальный HTTP-прокси на xray-core через свой сервер VLESS-REALITY.

  приложение -> 127.0.0.1:13809 (HTTP) -> свой сервер (VLESS + REALITY) -> интернет

Через прокси идут только программы, которым он указан явно
(HTTPS_PROXY=http://127.0.0.1:13809), остальной трафик идёт как обычно.

Команды:
  my-proxy                       запустить (если не работает) и показать краткий статус
  my-proxy --status              подробный статус: xray, проверка api.anthropic.com, выходной IP
  my-proxy --start | --stop | --restart
  my-proxy --ensure              запустить, а если прокси не отвечает — перезапустить
                                 (раз в 10 минут это делает служба; когда всё в порядке, молчит)
  my-proxy --link                vless:// ссылка сервера для телефона и других клиентов
  my-proxy --setup [--server LINK]   первичная настройка (её вызывает install.sh);
                                 LINK — ссылка vless://…?security=reality&… на ваш сервер
  my-proxy --version
  my-proxy --update [latest|vX.Y.Z]   обновиться на следующую подверсию (или на указанную)

Настройки: ~/.config/my-proxy/config.json (другой каталог — переменная MY_PROXY_HOME).
"""
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.parse
from pathlib import Path

VERSION = "1.2.0"
REPO = "hopsmith/my-proxy"

HOME = Path(os.environ.get("MY_PROXY_HOME") or (Path.home() / ".config" / "my-proxy"))
CONFIG = HOME / "config.json"
XRAY_JSON = HOME / "xray.json"
XRAY_LOG = HOME / "xray.log"
XRAY_OUT = HOME / "xray.stdout.log"
PID_FILE = HOME / "xray.pid"
LEGACY = Path.home() / ".config" / "xray" / "tunnel.json"   # настройки старого claude-proxy

DEFAULT_HTTP_PORT = 13809
DEFAULT_FLOW = "xtls-rprx-vision"
# Отпечаток TLS (uTLS), под который маскируется REALITY, если в настройках нет fp.
# chrome DPI в России распознаёт и глушит: поток обрывается после первых килобайт.
# safari проходит.
DEFAULT_FP = "safari"
CHECK_URL = "https://api.anthropic.com/"
IP_URL = "https://api.ipify.org"

SERVER_KEYS = ("name", "address", "port", "uuid", "flow", "sni", "pbk", "sid", "fp")
REQUIRED = ("address", "uuid", "sni", "pbk")
LINK_FORMAT = "vless://UUID@HOST:PORT?security=reality&sni=…&pbk=…&sid=…&fp=…&flow=xtls-rprx-vision&type=tcp#NAME"


# ======================================================================= утилиты

def ts(t=None):
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(t or time.time()))


def read_json(path, default=None):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def write_json(path, data, mode=0o600):
    """Атомарная запись; права 0600 с самого начала: в файлах ключи сервера."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
        f.write("\n")
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def port_open(port, host="127.0.0.1", timeout=0.3):
    s = socket.socket()
    s.settimeout(timeout)
    try:
        s.connect((host, port))
        return True
    except OSError:
        return False
    finally:
        s.close()


def wait_port(port, seconds):
    end = time.time() + seconds
    while not port_open(port):
        if time.time() >= end:
            return False
        time.sleep(0.2)
    return True


def rotate(path, limit=5 * 1024 * 1024):
    try:
        if path.stat().st_size > limit:
            path.replace(path.with_name(path.name + ".1"))
    except OSError:
        pass


def tail(path, n=15):
    try:
        lines = Path(path).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        lines = []
    return "\n".join(lines[-n:]) or "(пусто)"


def _int(v, default):
    try:
        return int(v)
    except (TypeError, ValueError):
        return default


# ======================================================================= настройки

def read_raw():
    """config.json как есть, без значений по умолчанию."""
    raw = read_json(CONFIG, {})
    return raw if isinstance(raw, dict) else {}


def load_config():
    """Настройки со значениями по умолчанию. Не падает: нет сервера — server = None."""
    cfg = read_raw()
    cfg["http_port"] = _int(cfg.get("http_port"), 0) or DEFAULT_HTTP_PORT
    srv = cfg.get("server")
    cfg["server"] = None
    if isinstance(srv, dict) and all(srv.get(k) for k in REQUIRED):
        srv = dict(srv)
        srv["port"] = _int(srv.get("port"), 0) or 443
        if srv.get("flow") is None:
            srv["flow"] = DEFAULT_FLOW
        srv["fp"] = srv.get("fp") or DEFAULT_FP
        srv["sid"] = srv.get("sid") or ""
        srv["name"] = srv.get("name") or srv["address"]
        cfg["server"] = srv
    return cfg


def no_server_text():
    return (f"сервер не настроен ({CONFIG}).\n"
            f"Укажите ссылку на свой сервер VLESS-REALITY:\n  my-proxy --setup --server '{LINK_FORMAT}'")


def need_server():
    cfg = load_config()
    if not cfg["server"]:
        sys.exit(no_server_text())
    return cfg


# ======================================================================= ссылка vless://

def parse_server_link(link):
    """vless://… -> server. В настройки идёт только то, что есть в ссылке:
    чего нет (fp, sid), берётся по умолчанию той версии, что запущена."""
    link = link.strip()
    if not link.lower().startswith("vless://"):
        raise ValueError("нужна ссылка vless://…")
    u = urllib.parse.urlsplit(link)
    q = dict(urllib.parse.parse_qsl(u.query, keep_blank_values=True))
    if q.get("security") != "reality":
        raise ValueError("нужен сервер VLESS-REALITY (security=reality)")
    if (q.get("type") or "tcp") not in ("tcp", "raw"):
        raise ValueError(f"транспорт type={q['type']} не поддерживается, нужен tcp")
    try:
        port = u.port or 443
    except ValueError:
        raise ValueError("неверный порт")
    srv = {"name": urllib.parse.unquote(u.fragment).strip() or u.hostname or "",
           "address": u.hostname or "", "port": port, "uuid": urllib.parse.unquote(u.username or "")}
    for k in ("flow", "sni", "pbk", "sid", "fp"):
        if q.get(k) or (k == "flow" and k in q):     # пустой flow= — осознанно «без flow»
            srv[k] = q[k]
    missing = [k for k in REQUIRED if not srv.get(k)]
    if missing:
        raise ValueError("в ссылке нет: " + ", ".join(missing))
    return srv


def share_link(srv):
    q = urllib.parse.urlencode([("security", "reality"), ("sni", srv["sni"]), ("pbk", srv["pbk"]),
                                ("sid", srv["sid"]), ("fp", srv["fp"]), ("flow", srv["flow"]), ("type", "tcp")])
    host = f"[{srv['address']}]" if ":" in srv["address"] else srv["address"]
    return f"vless://{urllib.parse.quote(srv['uuid'])}@{host}:{srv['port']}?{q}#{urllib.parse.quote(srv['name'])}"


# ======================================================================= конфиг xray

def build_xray_config(cfg):
    srv = cfg["server"]
    return {
        # access: none — не писать на диск каждое соединение (куда ходили программы)
        "log": {"loglevel": "warning", "error": str(XRAY_LOG), "access": "none"},
        # Таймауты. handshake: сервер не ответил на рукопожатие за 8 с — соединение рвётся.
        # connIdle был 10 с и обрывал любой ответ, где 10 с не шли данные (долгий потоковый
        # ответ API, git clone большого репозитория): программа получала «Connection reset by peer».
        # Теперь 300 с (по умолчанию в xray), а мёртвое соединение с сервером ловит TCP keepalive ниже.
        "policy": {"levels": {"0": {"handshake": 8, "connIdle": 300, "uplinkOnly": 5, "downlinkOnly": 10}}},
        "inbounds": [{"tag": "http-in", "listen": "127.0.0.1", "port": cfg["http_port"], "protocol": "http"}],
        # весь трафик уходит в первый исходящий — на сервер
        "outbounds": [
            {"tag": "proxy", "protocol": "vless",
             "settings": {"vnext": [{"address": srv["address"], "port": srv["port"],
                                     "users": [{"id": srv["uuid"], "encryption": "none", "flow": srv["flow"]}]}]},
             "streamSettings": {
                 "network": "tcp", "security": "reality",
                 "realitySettings": {"serverName": srv["sni"], "fingerprint": srv["fp"],
                                     "publicKey": srv["pbk"], "shortId": srv["sid"]},
                 # keepalive: оборванное соединение с сервером видно через ~10 с тишины
                 # и несколько проб, а не через часы
                 "sockopt": {"tcpKeepAliveIdle": 10, "tcpKeepAliveInterval": 3}}},
            {"tag": "direct", "protocol": "freedom"},
        ],
    }


# ======================================================================= xray: процесс

# службы (launchd, systemd) запускают нас без brew в PATH; install.sh кладёт скачанный xray
# в ~/.local/share/my-proxy/bin
XRAY_DIRS = ["/opt/homebrew/bin", "/usr/local/bin", str(Path.home() / ".local/share/my-proxy/bin")]


def xray_bin():
    return shutil.which("xray") or shutil.which("xray", path=":".join(XRAY_DIRS))


def no_xray_text():
    return ("xray не найден ни в PATH, ни в " + ", ".join(XRAY_DIRS) + ".\n"
            "Установите его: запустите install.sh из репозитория my-proxy (он скачает xray) "
            "или brew install xray")


def xray_pids():
    """PID процессов «xray run -c <наш xray.json>». Чужие xray сюда не попадают."""
    try:
        r = subprocess.run(["pgrep", "-f", f"xray run -c {XRAY_JSON}"], capture_output=True, text=True)
    except OSError:
        return []
    me = (os.getpid(), os.getppid())
    return [int(p) for p in r.stdout.split() if p.isdigit() and int(p) not in me]


def xray_pid():
    """PID нашего xray или None. PID-файлу верим, только если это и правда наш xray."""
    pids = xray_pids()
    try:
        pid = int(PID_FILE.read_text().strip())
    except (OSError, ValueError):
        pid = None
    if pid in pids:
        return pid
    return pids[0] if pids else None


def _alive(pid):
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def kill_pids(pids, wait=5.0):
    for p in pids:
        try:
            os.kill(p, signal.SIGTERM)
        except OSError:
            pass
    end = time.time() + wait
    while time.time() < end and any(_alive(p) for p in pids):
        time.sleep(0.1)
    for p in pids:
        if _alive(p):
            try:
                os.kill(p, signal.SIGKILL)
            except OSError:
                pass


def stop_xray():
    """Остановить наш xray: PID из файла и любые другие xray с нашим xray.json. -> [PID]"""
    pids = xray_pids()
    kill_pids(pids)
    try:
        PID_FILE.unlink()
    except OSError:
        pass
    return pids


def start_xray(cfg):
    """Запустить xray с текущими настройками. -> PID. Не вышло — сообщение и выход с кодом 1."""
    xb = xray_bin()
    if not xb:
        sys.exit(no_xray_text())
    port = cfg["http_port"]
    HOME.mkdir(parents=True, exist_ok=True)
    kill_pids(xray_pids())          # xray с нашим конфигом должен быть ровно один
    if port_open(port):
        sys.exit(f"порт 127.0.0.1:{port} занят другой программой (кто: lsof -iTCP:{port} -sTCP:LISTEN).\n"
                 f"Освободите его или поменяйте http_port в {CONFIG}")
    write_json(XRAY_JSON, build_xray_config(cfg))
    rotate(XRAY_LOG)
    rotate(XRAY_OUT)
    out = open(XRAY_OUT, "ab")
    try:
        proc = subprocess.Popen([xb, "run", "-c", str(XRAY_JSON)], stdout=out, stderr=out,
                                stdin=subprocess.DEVNULL, start_new_session=True)
    finally:
        out.close()
    PID_FILE.write_text(f"{proc.pid}\n")
    end = time.time() + 5
    while proc.poll() is None and not port_open(port) and time.time() < end:
        time.sleep(0.1)
    if proc.poll() is not None:
        try:
            PID_FILE.unlink()
        except OSError:
            pass
        sys.exit(f"xray не запустился (код {proc.returncode}). Конец {XRAY_OUT}:\n{tail(XRAY_OUT)}")
    if not port_open(port):
        print(f"xray запущен (PID {proc.pid}), но порт {port} пока не отвечает — см. {XRAY_LOG}")
    return proc.pid


# ======================================================================= команды

def via_proxy(port, url, *extra):
    """curl через наш прокси. -> (ok, stdout, конец stderr)"""
    try:
        r = subprocess.run(["curl", "-sS", "--max-time", "15", "-x", f"http://127.0.0.1:{port}", *extra, url],
                           capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as e:
        return False, "", str(e)
    return r.returncode == 0, r.stdout.strip(), (r.stderr or "").strip()[-120:]


def cmd_status(cfg, full=False, started=False):
    srv, port = cfg["server"], cfg["http_port"]
    pid = xray_pid()
    if pid:
        print(f"my-proxy {VERSION} — xray {'запущен' if started else 'работает'} (PID {pid}), "
              f"прокси http://127.0.0.1:{port}")
    else:
        print(f"my-proxy {VERSION} — xray НЕ работает. Запустить: my-proxy --start")
    print(f"Сервер: {srv['name']} — {srv['address']}:{srv['port']}")
    if not full:
        return
    print(f"Отпечаток TLS (fp): {srv['fp']}")
    if not pid:
        return
    ok, out, err = via_proxy(port, CHECK_URL, "-o", "/dev/null", "-w", "%{http_code} %{time_total}")
    code, _, sec = out.partition(" ")
    if ok and code not in ("", "000"):
        print(f"Проверка {CHECK_URL} через прокси: HTTP {code} за {sec[:4]} с")
    else:
        print(f"Проверка {CHECK_URL} через прокси: FAIL ({err or 'нет ответа'})")
        print(f"  журнал xray: {XRAY_LOG}")
    ok, out, err = via_proxy(port, IP_URL)
    if ok and out:
        print(f"Выходной IP: {out}" + ("  (адрес сервера)" if out == srv["address"] else ""))
    else:
        print(f"Выходной IP: не удалось узнать ({err or 'нет ответа'})")


def cmd_start():
    cfg = need_server()
    started = False
    if not xray_pid():
        start_xray(cfg)
        started = True
    cmd_status(cfg, started=started)


def cmd_restart():
    cfg = need_server()
    stop_xray()
    start_xray(cfg)
    cmd_status(cfg, started=True)


def cmd_stop():
    pids = stop_xray()
    print(f"xray остановлен (PID {', '.join(map(str, pids))})" if pids else "xray не был запущен")
    if not load_config()["server"]:
        print(no_server_text())


def cmd_ensure():
    """Для службы, раз в 10 минут. Всё в порядке — молчим; xray нет — запускаем;
    xray есть, но порт не отвечает — перезапускаем."""
    cfg = need_server()
    port = cfg["http_port"]
    pid = xray_pid()
    if pid and wait_port(port, 3):
        return
    if pid:
        stop_xray()
    new = start_xray(cfg)
    if pid:
        print(f"{ts()} xray (PID {pid}) не отвечал на 127.0.0.1:{port} — перезапущен (PID {new})")
    else:
        print(f"{ts()} xray не работал — запущен (PID {new})")


def cmd_setup(args):
    """my-proxy --setup [--server LINK]"""
    srv = None
    if "--server" in args:
        i = args.index("--server")
        try:
            srv = parse_server_link(args[i + 1] if i + 1 < len(args) else "")
        except ValueError as e:
            sys.exit(f"не понял ссылку: {e}\nНужна такая: {LINK_FORMAT}")
    raw = read_raw()
    if not CONFIG.exists() and LEGACY.exists():
        old = read_json(LEGACY, {})
        old = old if isinstance(old, dict) else {}
        if old.get("address") and old.get("uuid"):
            raw["server"] = {k: old[k] for k in SERVER_KEYS if k in old}
        if _int(old.get("local_http_port"), 0):
            raw["http_port"] = _int(old["local_http_port"], 0)
        if raw:
            print(f"перенёс настройки старого claude-proxy из {LEGACY}")
    if srv:
        raw["server"] = srv
    raw.setdefault("http_port", DEFAULT_HTTP_PORT)
    write_json(CONFIG, raw)
    cfg = load_config()
    print(f"настройки: {CONFIG}")
    if not cfg["server"]:
        print(no_server_text())
        return
    print(f"сервер: {cfg['server']['name']} — {cfg['server']['address']}:{cfg['server']['port']}")
    if xray_pid():
        print("xray уже работает — чтобы он взял новые настройки: my-proxy --restart")


def cmd_service_spec():
    print(json.dumps({"mode": "interval", "args": ["--ensure"], "interval": 600}))


# ---------------------------------------------------------------- версии и обновление

def parse_ver(s):
    m = re.match(r"v?(\d+)\.(\d+)\.(\d+)$", str(s).strip())
    return tuple(int(x) for x in m.groups()) if m else None


def vstr(v):
    return "v%d.%d.%d" % v


def github(path, binary=False, timeout=30):
    """Запрос к GitHub: напрямую, потом через свой прокси."""
    cfg = load_config()
    url = path if path.startswith("http") else f"https://api.github.com/repos/{REPO}/{path}"
    tries = [["--noproxy", "*"]]
    if port_open(cfg["http_port"]):
        tries.append(["-x", f"http://127.0.0.1:{cfg['http_port']}"])
    for extra in tries:
        r = subprocess.run(["curl", "-fsSL", "--connect-timeout", "10", "--max-time", str(timeout),
                            "-A", f"my-proxy/{VERSION}", *extra, url], capture_output=True)
        if r.returncode == 0:
            return r.stdout if binary else r.stdout.decode()
    return None


def remote_versions():
    raw = github("tags?per_page=100")
    if not raw:
        return None
    try:
        return sorted({parse_ver(t["name"]) for t in json.loads(raw) if parse_ver(t.get("name", ""))})
    except (ValueError, TypeError, KeyError):
        return None


UPDATE_CMD = "my-proxy --update"


def _die(msg):
    sys.exit(msg)


def cmd_version():
    print(f"my-proxy {VERSION}")
    vs = remote_versions()
    if not vs:
        print("не удалось проверить обновления (GitHub недоступен)")
        return
    cur = parse_ver(VERSION)
    nxt = [v for v in vs if v[0] == cur[0] and v > cur]
    newer = [v for v in vs if v[0] > cur[0]]
    print(f"доступна следующая подверсия {vstr(nxt[0])}: {UPDATE_CMD}" if nxt else f"это последняя подверсия V{cur[0]}")
    if newer:
        print(f"есть новая версия V{newer[-1][0]} ({vstr(newer[-1])}) — крупное обновление, многое меняется.\n"
              f"  перейти: {UPDATE_CMD} {vstr(newer[-1])} (сначала покажу, что изменится, и спрошу подтверждение)")


def changelog_section(src, ver):
    """Раздел CHANGELOG.md скачанной версии про неё саму."""
    try:
        text = (src / "CHANGELOG.md").read_text(encoding="utf-8")
    except OSError:
        return ""
    m = re.search(r"(?ms)^## " + re.escape(vstr(ver)) + r"\b.*?(?=^## v|\Z)", text)
    return m.group(0).strip() if m else ""


def confirm_major(cur, want, src, yes):
    """Переход между версиями (V1 ↔ V2) — только осознанно: показать, что изменится, и спросить."""
    print()
    if want[0] > cur[0]:
        print(f"Это переход с V{cur[0]} на V{want[0]} — крупное обновление, многое изменится.")
        sec = changelog_section(src, want)
        if sec:
            print()
            print(sec)
    else:
        print(f"Это переход на старую версию V{want[0]}: возможности V{cur[0]} пропадут, настройки сохранятся.")
    print()
    print(f"Вернуться можно так же: {UPDATE_CMD} {vstr(cur)}")
    if yes:
        return True
    if not sys.stdin.isatty():
        print(f"нужно подтверждение: {UPDATE_CMD} {vstr(want)} --yes")
        return False
    try:
        ans = input(f"Чтобы перейти на V{want[0]}, введите v{want[0]} (Enter — отмена): ").strip().lower()
    except EOFError:
        ans = ""
    return ans in (f"v{want[0]}", str(want[0]))


def cmd_update(target=None, yes=False):
    """Без аргумента — следующая подверсия той же версии. Другая версия — только явно и с подтверждением."""
    cur = parse_ver(VERSION)
    vs = remote_versions()
    if not vs:
        _die("не удалось получить список версий с GitHub")
    if target in (None, "", "next"):
        nxt = [v for v in vs if v[0] == cur[0] and v > cur]
        if not nxt:
            newer = [v for v in vs if v[0] > cur[0]]
            print(f"у вас последняя подверсия V{cur[0]} ({VERSION}).")
            if newer:
                print(f"Есть V{newer[-1][0]} — крупное обновление: {UPDATE_CMD} {vstr(newer[-1])} "
                      f"(сначала покажу, что изменится, и спрошу подтверждение)")
            return
        want = nxt[0]
    elif target == "latest":
        want = vs[-1]
    else:
        want = parse_ver(target)
        if want not in vs:
            _die(f"нет версии {target}. Есть: {', '.join(vstr(v) for v in vs)}")
    if want == cur:
        print(f"уже стоит {VERSION}")
        return
    tag = vstr(want)
    data = github(f"https://codeload.github.com/{REPO}/tar.gz/refs/tags/{tag}", binary=True, timeout=120)
    if not data:
        _die("не удалось скачать архив версии")
    tmp = Path(tempfile.mkdtemp(prefix="my-proxy-update-"))
    try:
        arc = tmp / "src.tar.gz"
        arc.write_bytes(data)
        with tarfile.open(arc) as t:
            for m in t.getmembers():
                if m.name.startswith("/") or ".." in Path(m.name).parts or m.issym() or m.islnk():
                    _die("подозрительный архив — обновление отменено")
            t.extractall(tmp)
        src = next(p for p in tmp.iterdir() if p.is_dir())
        if want[0] != cur[0] and not confirm_major(cur, want, src, yes):
            print("отменено, ничего не менял")
            return
        print(f"обновляю {VERSION} → {tag} …")
        r = subprocess.run(["bash", str(src / "install.sh"), "--upgrade", "--from-dir", str(src)])
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    sys.exit(r.returncode)


# ======================================================================= main

def main():
    a = sys.argv[1:]
    if "-h" in a or "--help" in a:
        print(__doc__)
    elif "--version" in a or "-V" in a:
        cmd_version()
    elif "--update" in a:
        i = a.index("--update")
        rest = [x for x in a[i + 1:] if x not in ("--yes", "-y")]
        cmd_update(rest[0] if rest else None, yes="--yes" in a or "-y" in a)
    elif "--service-spec" in a:
        cmd_service_spec()
    elif "--setup" in a:
        cmd_setup(a[a.index("--setup") + 1:])
    elif not a or "--start" in a:
        cmd_start()
    elif "--status" in a:
        cmd_status(need_server(), full=True)
    elif "--stop" in a:
        cmd_stop()
    elif "--restart" in a:
        cmd_restart()
    elif "--ensure" in a:
        cmd_ensure()
    elif "--link" in a:
        print(share_link(need_server()["server"]))
    else:
        print(__doc__)


if __name__ == "__main__":
    main()
