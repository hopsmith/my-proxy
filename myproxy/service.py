"""Управление службой снаружи: launchd на macOS, systemd --user на Linux или вручную (отдельный
экземпляр с MY_PROXY_HOME); запуск, остановка, перезапуск без остановки xray, PID службы и сигналы ей."""
import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

from .const import HOME, KEEP_XRAY, LAUNCHD_LABEL, PID_FILE, SYSTEMD_UNIT
from .ui import paint
from .util import _alive


def daemon_pid():
    try:
        pid = int(PID_FILE.read_text().strip())
    except (OSError, ValueError):
        return None
    if not _alive(pid):
        return None
    r = subprocess.run(["ps", "-p", str(pid), "-o", "command="], capture_output=True, text=True)
    return pid if "my-proxy" in r.stdout and "--daemon" in r.stdout else None


def launchd_plist():
    return Path.home() / "Library" / "LaunchAgents" / f"{LAUNCHD_LABEL}.plist"


def systemd_unit():
    return Path.home() / ".config" / "systemd" / "user" / SYSTEMD_UNIT


def service_kind():
    if os.environ.get("MY_PROXY_HOME") and not os.environ.get("MY_PROXY_LABEL"):
        return "manual"                       # отдельный экземпляр (тесты): системную службу не трогаем
    if sys.platform == "darwin" and launchd_plist().exists():
        return "launchd"
    if shutil.which("systemctl") and systemd_unit().exists():
        return "systemd"
    return "manual"


def svc(action):
    kind = service_kind()
    uid = os.getuid()
    if kind == "launchd":
        dom, target = f"gui/{uid}", f"gui/{uid}/{LAUNCHD_LABEL}"
        if action == "start":
            subprocess.run(["launchctl", "bootstrap", dom, str(launchd_plist())], capture_output=True)
            subprocess.run(["launchctl", "kickstart", target], capture_output=True)
        elif action == "stop":
            subprocess.run(["launchctl", "bootout", target], capture_output=True)
        elif action == "restart":
            r = subprocess.run(["launchctl", "kickstart", "-k", target], capture_output=True)
            if r.returncode != 0:
                subprocess.run(["launchctl", "bootstrap", dom, str(launchd_plist())], capture_output=True)
    elif kind == "systemd":
        subprocess.run(["systemctl", "--user", action, SYSTEMD_UNIT], capture_output=True)
    else:
        pid = daemon_pid()
        if action in ("stop", "restart") and pid:
            os.kill(pid, signal.SIGTERM)
            for _ in range(100):
                if not _alive(pid):
                    break
                time.sleep(0.1)
        if action in ("start", "restart") and not daemon_pid():
            HOME.mkdir(parents=True, exist_ok=True)
            out = open(HOME / "daemon.out.log", "ab")
            program = Path(__file__).resolve().parent.parent / "my-proxy.py"   # входной файл рядом с пакетом
            subprocess.Popen([sys.executable, str(program), "--daemon"], stdout=out, stderr=out,
                             stdin=subprocess.DEVNULL, start_new_session=True)


def signal_daemon(sig):
    pid = daemon_pid()
    if pid:
        os.kill(pid, sig)
        return True
    return False


def notify_daemon(what="применяет изменения"):
    if signal_daemon(signal.SIGHUP):
        print(paint(f"служба {what} (my-proxy logs -f — посмотреть)", "dim"))
    else:
        print(paint("служба не работает — изменения применятся при запуске (my-proxy start)", "dim"))


def restart_keep_xray():
    HOME.mkdir(parents=True, exist_ok=True)
    KEEP_XRAY.touch()
    svc("restart")
    for _ in range(40):
        time.sleep(0.25)
        if daemon_pid():
            break
