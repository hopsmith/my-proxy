"""Процесс xray: где лежит программа, запуск, поиск и остановка процессов, проверка конфига (xray -test);
XrayAPI — команды работающему xray (исходящие, состояние балансировщика, добавить и убрать)."""
import json
import os
import re
import shutil
import signal
import subprocess
import tempfile
import threading
import time
from pathlib import Path

from .const import HOME
from .util import _alive


def xray_bin():
    extra = ":".join(["/opt/homebrew/bin", "/usr/local/bin", str(Path.home() / ".local/share/my-proxy/bin")])
    return shutil.which("xray") or shutil.which("xray", path=extra)


class XrayAPI:
    def __init__(self, cfg):
        self.addr = f"127.0.0.1:{cfg['api_port']}"
        self.lock = threading.Lock()

    def call(self, cmd, *args, payload=None, timeout=10):
        argv = [xray_bin(), "api", cmd, "-s", self.addr, *args]
        tmp = None
        if payload is not None:
            fd, tmp = tempfile.mkstemp(prefix="api-", suffix=".json", dir=str(HOME))
            with os.fdopen(fd, "w") as f:
                json.dump(payload, f)
            argv.append(tmp)
        try:
            with self.lock:
                r = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
            return r.returncode == 0, (r.stdout or "") + (r.stderr or "")
        except (subprocess.TimeoutExpired, OSError) as e:
            return False, str(e)
        finally:
            if tmp:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass

    def alive(self):
        return self.call("lso", timeout=4)[0]

    def tags(self):
        ok, out = self.call("lso", timeout=6)
        return re.findall(r'"tag":\s*"([^"]+)"', out) if ok else None

    def selects(self, balancer):
        """Какие туннели балансировщик считает годными сейчас (пусто — все упали)."""
        ok, out = self.call("bi", balancer, timeout=5)
        if not ok:
            return None
        sel, on = [], False
        for line in out.splitlines():
            if "Selects:" in line:
                on = True
                continue
            if on:
                if line.strip().startswith("-"):
                    break
                parts = line.split()
                if len(parts) >= 2 and parts[1].startswith(("p-", "fb")):
                    sel.append(parts[1])
        return sel


def xray_pids(config_path):
    r = subprocess.run(["pgrep", "-f", f"xray run -c {config_path}"], capture_output=True, text=True)
    return [int(p) for p in r.stdout.split() if p.isdigit()]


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


def start_xray(config_path, out_path):
    out = open(out_path, "ab")
    try:
        return subprocess.Popen([xray_bin(), "run", "-c", str(config_path)], stdout=out, stderr=out,
                                stdin=subprocess.DEVNULL, start_new_session=True)
    finally:
        out.close()


def xray_config_ok(cfg_dict):
    """xray -test: годится ли конфиг (для отсева узлов, которые этот xray не понимает)."""
    fd, path = tempfile.mkstemp(prefix="chk-", suffix=".json", dir=str(HOME))
    with os.fdopen(fd, "w") as f:
        json.dump(cfg_dict, f)
    try:
        r = subprocess.run([xray_bin(), "run", "-test", "-c", path], capture_output=True, text=True, timeout=20)
        return r.returncode == 0
    except subprocess.TimeoutExpired:
        return False
    finally:
        os.unlink(path)
