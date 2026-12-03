"""Общие мелочи: время для журнала, журнал решений my-proxy.log, чтение и надёжная запись JSON,
копия структуры, короткие имена, свободен ли порт и отвечает ли он, жив ли процесс."""
import json
import os
import re
import socket
import sys
import threading
import time
from pathlib import Path

from .const import HOME, LOG_FILE


def ts(t=None):
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(t or time.time()))


_log_lock = threading.Lock()


def log(msg):
    line = f"{ts()} {msg}\n"
    with _log_lock:
        try:
            HOME.mkdir(parents=True, exist_ok=True)
            if LOG_FILE.exists() and LOG_FILE.stat().st_size > 5 * 1024 * 1024:
                LOG_FILE.replace(HOME / "my-proxy.log.1")
            with open(LOG_FILE, "a", encoding="utf-8") as f:
                f.write(line)
        except OSError:
            pass
    if os.environ.get("MY_PROXY_VERBOSE"):
        sys.stderr.write(line)


def read_json(path, default=None):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def write_json(path, data, mode=0o600):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
        f.write("\n")
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def deep(o):
    return json.loads(json.dumps(o))


def slug(s, allow_dash=True):
    pat = r"[^a-z0-9_-]+" if allow_dash else r"[^a-z0-9_]+"
    return re.sub(pat, "-" if allow_dash else "_", str(s).lower()).strip("-_")[:24] or "x"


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


def port_free(port):
    s = socket.socket()
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", port))
        return True
    except OSError:
        return False
    finally:
        s.close()


def _alive(pid):
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False
