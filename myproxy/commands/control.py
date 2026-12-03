"""Команды my-proxy start, stop, restart (и ensure — для cron): запуск и остановка службы."""
import time

from ..const import CONFIG, HOME, KEEP_XRAY, TEST_JSON, XRAY_JSON
from ..longcheck import kill_long_xrays
from ..service import daemon_pid, restart_keep_xray, service_kind, svc
from ..ui import fail
from ..xray import kill_pids, xray_pids
from .status import cmd_short


def cmd_start(quiet=False):
    if daemon_pid():
        if not quiet:
            cmd_short()
        return
    if not CONFIG.exists():
        fail("нет настроек: my-proxy setup --interactive (или запустите install.sh)")
    svc("start")
    for _ in range(40):
        if daemon_pid():
            break
        time.sleep(0.25)
    if not daemon_pid():
        fail(f"служба не запустилась — см. my-proxy logs и {HOME / 'service.log'}")
    if not quiet:
        print("служба запущена; первая проверка узлов займёт до минуты (my-proxy logs -f)")


def cmd_stop():
    KEEP_XRAY.unlink(missing_ok=True)
    svc("stop")
    for _ in range(40):
        if not daemon_pid():
            break
        time.sleep(0.25)
    kill_pids(xray_pids(XRAY_JSON) + xray_pids(TEST_JSON))
    kill_long_xrays()
    print("остановлено" + (" (снова запустится при входе в систему или по my-proxy start)" if service_kind() != "manual" else ""))


def cmd_restart():
    if not daemon_pid():
        cmd_start()
        return
    restart_keep_xray()
    cmd_short()
