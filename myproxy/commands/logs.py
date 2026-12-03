"""Команда my-proxy logs [-f] [N]: журнал решений службы с подсветкой; -f — следить. Названия узлов
на экране — без эмодзи (файл журнала не меняется)."""
import time

from ..const import LOG_FILE
from ..names import safe_text
from ..ui import paint


def color_log(line):
    shown = safe_text(line)
    if "EPISODE START" in line or "не прошла" in line or "не запустился" in line:
        return paint(shown, "bad")
    if "EPISODE END" in line or "снова" in line:
        return paint(shown, "ok")
    if "⚠" in line or "не обновилась" in line or "не удалось" in line or "выход:" in line:
        return paint(shown, "warn")
    return shown


def cmd_logs(args):
    n = next((int(x) for x in args if x.isdigit()), 40)
    try:
        lines = LOG_FILE.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        lines = []
    for line in lines[-n:]:
        print(color_log(line))
    if not lines:
        print("журнал пуст")
    if "-f" in args or "--follow" in args:
        pos = LOG_FILE.stat().st_size if LOG_FILE.exists() else 0
        try:
            while True:
                time.sleep(1)
                if not LOG_FILE.exists():
                    continue
                size = LOG_FILE.stat().st_size
                if size < pos:
                    pos = 0
                if size > pos:
                    with open(LOG_FILE, encoding="utf-8", errors="replace") as f:
                        f.seek(pos)
                        chunk = f.read()
                        pos = f.tell()
                    for line in chunk.splitlines():
                        print(color_log(line), flush=True)
        except KeyboardInterrupt:
            print()
