"""Оформление и ввод в терминале: ошибка для пользователя (UserError), цвета, длительности и размеры,
вопросы и подтверждения, выбор из списка стрелками."""
import os
import select
import shutil
import sys
import termios
import time
import tty


class UserError(Exception):
    pass


def fail(msg):
    raise UserError(msg)


def _color_on():
    return sys.stdout.isatty() and not os.environ.get("NO_COLOR") and os.environ.get("TERM") != "dumb"


def paint(text, style):
    if not _color_on():
        return str(text)
    code = {"ok": "32", "bad": "31", "warn": "33", "b": "1", "dim": "2", "acc": "36"}[style]
    return f"\033[{code}m{text}\033[0m"


def dot(ok):
    return paint("●", "ok" if ok else "bad")


def width():
    return shutil.get_terminal_size((100, 24)).columns


def short(s, n):
    s = str(s)
    return s if len(s) <= n else s[:max(1, n - 1)] + "…"


def plural(n, one, few, many):
    """Слово при числе: plural(n, "узел", "узла", "узлов")."""
    n = abs(int(n))
    if n % 10 == 1 and n % 100 != 11:
        return one
    return few if 2 <= n % 10 <= 4 and not 12 <= n % 100 <= 14 else many


def fmt_dur(d):
    d = int(max(0, d))
    if d < 90:
        return f"{d} с"
    if d < 5400:
        return f"{d // 60} мин"
    if d < 2 * 86400:
        return f"{d // 3600} ч"
    return f"{d // 86400} дн."


def fmt_age(t):
    return fmt_dur(time.time() - t) if t else "—"


def fmt_bytes(n):
    n = float(n or 0)
    for unit in ("Б", "КБ", "МБ", "ГБ"):
        if n < 1024:
            return f"{n:.0f} {unit}" if unit in ("Б", "КБ") else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} ТБ"


def need(args, i, usage):
    if len(args) <= i or not args[i]:
        fail(usage)
    return args[i]


def ask(prompt, default=""):
    try:
        v = input(f"{prompt}" + (f" [{default}]" if default else "") + ": ").strip()
    except EOFError:
        return default
    return v or default


def confirm(prompt, default=False):
    v = ask(prompt + (" [Y/n]" if default else " [y/N]")).lower()
    return default if not v else v in ("y", "yes", "д", "да")


def pause():
    if sys.stdin.isatty():
        ask(paint("Enter — назад", "dim"))


def choose(title, items, pos=0):
    """Выбор из списка: ↑↓ и Enter, 1–9 — сразу, q/Esc/← — назад. -> индекс или None."""
    if not items:
        return None
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        print(title)
        for k, it in enumerate(items, 1):
            print(f"  {k}. {it}")
        a = ask("номер (Enter — назад)")
        return int(a) - 1 if a.isdigit() and 0 < int(a) <= len(items) else None
    fd = sys.stdin.fileno()
    old = termios.tcgetattr(fd)
    w = width() - 6
    drawn = 0
    pos = max(0, min(pos, len(items) - 1))

    def draw():
        nonlocal drawn
        rows = [paint(short(title, w + 4), "b")]
        for k, it in enumerate(items):
            line = short((f"{k + 1}. " if k < 9 else "   ") + it, w)
            rows.append(paint("› " + line, "acc") if k == pos else "  " + line)
        rows.append(paint("↑↓ и Enter — выбрать · 1–9 — сразу · q — назад", "dim"))
        sys.stdout.write((f"\033[{drawn}F" if drawn else "") + "\033[J" + "\n".join(rows) + "\n")
        sys.stdout.flush()
        drawn = len(rows)

    def key():
        ch = os.read(fd, 1)
        if ch == b"\x1b" and select.select([fd], [], [], 0.05)[0]:
            ch += os.read(fd, 2)
        return ch

    try:
        tty.setcbreak(fd)
        sys.stdout.write("\033[?25l")
        draw()
        while True:
            k = key()
            if k in (b"\x1b[A", b"k"):
                pos = (pos - 1) % len(items)
            elif k in (b"\x1b[B", b"j"):
                pos = (pos + 1) % len(items)
            elif k in (b"\r", b"\n", b"\x1b[C", b" "):
                return pos
            elif k in (b"q", b"Q", b"\x1b", b"\x1b[D", b"\x04"):
                return None
            elif k.isdigit() and 0 < int(k) <= min(9, len(items)):
                return int(k) - 1
            draw()
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old)
        sys.stdout.write((f"\033[{drawn}F\033[J" if drawn else "") + "\033[?25h")
        sys.stdout.flush()
