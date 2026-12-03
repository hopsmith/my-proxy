"""Команды my-proxy version и update: версии на GitHub, обновление на следующую подверсию, переход
между версиями (V1 ↔ V2) — только явно и с подтверждением. Новую версию ставит install.sh
из её же архива."""
import json
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

from .. import VERSION
from ..config import load_config
from ..const import REPO
from ..ui import fail
from ..util import port_open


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


UPDATE_CMD = "my-proxy update"


def _die(msg):
    fail(msg)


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
