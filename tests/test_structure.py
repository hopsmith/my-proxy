"""Устройство пакета: у каждого модуля есть docstring, импорты идут только сверху вниз по карте из
myproxy/__init__.py, внутри функций ничего не импортируется (служба не догружает модули после обновления файлов),
синтаксис — Python 3.8, входной файл работает, версия совпадает с CHANGELOG, в репозитории нет ссылок (symlink)."""
import ast
import json
import os
import re
import subprocess
import sys
import unittest

from support import HOME, ROOT

import myproxy
from myproxy import cli

PKG = ROOT / "myproxy"


def modules():
    """{'commands.status': путь} — все модули пакета, кроме __init__.py."""
    out = {}
    for path in sorted(PKG.rglob("*.py")):
        if path.name != "__init__.py" and "__pycache__" not in path.parts:
            out[".".join(path.relative_to(PKG).with_suffix("").parts)] = path
    return out


def documented_order():
    return re.findall(r"^  ([a-z_]+(?:\.[a-z_]+)?)\s{2,}", myproxy.__doc__, re.M)


def internal_imports(key, path):
    package = ["myproxy"] + key.split(".")[:-1]
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.ImportFrom) and node.level:
            base = package[:len(package) - node.level + 1]
            yield ".".join((base + (node.module.split(".") if node.module else []))[1:])
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.split(".")[0] == "myproxy":
                    yield alias.name.partition(".")[2]


class Layout(unittest.TestCase):
    def test_every_module_has_a_docstring(self):
        for path in sorted(PKG.rglob("*.py")) + [ROOT / "my-proxy.py"]:
            with self.subTest(path=path.name):
                self.assertTrue(ast.get_docstring(ast.parse(path.read_text(encoding="utf-8"))))

    def test_map_lists_every_module_once(self):
        order = documented_order()
        self.assertEqual(len(order), len(set(order)))
        self.assertEqual(sorted(order), sorted(modules()))

    def test_imports_go_top_down(self):
        order = documented_order()
        mods = modules()
        for idx, key in enumerate(order):
            for target in internal_imports(key, mods[key]):
                with self.subTest(module=key, imports=target):
                    self.assertTrue(target == "" or target in order[:idx],
                                    f"{key} импортирует {target}, а тот не выше по карте")

    def test_no_imports_inside_functions(self):
        for path in sorted(PKG.rglob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            top = {id(n) for n in tree.body}
            nested = [n.lineno for n in ast.walk(tree)
                      if isinstance(n, (ast.Import, ast.ImportFrom)) and id(n) not in top]
            self.assertEqual(nested, [], f"{path.relative_to(ROOT)}: импорт внутри функции/класса")

    def test_python38_syntax(self):
        for path in sorted(PKG.rglob("*.py")) + sorted((ROOT / "tests").glob("*.py")) + [ROOT / "my-proxy.py"]:
            with self.subTest(path=str(path.relative_to(ROOT))):
                ast.parse(path.read_text(encoding="utf-8"), feature_version=(3, 8))

    def test_no_symlinks(self):
        # прежние версии (my-proxy update в 1.x и 2.0.0) не ставят архив, в котором есть ссылки
        for dirpath, dirnames, filenames in os.walk(ROOT):
            dirnames[:] = [d for d in dirnames if not d.startswith(".") and d != "__pycache__"]
            for name in dirnames + filenames:
                self.assertFalse(os.path.islink(os.path.join(dirpath, name)), os.path.join(dirpath, name))

    def test_version_matches_changelog(self):
        text = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertEqual(re.search(r"^## v(\d+\.\d+\.\d+)", text, re.M).group(1), myproxy.VERSION)


class Entry(unittest.TestCase):
    """Входной файл my-proxy.py — только команды, которые ничего не запускают."""

    def run_entry(self, *args):
        env = dict(os.environ, MY_PROXY_HOME=str(HOME))
        env.pop("MY_PROXY_LABEL", None)
        return subprocess.run([sys.executable, str(ROOT / "my-proxy.py"), *args], capture_output=True, text=True,
                              env=env, timeout=60, cwd=str(HOME))

    def test_help(self):
        for flag in ("help", "--help", "-h"):
            r = self.run_entry(flag)
            self.assertEqual((r.returncode, r.stderr), (0, ""))
            self.assertEqual(r.stdout, cli.HELP.strip("\n") + "\n")

    def test_service_spec(self):
        r = self.run_entry("service-spec")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout), {"mode": "daemon", "args": ["--daemon"]})

    def test_unknown_command(self):
        r = self.run_entry("frobnicate")
        self.assertEqual(r.returncode, 1)
        self.assertIn("неизвестная команда", r.stderr)


if __name__ == "__main__":
    unittest.main()
