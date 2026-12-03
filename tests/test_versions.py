"""Версии и обновление (myproxy.commands.update): разбор версий, раздел CHANGELOG, выбор версии без сети."""
import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from support import HOME

from myproxy.commands import update
from myproxy.ui import UserError


class Parse(unittest.TestCase):
    def test_parse_ver(self):
        self.assertEqual(update.parse_ver("v2.0.0"), (2, 0, 0))
        self.assertEqual(update.parse_ver(" 10.20.30 "), (10, 20, 30))
        for bad in ("v2.0", "x", "v2.0.0-rc1", "", None, 2):
            self.assertIsNone(update.parse_ver(bad))
        self.assertEqual(update.vstr((2, 1, 0)), "v2.1.0")
        self.assertLess(update.parse_ver("v2.9.0"), update.parse_ver("v2.10.0"))      # числа, а не строки

    def test_changelog_section(self):
        with tempfile.TemporaryDirectory(dir=str(HOME)) as d:
            Path(d, "CHANGELOG.md").write_text("# Изменения\n\n## v2.1.0 — 2026-12-03\n\nновое\n\n### Подраздел\n\n"
                                               "x\n\n## v2.0.0\n\nстарое\n", encoding="utf-8")
            self.assertEqual(update.changelog_section(Path(d), (2, 1, 0)),
                             "## v2.1.0 — 2026-12-03\n\nновое\n\n### Подраздел\n\nx")
            self.assertEqual(update.changelog_section(Path(d), (2, 0, 0)), "## v2.0.0\n\nстарое")
            self.assertEqual(update.changelog_section(Path(d), (1, 0, 0)), "")
            self.assertEqual(update.changelog_section(Path(d, "нет"), (2, 1, 0)), "")


def tags(*names):
    return json.dumps([{"name": n} for n in names])


class Choose(unittest.TestCase):
    """Какую версию предлагать и ставить — GitHub подменён, ничего не скачивается."""

    def run_cmd(self, fn, *args, remote=None, github=None):
        out = io.StringIO()
        with mock.patch.object(update, "VERSION", "2.1.0"), \
                mock.patch.object(update, "remote_versions", lambda: remote), \
                mock.patch.object(update, "github", lambda *a, **k: github), contextlib.redirect_stdout(out):
            fn(*args)
        return out.getvalue()

    def test_remote_versions(self):
        with mock.patch.object(update, "github", lambda *a, **k: tags("v2.0.0", "v1.2.0", "junk", "v2.0.0", "2.1.0")):
            self.assertEqual(update.remote_versions(), [(1, 2, 0), (2, 0, 0), (2, 1, 0)])
        with mock.patch.object(update, "github", lambda *a, **k: None):
            self.assertIsNone(update.remote_versions())
        with mock.patch.object(update, "github", lambda *a, **k: "{broken"):
            self.assertIsNone(update.remote_versions())

    def test_version_suggests_next_subversion_and_mentions_major(self):
        text = self.run_cmd(update.cmd_version, remote=[(1, 2, 0), (2, 1, 0), (2, 2, 0), (2, 3, 0), (3, 0, 0)])
        self.assertIn("my-proxy 2.1.0", text)
        self.assertIn("доступна следующая подверсия v2.2.0", text)
        self.assertIn("V3 (v3.0.0)", text)
        self.assertIn("последняя подверсия V2", self.run_cmd(update.cmd_version, remote=[(2, 0, 0), (2, 1, 0)]))
        self.assertIn("не удалось проверить", self.run_cmd(update.cmd_version, remote=None))

    def test_update_decisions(self):
        self.assertIn("последняя подверсия V2", self.run_cmd(update.cmd_update, remote=[(2, 0, 0), (2, 1, 0)]))
        self.assertIn("уже стоит 2.1.0", self.run_cmd(update.cmd_update, "v2.1.0", remote=[(2, 1, 0)]))
        with self.assertRaises(UserError):
            self.run_cmd(update.cmd_update, "v9.9.9", remote=[(2, 1, 0)])
        with self.assertRaises(UserError):
            self.run_cmd(update.cmd_update, remote=None)
        with self.assertRaisesRegex(UserError, "скачать"):            # дошло до скачивания следующей подверсии
            self.run_cmd(update.cmd_update, remote=[(2, 1, 0), (2, 1, 1), (2, 2, 0)], github=None)
        with self.assertRaisesRegex(UserError, "скачать"):
            self.run_cmd(update.cmd_update, "latest", remote=[(2, 1, 0), (3, 0, 0)], github=None)


if __name__ == "__main__":
    unittest.main()
