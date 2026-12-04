"""Установщик: что он пишет в ~/.claude/settings.json — прокси и предел ожидания долгих ответов.
Функция claude_env берётся из install.sh как есть и запускается в bash с выдуманным HOME."""
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from support import ROOT

PROXY = "http://127.0.0.1:13809"
IDLE = {"CLAUDE_STREAM_IDLE_TIMEOUT_MS": "1800000", "API_TIMEOUT_MS": "1800000"}


def claude_env_source():
    text = (ROOT / "install.sh").read_text(encoding="utf-8")
    m = re.search(r"^claude_env\(\) \{.*?^PY\n\}\n", text, re.DOTALL | re.MULTILINE)
    assert m, "в install.sh нет функции claude_env"
    return m.group(0)


class ClaudeEnvTest(unittest.TestCase):
    def setUp(self):
        self.home = Path(tempfile.mkdtemp(prefix="my-proxy-claude-"))
        (self.home / ".claude").mkdir()
        self.conf = self.home / "conf"
        self.conf.mkdir()
        (self.conf / "config.json").write_text(json.dumps({"http_port": 13809}), encoding="utf-8")
        self.settings = self.home / ".claude" / "settings.json"

    def tearDown(self):
        subprocess.run(["rm", "-rf", str(self.home)], check=False)

    def run_env(self, action):
        script = claude_env_source() + f"\nclaude_env {action}\n"
        env = {"HOME": str(self.home), "PATH": "/usr/bin:/bin", "CLAUDE": "1", "PY": sys.executable,
               "CONF_DIR": str(self.conf)}
        p = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True, check=False)
        self.assertEqual(p.returncode, 0, p.stderr)
        return p.stdout

    def write(self, data, mode=0o600):
        self.settings.write_text(json.dumps(data), encoding="utf-8")
        os.chmod(self.settings, mode)

    def read(self):
        return json.loads(self.settings.read_text(encoding="utf-8"))

    def test_install_sets_proxy_and_long_wait(self):
        out = self.run_env("add")
        env = self.read()["env"]
        self.assertEqual(env["HTTPS_PROXY"], PROXY)
        for k, v in IDLE.items():
            self.assertEqual(env[k], v)
        self.assertIn("до 30 минут", out)
        self.assertEqual(os.stat(self.settings).st_mode & 0o777, 0o600)

    def test_upgrade_adds_long_wait_and_keeps_file_mode(self):
        self.write({"env": {"HTTPS_PROXY": PROXY, "HTTP_PROXY": PROXY}, "theme": "dark"})
        self.run_env("upgrade")
        data = self.read()
        self.assertEqual(data["theme"], "dark")
        self.assertEqual(data["env"]["CLAUDE_STREAM_IDLE_TIMEOUT_MS"], "1800000")
        self.assertEqual(os.stat(self.settings).st_mode & 0o777, 0o600)
        self.assertTrue((self.home / ".claude" / "settings.json.bak-my-proxy").exists())

    def test_upgrade_leaves_alone_claude_without_this_proxy(self):
        self.write({"env": {"FOO": "1"}})
        self.assertEqual(self.run_env("upgrade"), "")
        self.assertEqual(self.read(), {"env": {"FOO": "1"}})
        self.assertFalse((self.home / ".claude" / "settings.json.bak-my-proxy").exists())

    def test_user_values_are_kept_and_survive_removal(self):
        self.write({"env": {"HTTPS_PROXY": PROXY, "HTTP_PROXY": PROXY, "CLAUDE_STREAM_IDLE_TIMEOUT_MS": "900000"}})
        self.run_env("upgrade")
        env = self.read()["env"]
        self.assertEqual(env["CLAUDE_STREAM_IDLE_TIMEOUT_MS"], "900000")
        self.assertEqual(env["API_TIMEOUT_MS"], "1800000")
        self.run_env("remove")
        self.assertEqual(self.read(), {"env": {"CLAUDE_STREAM_IDLE_TIMEOUT_MS": "900000"}})

    def test_second_run_changes_nothing(self):
        self.run_env("add")
        first = self.settings.read_text(encoding="utf-8")
        self.assertEqual(self.run_env("add"), "")
        self.assertEqual(self.run_env("upgrade"), "")
        self.assertEqual(self.settings.read_text(encoding="utf-8"), first)


if __name__ == "__main__":
    unittest.main()
