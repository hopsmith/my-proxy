#!/usr/bin/env python3
"""my-proxy — локальный прокси на xray-core, который любой ценой держит связь.

Входной файл: сама программа — пакет myproxy/ рядом с ним (карта модулей — myproxy/__init__.py).
По этому пути её запускают команда ~/.local/bin/my-proxy, служба (launchd, systemd) и install.sh.
Все команды: my-proxy help.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))

from myproxy.cli import main  # noqa: E402

if __name__ == "__main__":
    main()
