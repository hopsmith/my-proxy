"""Общее для тестов: свой пустой MY_PROXY_HOME (тесты не трогают настоящий ~/.config/my-proxy и службу),
корень репозитория в sys.path и выдуманные данные. Импортировать раньше myproxy.

Запуск: python3 -m unittest discover -s tests -v
"""
import atexit
import base64
import json
import os
import shutil
import sys
import tempfile
from pathlib import Path

if "myproxy.const" in sys.modules:
    raise RuntimeError("support нужно импортировать раньше myproxy: пути считаются при импорте")

ROOT = Path(__file__).resolve().parent.parent
HOME = Path(tempfile.mkdtemp(prefix="my-proxy-tests-"))
os.environ["MY_PROXY_HOME"] = str(HOME)
os.environ.pop("MY_PROXY_LABEL", None)
atexit.register(shutil.rmtree, str(HOME), True)
sys.path.insert(0, str(ROOT))

# всё выдуманное: адреса — из диапазонов для документации (RFC 5737), домены — example.*
UUID = "11111111-2222-4333-8444-555555555555"


def b64(text):
    return base64.b64encode(text.encode()).decode()


def vless(host="192.0.2.10", port=443, query="type=tcp&security=reality&sni=www.example.com&pbk=FAKEPBK&sid=0a",
          name="Узел"):
    return f"vless://{UUID}@{host}:{port}?{query}#{name}"


def ss(method="chacha20-ietf-poly1305", password="fakepassword", host="192.0.2.20", port=8388, name="VPS"):
    return f"ss://{b64(method + ':' + password)}@{host}:{port}#{name}"


def vmess(**fields):
    data = {"v": "2", "ps": "VM", "add": "203.0.113.30", "port": "443", "id": UUID, "aid": "0", "net": "tcp"}
    data.update(fields)
    return "vmess://" + b64(json.dumps(data))


def outbound(host, port=443):
    return {"protocol": "vless", "settings": {"vnext": [{"address": host, "port": port, "users": [{"id": UUID}]}]}}


def clean_home():
    """Пустой MY_PROXY_HOME между тестами, которые пишут файлы."""
    for p in HOME.iterdir():
        if p.is_dir():
            shutil.rmtree(p)
        else:
            p.unlink()
