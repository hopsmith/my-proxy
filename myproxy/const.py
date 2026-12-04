"""Постоянные my-proxy: каталог настроек (MY_PROXY_HOME, по умолчанию ~/.config/my-proxy) и файлы в нём,
имена службы, настройки по умолчанию (DEFAULTS), параметры xray, сроки свежести проверок и порядок
проверки долгих ответов."""
import os
from pathlib import Path


REPO = "hopsmith/my-proxy"

HOME = Path(os.environ.get("MY_PROXY_HOME") or (Path.home() / ".config" / "my-proxy"))
CONFIG = HOME / "config.json"
STATE = HOME / "state.json"
SUBS_DIR = HOME / "subs"
XRAY_JSON = HOME / "xray.json"
TEST_JSON = HOME / "xray-test.json"
XRAY_LOG = HOME / "xray.log"
TEST_LOG = HOME / "xray-test.log"
LONG_LOG = HOME / "xray-long.log"           # временные xray проверки долгих ответов: xray-long-N.json
LOG_FILE = HOME / "my-proxy.log"
LOCK_FILE = HOME / "daemon.lock"
PID_FILE = HOME / "daemon.pid"
KEEP_XRAY = HOME / "keep-xray"
LAUNCHD_LABEL = os.environ.get("MY_PROXY_LABEL", "com.user.my-proxy")
SYSTEMD_UNIT = "my-proxy.service"

DEFAULTS = {
    "http_port": 13809,          # HTTP-прокси (Claude Code, curl, браузер через PAC)
    "socks_port": 13808,         # SOCKS5 (Telegram и т.п.); 0 — выключить
    "pac_port": 0,               # PAC-файл для браузера; 0 — выключить (у автора 13810)
    "api_port": 13812,           # API xray, только 127.0.0.1
    "test_port": 14100,          # с этого порта — временные входы для проверки узлов
    "subscriptions": [],         # [{"name": "...", "url": "https://..."}]
    "exits": [],                 # [{"name": "de", "label": "Германия", "link": "ss://..."}]
    "exit": "",                  # активный выход: имя из exits или "node"; пусто — первый из exits
    "exit_fallback": [],         # запасные выходы, по порядку ("node" сюда не ставится)
    "node": "auto",              # auto или часть названия узла, который всегда держать в пуле
    "exclude": [],               # части названий узлов, которые не брать вообще
    "server": None,              # свой сервер VLESS-REALITY напрямую (режим без подписок, как в V1)
    "pool_size": 5,            # туннелей в горячем пуле активного выхода
    "fallback_pool": 2,          # туннелей в пуле каждого запасного выхода
    "probe_url": "http://www.gstatic.com/generate_204",
    "check_url": "https://api.anthropic.com/",
    "speed_url": "https://speed.cloudflare.com/__down?bytes=1000000",
    "slow_url": "https://speed.cloudflare.com/__down?bytes=300000",
    "slow_rate": "15k",          # медленный поток ~20 с: ловит узлы, которые рвут длинные ответы
    "long_secs": 660,            # долгие ответы: столько секунд полной тишины должно выдержать соединение
                                 # (больше 600: так ловятся и узлы с тайм-аутами xray по умолчанию)
    # долгие ответы: MQTT-брокеры (вход, тишина, ping) — публичные тестовые
    "long_urls": ["mqtt://test.mosquitto.org:1883", "mqtt://broker.emqx.io:1883"],
    "user_agent": "v2rayN/7.13.8",
    "refresh_minutes": 30,
    "pac_domains": ["claude.ai", "claude.com", "anthropic.com", "claudeusercontent.com", "clau.de"],
}

KEEPALIVE = {"tcpKeepAliveIdle": 10, "tcpKeepAliveInterval": 3}
# Тайм-ауты рабочего xray. Пока сервер API думает (например, вызов советника), соединение молчит в обе стороны
# дольше 5 минут, а xray по умолчанию закрывает соединение без данных через connIdle (300 с) — на деле через
# 300–600 с: молчащее после запроса соединение рвётся на 600-й секунде (проверено). Claude Code
# ждёт до 30 минут, если ему поднять предел (CLAUDE_STREAM_IDLE_TIMEOUT_MS — это делает установщик), — xray
# должен ждать дольше. Shadowsocks-2022 так не исправить: у него в xray свой предел 300 с (см. links.ss2022).
POLICY = {"levels": {"0": {"handshake": 8, "connIdle": 3600, "uplinkOnly": 5, "downlinkOnly": 10}}}
SKIP_PROTOCOLS = {"freedom", "blackhole", "dns", "loopback"}
STRATEGY = {"type": "leastLoad", "settings": {
    "expected": 2, "maxRTT": "3s", "tolerance": 0.34, "baselines": ["1s", "2s"]}}
GRACE = 6 * 3600             # столько держим узел, пропавший из подписки (если он работает)
QUICK_TTL = 15 * 60          # результат быстрой проверки считается свежим
FULL_TTL = 12 * 3600         # результат полной проверки считается свежим
LONG_TTL = 24 * 3600         # проверка долгих ответов узла повторяется раз в сутки
LONG_RETRY = 3600            # брокер не ответил — снова не раньше чем через час
LONG_SLOTS = 3               # проверок долгих ответов одновременно, всего
LONG_PER_EXIT = 2            # … из них до одного выхода
LONG_GAP = 60                # между запусками проверок, с: вразбивку, не пачкой
LONG_PORT_OFFSET = 200       # входы этих проверок — test_port+200…; временный xray проверок (Bench) их не берёт
