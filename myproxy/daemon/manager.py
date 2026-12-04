"""Служба целиком: Manager — состояние (state.json), события в журнал, PAC-файл для браузера,
сигналы и главный цикл; остальное он берёт из частей pool, xray_sync, watch, jobs и longwatch."""
import fcntl
import json
import os
import signal
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .. import VERSION
from ..config import active_exit, fallback_exits, load_config
from ..const import HOME, KEEP_XRAY, LOCK_FILE, PID_FILE, STATE, TEST_JSON, XRAY_JSON, XRAY_LOG
from ..longcheck import kill_long_xrays
from ..subscriptions import refresh_subscriptions
from ..util import log, read_json, ts, write_json
from ..xray import XrayAPI, kill_pids, xray_bin, xray_pids
from .jobs import JobsMixin
from .longwatch import LongWatchMixin
from .pool import PoolMixin
from .watch import WatchMixin
from .xray_sync import XraySyncMixin


class Manager(PoolMixin, XraySyncMixin, WatchMixin, JobsMixin, LongWatchMixin):
    """Служба: состояние, события, PAC и главный цикл. Части — PoolMixin (daemon/pool.py),
    XraySyncMixin (daemon/xray_sync.py), WatchMixin (daemon/watch.py), JobsMixin (daemon/jobs.py),
    LongWatchMixin (daemon/longwatch.py)."""

    def __init__(self):
        self.cfg = load_config()
        self.api = XrayAPI(self.cfg)
        self.lock = threading.RLock()
        st = read_json(STATE, {}) or {}
        self.results = st.get("results", {})        # "exit|node_id" -> {"quick", "full", "long", "q_until", "q_level"}
        self.members = st.get("members", {})        # exit -> [node_id]
        self.fb = st.get("fb")                      # [exit, node_id] | None
        self.effective = st.get("effective_exit") or active_exit(self.cfg)
        self.subs = st.get("subs", {})
        self.events = st.get("events", [])[-40:]
        self.valid = set(st.get("valid", []))
        self.invalid = set(st.get("invalid", []))
        self.nodes = []
        self.proc = None
        self.xray_pid = None
        self.started = time.time()
        self.xray_started = 0
        self.jobs = []
        self.job_cv = threading.Condition()
        self.stop_flag = False
        self.reload_flag = False
        self.refresh_flag = False
        self.requalify_flag = False
        self.down_checks = 0
        self.up_checks = 0
        self.last_selects = {}
        self.node_events = {}                       # node_id -> [(t, "c"|"e"|"p")]
        self.conn_node = {}                         # id соединения xray -> node_id
        self.host_index = {}                        # имя хоста -> [node_id]
        self.demotions = []
        self.demote_warned = {}
        self.episodes = st.get("episodes", [])[-200:]
        self.sub_fail = {}
        self.sub_warned = {}
        self.log_pos = 0
        self.log_ino = None
        self.last_check = {}
        self.long_running = {}                      # node_id -> (exit, номер временного xray) — идёт проверка
        self.long_next = 0                          # раньше этого времени следующую проверку не начинать
        self.long_turn = 0                          # с какого брокера из long_urls начать следующую
        self.long_warned = set()                    # (exit, node_id): уже предупредили, что оставлен на крайний случай
        self.long_src_warned = 0
        self.long_exit_warned = {}                  # exit -> когда сказали, что рвёт, похоже, сам выход
        self.timers = {"refresh": time.time() + 120, "quick": time.time() + 300,
                       "requalify": time.time() + 6 * 3600, "check": time.time() + 60, "state": 0}

    # ---------------------------------------------------------------- события
    def event(self, msg):
        log(msg)
        with self.lock:
            self.events.append(f"{ts()} {msg}")
            self.events = self.events[-40:]

    # ---------------------------------------------------------------- состояние
    def save_state(self):
        with self.lock:
            nodes = {n["id"]: {"name": n["name"], "sub": n["sub"], "host": n["host"]} for n in self.nodes}
            write_json(STATE, {
                "version": VERSION, "pid": os.getpid(), "started": self.started,
                "xray_pid": self.proc.pid if self.proc else self.xray_pid, "xray_started": self.xray_started,
                "active_exit": active_exit(self.cfg), "effective_exit": self.effective,
                "fallback": fallback_exits(self.cfg), "members": self.members, "fb": self.fb,
                "selects": self.last_selects, "subs": self.subs, "nodes": nodes,
                "results": {k: v for k, v in self.results.items() if k.split("|", 1)[1] in nodes},
                "valid": sorted(self.valid), "invalid": sorted(self.invalid),
                "last_check": self.last_check, "events": self.events, "episodes": self.episodes,
                "long_running": sorted(self.long_running), "saved": time.time()})

    # ---------------------------------------------------------------- PAC
    def serve_pac(self):
        port = self.cfg.get("pac_port") or 0
        if not port:
            return
        domains = self.cfg.get("pac_domains") or []
        proxy = f"PROXY 127.0.0.1:{self.cfg['http_port']}"
        body = ("// my-proxy: эти домены через прокси, остальное напрямую.\n"
                "function FindProxyForURL(url, host) {\n"
                f"  var domains = {json.dumps(domains)};\n"
                "  host = host.toLowerCase();\n"
                "  for (var i = 0; i < domains.length; i++) {\n"
                "    if (host === domains[i] || dnsDomainIs(host, \".\" + domains[i])) {\n"
                f"      return \"{proxy}\";\n"
                "    }\n  }\n  return \"DIRECT\";\n}\n").encode()

        class H(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Type", "application/x-ns-proxy-autoconfig")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass

        try:
            srv = ThreadingHTTPServer(("127.0.0.1", port), H)
        except OSError as e:
            self.event(f"PAC: порт {port} занят ({e})")
            return
        threading.Thread(target=srv.serve_forever, daemon=True).start()

    # ---------------------------------------------------------------- главный цикл
    def run(self):
        HOME.mkdir(parents=True, exist_ok=True)
        lock = open(LOCK_FILE, "w")
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            print("my-proxy: служба уже работает")
            return
        PID_FILE.write_text(str(os.getpid()))

        def flag(name):
            return lambda *a: setattr(self, name, True)
        signal.signal(signal.SIGTERM, flag("stop_flag"))
        signal.signal(signal.SIGINT, flag("stop_flag"))
        signal.signal(signal.SIGHUP, flag("reload_flag"))
        signal.signal(signal.SIGUSR1, flag("refresh_flag"))
        signal.signal(signal.SIGUSR2, flag("requalify_flag"))
        log(f"служба my-proxy {VERSION} запускается (PID {os.getpid()})")
        if not xray_bin():
            self.event("xray не найден — поставьте его (install.sh) и перезапустите службу")
        self.load_nodes()
        if not self.nodes and self.cfg["subscriptions"]:
            self.subs = refresh_subscriptions(self.cfg)
            self.load_nodes()
        act = active_exit(self.cfg)
        exits = [act] + fallback_exits(self.cfg)
        if self.effective not in exits:
            self.effective = act
        known = {n["id"] for n in self.nodes}
        self.members = {ex: [i for i in ids if i in known] for ex, ids in self.members.items() if ex in exits}
        if self.fb and (self.fb[1] not in known or self.fb[0] not in exits):
            self.fb = None
        if self.adopt_xray():
            self.set_route(self.effective, "после перезапуска службы")
        else:
            if not any(self.members.values()) and self.nodes:
                self.job_bootstrap()                  # синхронно: без пула xray нечего запускать
            self.ensure_xray()
        KEEP_XRAY.unlink(missing_ok=True)
        if XRAY_LOG.exists():
            st = XRAY_LOG.stat()
            self.log_ino, self.log_pos = st.st_ino, st.st_size
        self.serve_pac()
        threading.Thread(target=self.worker, daemon=True).start()
        threading.Thread(target=self.checker, daemon=True).start()
        threading.Thread(target=self.long_loop, daemon=True).start()
        self.enqueue("quick")
        self.enqueue("refresh")
        now = time.time()
        self.timers = {"refresh": now + self.cfg["refresh_minutes"] * 60, "quick": now + 300,
                       "requalify": now + 6 * 3600, "state": 0}
        tick = 0
        while not self.stop_flag:
            time.sleep(1)
            tick += 1
            if self.reload_flag:
                self.reload_flag = False
                self.enqueue("reload")
            if self.refresh_flag:
                self.refresh_flag = False
                self.enqueue("refresh")
            if self.requalify_flag:
                self.requalify_flag = False
                self.enqueue("refresh")
                self.enqueue("requalify")
            if tick % 3 == 0:
                self.ensure_xray()
                self.scan_log()
            if tick % 10 == 0:
                self.watch_exits()
            now = time.time()
            for job, period in (("refresh", self.cfg["refresh_minutes"] * 60), ("quick", 300), ("requalify", 6 * 3600)):
                if now >= self.timers[job]:
                    self.timers[job] = now + period
                    self.enqueue(job)
            if now >= self.timers["state"]:
                self.timers["state"] = now + 5
                self.save_state()
        # остановка
        self.save_state()
        with self.job_cv:
            self.job_cv.notify_all()
        kill_long_xrays()                            # проверки долгих ответов новая служба начнёт заново
        if KEEP_XRAY.exists():
            KEEP_XRAY.unlink()
            log("служба остановлена, xray оставлен работать (обновление/перезапуск службы)")
        else:
            kill_pids(xray_pids(XRAY_JSON) + xray_pids(TEST_JSON))
            log("служба остановлена вместе с xray")
        PID_FILE.unlink(missing_ok=True)
