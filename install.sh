#!/usr/bin/env bash
# my-proxy — установка, обновление и удаление (macOS и Linux).
#
#   curl -fsSL https://raw.githubusercontent.com/hopsmith/my-proxy/main/install.sh | bash
#   curl -fsSL https://raw.githubusercontent.com/hopsmith/my-proxy/main/install.sh | bash -s -- --version v1.2.0
#   bash install.sh [--sub URL] [--exit ИМЯ=ss://…] [--server vless://…] [--no-claude] [--no-service]
#   bash install.sh --uninstall [--purge]
#
# Параметры:
#   --version vX.Y.Z   поставить эту версию (по умолчанию — последнюю)
#   --sub URL          добавить подписку (можно несколько раз)        — V2
#   --exit ИМЯ=ССЫЛКА  добавить свою выходную точку ss:// или vless:// — V2
#   --server vless://… свой сервер VLESS-REALITY                       — V1 и V2
#   --no-claude        не настраивать Claude Code на работу через прокси
#   --no-service       не ставить службу автозапуска
#   --yes              согласиться на переход между версиями (V1 ↔ V2) без вопроса
#   --uninstall        удалить программу и службу (настройки остаются; --purge — удалить и их)
set -euo pipefail

REPO="hopsmith/my-proxy"
APP_DIR="${MY_PROXY_PREFIX:-$HOME/.local/share/my-proxy}"
BIN_DIR="$HOME/.local/bin"
CONF_DIR="$HOME/.config/my-proxy"
LABEL="com.user.my-proxy"
PLIST="$HOME/Library/LaunchAgents/$LABEL.plist"
UNIT_DIR="$HOME/.config/systemd/user"

VERSION="" FROM_DIR="" UPGRADE=0 CLAUDE=1 SERVICE=1 UNINSTALL=0 PURGE=0 PATH_NOTE=0 YES=0
SETUP_ARGS=()

say()  { printf '\033[1m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[33m!!\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[31mошибка:\033[0m %s\n' "$*" >&2; exit 1; }

while [ $# -gt 0 ]; do
  case "$1" in
    --version)  VERSION="${2:?нужна версия, например v2.0.0}"; shift 2 ;;
    --from-dir) FROM_DIR="${2:?}"; shift 2 ;;
    --upgrade)  UPGRADE=1; shift ;;
    --no-claude) CLAUDE=0; shift ;;
    --no-service) SERVICE=0; shift ;;
    --uninstall) UNINSTALL=1; shift ;;
    --purge)    PURGE=1; shift ;;
    --yes|-y)   YES=1; shift ;;
    --sub|--exit|--server) SETUP_ARGS+=("$1" "${2:?нужна ссылка после $1}"); shift 2 ;;
    -h|--help)  sed -n '2,20p' "${BASH_SOURCE[0]:-$0}" 2>/dev/null | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) die "неизвестный параметр: $1 (bash install.sh --help)" ;;
  esac
done

case "$(uname -s)" in
  Darwin) PLATFORM=macos ;;
  Linux)  PLATFORM=linux ;;
  *) die "поддерживаются macOS и Linux" ;;
esac
ARCH="$(uname -m)"

PY="$(command -v python3 || true)"
[ -n "$PY" ] || die "нужен python3 (macOS: xcode-select --install; Debian/Ubuntu: sudo apt install python3)"
"$PY" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)' 2>/dev/null \
  || die "нужен python3 версии 3.8 или новее (macOS: xcode-select --install)"
command -v curl >/dev/null || die "нужен curl"

app() { "$PY" "$APP_DIR/my-proxy.py" "$@"; }
# версия программы в каталоге: до 2.1.0 — в my-proxy.py, с 2.1.0 — в пакете myproxy/
app_version() {
  local f v
  for f in "$1/my-proxy.py" "$1/myproxy/__init__.py"; do
    v="$(sed -n 's/^VERSION = "\(.*\)"/\1/p' "$f" 2>/dev/null | head -n 1 || true)"
    if [ -n "$v" ]; then printf '%s\n' "$v"; return 0; fi
  done
}
# есть ли терминал для вопросов (при curl | bash stdin занят скриптом, спрашиваем через /dev/tty)
have_tty() { (: </dev/tty) 2>/dev/null && (: >/dev/tty) 2>/dev/null; }

# ------------------------------------------------------------------ удаление
crontab_remove() {
  command -v crontab >/dev/null || return 0
  if crontab -l 2>/dev/null | grep -q '# my-proxy$'; then
    crontab -l 2>/dev/null | grep -v '# my-proxy$' | crontab - || true
  fi
}

claude_env() {  # add | upgrade | remove
  [ "$CLAUDE" = 1 ] || return 0
  [ -d "$HOME/.claude" ] || command -v claude >/dev/null || return 0
  "$PY" - "$HOME/.claude/settings.json" "$1" "$CONF_DIR/config.json" <<'PY'
import json, os, shutil, sys
path, action, conf = sys.argv[1:4]
try:
    port = int(json.load(open(conf)).get("http_port") or 13809)
except Exception:
    port = 13809
try:
    data = json.load(open(path))
except FileNotFoundError:
    data = {}
except ValueError:
    print("!! ~/.claude/settings.json — не JSON, не трогаю его")
    sys.exit(0)
before = json.dumps(data, sort_keys=True)
env = data.setdefault("env", {})
proxy = f"http://127.0.0.1:{port}"
# Claude Code сам обрывает ответ, если 5 минут не пришло ни байта, а долгий ответ (например, вызов советника)
# молчит дольше. Предел поднимаем до 30 минут — больше Claude Code не принимает. Свои значения пользователя не трогаем.
IDLE = {"CLAUDE_STREAM_IDLE_TIMEOUT_MS": "1800000", "API_TIMEOUT_MS": "1800000"}
msgs = []
if action == "add" and not (env.get("HTTP_PROXY") == proxy and env.get("HTTPS_PROXY") == proxy):
    env.update(HTTP_PROXY=proxy, HTTPS_PROXY=proxy)
    env.setdefault("NO_PROXY", "localhost,127.0.0.1,::1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,100.64.0.0/10")
    msgs.append(f"==> Claude Code будет ходить через {proxy} (~/.claude/settings.json; подействует в новых сессиях)")
if action in ("add", "upgrade") and env.get("HTTPS_PROXY") == proxy:
    added = [k for k in IDLE if k not in env]
    for k in added:
        env[k] = IDLE[k]
    if added:
        msgs.append("==> Claude Code будет ждать долгие ответы до 30 минут (" + ", ".join(added) +
                    "; подействует в новых сессиях)")
if action == "remove":
    if env.get("HTTPS_PROXY") != proxy:
        sys.exit(0)
    for k in ("HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY"):
        env.pop(k, None)
    for k, v in IDLE.items():
        if env.get(k) == v:
            env.pop(k)
    msgs.append("==> убрал прокси из ~/.claude/settings.json")
if not env:
    data.pop("env")
if json.dumps(data, sort_keys=True) == before:
    sys.exit(0)
os.makedirs(os.path.dirname(path), exist_ok=True)
mode = 0o600
if os.path.exists(path):
    mode = os.stat(path).st_mode & 0o777
    shutil.copy2(path, path + ".bak-my-proxy")
fd = os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
with os.fdopen(fd, "w") as f:
    json.dump(data, f, indent=2, ensure_ascii=False)
    f.write("\n")
os.chmod(path + ".tmp", mode)
os.replace(path + ".tmp", path)
print("\n".join(msgs))
PY
}

uninstall() {
  say "удаляю my-proxy"
  [ -f "$APP_DIR/my-proxy.py" ] && app --stop >/dev/null 2>&1 || true
  if [ "$PLATFORM" = macos ]; then
    launchctl bootout "gui/$(id -u)/$LABEL" 2>/dev/null || true
    rm -f "$PLIST"
  elif command -v systemctl >/dev/null 2>&1; then
    systemctl --user disable --now my-proxy.service my-proxy.timer >/dev/null 2>&1 || true
    rm -f "$UNIT_DIR/my-proxy.service" "$UNIT_DIR/my-proxy.timer"
    systemctl --user daemon-reload >/dev/null 2>&1 || true
  fi
  crontab_remove
  pkill -f "xray run -c $CONF_DIR/xray" 2>/dev/null || true
  claude_env remove
  rm -rf "$APP_DIR" "$BIN_DIR/my-proxy"
  if [ "$PURGE" = 1 ]; then
    rm -rf "$CONF_DIR"
    say "настройки удалены"
  else
    say "настройки оставлены в $CONF_DIR (удалить и их: --uninstall --purge)"
  fi
  say "готово"
}

# ------------------------------------------------------------------ установка
fetch_source() {
  if [ -n "$FROM_DIR" ]; then SRC="$FROM_DIR"; return; fi
  local self="${BASH_SOURCE[0]:-}"
  if [ -z "$VERSION" ] && [ -f "$self" ] && [ -f "$(dirname "$self")/my-proxy.py" ]; then
    SRC="$(cd "$(dirname "$self")" && pwd)"; return
  fi
  TMP_SRC="$(mktemp -d)"
  trap 'rm -rf "$TMP_SRC"' EXIT
  local ref
  if [ -z "$VERSION" ]; then
    VERSION="$(curl -fsSL --max-time 20 "https://api.github.com/repos/$REPO/tags?per_page=100" 2>/dev/null | "$PY" -c '
import json, re, sys
try:
    tags = [t["name"] for t in json.load(sys.stdin) if re.match(r"^v\d+\.\d+\.\d+$", t["name"])]
except Exception:
    tags = []
print(max(tags, key=lambda s: tuple(int(x) for x in s[1:].split("."))) if tags else "")' || true)"
  fi
  if [ -n "$VERSION" ]; then ref="refs/tags/$VERSION"; else ref="refs/heads/main"; VERSION="main"; fi
  say "скачиваю my-proxy $VERSION"
  curl -fsSL --max-time 120 "https://codeload.github.com/$REPO/tar.gz/$ref" | tar -xz -C "$TMP_SRC" \
    || die "не удалось скачать my-proxy $VERSION с GitHub"
  SRC="$(find "$TMP_SRC" -mindepth 1 -maxdepth 1 -type d | head -n 1)"
  [ -f "$SRC/my-proxy.py" ] || die "в архиве нет my-proxy.py"
}

check_major() {
  # переход между версиями (V1 ↔ V2) — только осознанно: многое меняется
  local old new
  old="$(app_version "$APP_DIR")"
  new="$(app_version "$SRC")"
  if [ -z "$old" ] || [ "${old%%.*}" = "${new%%.*}" ] || [ "$UPGRADE" = 1 ] || [ "$YES" = 1 ]; then return 0; fi
  echo
  say "сейчас стоит my-proxy $old (V${old%%.*}), ставится $new (V${new%%.*}) — другая версия, многое изменится:"
  if [ -f "$SRC/CHANGELOG.md" ]; then
    awk -v v="## v$new" 'index($0, v) == 1 {p = 1} p && /^## v/ && index($0, v) != 1 {exit} p' "$SRC/CHANGELOG.md" | sed 's/^/   /'
  fi
  if have_tty; then
    local ans=""
    printf 'Перейти на V%s? Введите v%s (Enter — отмена): ' "${new%%.*}" "${new%%.*}" > /dev/tty
    read -r ans < /dev/tty || ans=""
    case "$ans" in "v${new%%.*}"|"V${new%%.*}"|"${new%%.*}") return 0 ;; esac
    die "отменено, ничего не менял. Обновить подверсию V${old%%.*}: my-proxy --update"
  fi
  die "стоит V${old%%.*}; переход на V${new%%.*} — только явно: добавьте --yes (или --version v${old%%.*}.x.x)"
}

find_xray() {
  local x
  for x in "$(command -v xray 2>/dev/null || true)" /opt/homebrew/bin/xray /usr/local/bin/xray "$APP_DIR/bin/xray"; do
    if [ -n "$x" ] && [ -x "$x" ]; then XRAY="$x"; return 0; fi
  done
  return 1
}

install_xray() {
  if find_xray; then say "xray: $XRAY ($("$XRAY" version 2>/dev/null | head -n 1 | cut -d' ' -f1-2))"; return; fi
  local asset d want got
  case "$PLATFORM-$ARCH" in
    macos-arm64)               asset=Xray-macos-arm64-v8a.zip ;;
    macos-x86_64)              asset=Xray-macos-64.zip ;;
    linux-x86_64|linux-amd64)  asset=Xray-linux-64.zip ;;
    linux-aarch64|linux-arm64) asset=Xray-linux-arm64-v8a.zip ;;
    linux-armv7*)              asset=Xray-linux-arm32-v7a.zip ;;
    *) die "не знаю, какой xray нужен для $PLATFORM/$ARCH — поставьте его сами: https://github.com/XTLS/Xray-core/releases" ;;
  esac
  command -v unzip >/dev/null || die "нужен unzip (Debian/Ubuntu: sudo apt install unzip)"
  say "скачиваю xray-core ($asset) с github.com/XTLS/Xray-core"
  d="$(mktemp -d)"
  curl -fsSL --max-time 300 -o "$d/xray.zip" "https://github.com/XTLS/Xray-core/releases/latest/download/$asset" \
    || die "не удалось скачать xray"
  curl -fsSL --max-time 60 -o "$d/xray.dgst" "https://github.com/XTLS/Xray-core/releases/latest/download/$asset.dgst" \
    || die "не удалось скачать контрольную сумму xray"
  want="$(grep -i '^SHA2-256' "$d/xray.dgst" | head -n 1 | sed 's/.*= *//' | tr -d ' \r')"
  got="$( (shasum -a 256 "$d/xray.zip" 2>/dev/null || sha256sum "$d/xray.zip") | cut -d' ' -f1)"
  [ -n "$want" ] && [ "$want" = "$got" ] || die "контрольная сумма xray не совпала — установка прервана"
  mkdir -p "$APP_DIR/bin"
  unzip -oq "$d/xray.zip" xray -d "$APP_DIR/bin"
  chmod 755 "$APP_DIR/bin/xray"
  rm -rf "$d"
  XRAY="$APP_DIR/bin/xray"
  say "xray установлен: $XRAY"
}

# файл: копия рядом и переименование поверх прежнего
replace_file() {  # откуда куда права
  install -m "$3" "$1" "$2.new.$$"
  mv -f "$2.new.$$" "$2"
}

# каталог: новая копия собирается рядом и встаёт на место переименованием
# (каталог с файлами переименованием не заменить — прежний сначала отходит в сторону и потом удаляется)
replace_dir() {  # откуда куда
  local new old
  new="$(dirname "$2")/.$(basename "$2").new.$$"
  old="$(dirname "$2")/.$(basename "$2").old.$$"
  rm -rf "$(dirname "$2")/.$(basename "$2")".new.* "$(dirname "$2")/.$(basename "$2")".old.*
  cp -R "$1" "$new"
  find "$new" -name __pycache__ -type d -prune -exec rm -rf {} +
  chmod -R u=rwX,go=rX "$new"
  if [ -e "$2" ]; then mv "$2" "$old"; fi
  if ! mv "$new" "$2"; then
    if [ -e "$old" ]; then mv "$old" "$2"; fi
    die "не удалось заменить $2"
  fi
  rm -rf "$old"
}

install_app() {
  mkdir -p "$APP_DIR" "$BIN_DIR" "$CONF_DIR"
  chmod 700 "$CONF_DIR"
  if [ -d "$SRC/myproxy" ]; then
    # с 2.1.0: пакет myproxy/ и входной файл my-proxy.py. Сначала пакет, потом входной файл —
    # прежний my-proxy.py (вся программа одним файлом) работает до последнего момента
    replace_dir "$SRC/myproxy" "$APP_DIR/myproxy"
    replace_file "$SRC/my-proxy.py" "$APP_DIR/my-proxy.py" 755
  else
    # версии до 2.1.0 — один файл my-proxy.py; пакет от более новой версии больше не нужен
    replace_file "$SRC/my-proxy.py" "$APP_DIR/my-proxy.py" 755
    rm -rf "$APP_DIR/myproxy"
  fi
  local f
  for f in install.sh README.md CHANGELOG.md; do
    if [ -f "$SRC/$f" ]; then install -m 644 "$SRC/$f" "$APP_DIR/$f"; fi
  done
  cat > "$BIN_DIR/my-proxy" <<EOF
#!/bin/sh
PATH="$APP_DIR/bin:/opt/homebrew/bin:/usr/local/bin:\$PATH" exec "$PY" "$APP_DIR/my-proxy.py" "\$@"
EOF
  chmod 755 "$BIN_DIR/my-proxy"
  VER="$(app_version "$APP_DIR")"
  say "my-proxy $VER: $APP_DIR (команда: $BIN_DIR/my-proxy)"
}

ensure_path() {
  case ":$PATH:" in *":$BIN_DIR:"*) return ;; esac
  local line='export PATH="$HOME/.local/bin:$PATH"' rc added=0
  for rc in "$HOME/.zshrc" "$HOME/.bashrc" "$HOME/.bash_profile"; do
    [ -f "$rc" ] || continue
    if ! grep -qF '.local/bin' "$rc"; then printf '\n# my-proxy\n%s\n' "$line" >> "$rc"; added=1; fi
  done
  if [ "$added" = 0 ] && [ "$PLATFORM" = macos ] && [ ! -f "$HOME/.zshrc" ]; then
    printf '# my-proxy\n%s\n' "$line" > "$HOME/.zshrc"
  fi
  PATH_NOTE=1
}

setup_config() {
  local mode="$1"
  if [ ${#SETUP_ARGS[@]} -gt 0 ]; then app --setup "${SETUP_ARGS[@]}"; return; fi
  if [ -f "$CONF_DIR/config.json" ] || [ "$UPGRADE" = 1 ]; then return; fi
  if [ "$mode" = daemon ]; then
    if have_tty; then app --setup --interactive < /dev/tty; else app --setup; fi
  else
    local link=""
    if have_tty && [ ! -f "$HOME/.config/xray/tunnel.json" ]; then
      printf 'Свой сервер — ссылка vless://… с REALITY (Enter — настроить позже): ' > /dev/tty
      read -r link < /dev/tty || link=""
    fi
    if [ -n "$link" ]; then app --setup --server "$link"; else app --setup; fi
  fi
}

migrate_legacy() {
  # прежнее имя проекта — claude-proxy: его служба больше не нужна (сам xray остановит новая служба)
  local old="$HOME/Library/LaunchAgents/com.user.claude-proxy.plist" rc
  if [ "$PLATFORM" = macos ] && [ -f "$old" ]; then
    launchctl bootout "gui/$(id -u)/com.user.claude-proxy" 2>/dev/null || true
    mkdir -p "$CONF_DIR/legacy"
    mv "$old" "$CONF_DIR/legacy/"
    say "старая служба claude-proxy выключена (её plist — в $CONF_DIR/legacy)"
  fi
  for rc in "$HOME/.zshrc" "$HOME/.bashrc"; do
    if [ -f "$rc" ] && grep -q '^alias claude-proxy=' "$rc"; then
      sed -i.bak-my-proxy "s|^alias claude-proxy=.*|alias claude-proxy='my-proxy'  # старое имя|" "$rc"
      say "алиас claude-proxy теперь вызывает my-proxy ($rc)"
    fi
  done
}

install_service() {
  local spec mode args interval kind a xml run uid
  spec="$(app --service-spec)"
  mode="$(printf '%s' "$spec" | "$PY" -c 'import json,sys; print(json.load(sys.stdin)["mode"])')"
  args="$(printf '%s' "$spec" | "$PY" -c 'import json,sys; print(" ".join(json.load(sys.stdin)["args"]))')"
  interval="$(printf '%s' "$spec" | "$PY" -c 'import json,sys; print(int(json.load(sys.stdin).get("interval", 600)))')"
  if [ "$UPGRADE" = 1 ] && [ "$mode" = daemon ]; then
    touch "$CONF_DIR/keep-xray"   # старая служба оставит xray работать, новая его подхватит — без обрыва
  fi
  if [ "$PLATFORM" = macos ]; then
    uid="$(id -u)"
    xml=""
    for a in "$PY" "$APP_DIR/my-proxy.py" $args; do xml="$xml<string>$a</string>"; done
    if [ "$mode" = daemon ]; then run="<key>KeepAlive</key><true/>"; else run="<key>StartInterval</key><integer>$interval</integer>"; fi
    mkdir -p "$(dirname "$PLIST")"
    cat > "$PLIST.tmp" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>$LABEL</string>
  <key>ProgramArguments</key><array>$xml</array>
  <key>RunAtLoad</key><true/>
  $run
  <key>ThrottleInterval</key><integer>10</integer>
  <key>AbandonProcessGroup</key><true/>
  <key>EnvironmentVariables</key><dict><key>PATH</key><string>$APP_DIR/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin</string></dict>
  <key>StandardOutPath</key><string>$CONF_DIR/service.log</string>
  <key>StandardErrorPath</key><string>$CONF_DIR/service.log</string>
</dict>
</plist>
EOF
    launchctl bootout "gui/$uid/$LABEL" 2>/dev/null || true
    for _ in 1 2 3 4 5 6 7 8 9 10; do launchctl print "gui/$uid/$LABEL" >/dev/null 2>&1 || break; sleep 0.5; done
    mv "$PLIST.tmp" "$PLIST"
    launchctl bootstrap "gui/$uid" "$PLIST" || die "launchctl bootstrap не удался — см. $PLIST"
    kind="launchd ($LABEL)"
  elif command -v systemctl >/dev/null 2>&1 && systemctl --user show-environment >/dev/null 2>&1; then
    mkdir -p "$UNIT_DIR"
    if [ "$mode" = daemon ]; then
      cat > "$UNIT_DIR/my-proxy.service" <<EOF
[Unit]
Description=my-proxy — локальный прокси, который держит связь
After=network-online.target

[Service]
ExecStart="$PY" "$APP_DIR/my-proxy.py" $args
Restart=always
RestartSec=5
KillMode=process
Environment=PATH=$APP_DIR/bin:/usr/local/bin:/usr/bin:/bin

[Install]
WantedBy=default.target
EOF
      systemctl --user disable --now my-proxy.timer >/dev/null 2>&1 || true
      rm -f "$UNIT_DIR/my-proxy.timer"
      systemctl --user daemon-reload
      systemctl --user enable my-proxy.service >/dev/null 2>&1
      systemctl --user restart my-proxy.service
    else
      cat > "$UNIT_DIR/my-proxy.service" <<EOF
[Unit]
Description=my-proxy — проверка и запуск

[Service]
Type=oneshot
ExecStart="$PY" "$APP_DIR/my-proxy.py" $args
KillMode=process
Environment=PATH=$APP_DIR/bin:/usr/local/bin:/usr/bin:/bin
EOF
      cat > "$UNIT_DIR/my-proxy.timer" <<EOF
[Unit]
Description=my-proxy — каждые $interval с

[Timer]
OnBootSec=20
OnUnitActiveSec=${interval}s

[Install]
WantedBy=timers.target
EOF
      systemctl --user daemon-reload
      systemctl --user enable --now my-proxy.timer >/dev/null 2>&1
      systemctl --user start my-proxy.service || true
    fi
    loginctl enable-linger "$(id -un)" >/dev/null 2>&1 || warn "без linger служба работает, только пока вы вошли в систему"
    kind="systemd --user (my-proxy)"
  elif command -v crontab >/dev/null 2>&1; then
    (crontab -l 2>/dev/null | grep -v '# my-proxy$' || true
     echo "@reboot \"$BIN_DIR/my-proxy\" --ensure >/dev/null 2>&1 # my-proxy"
     echo "*/10 * * * * \"$BIN_DIR/my-proxy\" --ensure >/dev/null 2>&1 # my-proxy") | crontab -
    app --ensure >/dev/null 2>&1 || true
    kind="cron (каждые 10 мин и при загрузке)"
  else
    warn "нет ни launchd, ни systemd, ни cron — запускайте вручную: my-proxy start"
    kind="нет"
  fi
  say "автозапуск: $kind"
}

# ------------------------------------------------------------------ main
if [ "$UNINSTALL" = 1 ]; then uninstall; exit 0; fi

fetch_source
check_major
install_xray
install_app
ensure_path
MODE="$(app --service-spec | "$PY" -c 'import json,sys; print(json.load(sys.stdin)["mode"])')"
setup_config "$MODE"
if [ "$UPGRADE" = 1 ]; then claude_env upgrade; else claude_env add; fi
migrate_legacy
if [ "$SERVICE" = 1 ]; then install_service; else say "служба не установлена (--no-service); запуск: my-proxy start"; fi

echo
say "готово: my-proxy $VER"
if [ "$MODE" = daemon ]; then
  echo "   первая проверка узлов займёт около минуты, потом: my-proxy status"
  echo "   на каждый день: my-proxy · меню настроек: my-proxy menu · все команды: my-proxy help"
else
  echo "   статус: my-proxy --status · все команды: my-proxy --help"
fi
echo "   прокси: HTTP 127.0.0.1:13809 (если не меняли порт)"
if [ "$PATH_NOTE" = 1 ]; then echo "   откройте новое окно терминала, чтобы команда my-proxy стала доступна"; fi
