"""Командная строка: справка (HELP), старые флаги вида --status, разбор команды и main()."""
import sys

from .commands.control import cmd_restart, cmd_start, cmd_stop
from .commands.exits import cmd_exit_add, cmd_exit_del, cmd_exits, cmd_fallback, cmd_set_exit
from .commands.logs import cmd_logs
from .commands.menu import cmd_menu
from .commands.nodes import cmd_exclude, cmd_nodes, cmd_use
from .commands.settings import cmd_config, cmd_set
from .commands.setup import cmd_link, cmd_service_spec, cmd_setup
from .commands.status import cmd_short, cmd_status
from .commands.subs import cmd_sub_add, cmd_sub_del, cmd_sub_rename, cmd_sub_toggle, cmd_sub_update, cmd_subs
from .commands.update import cmd_update, cmd_version
from .daemon.manager import Manager
from .ui import UserError, fail, need, paint


HELP = """
my-proxy — локальный прокси на xray-core, который любой ценой держит связь.

  программа → 127.0.0.1:13809 (HTTP) / :13808 (SOCKS5) → узел подписки → выходная точка → интернет

Каждый день:
  my-proxy                  коротко: работает ли, через что, есть ли связь
  my-proxy status           подробно: пул туннелей, проверки, подписки, внешний IP
  my-proxy exit [ИМЯ]       выходные точки / переключиться на другую
  my-proxy restart          перезапуск службы (xray и соединения не трогаются)
  my-proxy logs [-f] [N]    журнал: переключения, подписки, сбои связи (-f — следить)
  my-proxy menu             меню настроек: стрелки ↑↓, Enter, q — назад

Подписки (служба сама обновляет их и следит за трафиком и сроком действия):
  my-proxy sub                     список: узлы, трафик, срок, когда обновлены
  my-proxy sub add URL [ИМЯ]       добавить подписку
  my-proxy sub update [ИМЯ]        обновить сейчас
  my-proxy sub rm|on|off ИМЯ       удалить / включить / выключить
  my-proxy sub rename ИМЯ НОВОЕ    переименовать

Выходные точки (свои серверы: сайты видят их IP):
  my-proxy exit add ИМЯ ССЫЛКА [ПОДПИСЬ]   ss://… или vless://…
  my-proxy exit rm ИМЯ
  my-proxy exit fallback ИМЯ[,ИМЯ…]|none   запасные: включаются, если активный не отвечает
  my-proxy exit node                       без своего сервера: выход прямо с узлов подписки

Узлы (пул собирается сам из того, что сейчас есть в подписках, по результатам проверок):
  my-proxy nodes                   все узлы и результаты проверок
  my-proxy prefer ТЕКСТ|auto       держать в пуле узел с таким названием / только автовыбор
  my-proxy exclude [add|rm ТЕКСТ]  не брать узлы, в названии которых есть ТЕКСТ

Настройки и служба:
  my-proxy set [КЛЮЧ ЗНАЧЕНИЕ]     порты, размер пула, частота обновления подписок
  my-proxy config [edit|path]      файл настроек (edit — открыть в редакторе, с проверкой)
  my-proxy start | stop
  my-proxy version
  my-proxy update [latest|vX.Y.Z]  обновиться на следующую подверсию (или на указанную)
"""

LEGACY_FLAGS = {
    "--status": ["status"], "--nodes": ["nodes"], "--list": ["nodes"], "--subs": ["sub"],
    "--refresh": ["sub", "update", "--all"], "--exits": ["exit"], "--start": ["start"], "--ensure": ["ensure"],
    "--stop": ["stop"], "--restart": ["restart"], "--logs": ["logs"], "--version": ["version"], "-V": ["version"],
    "--update": ["update"], "--setup": ["setup"], "--service-spec": ["service-spec"], "--daemon": ["daemon"],
    "--sub-add": ["sub", "add"], "--sub-del": ["sub", "rm"], "--exit-add": ["exit", "add"], "--exit-del": ["exit", "rm"],
    "--exit": ["exit"], "--fallback": ["exit", "fallback"], "--use": ["prefer"], "--menu": ["menu"],
    "--link": ["link"], "-h": ["help"], "--help": ["help"],
}


def dispatch(cmd, rest):
    if cmd == "":
        cmd_short()
    elif cmd == "help":
        print(HELP.strip("\n"))
    elif cmd == "daemon":
        Manager().run()
    elif cmd == "status":
        cmd_status()
    elif cmd in ("menu", "settings", "m"):
        cmd_menu()
    elif cmd in ("exit", "exits"):
        op = rest[0] if rest else ""
        if not op:
            cmd_exits()
        elif op == "add":
            if len(rest) < 3:
                fail("my-proxy exit add ИМЯ ССЫЛКА [ПОДПИСЬ]")
            cmd_exit_add(rest[1], rest[2], " ".join(rest[3:]))
        elif op in ("rm", "del", "remove"):
            cmd_exit_del(need(rest, 1, "my-proxy exit rm ИМЯ"))
        elif op == "fallback":
            cmd_fallback(need(rest, 1, "my-proxy exit fallback ИМЯ[,ИМЯ…]|none"))
        else:
            cmd_set_exit(op)
    elif cmd in ("sub", "subs"):
        op = rest[0] if rest else ""
        if not op:
            cmd_subs()
        elif op == "add":
            cmd_sub_add(*rest[1:])
        elif op in ("update", "refresh"):
            arg = rest[1] if len(rest) > 1 else None
            cmd_sub_update(None if arg in (None, "--all") else arg, requalify=arg == "--all")
        elif op in ("rm", "del", "remove"):
            cmd_sub_del(need(rest, 1, "my-proxy sub rm ИМЯ"))
        elif op in ("on", "off"):
            cmd_sub_toggle(need(rest, 1, f"my-proxy sub {op} ИМЯ"), op == "on")
        elif op == "rename":
            cmd_sub_rename(need(rest, 1, "my-proxy sub rename ИМЯ НОВОЕ"), need(rest, 2, "my-proxy sub rename ИМЯ НОВОЕ"))
        else:
            fail("my-proxy sub [add|update|rm|on|off|rename] …")
    elif cmd == "nodes":
        cmd_nodes()
    elif cmd in ("prefer", "use"):
        cmd_use(need(rest, 0, "my-proxy prefer ТЕКСТ|auto"))
    elif cmd == "exclude":
        cmd_exclude(rest)
    elif cmd == "set":
        cmd_set(rest)
    elif cmd == "config":
        cmd_config(rest)
    elif cmd == "start":
        cmd_start()
    elif cmd == "ensure":
        cmd_start(quiet=True)
    elif cmd == "stop":
        cmd_stop()
    elif cmd == "restart":
        cmd_restart()
    elif cmd in ("logs", "log"):
        cmd_logs(rest)
    elif cmd == "setup":
        cmd_setup(rest)
    elif cmd == "service-spec":
        cmd_service_spec()
    elif cmd == "version":
        cmd_version()
    elif cmd == "update":
        args = [x for x in rest if x not in ("--yes", "-y")]
        cmd_update(args[0] if args else None, yes=len(args) != len(rest))
    elif cmd == "link":
        cmd_link()
    else:
        fail(f"неизвестная команда: {cmd}. Список команд: my-proxy help")


def main():
    a = sys.argv[1:]
    if a and a[0] in LEGACY_FLAGS:
        a = LEGACY_FLAGS[a[0]] + a[1:]
    try:
        dispatch(a[0] if a else "", a[1:])
    except UserError as e:
        print(paint(str(e), "bad"), file=sys.stderr)
        sys.exit(1)
    except KeyboardInterrupt:
        print()
        sys.exit(130)
