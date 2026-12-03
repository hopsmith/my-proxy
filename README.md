# my-proxy — V1 (v1.2.0)

> Это версия **1.x**: один свой сервер VLESS-REALITY, без подписок — то, с чего проект начинался.
> Текущая версия — **V2**: несколько подписок и выходных точек, горячий пул туннелей, запасной выход, меню.
> Описание V2 — в [README ветки main](https://github.com/hopsmith/my-proxy#readme).

Локальный HTTP-прокси `127.0.0.1:13809` на [xray-core](https://github.com/XTLS/Xray-core) через ваш сервер
VLESS-REALITY. Через него удобно пускать Claude Code, терминал и браузер.

## Установка

macOS или Linux, нужны `python3` (3.8+) и `curl`; xray-core установщик поставит сам.

```sh
curl -fsSL https://raw.githubusercontent.com/hopsmith/my-proxy/main/install.sh | bash -s -- \
  --version v1.2.0 --server 'vless://UUID@IP:443?security=reality&sni=…&pbk=…&sid=…&flow=xtls-rprx-vision#my-server'
```

Нужен свой сервер с xray и входом VLESS + REALITY (его можно поднять, например, скриптом
[Xray-install](https://github.com/XTLS/Xray-install)). Установщик ставит службу, которая раз в 10 минут проверяет
прокси и поднимает его, если нужно, и настраивает Claude Code (`--no-claude` — не настраивать).

## Команды

```sh
my-proxy                 # запустить, если не работает, и показать статус
my-proxy --status        # работает ли, отвечает ли api.anthropic.com, внешний IP
my-proxy --start | --stop | --restart
my-proxy --link          # ссылка vless:// на ваш сервер (для телефона и т.п.)
my-proxy --setup --server 'vless://…'   # сменить сервер
my-proxy --version       # версия и есть ли обновления
my-proxy --update        # обновиться на следующую подверсию V1
my-proxy --update v2.0.0 # перейти на V2: покажет, что изменится, и попросит подтвердить
```

Настройки — `~/.config/my-proxy/config.json`.

Все версии и изменения — в [CHANGELOG.md](CHANGELOG.md).
