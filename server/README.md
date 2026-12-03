# Своя выходная точка (VPS)

Выходная точка — сервер, с которого трафик выходит в интернет. Узлы подписки работают как «мост» до него,
поэтому сам сервер может быть где угодно, а сайты видят его постоянный IP.

## Shadowsocks-2022 на xray (5 минут)

На VPS (Debian/Ubuntu), под root:

```sh
bash -c "$(curl -L https://github.com/XTLS/Xray-install/raw/main/install-release.sh)" @ install
openssl rand -base64 32          # это ключ — сохраните его
```

Возьмите [`relay-server.example.json`](relay-server.example.json), вставьте ключ в `password`
и положите файл как `/usr/local/etc/xray/config.json`, затем:

```sh
systemctl restart xray && systemctl enable xray
ufw allow 20443/tcp 2>/dev/null || true     # если включён файрвол
```

Порт можно поменять: 20443 выбран потому, что популярные «прокси-порты» (например, 2096) провайдеры режут чаще.

## Ссылка для my-proxy

```sh
python3 -c 'import base64,sys,urllib.parse as u; m,k,h,p=sys.argv[1:5]; print("ss://"+u.quote(m+":"+k, safe="")+"@"+h+":"+p+"#VPS")' \
  2022-blake3-aes-256-gcm 'КЛЮЧ' IP_СЕРВЕРА 20443
```

и добавьте её на своём компьютере:

```sh
my-proxy exit add vps 'ss://…' 'Мой VPS'
my-proxy exit vps
```

Проверить: `my-proxy status` — строка «Внешний IP» должна показать IP сервера.

## Почему не напрямую

Прямое подключение к своему серверу работает (V1, или `my-proxy setup --server vless://…`), но его IP легко
заблокировать. Через узлы подписки сервер не виден провайдеру, а при блокировке одного узла трафик идёт через другие.
