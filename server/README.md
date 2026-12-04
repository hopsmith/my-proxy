# Своя выходная точка (VPS)

Выходная точка — сервер, с которого трафик выходит в интернет. Узлы подписки работают как «мост» до него,
поэтому сам сервер может быть где угодно, а сайты видят его постоянный IP.

## VLESS с шифрованием на xray (5 минут)

На VPS (Debian/Ubuntu), под root:

```sh
bash -c "$(curl -L https://github.com/XTLS/Xray-install/raw/main/install-release.sh)" @ install
xray uuid          # это id — сохраните его
xray vlessenc      # пары строк "decryption"/"encryption": возьмите одну пару (любую), не смешивая
```

Возьмите [`relay-server.example.json`](relay-server.example.json), вставьте id в `id`, строку `decryption` —
в `decryption`, положите файл как `/usr/local/etc/xray/config.json` и запустите:

```sh
xray run -test -c /usr/local/etc/xray/config.json     # должно быть «Configuration OK»
systemctl restart xray && systemctl enable xray
ufw allow 20443/tcp 2>/dev/null || true               # если включён файрвол
```

Порт можно поменять: 20443 выбран потому, что популярные «прокси-порты» (например, 2096) провайдеры режут чаще.

## Ссылка для my-proxy

Строка `encryption` — из той же пары, что `decryption` на сервере:

```sh
python3 -c 'import sys; i,e,h,p=sys.argv[1:5]; print("vless://"+i+"@"+h+":"+p+"?encryption="+e+"&type=tcp#VPS")' \
  'ID' 'ENCRYPTION' IP_СЕРВЕРА 20443
```

и добавьте её на своём компьютере:

```sh
my-proxy exit add vps 'vless://…' 'Мой VPS'
my-proxy exit vps
```

Проверить: `my-proxy status` — строка «Внешний IP» должна показать IP сервера.

## Почему VLESS, а не Shadowsocks

- **Shadowsocks-2022 рвёт долгие ответы.** В xray он работает через мост к библиотеке sing, а там чтение ждёт
  данных не дольше 300 с — это зашито в код
  ([`common/singbridge/pipe.go`](https://github.com/XTLS/Xray-core/blob/v26.3.27/common/singbridge/pipe.go)) и
  настройками не меняется. Соединение, по которому 5 минут ничего не пришло, закрывается — и на сервере, и у вас
  (my-proxy — тоже xray). Ответ Claude, пока сервер думает (например, вызов советника), молчит дольше и
  обрывается: «Connection lost mid-response».
- **Shadowsocks и VMess в xray устарели:** xray 26 при запуске предупреждает, что их могут убрать, и советует
  VLESS Encryption — VLESS со своим шифрованием (обмен ключами X25519 + ML-KEM-768), без сертификата и REALITY.
- **`policy` с `connIdle` 3600.** По умолчанию xray закрывает соединение, по которому 300 с не шло данных
  (на деле — через 5–10 минут). Claude Code ждёт долгий ответ до 30 минут; my-proxy у себя ставит то же.

## Выход уже на Shadowsocks-2022 — как перевести

`my-proxy status` и `my-proxy exit` помечают такие выходы. Старый вход не убирайте, пока через него ходят другие
устройства (например, роутер с vpn-box): добавьте рядом второй — VLESS с шифрованием на другом порту. На VPS, под root:

1. `cp /usr/local/etc/xray/config.json /root/xray-config.json.bak`
2. `xray uuid` и `xray vlessenc` — как в разделе выше. В `/usr/local/etc/xray/config.json` добавьте в список
   `inbounds` второй вход — как в примере, но с тегом `"relay-vless"` и `"port": 20444`, — а рядом с `"log"` —
   блок `"policy"` из примера.
3. `xray run -test -c /usr/local/etc/xray/config.json && systemctl restart xray` и откройте порт:
   `ufw allow 20444/tcp 2>/dev/null || true` (и в панели хостинга, если там свой файрвол).
4. На своём компьютере — ссылка на новый вход (раздел «Ссылка для my-proxy», порт 20444) под тем же именем выхода:
   `my-proxy exit add ИМЯ 'vless://…' 'Подпись'` заменит старую (`my-proxy exit` — имена и подписи выходов).

Так — для каждого выхода. Пока выход на Shadowsocks-2022, долгие ответы через него обрываются через 5 минут, а
проверка узлов на долгие ответы до него не идёт: её исход известен заранее.

## Почему не напрямую

Прямое подключение к своему серверу работает (V1, или `my-proxy setup --server vless://…`), но его IP легко
заблокировать. Через узлы подписки сервер не виден провайдеру, а при блокировке одного узла трафик идёт через другие.
