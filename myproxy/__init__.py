"""my-proxy — локальный прокси на xray-core, который любой ценой держит связь.

Запускается через входной файл my-proxy.py рядом с этим каталогом: он кладёт свой каталог в sys.path
и вызывает cli.main(). Модули — снизу вверх: каждый импортирует только те, что выше него в этом списке.

  const               пути (MY_PROXY_HOME), имена службы, настройки по умолчанию, постоянные xray и проверок
  util                журнал решений, JSON-файлы, порты, жив ли процесс
  config              config.json: чтение, перенос старых форматов, сохранение; активный и запасные выходы
  links               ссылки vless/trojan/ss/vmess и тело подписки → исходящие xray; id и адреса узлов
  names               названия узлов: узлы в России (не берутся никогда), вывод в терминал без эмодзи
  subscriptions       скачивание подписок, трафик и срок, сохранённые копии, общий список узлов
  xray_config         конфиги xray: цепочки узел → выход, балансировщики и маршрут, рабочий конфиг
  xray                процесс xray и его API
  probe               проверки туннелей через временный xray (Bench): быстрая и полная
  longcheck           долгие ответы: держит ли цепочка одно соединение дольше 5 минут (свой временный xray)

  служба (my-proxy --daemon) — класс Manager из частей:
  daemon.pool         узлы, проверки, рейтинг, состав пула и резерва
  daemon.xray_sync    пул и маршрут в работающем xray через API; запуск или подхват xray
  daemon.watch        обрывы по журналу xray → узел на скамейку; аварийная смена выхода
  daemon.jobs         фоновые работы: проверки, подписки, перечитывание настроек; сквозная проверка связи
  daemon.longwatch    проверки долгих ответов в фоне: кого и когда проверять; узел, который их рвёт, — из пула
  daemon.manager      Manager: состояние, события, PAC, сигналы, главный цикл

  команды:
  ui                  оформление и ввод: цвета, форматы, вопросы, выбор стрелками
  service             управление службой: launchd / systemd / вручную, PID, сигналы
  commands.status     my-proxy (коротко), status
  commands.nodes      nodes, prefer, exclude
  commands.exits      exit …
  commands.subs       sub …
  commands.settings   set, config
  commands.logs       logs
  commands.control    start, stop, restart, ensure
  commands.setup      setup, link, service-spec
  commands.update     version, update
  commands.menu       menu
  cli                 справка, старые флаги (--status …), разбор команды, main()
"""

VERSION = "2.1.0"
