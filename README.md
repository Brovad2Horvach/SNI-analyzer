# SNI Analyzer

[Установка и настройка Prometheus и Grafana](INSTALL.md)

Пассивный Prometheus-экспортер доставки TLS ClientHello: порт Python-версии на Go.

## Сборка (Linux, без сети)

Нужны Go 1.22 или новее, gcc и заголовки libpcap (Ubuntu/Debian: `golang-go gcc libpcap-dev make`).
Зависимости лежат в `vendor/`.

    make build test        # bin/tls-observer

Бинарник динамически связан с glibc и libpcap: собирайте на том же дистрибутиве, что и целевой хост.
Для боевой сборки берите поддерживаемый выпуск Go с актуальными исправлениями.

## Конфигурация

| Что | Значение |
|---|---|
| `INTERFACE` | интерфейс Ethernet |
| `ADDRESSES` | IPv4 серверов через запятую, без пробелов |
| `DOMAIN` | ASCII-имя для категории SNI |
| MMDB | `/var/lib/beamdy-geo/asn.mmdb`, `city.mmdb` (читаются при старте) |
| Метрики | `http://127.0.0.1:9819/metrics` |

## Установка

Unit написан заново (оригинального не было). Если у вас уже есть unit, перенесите в него только
`ExecStart` и при необходимости права, и сохраните прежнее имя сервиса.

    sudo install -m 0755 bin/tls-observer /usr/local/bin/tls-observer
    sudo install -D -m 0644 deploy/tls-observer.env.example /etc/beamdy/tls-observer.env
    sudoedit /etc/beamdy/tls-observer.env
    sudo install -m 0644 deploy/beamdy-tls-observer.service /etc/systemd/system/
    # сначала остановите Python-экспортер: порт 9819 общий
    sudo systemctl daemon-reload
    sudo systemctl enable --now beamdy-tls-observer
    curl -s http://127.0.0.1:9819/metrics | grep '^beamdy_'

`DynamicUser=yes` требует, чтобы MMDB читались любым пользователем. Откат: остановить сервис и
запустить прежний.

## Отличия от Python-версии

- Имена, метки и HELP метрик `beamdy_*`, включая `_total` и `_created`, сохранены.
- `python_*` отсутствуют; есть `go_*` и `process_*`. Панели Grafana на `python_*` перестанут работать.
- Отдаётся текстовый формат Prometheus 0.0.4; OpenMetrics не согласуется.
- Захваченные байты потока хранятся в фиксированном буфере 8 КиБ (первая копия байта побеждает).
- По SIGTERM процесс завершается штатно.

## Направление соединения

Свои адреса — только перечисленные в `ADDRESSES`. Учитываются соединения, где первый SYN без ACK
пришёл с чужого адреса на свой:443, и ответы с этого адреса и порта. Исходящие соединения, трафик
между своими адресами и чужой трафик игнорируются. `address` — локальный IP, `provider` и `region`
берутся по клиенту. Перечислите в `ADDRESSES` все свои IPv4, с которых возможны обращения к сервису:
клиент с неуказанного адреса будет считаться чужим.

## Семантика и ограничения (как в оригинале)

- `complete` считается по длинам на проводе; при малом snaplen SNI может быть `unknown`.
- Только нефрагментированный IPv4 без VLAN, порт 443, snaplen 2048. При ECH виден внешний SNI.
- Если захвачены только заголовки, `tcp_prefix` даёт `no_payload`.
- Первый TLS record короче 6 байт даёт `tcp_prefix=other`, хотя ClientHello может быть `complete`.
- Дропы проверяются раз в секунду: поток, закрытый новым SYN до проверки, может остаться `partial`.
- Пакеты с IP total length = 0 (offload) не учитываются; минимальные IHL/data offset не проверяются.
- Лимит 8192 потоков; лишние SYN считаются в `beamdy_capture_skipped_total`.

## Тесты

- `testdata/golden.json.gz`: 4000 случайных трасс с ответами оригинального Python.
  Перегенерация: `python3 testdata/gen_golden.py КАТАЛОГ_С_ОРИГИНАЛАМИ`.
- `internal/capture`: pcap-файлы через libpcap и BPF, в том числе 1448/1575, 1575/1575, snaplen.
- `go test -mod=vendor -race ./internal/...`
- `go test -mod=vendor -run=XXX -fuzz=FuzzPacket -fuzztime=60s ./internal/observer`

## Зависимости

`vendor/` взят из пакетов репозитория Ubuntu 24.04 (версии в `go.mod`); они могут отличаться от
upstream-тегов патчами дистрибутива. Лицензии: `third_party_licenses/`.
