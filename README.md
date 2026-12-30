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
| `DOMAIN` | Необязателен. Без него target содержит видимое имя SNI. Если задан, остальные имена объединяются в other. |
| MMDB | `/var/lib/sni_analyzer-geo/asn.mmdb`, `city.mmdb` (читаются при старте) |
| Метрики | `http://127.0.0.1:9819/metrics` |

## Установка

Unit написан заново (оригинального не было). Если у вас уже есть unit, перенесите в него только
`ExecStart` и при необходимости права, и сохраните прежнее имя сервиса.

    sudo install -m 0755 bin/tls-observer /usr/local/bin/tls-observer
    sudo install -D -m 0644 deploy/tls-observer.env.example /etc/sni_analyzer/tls-observer.env
    sudoedit /etc/sni_analyzer/tls-observer.env
    sudo install -m 0644 deploy/sni_analyzer-tls-observer.service /etc/systemd/system/
    # сначала остановите Python-экспортер: порт 9819 общий
    sudo systemctl daemon-reload
    sudo systemctl enable --now sni_analyzer-tls-observer
    curl -s http://127.0.0.1:9819/metrics | grep '^sni_analyzer_'

`DynamicUser=yes` требует, чтобы MMDB читались любым пользователем. Откат: остановить сервис и
запустить прежний.

## Отличия от Python-версии

- Метрики используют префикс `sni_analyzer_`. Метки и суффиксы `_total` и `_created` сохранены.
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
- Лимит 8192 потоков; лишние SYN считаются в `sni_analyzer_capture_skipped_total`.

## Тесты

- `testdata/golden.json.gz`: 4000 случайных трасс с ответами оригинального Python.
  Перегенерация: `python3 testdata/gen_golden.py КАТАЛОГ_С_ОРИГИНАЛАМИ`.
- `internal/capture`: pcap-файлы через libpcap и BPF, в том числе 1448/1575, 1575/1575, snaplen.
- `go test -mod=vendor -race ./internal/...`
- `go test -mod=vendor -run=XXX -fuzz=FuzzPacket -fuzztime=60s ./internal/observer`

## Зависимости

`vendor/` взят из пакетов репозитория Ubuntu 24.04 (версии в `go.mod`); они могут отличаться от
upstream-тегов патчами дистрибутива. Лицензии: `third_party_licenses/`.

## Источник соединения

В /etc/sni_analyzer/tls-observer.env задайте MONITORING_IPS через запятую
и перезапустите sni_analyzer-tls-observer. Принимаются только отдельные IPv4.
Совпадение с адресом клиента даёт source="blackbox", остальные соединения
получают source="client". Пустой список относит весь трафик к client.
За общим NAT различить процессы по IP нельзя. Проверяйте список при смене
исходящих адресов мониторинга. IP клиентов в метки не записываются.

Метка есть у total и created для TCP, Hello, SNI, path, фрагментации и TTL.
Потери захвата, лимиты серий и нагрузка общие. Исторические ряды без source
исключены из обеих групп. В дашбордах по умолчанию выбран client.

## Обновление с beamdy-passive

См. [пассивные наблюдения и правила](PASSIVE.md). На существующем сервере
оставьте прежний unit и job, задайте `GEO_DIR=/var/lib/beamdy-geo` и уберите
`DOMAIN` для динамического SNI. По умолчанию используется /var/lib/sni_analyzer-geo.
Сохраните копии бинарника, unit и конфигурации Prometheus перед обновлением.
Для job `beamdy-passive` замените `tls-observer` в копиях новых правил и
JSON дашбордов на имя этого задания. После переключения подключите через
rule_files также deploy/beamdy-compat.rules.yml для прежних запросов beamdy_*.
Этот файл нужен только после остановки старого экспортера. Он создаёт
совместимые ряды в Prometheus, на самом /metrics остаётся префикс sni_analyzer_.
В дашборде доменов укажите интерфейс и instance задания node. При включении
динамического режима видимые имена SNI сохраняются в Prometheus.
