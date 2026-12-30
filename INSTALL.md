# Установка и настройка SNI Analyzer TLS Observer на Go

Экспортер устанавливают на сервер, куда приходит клиентский TCP-трафик на порт 443. Он пассивно наблюдает входящие соединения и ответы сервера. Проверочные хосты не нужны. Prometheus собирает метрики локально, Grafana показывает статистику.

Разделы 1–5 рассчитаны на новый Linux-сервер с systemd. Примеры команд для Debian и Ubuntu. Prometheus и Grafana в примере работают на том же сервере без контейнеров.

## 1. Подготовка

На целевом сервере выполните

```bash
sudo apt-get update
sudo apt-get install -y git curl iproute2 libpcap-dev
git clone https://github.com/Brovad2Horvach/SNI-analyzer.git
cd SNI-analyzer
ip -br -4 addr
uname -m
sudo ss -ltnp 'sport = :9819'
```

Выберите Ethernet-интерфейс, на котором видны подключения. Запишите адреса назначения пакетов в точке захвата. За NAT это могут быть частные IP. За внешним TLS-прокси исходный ClientHello может быть виден только на самом прокси. Если 9819 занят прежним экспортером, сначала подготовьте замену, затем остановите старый сервис перед запуском нового.

## 2. Установка бинарника

Нужен Go 1.22 или новее. Если версия пакета в дистрибутиве старше по возрасту, установите подходящий Go перед сборкой. Зависимости Go включены в vendor.

```bash
sudo apt-get install -y golang-go gcc make
go version
make build test && sudo install -m 0755 bin/tls-observer /usr/local/bin/tls-observer
```

## 3. Базы провайдеров и регионов

Получите у поставщика базы ASN и City в формате MMDB, например DB-IP Lite. Распакуйте их в корень проекта под именами asn.mmdb и city.mmdb. Выполните

```bash
sudo install -d -m 0755 /var/lib/sni_analyzer-geo
sudo install -m 0644 asn.mmdb city.mmdb /var/lib/sni_analyzer-geo/
```

Сервис работает с DynamicUser. Базы должны быть доступны для чтения. После обновления баз перезапустите экспортер. Регион определяется приблизительно по IP клиента.

## 4. Настройка и запуск

```bash
sudo install -D -m 0644 deploy/tls-observer.env.example /etc/sni_analyzer/tls-observer.env
sudoedit /etc/sni_analyzer/tls-observer.env
```

Пример настройки. На своём сервере замените все три значения.

```ini
INTERFACE=ens3
ADDRESSES=198.51.100.1,198.51.100.2
# DOMAIN=example.org
```

- INTERFACE — один интерфейс захвата.
- ADDRESSES — собственные IPv4 через запятую без пробелов. Перечислите все свои адреса, чтобы локальные соединения не попадали в статистику как внешние.
- По умолчанию target содержит видимый домен SNI в нижнем регистре (ASCII или Punycode). Учитывайте доступ к этим данным в Prometheus. absent означает отсутствие SNI, unknown — нечитаемое или некорректное имя. При ECH доступно только внешнее имя.
- До перезапуска сохраняется до 1000 доменов и 10 000 комбинаций домена, адреса, провайдера, региона и результата. Новые комбинации сверх лимита получают target="overflow". Старые серии остаются до истечения срока хранения Prometheus.
- Для прежней группировки задайте DOMAIN. При обновлении удалите эту строку из действующего env для автоматического режима.

```bash
sudo install -m 0644 deploy/sni_analyzer-tls-observer.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now sni_analyzer-tls-observer
sudo systemctl status sni_analyzer-tls-observer --no-pager
curl -fsS http://127.0.0.1:9819/metrics | grep '^sni_analyzer_capture'
```

После изменения файла env выполните sudo systemctl restart sni_analyzer-tls-observer. Метрики доступны только через loopback. Публичный порт открывать не требуется.

## 5. Prometheus и Grafana

Если Prometheus ещё не установлен, выполните sudo apt-get install -y prometheus. Для Grafana нужен установленный пакет grafana с сервисом grafana-server. Если у вас уже есть официальный пакет .deb, установите его командой sudo apt-get install ./grafana.deb из каталога с пакетом. Ограничьте доступ к портам 9090 и 3000 доверенной сетью или localhost.

Откройте sudoedit /etc/prometheus/prometheus.yml. Добавьте элемент в существующий список scrape_configs. Не дублируйте ключ scrape_configs или задание tls-observer. Файл scrape.yml в репозитории показывает структуру раздела.

```yaml
  - job_name: tls-observer
    scrape_interval: 15s
    static_configs:
      - targets: ['127.0.0.1:9819']
```

```bash
sudo promtool check config /etc/prometheus/prometheus.yml && sudo systemctl reload-or-restart prometheus
sudo systemctl enable --now prometheus grafana-server
sleep 20
curl -fsSG http://127.0.0.1:9090/api/v1/query --data-urlencode 'query=up{job="tls-observer"}'
```

Ожидаемое значение — 1. Если результат пустой, проверьте страницу /targets в Prometheus и путь к активному конфигу в systemctl cat prometheus.

На рабочем компьютере откройте туннель, подставив свой SSH-адрес.

```bash
ssh -N -L 13000:127.0.0.1:3000 user@new-host
```

1. Откройте http://127.0.0.1:13000 и войдите в Grafana.
2. В Connections → Data sources добавьте источник типа Prometheus с именем **Prometheus** и URL http://127.0.0.1:9090. Нажмите Save & test.
3. В Dashboards → New → Import загрузите dashboard.json из репозитория. UID переносимой панели — passive-hello-local.
4. Выберите интервал за последний час. Дождитесь реальных входящих соединений и нескольких опросов. Панели за 15 минут используют прирост счётчиков. Первая точка нового ряда сама по себе прироста не даёт.

Для центрального Prometheus импортируйте **dashboard-domains.json** (UID `sni-analyzer-tls-v1`) и выберите источник данных. Требуется job `tls-observer`. Сетевые панели используют job `node` и интерфейс eth0.

Фильтр «Домен SNI» поддерживает несколько имён. Сводка, результаты ClientHello, провайдеры и регионы считаются по `sni_analyzer_sni_total`. Панели захвата и производительности охватывают весь сервер. График первых байтов TCP не зависит от домена.

Для выбранного домена учитываются только сообщения с прочитанным именем. Если соединение прервалось до SNI, определить его домен нельзя. Для общей картины оставьте All и проверьте unknown и absent. В этом дашборде знаменатель доли полных сообщений включает все выбранные результаты.

## 6. Проверка и диагностика

```bash
curl -fsS http://127.0.0.1:9819/metrics | grep '^sni_analyzer_clienthello_total' | head
sudo journalctl -u sni_analyzer-tls-observer -n 50 --no-pager
```

| Симптом | Что проверить |
|---|---|
| Сервис перезапускается | Путь к бинарнику, libpcap, доступ к обеим MMDB, интерфейс, занятость 9819 |
| Метрики есть, подключений нет | Проверьте адреса и интерфейс, наличие входящего IPv4 TCP/443. IPv6, QUIC/UDP, VLAN в кадре и фрагментированный IPv4 не поддерживаются |
| Графики пустые | Проверьте up, имя источника Prometheus, диапазон времени и наличие новых серий |
| Растут sni_analyzer_capture_drops или sni_analyzer_capture_skipped_total | Захват теряет пакеты или исчерпан лимит потоков. Выводы об обрывах могут быть неточными |

**Как читать результаты.** address — адрес сервера. provider и region относятся к наблюдаемому IP клиента. complete означает, что наблюдалось полное сообщение ClientHello по длинам пакетов. Это не гарантирует завершение TLS или успешный HTTP-ответ. partial — неполное сообщение, no_payload — нет наблюдаемых данных, other — другие данные. В dashboard.json unknown исключается из расчёта. Без видимого SNI определить домен нельзя. При ECH может быть видно только внешнее имя.

Для dashboard.json процент = 100 × complete / (complete + partial + no_payload + other). Соотношение = complete / (partial + no_payload + other). При нулевом знаменателе панель может быть пустой. После перезапуска счётчики начинаются с нуля, история Prometheus сохраняется.

Если до сервера не дошёл даже SYN, экспортер не увидит попытку. По одному отсутствию ClientHello нельзя установить причину сбоя или доказать блокировку провайдером.
