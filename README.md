# sbc-vpn-gateway — универсальный VPN / AI / DNS-шлюз на ARM64 и x86_64

[![CI](https://github.com/AlexStrelts0v/sbc-vpn-gateway/actions/workflows/ci.yml/badge.svg)](https://github.com/AlexStrelts0v/sbc-vpn-gateway/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Release](https://img.shields.io/badge/release-v2.1.0-blue.svg)](CHANGELOG.md)

Автономный сетевой шлюз на базе Linux (**ARM64** и **x86_64**) для домашней сети и удалённых устройств через Tailscale. Проект не привязан к конкретной плате: он работает на одноплатных компьютерах (SBC), мини-ПК, тонких клиентах и виртуальных машинах. Объединяет split-tunnel WireGuard с Kill Switch, точечное проксирование нейросетей и Telegram через Xray-core, фильтрацию рекламы и опциональный DHCP на AdGuard Home, веб-дашборд **NetGate** и управление через Telegram-бота.

**Без Docker, Nginx, Caddy и pip** — только Python 3 stdlib, системные пакеты и статические бинарники с проверкой SHA-256 (`AdGuardHome v1.0.3`, `Xray-core v26.12.22`).

> **Новое в `v2.1.0`:** нейтральное имя **NetGate** в интерфейсе дашборда и бота (без изменения системных путей и ключей совместимости), фильтр свежести журнала **`24ч / Запуск / Всё`** (`--since`), вынос фронтенда в [`opt/pi_dash_static/`](opt/pi_dash_static/) со строгим CSP `script-src 'self'`, модульная структура [`opt/vpnpi_core/`](opt/vpnpi_core/) и генерация общих Bash-блоков через [`scripts/gen_bash.py`](scripts/gen_bash.py), переход Xray `26.12.22` с `blackhole` на `freedom` firewall, каскадная загрузка `ru.zone`, подсеть Tailscale `100.64.0.0/10` в AdGuard Home, `--sha` и автоопределение ветки в [`update.sh`](update.sh), а также пакет улучшений UX и надёжности дашборда и бота. Полная история — в [`CHANGELOG.md`](CHANGELOG.md).

## Содержание

- [Поддерживаемые платформы и профили](#поддерживаемые-платформы-и-профили)
- [Архитектура и схема маршрутизации](#архитектура-и-схема-маршрутизации)
- [Установка v2.1.0 с нуля](#установка-v210-с-нуля)
- [Обновление и пины версий (`update.sh` + `versions.env`)](#обновление-и-пины-версий-updatesh--versionsenv)
- [Профили, телеметрия и аппаратные гейты](#профили-телеметрия-и-аппаратные-гейты)
- [Ключевые возможности](#ключевые-возможности)
- [Веб-дашборд NetGate (`pi-dash`) и безопасность](#веб-дашборд-netgate-pi-dash-и-безопасность)
- [Бэкап, восстановление и перенос (`restore.sh`)](#бэкап-восстановление-и-перенос-restoresh)
- [Структура репозитория](#структура-репозитория)
- [Тесты и CI](#тесты-и-ci)

---

## Поддерживаемые платформы и профили

| Параметр | Профиль `low-mem` (`<= 1.5 GiB` RAM) | Профиль `standard` (`> 1.5 GiB` RAM) |
| --- | --- | --- |
| **Архитектура и форм-фактор** | ARM64 (`aarch64`) или `x86_64`: компактные SBC (512 МБ–1 ГБ RAM) и малые VM | ARM64 или `x86_64` (`amd64`): SBC, мини-ПК, тонкие клиенты, Proxmox / KVM VM |
| **Оперативная память** | Минимум **512 МБ RAM** + ZRAM `zstd` (рабочий расход ~290–300 МБ; 256 МБ недостаточно) | **> 1.5 GiB RAM** (2 ГБ+ рекомендовано) |
| **ОС и ядро** | 64-bit **Debian 12–13**, **Ubuntu 22.04–24.04**, Raspberry Pi OS Lite, Armbian (`systemd`, `apt-get`, ядро с `wireguard` и `ipset`) | 64-bit **Debian 12–13**, **Ubuntu 22.04–24.04**, Raspberry Pi OS, Armbian |
| **Сеть** | Проводной Ethernet (в т.ч. USB-Ethernet; **кабель, не Wi-Fi**) | 1 Гбит/с Ethernet |
| **Накопитель** | microSD 8–16 ГБ (Class 10 / A1) — volatile-журналы в RAM снижают износ | High Endurance microSD, eMMC, NVMe или SSD |
| **Питание / охлаждение** | Стабильный БП (для компактных SBC — пассивное охлаждение при высокой нагрузке) | Штатное питание |

Стек не привязан к имени интерфейса или подсети: `eth0`, `end0`, `enp*` и IP-параметры сети определяются автоматически по маршруту по умолчанию или задаются флагами `install.sh` и файлом `/etc/vpnpi/install.env`.

---

## Архитектура и схема маршрутизации

```text
LAN-клиенты (Wi-Fi / Ethernet) ──► BYPASS_MAC_DNS (bypass-macs) ──► <GW_IP>:53 (чистый DNS провайдера)
       │                                                                  │
       ├──► Шлюз (<LAN_IP>, порт 53 перехвачен) ◄── Tailscale-клиенты (tailscale+, TS_ISOLATE / VPN_FORWARD6)
       │         │
       │         ▼
       │    AdGuard Home (3 DoH: Google + Cloudflare + Quad9; bootstrap: 77.88.8.8 первым)
       │    └─► заполняет ipset: ai_ips / tg_ips / vpn_ips (база РФ хранится в ru_zone)
       │         │
       ▼         ▼
     iptables (mangle + nat PREROUTING + FORWARD, атомарный iptables-restore --noflush)
      ┌───────────────────────────────────┼──────────────────────────────────────┐
      │                                   │                                      │
      ▼                                   ▼                                      ▼
BYPASS_MAC (xt_mac)            ai_ips / tg_ips (TCP)             Все остальные IP
(bypass-macs.txt)              (в xray-all: весь не-РФ TCP)      ├─► в ru_zone (~11.5k) ─► <LAN_IF> (РФ)
      │                        ──► REDIRECT :12345               └─► вне ru_zone / vpn_ips ─► wg0
      ▼                                   │                           (Kill Switch: table 100 blackhole)
Напрямую (<LAN_IF>)                Xray-core (mark 255)
без AdGuard/DoH                    ├─► YouTube домены ──────► wg-direct (в xray-all -> fast / fallback best)
                                   ├─► tg_ips / :10809 ─────► bal-tg (tg1, tg2; leastPing)
                                   ├─► ai_ips / socks :10808 ► best (активный ИИ-узел VLESS)
                                   └─► :10810 / TCP (xray-all) ► fast (быстрый безлимитный слот)
```

Ключевые инварианты маршрутизации ([`etc/wireguard/vpn-route.sh`](etc/wireguard/vpn-route.sh)):

- **Чистая работа без `wg0`:** пока отсутствуют `/etc/wireguard/wg0.conf`, интерфейс `wg0` и флаг `/etc/wireguard/xray-all.flag` (`VPN_KILLSWITCH_ACTIVE=0`), скрипт не сбрасывает встроенные таблицы `*mangle`/`*nat` хоста и не ломает его сетевые правила. Как только хотя бы одно условие выполнено (`VPN_KILLSWITCH_ACTIVE=1`), включается полный Kill Switch и политика маршрутизации `ip rule 5100..5102`.
- **Разделение `ru_zone` и `ru_ips`:** российские подсети (`https://www.ipdeny.com/ipblocks/data/countries/ru.zone`) вместе с RFC1918/CGNAT/`169.254.0.0/16`/`127.0.0.0/8` загружаются в `ru_zone` (`maxelem 100000`) и обновляются атомарно через `ipset swap ru_zone_new ru_zone`. Динамический `ru_ips` (`maxelem 100000`) не свайпается и не сбрасывается, чтобы не терять записи из `ag-ipset.txt` и `custom.sh`. Все вызовы `ipset create` защищены `ipset list -t <name>`. Загрузка `ru.zone` идёт только при отсутствии кэша или при `UPDATE_RU_ZONE=1` (ночной cron `04:00`) каскадно через Xray/WG с `curl -4fsSL --http1.1 -m20`, защитой от обрезанных и слишком больших ответов, строгой валидацией CIDR и записью статуса в `/run/ru-zone.status` (`logger -t ru-zone`).
- **Остальной мир, Kill Switch (`table 100`), DoH-маркировка и флаги conntrack:** трафик вне `ru_zone` (и из `vpn_ips`) маркируется `--set-xmark 0x64/0xff` (не затирает старшие биты Tailscale `0xff0000`) и уходит по `ip rule` `5100` (`from <WG_IP>/32`), `5101` (`oif wg0`), `5102` (`fwmark 0x64/0xff`) в `table 100` (`default dev wg0 metric 100` + `blackhole default metric 1000`). В `XRAY_ALL=0` исходящие запросы хоста к 6 DoH-IP (`1.1.1.1`, `1.0.0.1`, `8.8.8.8`, `8.8.4.4`, `9.9.9.9`, `149.112.112.112`, `tcp/443`, кроме `mark 255/0xff` и меток Tailscale `0xff0000`) также маркируются `0x64/0xff` для ухода в `wg0`; в `XRAY_ALL=1` эта метка снимается, чтобы DNS самого шлюза не попадал в `blackhole`. Флаг `--flush-conntrack` сбрасывает транзитный conntrack после пересборки правил (не трогая локальный SSH), `--flush-only` выполняет только безопасный сброс транзитного conntrack (используется при переключении профилей WG).
- **Пауза AdGuard без утечки DNS:** при активном `/run/ag-pause.ts` (кап `86400` с) DNS-запросы клиентов `:53` перенаправляются (`DNAT 8.8.8.8:53`) строго после `BYPASS_MAC_DNS`. В штатном режиме `XRAY_ALL=0` пакеты к `<LAN_IP>:53` маркируются `0x64/0xff` **до** исключения `ru_zone`, чтобы уходить строго через `wg0`. В `XRAY_ALL=1` транзит к `8.8.8.8:53` блокируется правилом запрета не-РФ транзита в `VPN_FORWARD`, чтобы исключить утечку мимо туннеля при мёртвом `wg0`.
- **Аварийный режим `xray-all` и авто-failover (`wg_guard`):** включается вручную из дашборда/бота или потоком `wg_watchdog_loop()` (тик 20 с). Для честной проверки `wg0` `_wg_probe()` выполняет pure-Python HTTP HEAD (`2xx`/`3xx`) с `SO_BINDTODEVICE` (`wg0`, fail-closed, без `curl` и subprocess), а `smoke_probe()` отдельно проверяет маршруты и прокси через `curl`. Перед ростом счётчика `fail` вызывается `isp_direct_ok()` (разделяет обрыв провайдера и падение `wg0`); используется гистерезис `fail = max(0, fail - 2)`, cooldown рестартов `120` с и маркер `/etc/wireguard/xray-all-auto.flag`. В `xray-all` не-РФ TCP идёт через Xray `:12345` на слот `fast` (`:10810`, fallback на `best`), AI-домены (`routeOnly: true`) остаются на `best`, а лишний не-РФ транзит (кроме `mark 0x66/0xff` из `CUSTOM_MANGLE` и `224.0.0.0/4`) отклоняется. Ручной режим сторож не сбрасывает; авто-возврат на «Штатный (WG)» происходит после **ступенчатой выдержки (`10м → 30м → 60м` при повторном отвале в пределах `60м`, сброс после `60м` стабильного `wg0`) и `18/18` подряд** успехов `wg_ok()` (~6 мин).
- **YouTube (`wg-direct`), ИИ (`best`) и Telegram (`bal-tg` + `:10809`):** YouTube отводится из `ai_ips` обратно в `wg0` (`routeOnly: true`, без рекламы). Нейросети идут через `best` (12-часовой сторож с авто-заменой). Telegram (9 подсетей `tg_ips` + HTTP CONNECT `:10809` самого бота) идёт через балансировщик `bal-tg` (`tg1`/`tg2`, `leastPing`, 6-часовой сторож и быстрый TG-скан); его `fallbackTag` равен **`wg-direct`** в штатном режиме (`XRAY_ALL=0`) и **`fast`** (с fallback на `best`) в `XRAY_ALL=1`. Блокирующее правило в `Xray-core v26.12.22` использует **`freedom` с `firewall`** (вместо устаревшего `blackhole`) выше `bal-tg`/`fast`/`best`, защищая локальные прокси `:10808`/`:10809`/`:10810` от SSRF.
- **Холодный `ai_ips` в проверке маршрутов:** существующий пустой ipset `ai_ips` (например, сразу после перезагрузки до первого DNS-запроса) при наличии правила `REDIRECT :12345` отдаёт статус **`warn`** / `WARN` (жёлтый маркер в боте и дашборде) вместо ложного сбоя; отсутствующий сет или правило по-прежнему считаются `fail`.
- **Обход по MAC (`bypass-macs.txt`):** устройства из списка идут мимо `wg0` и Xray через `BYPASS_MAC` (`xt_mac`), а их DNS-запросы через `BYPASS_MAC_DNS` (первое правило `nat PREROUTING`) уходят напрямую на `<GW_IP>:53` без AdGuard Home и DoH.
- **Периметр и Tailscale (`VPN_INPUT`, `TS_ISOLATE`, `VPN_FORWARD`, `VPN_INPUT6`, `VPN_FORWARD6`):** таблицы применяются атомарно через `iptables-restore -w 5 --noflush` и (отдельно после IPv4, с нефатальным `WARN`) `ip6tables-restore -w 5 --noflush` с предпроверкой `--test --noflush` без сброса встроенных цепочек и правил Tailscale. На системах без IPv6 (`/proc/net/if_inet6` отсутствует) IPv6-правила пропускаются чисто. Блокируются прямые не-DNAT подключения к `:12345`, входящие пакеты с `wg0`, QUIC (`udp/443`), DoT/DoQ (`tcp,udp/853`), форвардинг с `tailscale+` в LAN и транзитный IPv6. Drop-in [`etc/systemd/system/tailscaled.service.d/vpn-route.conf`](etc/systemd/system/tailscaled.service.d/vpn-route.conf) восстанавливает порядок цепочек при каждом рестарте `tailscaled`.

> **Заметка по Tailscale ACL:** при совместном использовании Exit Node (`autogroup:shared`) ограничьте доступ в Tailscale ACL только до `autogroup:internet:*`, чтобы помимо изоляции LAN на уровне `TS_ISOLATE` клиенты не видели локальные порты самого шлюза (`:22`, `:80`, `:443`, `:8888`).

---

## Установка v2.1.0 с нуля

Ниже — полный пошаговый сценарий для чистой 64-битной ОС (**Debian 12–13**, **Ubuntu 22.04–24.04**, **Raspberry Pi OS Lite**, **Armbian**). В примерах используются `eth0`, `192.168.0.2/24` и роутер `192.168.0.1` — подставьте свой интерфейс (`ip -4 route show default`) и адреса вашей подсети.

### Шаг 0. Подготовка сети и статического IPv4

Шлюзу **обязательно нужен статический IPv4** (выбирайте адрес вне DHCP-пула роутера):
- на `<LAN_IP>` ссылаются DNS-настройки клиентов и роутера, `gateway_ip` при включении DHCP в AdGuard Home, а также правила маршрутизации `vpn-route.sh` (`LAN_IP` при паузе AdGuard) и `install.env`;
- при смене IP по DHCP клиенты потеряют DNS и доступ к интернету, а `restore.sh --keep-network` при несовпадении IP автоматически выключит `dhcp.enabled`.

Настраивайте статику **одним** из трёх стеков — тем, который уже управляет вашим интерфейсом.

#### Вариант A: NetworkManager (`nmcli` / `.nmconnection`)

Шаблон лежит в `etc/NetworkManager/system-connections/Wired connection 1.nmconnection.example`. Сгенерируйте UUID, скопируйте профиль, отредактируйте интерфейс/адреса и примените с правами `600`:

```bash
uuidgen
sudo cp "etc/NetworkManager/system-connections/Wired connection 1.nmconnection.example" \
  "/etc/NetworkManager/system-connections/Wired connection 1.nmconnection"
sudo nano "/etc/NetworkManager/system-connections/Wired connection 1.nmconnection"
# Замените uuid= на вывод uuidgen, проверьте interface-name=, address1=, gateway=, dns=.
# Оставьте в [ipv6]: ignore-auto-dns=true и method=link-local (чтобы не тянуть IPv6 DNS роутера).
sudo chmod 600 "/etc/NetworkManager/system-connections/Wired connection 1.nmconnection"
sudo nmcli connection reload
sudo nmcli connection up "Wired connection 1"
```

#### Вариант B: `systemd-networkd` (`/etc/systemd/network/10-lan.network`)

```bash
sudo tee /etc/systemd/network/10-lan.network >/dev/null <<'EOF'
[Match]
Name=eth0

[Network]
Address=192.168.0.2/24
Gateway=192.168.0.1
DNS=192.168.0.1
IPv6AcceptRA=no
LinkLocalAddressing=ipv6
EOF
sudo chmod 644 /etc/systemd/network/10-lan.network
sudo systemctl restart systemd-networkd
```

#### Вариант C: `ifupdown` (`/etc/network/interfaces`)

```text
auto eth0
iface eth0 inet static
    address 192.168.0.2/24
    gateway 192.168.0.1
    dns-nameservers 192.168.0.1
```

Примените перезапуском интерфейса (`sudo systemctl restart networking` или с консоли).

> **IPv6 Router Advertisements:** вне зависимости от выбранного стека `install.sh` (и `update.sh` / `restore.sh`) автоматически создаёт `/etc/sysctl.d/99-vpnpi-lan-ipv6.conf` с `net.ipv6.conf.<LAN_IF>.accept_ra = 0` и применяет его, чтобы LAN-интерфейс не получал IPv6-маршруты и RDNSS от роутера.

---

### Шаг 1. Установка (`install.sh`) и шпаргалка параметров

Клонируйте репозиторий и сначала посмотрите план без каких-либо изменений в системе:

```bash
git clone https://github.com/AlexStrelts0v/sbc-vpn-gateway.git
cd sbc-vpn-gateway

# Предпросмотр плана (root не требуется):
./install.sh --dry-run

# Интерактивная установка с автодетектом сети и профиля RAM:
sudo ./install.sh
```

Пример неинтерактивной установки с явными параметрами (все флаги со значением поддерживают и форму `--flag value`, и `--flag=value`):

```bash
sudo ./install.sh --yes \
  --profile=auto \
  --lan-if=end0 \
  --gw-ip=192.168.1.1 \
  --lan-ip=192.168.1.2 \
  --lan-cidr=192.168.1.0/24 \
  --skip-tailscale
```

#### Все флаги `install.sh`

| Флаг | Назначение |
| --- | --- |
| `--from-dir <dir>` | Каталог с исходниками (по умолчанию каталог `install.sh`); также `--from-dir=<dir>` |
| `--dry-run` | Показать полный план установки без изменений в системе (root не требуется) |
| `--yes`, `-y`, `--non-interactive` | Неинтерактивный режим (автодетект или переданные флаги; без `--with-tailscale` Tailscale пропускается) |
| `--profile <auto\|low-mem\|standard>` | Профиль памяти (`auto`: `MemTotal <= 1572864 KiB` → `low-mem`, иначе `standard`); также `--profile=<val>` |
| `--lan-if <iface>` | Переопределить LAN-интерфейс (`eth0`, `end0`, `enp1s0` и т.д.); также `--lan-if=<val>` |
| `--gw-ip <ip>` | Переопределить IPv4 роутера/шлюза; также `--gw-ip=<val>` |
| `--lan-ip <ip>` | Переопределить статический IPv4 шлюза; также `--lan-ip=<val>` |
| `--lan-cidr <cidr>` | Переопределить подсеть LAN в CIDR; также `--lan-cidr=<val>` |
| `--skip-tailscale` | Не устанавливать Tailscale |
| `--with-tailscale` | Установить Tailscale в неинтерактивном режиме (официальный HTTPS-установщик) |
| `--with-ssh-hardening` | Установить [`00-no-password.conf`](etc/ssh/sshd_config.d/00-no-password.conf) — строго opt-in (только при непустом `authorized_keys` у `SUDO_USER`/`root` и успешном `sshd -t`, с автооткатом) |
| `-h`, `--help` | Показать справку по флагам |

#### Шпаргалка «Как что включить / выключить / пропустить»

| Задача | Как сделать |
| --- | --- |
| Установить **без Tailscale** | Передайте `--skip-tailscale` (в неинтерактивном `--yes` Tailscale пропускается сам, если не задан `--with-tailscale`) |
| Оставить **DHCP на роутере** | Работает по умолчанию: `install.sh` создаёт `AdGuardHome.yaml` с **`dhcp.enabled: false`** — роутер продолжает раздавать адреса, а шлюз выступает DNS и выборочным шлюзом |
| **SSH hardening** (отключение входа по паролю) | **Выключен по умолчанию.** Включается только после проверки входа по SSH-ключу в новой сессии: `sudo ./install.sh --with-ssh-hardening` |
| Принудительно выбрать **профиль RAM** | `--profile low-mem` (<= 1.5 GiB) или `--profile standard` (> 1.5 GiB) вместо `--profile auto` |
| Отключить **PIN на GET-запросы** дашборда | В `/etc/default/pi-dash` (`chmod 600`) установите `DASH_REQUIRE_AUTH_GET=0` и перезапустите `pi-dash` |
| Включить **гостевую read-only витрину** на HTTP `:8888` | В `/etc/default/pi-dash` установите `DASH_HTTP_DEMO=1` и перезапустите `pi-dash` (`GET /api`, `/api/history`, заглушка `/api/updates`, `POST /probe` с cooldown 10 с, остальные `POST` → `403`) |
| Скачать базу РФ **`ru.zone` вручную** | `sudo UPDATE_RU_ZONE=1 /etc/wireguard/vpn-route.sh` (дальше база обновляется сама по cron ежедневно в `04:00`) |

#### Что делает `install.sh` автоматически

- **Идемпотентность и ротация бэкапов:** при повторном запуске не перезаписывает пользовательские конфиги и секреты (`AdGuardHome.yaml`, `config.json`, `/etc/default/*`, `custom.sh`, `ag-ipset.txt`, `bypass-macs.txt`, `devices.json`, `/etc/bot-*.txt`). При передаче сетевых/профильных флагов старый `/etc/vpnpi/install.env` сохраняется в `/var/backups/vpnpi-install-*`; ротация хранит **3 последних** бэкапа (`VPNPI_BACKUP_KEEP=3`).
- **Секреты без `argv`:** генерирует случайный `DASH_PIN` (`secrets.token_hex(8)`) в `/etc/default/pi-dash` (`0600`, `DASH_REQUIRE_AUTH_GET=1`, `DASH_HTTP_DEMO=0`) через временный файл `0600` и bcrypt-пароль администратора AdGuard Home (`python3-bcrypt`) — оба однократно выводятся в консоль.
- **Освобождение порта `:53`:** если `systemd-resolved` слушает `:53`, строго **после** скачивания пакетов и бинарников создаётся `/etc/systemd/resolved.conf.d/10-vpnpi-no-stub.conf` (`DNSStubListener=no`), служба перезапускается и при необходимости переключается `stub-resolv.conf` / битый симлинк `/etc/resolv.conf`.
- **Бинарники и версия:** скачивает `AdGuardHome` и `Xray-core` по [`versions.env`](versions.env) строго по HTTPS, сверяет SHA-256, безопасно распаковывает (без path traversal и симлинков), проверяет запуск и пишет версию из [`VERSION`](VERSION) в `/etc/vpnpi-installed.env`.
- **Условный старт (`waiting for config`), cron и sysctl:** `AdGuardHome` (после `--check-config -w /opt/AdGuardHome`) и `pi-dash` стартуют сразу; `wg-quick@wg0`, `tg-bot` и `xray-ai` остаются в `waiting for config` до заполнения конфигов. Создаётся `/etc/cron.d/vpnpi` (`ru.zone` в `04:00` и бэкап в воскресенье `12:00`, без дубля с root-crontab), `/etc/sysctl.d/99-vpnpi-lan-ipv6.conf` и профиль-зависимые drop-in'ы (см. [ниже](#профили-телеметрия-и-аппаратные-гейты)).

---

### Шаг 2. Пошаговая настройка сервисов после `install.sh`

#### 2.1. WireGuard (`/etc/wireguard/wg0.conf`) и первичная загрузка `ru.zone`

Создайте `/etc/wireguard/wg0.conf` с правами `600`. **Важные правила:** обязательно `Table = off`, `MTU = 1280`, `PostUp = SKIP_RU_DOWNLOAD=1 /etc/wireguard/vpn-route.sh`, **без** `DNS = ...` и **без** IPv6 `::/0` в `AllowedIPs`:

```ini
[Interface]
PrivateKey = <YOUR_WIREGUARD_PRIVATE_KEY>
Address = 10.x.x.x/32
MTU = 1280
Table = off
PostUp = SKIP_RU_DOWNLOAD=1 /etc/wireguard/vpn-route.sh

[Peer]
PublicKey = <SERVER_PUBLIC_KEY>
Endpoint = <SERVER_IP_OR_HOST>:51820
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25
```

Задайте права, запустите туннель и один раз скачайте базу подсетей РФ:

```bash
sudo chmod 600 /etc/wireguard/wg0.conf
sudo systemctl enable --now wg-quick@wg0
sudo UPDATE_RU_ZONE=1 /etc/wireguard/vpn-route.sh
```

#### 2.2. Telegram-бот (`/etc/default/tg-bot`)

1. В Telegram откройте `@BotFather`, выполните `/newbot` и скопируйте `TG_BOT_TOKEN`.
2. Узнайте свой числовой `TG_ADMIN_ID` (например, через `@userinfobot`).
3. Запишите значения в `/etc/default/tg-bot` (права `600`, `root:root`) и запустите бота:

```bash
sudo nano /etc/default/tg-bot
# TG_BOT_TOKEN="..."
# TG_ADMIN_ID="123456789"
# (опционально для проверки/самообновления из GitHub — см. ниже)
sudo chmod 600 /etc/default/tg-bot
sudo systemctl enable --now tg-bot
```

#### 2.3. Ссылки бота (`/etc/bot-links.txt`)

`install.sh` **уже создаёт** `/etc/bot-links.txt` из шаблона (копировать через `cp` поверх не нужно). Отредактируйте его: замените `<TS_DOMAIN>`, `<TAILSCALE_IP>` и LAN-адреса (без `http://...:8888`):

```bash
sudo nano /etc/bot-links.txt
sudo chmod 644 /etc/bot-links.txt
```

#### 2.4. Xray-core (`/etc/xray/config.json`) и подписки

В `Xray-core v26.12.22` используется **плоский формат** VLESS `settings` (не legacy `settings.vnext`!). Минимальный пример outbound `best` (не удаляйте из созданного шаблона `inbounds`, `sockopt.mark: 255`, `wg-direct`, `block` и правила маршрутизации):

```json
{
  "tag": "best",
  "protocol": "vless",
  "settings": {
    "address": "YOUR_BEST_SERVER_IP_OR_HOST",
    "port": 443,
    "id": "00000000-0000-0000-0000-000000000000",
    "encryption": "none",
    "flow": "xtls-rprx-vision"
  },
  "streamSettings": {
    "network": "tcp",
    "security": "reality",
    "realitySettings": {
      "serverName": "YOUR_BEST_SNI",
      "fingerprint": "firefox",
      "publicKey": "YOUR_REALITY_PUBLIC_KEY",
      "shortId": "YOUR_SHORT_ID"
    },
    "sockopt": { "mark": 255 }
  }
}
```

Проверьте конфиг и запустите `xray-ai`:

```bash
sudo /usr/local/bin/xray run -test -c /etc/xray/config.json
sudo systemctl enable --now xray-ai
```

Чтобы подключить автообновление и сканер узлов, задайте `AI_SUB_URL` (и при желании `AI_SUB_URL_EXTRA_1`, `AI_SUB_URL_EXTRA_2`, …) в `/etc/default/ai-sub` (`chmod 600`) **или** отправьте в чат бота `подписка <ссылка>` (сообщение удаляется сразу) и выполните `/aiscan`, `/fastscan`, `/tgscan`.

#### 2.5. DHCP (опционально)

Откройте AdGuard Home по адресу `http://<LAN_IP>` с логином `admin` и паролем из вывода `install.sh`. Выберите **один** сценарий:

- **Сценарий 1 — перенести DHCP с роутера в AdGuard Home** (рекомендуется для полного контроля устройств и обхода VPN по MAC):
  1. Отключите DHCP-сервер на роутере.
  2. В AdGuard Home → *Настройки → DHCP* выберите `LAN_IF`, задайте **Gateway IP = `<LAN_IP>`** (IP шлюза, не роутера!), маску подсети и пул **вне** статических адресов (например, `.50–.200`).
  3. Включите DHCP и переподключите клиентов (Wi-Fi выкл/вкл или обновление аренды).
- **Сценарий 2 — оставить DHCP на роутере:** оставьте `dhcp.enabled: false` в AdGuard Home и в настройках DHCP/LAN роутера укажите `<LAN_IP>` как DNS-сервер (и как шлюз по умолчанию, если хотите направлять весь не-РФ трафик через шлюз без переноса DHCP).

#### 2.6. Tailscale Exit Node и HTTPS для дашборда (опционально)

Если Tailscale установлен:

```bash
sudo tailscale up --advertise-exit-node --accept-dns=false
```

1. В админке Tailscale одобрите маршрут **Exit Node** для шлюза.
2. В разделе **DNS** админки Tailscale добавьте **Global nameservers = `<TAILSCALE_IP>` шлюза** и включите **Override DNS servers**, чтобы удалённые клиенты получали AdGuard Home и правила `ai_ips` / `tg_ips`.
3. Для HTTPS (`:443`, полный доступ к `pi-dash` и PWA) включите MagicDNS + HTTPS Certificates в Tailscale и выпустите сертификаты:

```bash
sudo mkdir -p /etc/ssl/vpnpi && sudo chmod 700 /etc/ssl/vpnpi
sudo tailscale cert \
  --cert-file /etc/ssl/vpnpi/cert.pem \
  --key-file /etc/ssl/vpnpi/key.pem \
  <TS_DOMAIN>
sudo chmod 600 /etc/ssl/vpnpi/key.pem && sudo chmod 644 /etc/ssl/vpnpi/cert.pem
sudo systemctl restart pi-dash
```

После активации `:443` при дефолтном `DASH_HTTP_DEMO=0` порт `:8888` отключается полностью. Для автоматического продления сертификатов добавьте ежемесячный вызов `tailscale cert` + `systemctl restart pi-dash` в cron.

#### 2.7. Опциональные шаги: GitHub-обновления и усиление SSH

- **GitHub PAT для проверки/самообновления из приватного форка:** создайте Fine-grained PAT (`Contents: Read-only` только для вашего репозитория) и запишите в `/etc/default/tg-bot` (`0600`):
  ```ini
  VPNPI_GIT_REPO=owner/repo
  VPNPI_GIT_MODE=releases
  VPNPI_GIT_REF=main
  VPNPI_GIT_TOKEN=<fine-grained-token>
  ```
  Для публичного репозитория `VPNPI_GIT_TOKEN` не требуется. Токен передаётся строго через stdin `curl -K -` и не попадает в `argv`/`ps`/логи.
- **SSH hardening:** только убедившись, что вход по SSH-ключу работает в **новой** сессии, выполните `sudo ./install.sh --with-ssh-hardening`.

#### 2.8. Финальная проверка здоровья

```bash
systemctl is-active wg-quick@wg0 AdGuardHome xray-ai tg-bot pi-dash
sudo /usr/local/bin/ai-node.sh status
```

*(Если Tailscale используется, добавьте `tailscaled` в `systemctl is-active`.)*

После этого откройте бот (`/status` → `🩺 Диагностика` → «Проверка связи») или веб-дашборд (`https://<TS_DOMAIN>/` либо `http://<LAN_IP>:8888` без TLS) и убедитесь, что `route_ru`, `route_world`, `route_ai` (`ok` или жёлтый `warn`, если `ai_ips` ещё холодный) и `route_ipv6` проходят без ошибок.

---

## Обновление и пины версий (`update.sh` + `versions.env`)

[`update.sh`](update.sh) обновляет системный манифест `[CODE/SYSTEM]` и (опционально) бинарники по пинам из [`versions.env`](versions.env):

```bash
git pull
./update.sh --dry-run                 # предпросмотр изменений (root не нужен)
sudo ./update.sh                      # обновление кода и systemd-файлов
sudo ./update.sh --upgrade-bins       # + обновление AdGuardHome и xray до versions.env
```

### Флаги `update.sh`

| Флаг | Назначение |
| --- | --- |
| `--from-dir <dir>` | Каталог с новой версией файлов (по умолчанию каталог `update.sh`); также `--from-dir=<dir>` |
| `--dry-run` | Показать планируемые изменения без записи в систему (root не требуется) |
| `--upgrade-bins` | Скачать и атомарно обновить `AdGuardHome` и `xray` до версий из `versions.env` (отсутствующие бинарники пропускаются с `WARN`) |
| `--no-restart` | Установить файлы и выполнить `daemon-reload` без перезапуска служб |
| `--sha <commit>` | Установить конкретный коммит при самообновлении из GitHub (поддерживается автоопределение ветки) |
| `--yes`, `-y` | Неинтерактивное подтверждение |
| `-h`, `--help` | Показать справку |

### Гарантии безопасности `update.sh`

- **Pre-flight до правок:** проверка наличия всех файлов манифеста (без симлинков), `py_compile` во временном кэше и `bash -n`.
- **Селективный рестарт и идемпотентные миграции:** перезапускаются **только** активные службы, чьи файлы/юниты или бинарники реально изменились (остальные перечисляются как пропущенные). Даже при `TOTAL_CHANGES=0` выполняются идемпотентные хост-проверки: патч `PostUp` в `wg0.conf` (`SKIP_RU_DOWNLOAD=1`, безопасная обработка `sudo`/подшеллов/`if-then`), состояние `usb-eth-recover.service` и проверка `99-vpnpi-lan-ipv6.conf`.
- **Полный переход между профилями:** на `standard` автоматически ставятся 4× `90-standard-mem.conf`, `10-standard-journal.conf` и `20-standard-watchdog.conf`, а также удаляются `98-low-mem.conf`, `00-volatile.conf` и устаревший `98-rpi.conf` (с предварительным бэкапом).
- **Автомиграция VLESS `settings.vnext` → плоский `settings`:** при `--upgrade-bins` новый бинарник предварительно тестирует конфиг (`xray run -test`), мигрирует `settings.vnext` в плоский формат `Xray-core v26.12.22`, сохраняет старый `config.json` в `$BACKUP_DIR` для отката и валидирует архив `xray`.
- **Бэкап, ротация и автооткат:** перезаписываемые файлы сохраняются в `/var/backups/vpnpi-update-<timestamp>` (`chmod 700`), ротация хранит **3 последних** каталога (`VPNPI_BACKUP_KEEP=3`). При любой ошибке выполняется откат файлов, `daemon-reload`, `sysctl --system`, `SKIP_RU_DOWNLOAD=1 /etc/wireguard/vpn-route.sh` (при наличии `wg0`) и рестарт затронутых служб.
- **Защита данных и сети:** не трогает `wg0.conf` (кроме добавления `SKIP_RU_DOWNLOAD=1` в `PostUp`), `config.json` (кроме миграции `vnext` в `--upgrade-bins`), `AdGuardHome.yaml`, `/etc/default/*` (вкл. старый `/etc/default/pi-dash`), `bypass-macs.txt`, `custom.sh`, `devices.json`, `install.env` и **никогда** не перезапускает `tailscaled` или `wg-quick@wg0`.
- **Закреплённые версии в [`versions.env`](versions.env)** (SHA-256 для `arm64` и `amd64`): **`AdGuardHome v1.0.3`**, **`Xray-core v26.12.22`**.
- **Самообновление проекта из GitHub (опционально):** при заданном `VPNPI_GIT_REPO` (и опциональных `VPNPI_GIT_MODE`, `VPNPI_GIT_REF`, `VPNPI_GIT_TOKEN` в `/etc/default/tg-bot`, fallback `/etc/tg-bot.env`) архив (`<= 15 МБ`) распаковывается потоково без `..`, абсолютных путей, симлинков/хардлинков и спецфайлов. Установленная версия и SHA пишутся в `/etc/vpnpi-installed.env`. В боте (`/updates`) работает двухшаговое обновление (`update.sh --dry-run` → подтверждение → отвязанный `systemd-run`); в дашборде статус проекта отображается только для чтения.

---

## Профили, телеметрия и аппаратные гейты

Файл `/etc/vpnpi/install.env` (шаблон: [`etc/vpnpi/install.env.example`](etc/vpnpi/install.env.example)) задаёт параметры среды; пустые поля включают автодетект:

- `LAN_IF`, `GW_IP`, `LAN_IP`, `LAN_CIDR` — сетевые параметры для `vpn-route.sh`, `bot_ext.py` и `pi-dash.py`.
- `DEVICE_MODEL` — отображаемое имя в заголовке дашборда (по умолчанию в `pi-dash.py`: `install.env` → `/proc/device-tree/model` → DMI `product_name`, без утечки `hostname`).
- `VPNPI_PROFILE` и генерируемые drop-in'ы:

| Профиль | Условие выбора (`--profile auto`) | Файлы и лимиты |
| --- | --- | --- |
| **`low-mem`** | `MemTotal <= 1572864 KiB` (`<= 1.5 GiB`) | [`etc/sysctl.d/98-low-mem.conf`](etc/sysctl.d/98-low-mem.conf) (`vm.min_free_kbytes=16384`, `vm.swappiness=100`, `vm.page-cluster=0`), `zram-tools` (`zstd`), [`etc/systemd/journald.conf.d/00-volatile.conf`](etc/systemd/journald.conf.d/00-volatile.conf) (`Storage=volatile`, `RuntimeMaxUse=16M`), **`XRAY_TEMP_GOMEMLIMIT=24MiB`**, базовые лимиты юнитов (`AdGuardHome` `95MiB` / `120M`–`180M`, `xray-ai` `56MiB` / `64M`–`96M`, `tg-bot` `96M`–`128M`, `pi-dash` `72M`–`96M`), watchdog [`10-watchdog.conf`](etc/systemd/system.conf.d/10-watchdog.conf) (`15s` на RPi) |
| **`standard`** | `MemTotal > 1572864 KiB` (`> 1.5 GiB`) | **`XRAY_TEMP_GOMEMLIMIT=64MiB`**, удаление `98-low-mem.conf`/`00-volatile.conf`/`98-rpi.conf`, **4× `90-standard-mem.conf`**: `/etc/systemd/system/tg-bot.service.d/90-standard-mem.conf` (`256M`/`384M`), `/etc/systemd/system/AdGuardHome.service.d/90-standard-mem.conf` (`GOMEMLIMIT=256MiB`, `320M`/`512M`), `/etc/systemd/system/xray-ai.service.d/90-standard-mem.conf` (`GOMEMLIMIT=192MiB`, `256M`/`384M`), `/etc/systemd/system/pi-dash.service.d/90-standard-mem.conf` (`160M`/`256M`); журнал `/etc/systemd/journald.conf.d/10-standard-journal.conf` (`Storage=persistent`, `SystemMaxUse=100M`, `SystemKeepFree=500M`, `MaxRetentionSec=14day`); watchdog `/etc/systemd/system.conf.d/20-standard-watchdog.conf` (`RuntimeWatchdogSec=60s` на `standard` **или любом не-RPi хосте**) |

Сетевой тюнинг ядра задают [`etc/modules-load.d/nf_conntrack.conf`](etc/modules-load.d/nf_conntrack.conf) (`nf_conntrack` и `tcp_bbr`), [`etc/sysctl.d/99-net-tune.conf`](etc/sysctl.d/99-net-tune.conf) (`fq_codel`, `bbr`, `tcp_mtu_probing=1`, `rp_filter=2`, `nf_conntrack_max=32768`, `ipv4.ip_forward=1`, `ipv6.forwarding=0`) и автоматически создаваемый `/etc/sysctl.d/99-vpnpi-lan-ipv6.conf` (`accept_ra = 0` на `LAN_IF`).

### Универсальная телеметрия и аппаратные гейты

- **Температура CPU:** чтение из `/sys/class/hwmon` (приоритет package/cpu) с откатом на `thermal_zone*`. В VM без датчиков API возвращает `null`, а дашборд показывает `н/д`.
- **Опциональный `vcgencmd`:** на системах без Raspberry Pi утилита пропускается без ошибок (флаг питания `н/д`).
- **Аппаратные гейты строго для Raspberry Pi Zero** (по `/proc/device-tree/model`):
  - [`etc/systemd/system/usb-eth-recover.service`](etc/systemd/system/usb-eth-recover.service) + [`usr/local/bin/usb-eth-recover.sh`](usr/local/bin/usb-eth-recover.sh) — oneshot-юнит восстановления пропавшего USB-Ethernet при старте. На остальных хостах не включается (и автоматически отключается в `update.sh` / `restore.sh`).
  - `dtoverlay=dwc2,dr_mode=host` в `/boot/firmware/config.txt` (под `[all]`, с бэкапом `.pre-dwc2`) — прописывается `install.sh` только для Raspberry Pi Zero с USB NIC на `LAN_IF` (при отсутствии голого `dwc2`).
- **Гейт строго для USB NIC:** `usbcore.autosuspend=-1` записывается в [`vpn-route.sh`](etc/wireguard/vpn-route.sh) только если `LAN_IF` является USB-сетевым адаптером.

---

## Ключевые возможности

- **AdGuard Home:** `schema_version: 35`, `ratelimit: 120` (`ratelimit_subnet_len_ipv4: 32`), три DoH-апстрима (`dns.google`, `cloudflare-dns.com`, `dns.quad9.net`), `bootstrap_dns` с `77.88.8.8` первым, локальная подсеть Tailscale `100.64.0.0/10` в `dns.private_networks` и `allowed_clients`, подавление `TYPE65 (HTTPS)` для ИИ-доменов (`$dnstype=HTTPS`), перехват `:53` (кроме `BYPASS_MAC_DNS`). В шаблоне [`AdGuardHome.example.yaml`](opt/AdGuardHome/AdGuardHome.example.yaml) `fallback_dns` содержит DoH-URL (`https://1.1.1.1/dns-query`, `https://8.8.8.8/dns-query`, `https://9.9.9.9/dns-query`).
- **Xray-core (`v26.12.22`), сканер и подписки:** плоский формат VLESS `settings` с автомиграцией `settings.vnext` в `bot_ext.py` (`opt/vpnpi_core/`) / `update.sh` / `restore.sh`; блокирующее правило на `freedom` firewall; параллельная загрузка подписок (`curl -K -` через stdin, фильтр `RU/BY/CN/HK/IR`, усиленные SSRF/DNS-проверки), бинарный отбор `_filter_valid_xray_batch()`, пакетная проверка во временном `xray` (`XRAY_TEMP_GOMEMLIMIT`, изолированное окружение `_sanitized_subprocess_env`), пониженный приоритет `gRPC`, приоритет безлимитных узлов, разделение `clean` (`NotebookLM 301 + Gemini 200`) и `partial`, быстрый TG-скан, двухэтапный подбор `fast` и автообновление подписок каждые 12 ч.
- **Telegram-пульт ([`opt/tg-bot.py`](opt/tg-bot.py)):** вечный HTML inline-хаб «Статус» (симметричная сетка 4×2, `/run/tg-hub.mid`, 9 команд в `BOT_COMMANDS`, табличные диспетчеры callback'ов и текста), автоудаление коротких ответов и прочитанных алертов через 5 мин (а длинных `/diag`, `/speed`, `/nettop`, `/guide`, `/features`, `/links`, `/updates` — через 30 мин; дополнительные части длинных сообщений удаляются всегда):
  - **`📊 Статус` (`/status`)** — температура, RAM, аптайм, WireGuard (без утечки IP/ключей), ИИ-узел, TG-канал, база РФ (`ru.zone`), диск, флаги.
  - **`🌐 VPN и DNS` (`/vpn`)** — «Штатный (WG)» / «Всё через Xray» (`/wgmode` / `/xrayall` с подтверждением), профили WireGuard (`/wgprofiles`, загрузка `.conf` с подписью `профиль <имя>`), пауза/включение AdGuard (`15м / 30м / 1ч`), сброс DNS, блок торрентов на `wg0`, рестарт VPN.
  - **`⚡ Узлы Xray` (`/ai`)** — 4 ряда (+ условный `Найденный`, если `best` не активен): сканер ИИ (`/aiscan`), подбор `fast` (`/fastscan`), быстрый поиск TG (`/tgscan`), переключение Telegram (`/tgxray` / `/tgwg0`, в режиме `xray-all` неработающая кнопка перевода на `wg0` скрыта), пинг (`/aiping`), обновление подписок (`/aisub`, `подписка <ссылка>`, `подписка доп <ссылка>`, `подписка сброс подтвердить`).
  - **`📱 Устройства` (`/devices`)** — список LAN-устройств (DHCP + `ip neigh` + `/etc/devices.json`), обход VPN по MAC в 1 клик, различение похожих имён по последнему октету IP, тумблер **`🔔 Новые устр.`** (плюс кнопка «Не беспокоить» в массовом алерте), `имя IP|MAC Название`, `удалить устр IP|MAC`, подавление push для случайных MAC (`0x02`), автоочистка старше 7 дн.
  - **`📜 Правила` (`/rules`)** — просмотр и удаление правил (`впн site.com` / `мимо site.com`).
  - **`🩺 Диагностика` (`/diag`)** — проверка роутера/провайдера/VPN/ИИ/питания, чистая «звезда» подэкранов: «Проверка связи» (`route_ru`, `route_world`, `route_ai` с `warn` для холодного `ai_ips`, `route_ipv6`), спидтест (`/speed`) и **`📊 Кто шумит`** (`/nettop`, pure-Python `AF_NETLINK` conntrack).
  - **`🖥 Система` (`/system`, `/manage`)** — логи (2-колоночные фильтры по службам с короткими подписями `Веб-панель`, `Tailscale`, `База РФ`, `TLS`, окно свежести `24ч / Запуск / Всё`, уровень `Warn+/Все`), **`🔄 Обновления`** (`/updates`, проверка AdGuard/Xray/Git и двухшаговое самообновление со сворачиваемым предпросмотром и маскированием 4–5-символьного PIN в логах), бэкап в чат, откат конфигов и подменю **`🔧 Службы и питание`** (рестарт 5 служб `wg-quick@wg0`, `AdGuardHome`, `xray-ai`, `tg-bot`, `Веб-панель`; перезагрузка; **`🔌 Выключить`** `/poweroff`; кнопка выключения в температурном алерте появляется только от `70 °C`, сброс предупреждения ниже `55 °C`).
  - **`ℹ️ Справка` (`/help`)** — инструкция (`/guide`), возможности (`/features`) и ссылки (`/links`).
- **Разделение циклов мониторинга:** `wg_watchdog_loop()` (тик 20 с), `guard()` (тик 2 мин: новые устройства, очистка устаревших раз в 6 ч, вызов `bot_ext.ai_check()` с внутренним интервалом 15 мин, нагрев CPU) и `ai_watchdog_loop()` (независимые монотонные циклы: TG 6 ч, AI 12 ч, `ru.zone` 12 ч, проверки обновлений 24 ч, доставка итога самообновления).
- **CLI-утилита ([`usr/local/bin/ai-node.sh`](usr/local/bin/ai-node.sh)):** `ai-node.sh {best|status}` (`status --raw` для скриптов).

---

## Веб-дашборд NetGate (`pi-dash`) и безопасность

Автономный мобильный 4-вкладочный интерфейс **NetGate** (стиль **Liquid Glass**: **Обзор**, **Телеметрия**, **Устройства**, **Система**), вынесенный в отдельные статические файлы [`opt/pi_dash_static/`](opt/pi_dash_static/) (HTML, CSS, JS, PWA, иконки; без внешних CDN), с **PWA** (`/manifest.webmanifest`, `/sw.js` с проверкой `origin`, `/icon-192.png`, `/icon-512.png`), 2-уровневой 24-часовой SVG-историей в RAM (`?range=15m|1h|6h|24h`, автоследование за последней точкой и перемотка пальцем), обновлением списка устройств на месте без сброса фокуса, кастомной модалкой **`#confirm-modal`** с ловушкой фокуса (без нативных `confirm()`/`alert()`), адаптивным отображением RAM без swap/ZRAM, непрозрачным дропдауном `#logunitmenu` (`.card.dd-open` / `#sysbottom.dd-open`), рестартом служб (`POST /api/service/restart` через IPC `/run/vpnpi-ctl.sock` под `_svc_restart_lock` → `409` для остальных служб и отложенный саморестарт `pi-dash` с cooldown **`15` с** и сбросом при сбое таймера), перезагрузкой (`POST /api/system/reboot`, cooldown `30` с), неблокирующим `GET /api/updates` (только кэш в памяти) + `POST /api/updates/check` (read-only строка **Проект (Git)**), «Кто шумит» (`POST /api/net_top`), живым `journalctl` (`POST /api/logs`, фильтры служб и syslog-тегов, окно свежести **`24ч / Запуск / Всё`**) и «Проверкой связи» (`POST /probe`).

**Пинги и пороги RTT:** в отсутствие `wg0` и `xray-all` выполняется честный `direct`-пинг (`HTTP HEAD 1.1.1.1:80` / TLS `8.8.8.8:443` с переиспользуемым SSL-контекстом и строгой проверкой `HTTP/1.x 2xx/3xx`); для точек «Проверки связи» действуют пороги **`>= 350 мс`** (удалённые `wg0`, `best`, `fast`, `tg`) и **`>= 120 мс`** (локальные `dns`, `gw`).

### Режимы HTTP / HTTPS и аутентификация

| Ситуация | Переменные в `/etc/default/pi-dash` | Поведение `:443` (HTTPS) | Поведение `:8888` (HTTP) |
| --- | --- | --- | --- |
| Чистая установка (сертификатов ещё нет) | `DASH_REQUIRE_AUTH_GET=1` *(дефолт)*, `DASH_HTTP_DEMO=0` | не запущен | Доступен в LAN; `GET /api`, `GET /api/history` и `GET /api/updates` требуют `X-Auth-Token` (`DASH_PIN`) |
| Tailscale HTTPS настроен *(рекомендуется)* | `DASH_REQUIRE_AUTH_GET=1`, `DASH_HTTP_DEMO=0` *(дефолт)* | Активен (`ThreadedTLSServer`, `/etc/ssl/vpnpi/{cert,key}.pem`) | **Полностью отключён** |
| Tailscale HTTPS + гостевая витрина | `DASH_REQUIRE_AUTH_GET=1`, `DASH_HTTP_DEMO=1` | Активен (полный функционал по PIN) | **Read-only витрина**: изолирована независимо от `_tls_active`; отдаёт живую телеметрию, `/api/history`, заглушку `/api/updates` и устройства без MAC-адресов и `wg_profiles`, разрешает `POST /probe` без PIN (**cooldown `10` с → `429`**, **`409`** если проверка уже выполняется); все остальные `POST` → `403 Demo Mode` |

> **Обновление с `v1.x`:** дефолт `DASH_REQUIRE_AUTH_GET=1` применяется к новым установкам и при отсутствии переменной в окружении; существующий `/etc/default/pi-dash` в `update.sh` не перезаписывается.

### Механизмы защиты

- **Строгий CSP и отсутствие `innerHTML`:** статический фронтенд [`opt/pi_dash_static/`](opt/pi_dash_static/) (0 встроенных `<script>` и `<style>`, кэширование по хэшу содержимого) с `Content-Security-Policy`: `script-src 'self'` (без `'unsafe-inline'`), `base-uri 'none'`, `form-action 'self'`, `frame-ancestors 'none'`; **`0` `innerHTML`** и **`0` `confirm()`/`alert()`**; `X-Frame-Options: DENY` на всех ответах (включая `send_error()`).
- **PIN, секреты и защита от перебора:** `DASH_PIN` забирается через `os.environ.pop("DASH_PIN")` и валидируется при старте; сравнение через `hmac.compare_digest`, блокировка `429` на 5 мин после 5 ошибок (с сохранением активных банов), маскирование 4–5-символьного PIN в логах самообновления.
- **Защита HTTP/TLS-сервера:** проверка единственного `Host`, `Origin`/`Sec-Fetch-Site` (схема/порт и `*.ts.net`), запрет дубликатов `X-Auth-Token` (`400`) и `Content-Length`/`Transfer-Encoding`, Slowloris-защита (`5.0` с, `64` строки / `8` КБ → `431`), семафоры TLS (`6`), HTTP (`8`), мутаций (`3`), корректный `SIGTERM`-останов TLS-сервера, освобождение `_probe_lock` через handoff в reaper-поток.
- **Fail-closed IPC (`/run/vpnpi-ctl.sock`):** `/xray_all`, `/dns`, `/routes`, `/restart`, `/ag_pause`, `/wg_profile`, `/p2p_block` и `/api/service/restart` (кроме отложенного саморестарта `pi-dash`) идут строго через Unix-сокет `0600` в `tg-bot` без локального fallback (`503`/`409`/`504`).

---

## Бэкап, восстановление и перенос (`restore.sh`)

- **Что входит в бэкап (`bot_ext.backup()`):** `/etc/wireguard` (вкл. `vpn-route.sh`, `profiles/*.conf`, `wg-profile.name`, `p2p-block.flag`, `bypass-macs.txt`, `custom.sh`, `ag-ipset.txt`, флаги, `ai-*-meta.json`, `ru.zone`, `wg0.conf`), `/etc/xray`, `/etc/ssl/vpnpi`, `/etc/vpnpi/install.env`, `/etc/vpnpi-installed.env`, `/etc/cron.d/vpnpi`, `10-vpnpi-no-stub.conf`, `/usr/local/bin/ai-node.sh`, `/opt/*.py`, `/opt/vpnpi_core/*.py`, `/opt/pi_dash_static`, `AdGuardHome.yaml`, `leases.json`, `devices.json`, `/etc/default/{tg-bot,pi-dash,ai-sub}` (и legacy `/etc/tg-bot.env`), сетевые профили (NM, netplan, systemd-networkd, `ifupdown`), `nf_conntrack.conf`, `98-low-mem.conf`, `99-net-tune.conf`, `10-watchdog.conf`, `00-volatile.conf`, systemd-юниты и их каталоги `*.service.d/` (`tg-bot`, `pi-dash`, `xray-ai`, `AdGuardHome`, `tailscaled`, `wg-quick@wg0`), `00-no-password.conf`, `/var/lib/tailscale/tailscaled.state`, `/etc/bot-*.txt` и root-crontab.
- **Что НЕ входит в `backup()` и пересоздаётся скриптами (`install.sh` / `update.sh` / `restore.sh`):** статические бинарники `/opt/AdGuardHome/AdGuardHome` и `/usr/local/bin/xray`, `usb-eth-recover.service` и `/usr/local/bin/usb-eth-recover.sh` (только RPi Zero), `/etc/systemd/journald.conf.d/10-standard-journal.conf`, `/etc/systemd/system.conf.d/20-standard-watchdog.conf`, `/etc/sysctl.d/99-vpnpi-lan-ipv6.conf`, а также кэш-данные AdGuard Home (`filters/`, `stats.db`, `querylog.json`). *(Drop-in'ы `90-standard-mem.conf` внутри `*.service.d/` захватываются архивом, но `restore.sh` корректно управляет ими с откатом в зависимости от профиля хоста.)*

### Флаги `restore.sh`

| Флаг / аргумент | Назначение |
| --- | --- |
| `--keep-network` | Не восстанавливать сетевые конфиги (NM, netplan, systemd-networkd, `ifupdown`), хостовые `/etc/vpnpi/install.env` и `/etc/vpnpi-installed.env` и `tailscaled.state` (если не передан `--with-tailscale-state`) |
| `--overwrite-network` | Принудительно перезаписать сеть из архива при неинтерактивном запуске и обнаруженном несовпадении |
| `--with-tailscale-state` | Восстановить `/var/lib/tailscale/tailscaled.state` даже при `--keep-network` |
| `[путь_к_архиву.tar.gz]` | Путь к бэкапу; если опущен, автопоиск `vpnpi-backup.tar.gz` рядом со скриптом, в `.`, `$HOME` и `/tmp` |
| `-h`, `--help` | Показать справку |

```bash
# Восстановление на том же устройстве:
sudo ./restore.sh /путь/к/vpnpi-backup.tar.gz

# Перенос на другое железо или дистрибутив:
sudo ./restore.sh --keep-network /путь/к/vpnpi-backup.tar.gz
```

- **Умная адаптация при миграции:** при несовпадении сети в неинтерактивном режиме `restore.sh` автоматически включает `--keep-network` (если не задан `--overwrite-network`). В `--keep-network` `AdGuardHome.yaml` адаптируется под интерфейс и IP нового хоста: если IP/подсеть не совпадают с `gateway_ip`/`LAN_IP` бэкапа или не удалось определить адрес/интерфейс, автоматически выставляется **`dhcp.enabled: false`** во избежание дублирующего DHCP-сервера. На хостах `standard` (`MemTotal > 1572864 KiB`) `low-mem` файлы (`98-low-mem.conf`, `98-rpi.conf`, `00-volatile.conf`) пропускаются и удаляются с откатом.
- **Безопасность:** изолированный staging `0700` (TOCTOU-защита), безопасный `tar -C`, строгий allowlist путей и типов записей (вкл. `etc/tg-bot.env` с `0600`), предпроверка конфигов и root-crontab (с дедупликацией против `/etc/cron.d/vpnpi` и дублирующихся строк), автомиграция VLESS `settings.vnext` → плоский `settings` (`0600` + `xray run -test`), распаковка под `umask 077`, автооткат и отчёт `[OK]` / `[SKIP]` / `[FAIL]`.

> **Внимание:** `restore.sh` останавливает `tailscaled` и `wg-quick@wg0` — запускайте его только по локальному LAN SSH или с консоли.

---

## Структура репозитория

```text
.
├── .github/workflows/ci.yml                 # CI (LF, VERSION, 100755, Privacy Scan, heredoc AST (39), node --check, YAML/JSON, versions.env, bash -n, shellcheck, dry-run, unittest)
├── CHANGELOG.md                             # История релизов (v2.1.0 и ранние теги)
├── LICENSE                                  # Лицензия MIT
├── README.md                                # Документация проекта
├── VERSION                                  # Версия релиза (2.1.0)
├── install.sh                               # Универсальный идемпотентный установщик (ARM64 / amd64)
├── update.sh                                # Атомарный апдейтер [CODE/SYSTEM] и бинарников (--sha)
├── versions.env                             # Пины версий и SHA-256 (AdGuardHome v1.0.3, Xray-core v26.12.22)
├── restore.sh                               # Аварийное восстановление и миграция (--keep-network, tar -C)
├── scripts/
│   ├── gen_bash.py                          # Генератор общих Bash-блоков (--check / --write)
│   └── bash_common/                         # 14 общих *.sh.inc фрагментов
├── etc/
│   ├── bot-features.txt                     # Текст раздела «Возможности» для бота
│   ├── bot-guide.txt                        # Текст раздела «Инструкция» для бота
│   ├── bot-links.example.txt                # Шаблон полезных ссылок (<TS_DOMAIN>, <TAILSCALE_IP>)
│   ├── NetworkManager/system-connections/
│   │   └── Wired connection 1.nmconnection.example  # Шаблон статики для NetworkManager
│   ├── default/
│   │   ├── ai-sub.example                   # Шаблон URL подписок VLESS
│   │   ├── pi-dash.example                  # Шаблон настроек дашборда (DASH_PIN, DASH_REQUIRE_AUTH_GET, DASH_HTTP_DEMO)
│   │   └── tg-bot.example                   # Шаблон токена, ID админа и VPNPI_GIT_*
│   ├── modules-load.d/nf_conntrack.conf     # Автозагрузка модулей nf_conntrack и tcp_bbr
│   ├── ssh/sshd_config.d/00-no-password.conf # Запрет парольного входа по SSH (opt-in в install.sh)
│   ├── sysctl.d/
│   │   ├── 98-low-mem.conf                  # Параметры памяти и ZRAM для профиля low-mem (<= 1.5 GiB)
│   │   └── 99-net-tune.conf                 # Универсальный сетевой тюнинг ядра (BBR, conntrack, IPv6 fwd off)
│   ├── systemd/
│   │   ├── journald.conf.d/00-volatile.conf # Volatile-журнал systemd в RAM (16 МБ, для low-mem)
│   │   ├── system.conf.d/10-watchdog.conf   # Drop-in watchdog systemd (RuntimeWatchdogSec=15s)
│   │   └── system/
│   │       ├── usb-eth-recover.service      # Oneshot восстановления USB-Ethernet (только Raspberry Pi Zero)
│   │       └── *.service{,.d/*.conf}        # Юниты и drop-in'ы (AdGuard, Xray, бот, дашборд, Tailscale, WG)
│   ├── vpnpi/install.env.example            # Шаблон переменных среды /etc/vpnpi/install.env
│   ├── wireguard/
│   │   ├── ag-ipset.example.txt             # Шаблон доменов для ipset (ai_ips / tg_ips)
│   │   ├── bypass-macs.txt                  # Список MAC-адресов обхода VPN/Xray
│   │   ├── custom.example.sh                # Шаблон пользовательских правил iptables/ipset
│   │   └── vpn-route.sh                     # Основной скрипт маршрутизации iptables + ipset
│   └── xray/config.example.json             # Шаблон конфига Xray-core (плоский VLESS settings)
├── opt/
│   ├── AdGuardHome/AdGuardHome.example.yaml # Шаблон конфига AdGuard Home (schema_version 35, DoH, фильтры)
│   ├── bot_ext.py                           # Тонкий фасад поверх opt/vpnpi_core/
│   ├── vpnpi_core/                          # 12 тематических модулей (+ __init__.py)
│   ├── pi-dash.py                           # Веб-дашборд NetGate (:443 / :8888), табличный do_POST и 24ч история в RAM
│   ├── pi_dash_static/                      # 8 статических файлов интерфейса (HTML, CSS, JS, PWA, иконки)
│   └── tg-bot.py                            # Telegram-бот управления (табличные диспетчеры) и IPC-сервер (/run/vpnpi-ctl.sock)
├── tests/                                   # _helpers.py + 22 тестовых модуля (481 unit-тест, stdlib unittest)
└── usr/local/bin/
    ├── ai-node.sh                           # CLI-управление режимом ИИ (best | status [--raw])
    └── usb-eth-recover.sh                   # Скрипт восстановления USB-Ethernet (только Raspberry Pi Zero)
```

---

## Тесты и CI

Запуск полного набора unit-тестов (**481 тест** в 22 модулях, без сторонних библиотек):

```bash
python3 -B -m unittest discover -s tests
```

GitHub Actions ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) автоматически проверяет ветки `main` и `feat/*`:
- окончания строк LF (0 CRLF, включая `VERSION` и `LICENSE`);
- соответствие `VERSION` (SemVer) заголовку `## [<VERSION>]` в [`CHANGELOG.md`](CHANGELOG.md);
- права `100755` на всех отслеживаемых `*.sh`;
- усиленный **Privacy & Secret Scan** (запрет реальных `*.ts.net`, приватных ссылок, внутренних файлов, токенов GitHub/Telegram/Tailscale, приватных ключей PEM/WireGuard, bcrypt-хэшей вне фикстур, личных IP и локальных путей);
- синтаксис Python (`py_compile`), актуальность сгенерированных Bash-блоков (`scripts/gen_bash.py --check`), синтаксис JS (`node --check` и проверка 0 встроенных `<script>`/`<style>` в `index.html`) и `ast.parse` всех **39 встроенных Python heredoc-блоков** (`install.sh`: 16, `restore.sh`: 13, `update.sh`: 7, `usr/local/bin/ai-node.sh`: 3);
- валидность `etc/xray/config.example.json`, `opt/AdGuardHome/AdGuardHome.example.yaml` (PyYAML, без табуляции) и [`versions.env`](versions.env);
- `bash -n`, `shellcheck -S warning` и `--dry-run --yes` smoke-проверки `install.sh` / `update.sh`;
- полный прогон `unittest`.
