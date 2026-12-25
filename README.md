# sbc-vpn-gateway — автономный VPN / AI / DNS-шлюз на ARM64 и x86_64

[![CI](https://github.com/AlexStrelts0v/sbc-vpn-gateway/actions/workflows/ci.yml/badge.svg)](https://github.com/AlexStrelts0v/sbc-vpn-gateway/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Release](https://img.shields.io/badge/release-v2.0.0-blue.svg)](CHANGELOG.md)

Автономный сетевой шлюз на базе Linux (**ARM64** и **x86_64**) для домашней сети и удалённых устройств через Tailscale. Объединяет split-tunnel WireGuard с Kill Switch, точечное проксирование нейросетей и Telegram через Xray-core, фильтрацию рекламы и опциональный DHCP на AdGuard Home, веб-дашборд и управление через Telegram-бота.

**Без Docker, Nginx, Caddy и pip** — только Python 3 stdlib, системные пакеты и статические бинарники с проверкой SHA-256 (`AdGuardHome v1.0.3`, `Xray-core v26.12.22`).

> **Новое в `v2.0.0`:** универсальный идемпотентный установщик [`install.sh`](install.sh), атомарный апдейтер [`update.sh`](update.sh) с пинами и SHA-256 в [`versions.env`](versions.env), переносимость ARM64 + `x86_64` и профили RAM через `/etc/vpnpi/install.env`, усиление безопасности `pi-dash` (`DASH_REQUIRE_AUTH_GET=1` и read-only `:8888` demo-режим), а также безопасный перенос на другое железо с [`restore.sh --keep-network`](restore.sh). Полный список изменений — в [`CHANGELOG.md`](CHANGELOG.md).

## Содержание

- [Поддерживаемые платформы и профили](#поддерживаемые-платформы-и-профили)
- [Архитектура и схема маршрутизации](#архитектура-и-схема-маршрутизации)
- [Быстрая установка (`install.sh`)](#быстрая-установка-installsh)
- [Обновление и пины версий (`update.sh` + `versions.env`)](#обновление-и-пины-версий-updatesh--versionsenv)
- [Профили и переносимость (`/etc/vpnpi/install.env`)](#профили-и-переносимость-etcvpnpiinstallenv)
- [Ключевые возможности](#ключевые-возможности)
- [Веб-дашборд (`pi-dash`) и безопасность](#веб-дашборд-pi-dash-и-безопасность)
- [Бэкап, восстановление и перенос (`restore.sh`)](#бэкап-восстановление-и-перенос-restoresh)
- [Структура репозитория](#структура-репозитория)
- [Тесты и CI](#тесты-и-ci)

---

## Поддерживаемые платформы и профили

| Параметр | Минимум (`low-mem`) | Стандарт (`standard`) |
| --- | --- | --- |
| **Архитектура** | ARM64 (`aarch64`): Raspberry Pi Zero 2 W / 3 / 4 / 5, Orange Pi Zero 2W / 3, NanoPi, Armbian | ARM64 или `x86_64` (`amd64`): мини-ПК и тонкие клиенты (например, HP t520), Proxmox / KVM VM |
| **Оперативная память** | **512 МБ RAM** (`<= 1.5 GiB` + ZRAM (`lz4`/`zstd`); рабочий расход ~290–300 МБ, 256 МБ не хватит) | **> 1.5 GiB RAM** (2 ГБ+ рекомендовано) |
| **ОС и ядро** | 64-bit **Debian 12–13**, **Ubuntu 22.04–24.04**, Raspberry Pi OS Lite, Armbian (`systemd`, `apt-get`, ядро с `wireguard` и `ipset`) | 64-bit **Debian 12–13**, **Ubuntu 22.04–24.04**, Armbian |
| **Сеть** | Проводной Ethernet (в т.ч. USB-Ethernet; **кабель, не Wi-Fi**) | 1 Гбит/с Ethernet |
| **Накопитель** | microSD 8–16 ГБ (Class 10 / A1) — volatile-журналы в RAM снижают износ | High Endurance microSD, eMMC, NVMe или SSD |
| **Питание / охлаждение** | Качественный БП (для SBC — пассивный радиатор, особенно на Allwinner H616/H618) | Штатное питание |

Стек не привязан к конкретной плате или имени интерфейса: `eth0`, `end0`, `enp*` и IP-параметры сети определяются автоматически по маршруту по умолчанию или переопределяются флагами `install.sh` и файлом `/etc/vpnpi/install.env`.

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

- **Разделение `ru_zone` и `ru_ips`:** российские подсети (`https://www.ipdeny.com/ipblocks/data/countries/ru.zone`) вместе с RFC1918/CGNAT/`169.254.0.0/16`/`127.0.0.0/8` загружаются в `ru_zone` (`maxelem 100000`) и обновляются атомарно через `ipset swap ru_zone_new ru_zone`. Динамический `ru_ips` (`maxelem 100000`) не свайпается и не сбрасывается, чтобы не терять записи из `ag-ipset.txt` и `custom.sh`. Все вызовы `ipset create` в [`vpn-route.sh`](etc/wireguard/vpn-route.sh) и systemd-юнитах защищены проверкой `ipset list -t <name>`. Загрузка `ru.zone` идёт только при отсутствии кэша или при `UPDATE_RU_ZONE=1` (ночной cron `04:00`) с `curl -4fsSL --http1.1 -m20`, строгой валидацией CIDR и записью статуса в `/run/ru-zone.status` (`logger -t ru-zone`).
- **Остальной мир и Kill Switch (`table 100`):** трафик вне `ru_zone` (и из `vpn_ips`) маркируется `--set-xmark 0x64/0xff` (без затирания старших бит Tailscale) и уходит в `table 100` через `wg0` (`metric 100`). В `table 100` всегда держится `blackhole default metric 1000` — при падении `wg0` зарубежный трафик дропается без утечки в `<LAN_IF>`. Флаг `--flush-only` сбрасывает транзитный conntrack без пересоздания правил (используется при переключении профилей WG).
- **Аварийный режим `xray-all` и авто-failover `wg0` → `xray-all`:** включается вручную из дашборда/бота или отдельным сторожем `wg_watchdog_loop()` (тик 20 с, проверка `isp_direct_ok()` отличает обрыв провайдера от падения `wg0`, гистерезис `fail = max(0, fail - 2)`, cooldown авто-рестартов 120 с, маркер `/etc/wireguard/xray-all-auto.flag`). В `xray-all` весь не-РФ TCP идёт через Xray `:12345` на быстрый безлимитный слот `fast` (`:10810`, fallback на `best`), AI-домены (`ag-ipset.txt`, `routeOnly: true`) остаются на `best`, а лишний не-РФ UDP (кроме `53, 123`, `224.0.0.0/4`) отклоняется. Ручной режим сторож не сбрасывает; авто-failover возвращается на `wg0` после 18/18 подряд успехов `wg_ok()` и ≥ 10 мин работы.
- **YouTube (`wg-direct`), ИИ (`best`) и Telegram (`bal-tg` + `:10809`):** YouTube отводится из `ai_ips` обратно в `wg0` (`routeOnly: true`, без рекламы). Нейросети идут через `best` (12-часовой сторож с авто-заменой из подписок), Telegram (9 подсетей `tg_ips` + HTTP CONNECT `:10809` самого бота) — через балансировщик `bal-tg` (`tg1`/`tg2`, 6-часовой сторож и быстрый TG-скан). Правило `block` выше `bal-tg`/`fast`/`best` защищает локальные прокси `:10808`/`:10809`/`:10810` от SSRF.
- **Обход по MAC (`bypass-macs.txt`):** устройства из списка идут мимо `wg0` и Xray через `BYPASS_MAC` (`xt_mac`), а их DNS-запросы через `BYPASS_MAC_DNS` (первое правило `nat PREROUTING`) уходят напрямую на `<GW_IP>:53` без AdGuard Home и DoH.
- **Периметр и Tailscale (`VPN_INPUT`, `TS_ISOLATE`, `VPN_FORWARD`, `VPN_INPUT6`, `VPN_FORWARD6`):** таблицы применяются одной транзакцией `iptables-restore -w 5 --noflush` / `ip6tables-restore -w 5 --noflush` с предпроверкой `--test --noflush` без сброса встроенных цепочек и правил Tailscale. На системах без IPv6 (`/proc/net/if_inet6` отсутствует) IPv6-правила корректно пропускаются. Блокируются прямые не-DNAT подключения к `:12345`, входящие пакеты с `wg0`, QUIC (`udp/443`), DoT/DoQ (`tcp,udp/853`), форвардинг с `tailscale+` в LAN и транзитный IPv6. Drop-in [`tailscaled.service.d/vpn-route.conf`](etc/systemd/system/tailscaled.service.d/vpn-route.conf) восстанавливает порядок цепочек при каждом рестарте `tailscaled`.

> **Заметка по Tailscale ACL:** при совместном использовании Exit Node (`autogroup:shared`) ограничьте доступ в Tailscale ACL только до `autogroup:internet:*`, чтобы помимо изоляции LAN на уровне `TS_ISOLATE` клиенты не видели локальные порты самого шлюза (`:22`, `:80`, `:443`, `:8888`).

---

## Быстрая установка (`install.sh`)

Клонируйте репозиторий на подготовленную 64-битную систему (Debian 12–13 / Ubuntu 22.04–24.04 / Raspberry Pi OS Lite / Armbian) и запустите установщик:

```bash
git clone https://github.com/AlexStrelts0v/sbc-vpn-gateway.git
cd sbc-vpn-gateway

# 1. Предпросмотр плана без изменений (root не нужен):
./install.sh --dry-run

# 2. Установка:
sudo ./install.sh
```

Пример неинтерактивной установки с явным переопределением сети и Tailscale:

```bash
sudo ./install.sh --yes \
  --profile auto \
  --lan-if end0 \
  --gw-ip 192.168.1.1 \
  --lan-ip 192.168.1.2 \
  --lan-cidr 192.168.1.0/24 \
  --with-tailscale
```

### Флаги `install.sh`

| Флаг | Назначение |
| --- | --- |
| `--dry-run` | Показать полный план установки без изменений в системе (root не требуется) |
| `--yes`, `-y`, `--non-interactive` | Неинтерактивный режим (автодетект или переданные флаги) |
| `--profile <auto\|low-mem\|standard>` | Профиль памяти (`auto`: `MemTotal <= 1572864 KiB` → `low-mem`, иначе `standard`) |
| `--lan-if <iface>` | Переопределить LAN-интерфейс (например, `eth0`, `end0`, `enp1s0`) |
| `--gw-ip <ip>` | Переопределить IPv4 роутера/шлюза |
| `--lan-ip <ip>` | Переопределить статический IPv4 хоста |
| `--lan-cidr <cidr>` | Переопределить подсеть LAN в CIDR |
| `--with-tailscale` | Разрешить установку Tailscale в неинтерактивном режиме (официальный HTTPS-скрипт) |
| `--skip-tailscale` | Пропустить установку Tailscale |
| `--with-ssh-hardening` | Установить [`00-no-password.conf`](etc/ssh/sshd_config.d/00-no-password.conf) (строго opt-in: только при непустом `authorized_keys` у `SUDO_USER`/`root` и успешном `sshd -t`, с автооткатом при ошибке) |
| `--from-dir <dir>` | Каталог с исходниками (по умолчанию каталог `install.sh`) |

### Что делает `install.sh` автоматически

- **Идемпотентность и защита секретов:** при повторном запуске не затирает существующие пользовательские конфиги и секреты (`/opt/AdGuardHome/AdGuardHome.yaml`, `/etc/xray/config.json`, `/etc/default/{tg-bot,pi-dash,ai-sub}`, `/etc/wireguard/{custom.sh,ag-ipset.txt,bypass-macs.txt}`, `/etc/devices.json`, `/etc/bot-*.txt`). При передаче сетевых/профильных флагов старый `/etc/vpnpi/install.env` сохраняется в `/var/backups/vpnpi-install-*`.
- **Генерация пароля и PIN:** при первом создании конфигов автоматически генерирует случайный `DASH_PIN` (`secrets.token_hex(8)`) в `/etc/default/pi-dash` (`0600`, `DASH_REQUIRE_AUTH_GET=1`, `DASH_HTTP_DEMO=0`) и пароль администратора AdGuard Home с bcrypt-хэшем через `python3-bcrypt` (однократно выводятся в консоль).
- **Безопасные дефолты AdGuard Home:** создаёт `/opt/AdGuardHome/AdGuardHome.yaml` (`0600`) со схемой `schema_version: 35`, **`dhcp.enabled: false`** (чтобы не конфликтовать с роутером до ручного переключения) и `allowed_clients` для RFC1918 + `100.64.0.0/10` + `127.0.0.0/8` (+ `LAN_CIDR`).
- **Освобождение порта `:53`:** если `systemd-resolved` слушает `:53`, строго **после** загрузки пакетов и бинарников создаётся drop-in `/etc/systemd/resolved.conf.d/10-vpnpi-no-stub.conf` (`DNSStubListener=no`), служба перезапускается и при необходимости чинится битый симлинк `/etc/resolv.conf`.
- **Бинарники с SHA-256:** скачивает `AdGuardHome` и `Xray-core` по пинам из [`versions.env`](versions.env) строго по HTTPS, сверяет SHA-256, безопасно распаковывает (с защитой от path traversal и симлинков) и проверяет `--version` / `version` до установки.
- **Условный старт служб (`waiting for config`):** `AdGuardHome` (при успешном `--check-config`) и `pi-dash` стартуют сразу; `wg-quick@wg0`, `tg-bot` и `xray-ai` аккуратно остаются в статусе `waiting for config`, пока не будут заполнены реальные конфиги и токены.
- **Идемпотентный cron:** создаёт `/etc/cron.d/vpnpi` (ежедневное обновление `ru.zone` в `04:00` с `logger -t ru-zone` и еженедельный бэкап в воскресенье `12:00`). Если в root-crontab уже есть `vpn-route.sh`, файл пропускается во избежание дублирования.
- **Безопасная настройка SSH и watchdog:** SSH-конфиг не трогается без `--with-ssh-hardening`; аппаратный watchdog ставится через drop-in [`etc/systemd/system.conf.d/10-watchdog.conf`](etc/systemd/system.conf.d/10-watchdog.conf) (`RuntimeWatchdogSec=15s`), не перезаписывая `/etc/systemd/system.conf`.

> **Для Raspberry Pi OS:** чтобы лимиты `MemoryHigh`/`MemoryMax` реально применялись systemd, при необходимости добавьте `cgroup_memory=1 cgroup_enable=memory` в ту же единственную строку `/boot/firmware/cmdline.txt` и перезагрузите плату.

### Чек-лист пост-настройки

1. **WireGuard:** поместите рабочий `/etc/wireguard/wg0.conf` (`chmod 600`, в `[Interface]` укажите `Table = off`, `MTU = 1280`, `PostUp = /etc/wireguard/vpn-route.sh`, без `DNS = ...` и IPv6 `::/0`) и запустите:
   ```bash
   sudo systemctl enable --now wg-quick@wg0
   ```
2. **Telegram-бот:** заполните `TG_BOT_TOKEN` и `TG_ADMIN_ID` в `/etc/default/tg-bot` (`chmod 600`) и запустите:
   ```bash
   sudo systemctl enable --now tg-bot
   ```
3. **Xray-core:** добавьте VLESS-узел в `/etc/xray/config.json` (`chmod 600`, не удаляя `sockopt.mark: 255` и `wg-direct`) либо укажите `AI_SUB_URL` в `/etc/default/ai-sub` (`chmod 600`) и подберите узлы через бота (`⚡ Узлы Xray`). После заполнения запустите:
   ```bash
   sudo systemctl enable --now xray-ai
   ```
4. **AdGuard Home:** откройте `http://<LAN_IP>` с выданным при установке логином и паролем. Если хотите перенести DHCP на шлюз, сначала отключите DHCP на роутере, затем включите его в интерфейсе AdGuard Home.
5. **Tailscale и HTTPS (опционально):** выполните `sudo tailscale up --advertise-exit-node --accept-dns=false`, подтвердите Exit Node в консоли Tailscale и при необходимости выпустите сертификаты в `/etc/ssl/vpnpi/{cert,key}.pem` через `tailscale cert` (с ежемесячным продлением по cron).
6. **Усиление SSH (опционально):** только после проверки входа по SSH-ключу в **новой** сессии выполните:
   ```bash
   sudo ./install.sh --with-ssh-hardening
   ```

---

## Обновление и пины версий (`update.sh` + `versions.env`)

Для обновления существующей установки используется [`update.sh`](update.sh) — он обновляет только системный манифест `[CODE/SYSTEM]` и (опционально) бинарники по пинам из [`versions.env`](versions.env):

```bash
git pull
./update.sh --dry-run                 # предпросмотр изменений (root не нужен)
sudo ./update.sh                      # обновление кода и systemd-файлов
sudo ./update.sh --upgrade-bins       # + обновление AdGuardHome и xray до versions.env
```

### Флаги `update.sh`

| Флаг | Назначение |
| --- | --- |
| `--dry-run` | Показать планируемые изменения без записи в систему (root не требуется) |
| `--yes`, `-y` | Неинтерактивное подтверждение |
| `--no-restart` | Установить файлы и выполнить `daemon-reload` без перезапуска служб |
| `--upgrade-bins` | Скачать и атомарно обновить `AdGuardHome` и `xray` до версий из `versions.env` |
| `--from-dir <dir>` | Каталог с новой версией файлов (по умолчанию каталог `update.sh`) |

### Гарантии безопасности `update.sh`

- **Pre-flight до любых правок:** проверка наличия всех файлов манифеста (без симлинков), `py_compile` во временном кэше и `bash -n`.
- **Бэкап и автооткат:** все перезаписываемые файлы копируются в `/var/backups/vpnpi-update-<timestamp>` (`chmod 700`). Установка выполняется атомарно с повторной сверкой SHA-256; при любой ошибке (включая неуспешный запуск службы) выполняется автоматический откат файлов, `daemon-reload`, `sysctl --system`, `SKIP_RU_DOWNLOAD=1 /etc/wireguard/vpn-route.sh` и рестарт затронутых служб.
- **Жёсткая защита пользовательских данных и сети:** не трогает `wg0.conf`, `config.json`, `AdGuardHome.yaml`, `/etc/default/*`, `bypass-macs.txt`, `custom.sh`, `devices.json`, `install.env` и **никогда** не перезапускает `tailscaled` или `wg-quick@wg0`.
- **Закреплённые версии в [`versions.env`](versions.env)** (официальные SHA-256 для `arm64` и `amd64`):
  - `ADGUARD_VERSION=v1.0.3`
  - `XRAY_VERSION=v26.12.22`
- **Проверка и самообновление проекта из GitHub (опционально):** задайте `VPNPI_GIT_REPO=owner/repo` (плюс `VPNPI_GIT_MODE=releases|branch`, `VPNPI_GIT_REF=main`, опциональный `VPNPI_GIT_TOKEN`) в `/etc/default/tg-bot` (поддерживается fallback `/etc/tg-bot.env`). Токен передаётся исключительно через stdin `curl -K -` (не попадает в `ps`/argv/логи). Установленная версия и SHA пишутся в `/etc/vpnpi-installed.env` (из [`VERSION`](VERSION) в `install.sh`/`update.sh`, с откатом при сбое). В Telegram-боте (`/updates`) работает двухшаговая установка: `update.sh --dry-run` → подтверждение → отвязанный запуск через `systemd-run` с отчётом после перезапуска; в веб-дашборде статус проекта отображается только для чтения.

---

## Профили и переносимость (`/etc/vpnpi/install.env`)

Файл `/etc/vpnpi/install.env` (шаблон: [`etc/vpnpi/install.env.example`](etc/vpnpi/install.env.example)) задаёт параметры среды; пустые значения включают автодетект во время работы:

- `LAN_IF`, `GW_IP`, `LAN_IP`, `LAN_CIDR` — сетевые параметры для `vpn-route.sh`, `bot_ext.py` и `pi-dash.py`.
- `VPNPI_PROFILE` — профиль памяти:
  - **`low-mem`** (`<= 1.5 GiB` RAM): применяет [`etc/sysctl.d/98-low-mem.conf`](etc/sysctl.d/98-low-mem.conf) (`vm.min_free_kbytes = 16384`, `vm.swappiness = 100`, `vm.page-cluster = 0`), настраивает `zram` (`lz4`/`zstd`) при наличии модуля/пакета, ставит volatile-журналы [`00-volatile.conf`](etc/systemd/journald.conf.d/00-volatile.conf) (`RuntimeMaxUse=16M`) и ограничивает временные процессы сканера/проб Xray значением **`XRAY_TEMP_GOMEMLIMIT=24MiB`**.
  - **`standard`** (`> 1.5 GiB` RAM): пропускает `98-low-mem.conf` и ставит **`XRAY_TEMP_GOMEMLIMIT=64MiB`**.
- `DEVICE_MODEL` — отображаемое имя в заголовке дашборда (по умолчанию автоопределение: `install.env` → `/proc/device-tree/model` → DMI `/sys/devices/virtual/dmi/id/product_name` → `hostname` → `Linux Gateway`).

### Универсальная телеметрия и аппаратные особенности

- **Температура CPU:** чтение из `/sys/class/hwmon` (AMD/Intel/ARM, приоритет package/cpu) с откатом на `thermal_zone*`. В VM без датчиков API возвращает `null`, а дашборд нейтрально отображает `н/д`.
- **Опциональный `vcgencmd`:** на платах без Raspberry Pi утилита пропускается без ошибок (флаг питания отображается как `н/д`).
- **`usbcore.autosuspend`:** отключается (`-1`) в [`vpn-route.sh`](etc/wireguard/vpn-route.sh) только если `LAN_IF` является USB-сетевым адаптером.
- **Лимиты памяти служб:** `AdGuardHome` (`GOMEMLIMIT=95MiB`, `MemoryHigh=120M` / `MemoryMax=180M`), `xray-ai` (`GOMEMLIMIT=56MiB`, `64M` / `96M`), `tg-bot` (`MALLOC_ARENA_MAX=2`, `96M` / `128M`), `pi-dash` (`MALLOC_ARENA_MAX=2`, `56M` / `72M`).
- **Сетевой тюнинг:** [`etc/sysctl.d/99-net-tune.conf`](etc/sysctl.d/99-net-tune.conf) (`fq_codel`, `TCP BBR`, `tcp_mtu_probing=1`, `rp_filter=2`, `nf_conntrack_max=32768`, `ipv4.ip_forward=1`, `ipv6.forwarding=0`).

---

## Ключевые возможности

- **AdGuard Home:** `schema_version: 35`, `ratelimit: 120` (`ratelimit_subnet_len_ipv4: 32`), три DoH-апстрима (`dns.google`, `cloudflare-dns.com`, `dns.quad9.net`), `bootstrap_dns` с `77.88.8.8` первым, подавление `TYPE65 (HTTPS)` для ИИ-доменов (`$dnstype=HTTPS`), перехват `:53` (кроме `BYPASS_MAC_DNS`). В шаблоне [`AdGuardHome.example.yaml`](opt/AdGuardHome/AdGuardHome.example.yaml) `fallback_dns` содержит публичные DNS (`1.1.1.1`, `8.8.8.8`, `9.9.9.9`), при необходимости его можно дополнить локальным или региональным DNS.
- **Xray-сканер и подписки:** параллельная загрузка VLESS-подписок (`curl -K -` через stdin, фильтр `RU/BY/CN/HK/IR`, защита от приватных редиректов), бинарный отбор `_filter_valid_xray_batch()`, пакетная проверка во временном `xray` (`XRAY_TEMP_GOMEMLIMIT`), приоритет безлимитных узлов, разделение `clean` (`NotebookLM 301 + Gemini 200`) и `partial` (`Gemini 200 + ChatGPT/Claude`), быстрый TG-скан (`tcp/reality` в приоритете), двухэтапный подбор `fast` (RTT + потоковый замер скорости с учётом no-YT-ads стран) и автообновление подписок каждые 12 ч. Индикатор `fast` в дашборде учитывает, что узел реально настроен (а не заглушка из шаблона) и что служба `xray-ai` активна.
- **Telegram-пульт ([`opt/tg-bot.py`](opt/tg-bot.py)):** вечный HTML inline-хаб «Статус» (хранит `hub_mid` в `/run/tg-hub.mid`, команды через `setMyCommands`), автоудаление ответов и подтверждённых алертов через 5 мин:
  - **`📊 Статус`** — температура, RAM, аптайм, WireGuard (без утечки IP/ключей), ИИ-узел, TG-канал, база РФ (`ru.zone`), проверка связи и маршрутов, хвост логов, тест скорости.
  - **`⚡ Узлы Xray`** — активные `best`/`fast`, переключение Telegram (`Xray` / `wg0`), сканер ИИ, подбор `fast`, быстрый поиск TG, пинг и обновление подписок.
  - **`📱 Устройства`** — список активных и сохранённых LAN-устройств (DHCP + `ip neigh` + `/etc/devices.json`), переключение обхода VPN по MAC в 1 клик, подавление push для случайных MAC (`0x02`) и автоочистка старше 7 дн.
  - **`🩺 Диагностика`** — проверка роутера/VPN/ИИ/питания, Smoke Probe (связь + `route_ru`, `route_world`, `route_ai`, `route_ipv6`), спидтест и **`📊 Кто шумит`** (топ-10 LAN-устройств по conntrack через pure-Python `AF_NETLINK`).
  - **`📜 Правила`** — просмотр и удаление пользовательских правил (`впн site.com` / `мимо site.com`).
  - **`⚙️ Управление`** — рестарт VPN, **переключатель профилей WireGuard** (`/etc/wireguard/profiles/*.conf`, загрузка `.conf` с подписью `профиль <имя>`, валидация/нормализация и автооткат), целевые рестарты `xray-ai`/`pi-dash`, откат из `.bak`, аварийный режим `xray-all`, **тумблер блокировки P2P на `wg0`** (`/etc/wireguard/p2p-block.flag`), **проверка обновлений `AdGuard Home` и `Xray-core`** (`/updates`, кнопка `🔄 Обновления`, фоновая проверка раз в 24 ч через GitHub Releases API, только read-only уведомление), пауза AdGuard Home, сброс DNS, ручной бэкап, перезагрузка и безопасное выключение с подтверждением.
  - **`ℹ️ Справка`** — инструкция, возможности и ссылки.
- **Разделение «лёг провайдер» vs «лёг VPN»:** `isp_direct_ok()` проверяет прямой TCP/443 до российских IP мимо `wg0`; при обрыве провайдера сторож не рестартит `wg0` и не включает `xray-all`, а по восстановлении шлёт одно уведомление с длительностью простоя.
- **CLI-утилита ([`usr/local/bin/ai-node.sh`](usr/local/bin/ai-node.sh)):** `ai-node.sh {best|status}` (`status --raw` для скриптов) с проверкой прав и обработкой повреждённого `config.json`.

---

## Веб-дашборд (`pi-dash`) и безопасность

Автономный мобильный 4-вкладочный интерфейс **Liquid Glass** (**Обзор**, **Телеметрия**, **Устройства**, **Система**) без внешних CDN, с поддержкой **PWA** (`/manifest.webmanifest`, `/sw.js`, `/icon-192.png`, `/icon-512.png`), 2-уровневой 24-часовой SVG-историей в RAM (`?range=15m|1h|6h|24h`), тумблерами «Мимо VPN», переключателем профилей WG, блоком P2P, «Кто шумит» (`POST /api/net_top`), живым `journalctl` (`POST /api/logs`) и Smoke Probe (`POST /probe`).

### Режимы HTTP / HTTPS и аутентификация

| Ситуация | Переменные в `/etc/default/pi-dash` | Поведение `:443` (HTTPS) | Поведение `:8888` (HTTP) |
| --- | --- | --- | --- |
| Чистая установка (сертификатов ещё нет) | `DASH_REQUIRE_AUTH_GET=1` *(дефолт)*, `DASH_HTTP_DEMO=0` | не запущен | Доступен в LAN; `GET /api` и `GET /api/history` требуют `X-Auth-Token` (`DASH_PIN`) |
| Tailscale HTTPS настроен *(рекомендуется)* | `DASH_REQUIRE_AUTH_GET=1`, `DASH_HTTP_DEMO=0` *(дефолт)* | Активен (`ThreadedTLSServer`, `/etc/ssl/vpnpi/{cert,key}.pem`) | **Полностью отключён** |
| Tailscale HTTPS + гостевая витрина | `DASH_REQUIRE_AUTH_GET=1`, `DASH_HTTP_DEMO=1` | Активен (полный функционал по PIN) | **Read-only demo-режим**: агрегаты и графики `/api/history` без секретов, MAC-адресов и кнопок управления; любой `POST` → `403 HTTPS Required` |

*(При необходимости `DASH_REQUIRE_AUTH_GET=0` отключает требование PIN на читающих `GET /api` и `GET /api/history`, но не рекомендуется вне доверенного сегмента.)*

### Механизмы защиты

- **Строгий CSP и отсутствие `innerHTML`:** заголовок `Content-Security-Policy` разрешает только `script-src 'sha256-...'` (без `'unsafe-inline'`), `base-uri 'none'`, `form-action 'self'`, `frame-ancestors 'none'`; в коде фронтенда **`0` использований `innerHTML`** (всё собирается через безопасный DOM API). `X-Frame-Options: DENY` выставляется на всех ответах, включая `send_error()`.
- **PIN и защита от перебора:** `DASH_PIN` извлекается из `os.environ.pop("DASH_PIN")` и валидируется при старте; сравнение через `hmac.compare_digest`, блокировка `429` на 5 мин после 5 ошибок (с защитой таблицы `_pin_fails` от вытеснения активных банов), смена PIN через `POST /change_pin` с атомарной записью `/etc/default/pi-dash` (`0600`).
- **Защита HTTP/TLS-сервера:** строгая проверка единственного `Host`, `Origin`/`Sec-Fetch-Site` (с выравниванием схемы/порта и поддержкой `https://*.ts.net`), запрет дубликатов `X-Auth-Token` (`400`) и `Content-Length`/`Transfer-Encoding`, защита от Slowloris (таймауты `5.0` с, лимиты `64` строк / `8` КБ заголовков с `HTTP/1.0 431`), отдельные семафоры для TLS (`6`), HTTP (`8`) и мутаций, корректный `SIGTERM`-останов TLS-сервера.
- **Fail-closed IPC (`/run/vpnpi-ctl.sock`):** мутирующие действия `/xray_all`, `/dns`, `/routes`, `/restart`, `/ag_pause`, `/wg_profile`, `/p2p_block` делегируются строго через Unix-сокет `0600` в `tg-bot` без локального fallback (`503` при недоступности, `409` при занятом локе, `504` по таймауту).

---

## Бэкап, восстановление и перенос (`restore.sh`)

- **Бэкап (`bot_ext.backup()`):** по кнопке `💾 Бэкап в чат` в боте или по расписанию (`/etc/cron.d/vpnpi`, воскресенье `12:00`) собирается `tar.gz`-архив (без пароля — храните безопасно!): `/etc/wireguard` (вкл. `profiles/*.conf`, `wg-profile.name`, `p2p-block.flag`, `bypass-macs.txt`, `custom.sh`, `ag-ipset.txt`, флаги, `ai-*-meta.json`, `ru.zone`, `wg0.conf`), `/etc/xray`, `/etc/ssl/vpnpi`, `/etc/vpnpi/install.env`, `/usr/local/bin/ai-node.sh`, `/opt/*.py`, `/opt/AdGuardHome/AdGuardHome.yaml`, `/opt/AdGuardHome/data/leases.json`, `/etc/devices.json`, `/etc/default/{tg-bot,pi-dash,ai-sub}`, сетевые профили, `sysctl.d/*` (вкл. `98-low-mem.conf`, `99-net-tune.conf`), `10-watchdog.conf`, `00-volatile.conf`, systemd-юниты и drop-in'ы, `00-no-password.conf`, `/var/lib/tailscale/tailscaled.state`, `/etc/bot-*.txt` и root-crontab.
- **Восстановление на том же устройстве:**
  ```bash
  sudo ./restore.sh /путь/к/vpnpi-backup.tar.gz
  ```
- **Перенос на другое железо или дистрибутив (`--keep-network`):**
  ```bash
  sudo ./restore.sh --keep-network /путь/к/vpnpi-backup.tar.gz
  ```
  Флаг `--keep-network` пропускает распаковку и перезагрузку сетевых конфигов хоста (**NetworkManager**, **netplan**, **systemd-networkd**, **ifupdown** `/etc/network/interfaces{,.d/*}`), чтобы не потерять сеть при миграции между разными платами, интерфейсами или дистрибутивами. В интерактивном режиме при расхождении `.nmconnection` скрипт также предлагает сохранить текущий профиль.
- **Защита и проверка в `restore.sh`:** копирование архива в изолированный staging-каталог `0700` (защита от TOCTOU), строгий allowlist путей (запрет `..`, `/`, симлинков, устройств и лишних файлов вроде `/etc/shadow`), предпроверка `wg0.conf`/`config.json`/`AdGuardHome.yaml` и root-crontab до остановки служб, распаковка под `umask 077` с автооткатом при сбое. При перезапуске скрипт автоматически пропускает ненастроенные службы (`wg-quick@wg0`, `tg-bot`, `xray-ai`) и выводит точную итоговую сводку (`[OK]` / `[SKIP]` / `[FAIL]`).

> **Внимание:** `restore.sh` останавливает `tailscaled` и `wg-quick@wg0` — запускайте его только по локальному LAN SSH или с консоли.

---

## Структура репозитория

```text
.
├── .github/workflows/ci.yml                 # GitHub Actions CI (LF, py_compile, YAML/JSON, versions.env, bash -n, shellcheck, unittest)
├── CHANGELOG.md                             # История релизов (v2.0.0 и ранние теги)
├── LICENSE                                  # Лицензия MIT
├── README.md                                # Документация проекта
├── install.sh                               # Универсальный идемпотентный установщик (ARM64 / amd64)
├── update.sh                                # Атомарный апдейтер [CODE/SYSTEM] и бинарников
├── versions.env                             # Пины версий и SHA-256 (AdGuardHome v1.0.3, Xray-core v26.12.22)
├── restore.sh                               # Аварийное восстановление и миграция (--keep-network)
├── etc/
│   ├── bot-features.txt                     # Текст раздела «Возможности» для бота
│   ├── bot-guide.txt                        # Текст раздела «Инструкция» для бота
│   ├── bot-links.example.txt                # Шаблон полезных ссылок
│   ├── NetworkManager/system-connections/
│   │   └── Wired connection 1.nmconnection.example  # Шаблон статики для проводного интерфейса
│   ├── default/
│   │   ├── ai-sub.example                   # Шаблон URL подписок VLESS
│   │   ├── pi-dash.example                  # Шаблон настроек дашборда (DASH_PIN, DASH_REQUIRE_AUTH_GET, DASH_HTTP_DEMO)
│   │   └── tg-bot.example                   # Шаблон токена и ID админа Telegram-бота
│   ├── modules-load.d/nf_conntrack.conf     # Автозагрузка модуля conntrack
│   ├── ssh/sshd_config.d/00-no-password.conf # Запрет парольного входа по SSH (opt-in в install.sh)
│   ├── sysctl.d/
│   │   ├── 98-low-mem.conf                  # Параметры памяти и ZRAM для профиля low-mem (<= 1.5 GiB)
│   │   └── 99-net-tune.conf                 # Универсальный сетевой тюнинг ядра (BBR, conntrack, IPv6 fwd off)
│   ├── systemd/
│   │   ├── journald.conf.d/00-volatile.conf # Volatile-журнал systemd в RAM (16 МБ, для low-mem)
│   │   ├── system.conf.d/10-watchdog.conf   # Drop-in watchdog systemd (RuntimeWatchdogSec=15s)
│   │   └── system/*.service{,.d/*.conf}     # Юниты и drop-in'ы (AdGuard, Xray, бот, дашборд, Tailscale, WG)
│   ├── vpnpi/install.env.example            # Шаблон переменных среды /etc/vpnpi/install.env
│   ├── wireguard/
│   │   ├── ag-ipset.example.txt             # Шаблон доменов для ipset (ai_ips / tg_ips)
│   │   ├── bypass-macs.txt                  # Список MAC-адресов обхода VPN/Xray
│   │   ├── custom.example.sh                # Шаблон пользовательских правил iptables/ipset
│   │   └── vpn-route.sh                     # Основной скрипт маршрутизации iptables + ipset
│   └── xray/config.example.json             # Шаблон конфига Xray-core (best, fast, tg1/tg2, wg-direct)
├── opt/
│   ├── AdGuardHome/AdGuardHome.example.yaml # Шаблон конфига AdGuard Home (schema_version 35, DoH, фильтры)
│   ├── bot_ext.py                           # Маршрутизация, Xray-сканеры, профили WG, телеметрия, бэкапы
│   ├── pi-dash.py                           # Веб-дашборд (:443 / :8888), PWA и 24ч история в RAM
│   └── tg-bot.py                            # Telegram-бот управления и IPC-сервер (/run/vpnpi-ctl.sock)
├── tests/                                   # 31 тестовый модуль (409 unit-тестов, stdlib unittest)
└── usr/local/bin/ai-node.sh                 # CLI-управление режимом ИИ (best | status [--raw])
```

---

## Тесты и CI

Запуск полного набора unit-тестов (**409 тестов** в 31 файле, без сторонних библиотек):

```bash
python3 -B -m unittest discover -s tests
```

GitHub Actions ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) автоматически проверяет ветки `main` и `feat/*`:
- окончания строк LF (0 CRLF) для кода, конфигов, `.env` и `.md`;
- синтаксис Python (`py_compile`), валидность `etc/xray/config.example.json` и `opt/AdGuardHome/AdGuardHome.example.yaml` (PyYAML, без табуляции);
- формат и контрольные суммы [`versions.env`](versions.env);
- `bash -n` и `shellcheck -S warning` для всех shell-скриптов (`vpn-route.sh`, `custom.example.sh`, `ai-node.sh`, `restore.sh`, `update.sh`, `install.sh`);
- полный прогон `unittest`.
