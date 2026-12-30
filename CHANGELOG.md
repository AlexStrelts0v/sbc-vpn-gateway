# Changelog

Все заметные изменения проекта `sbc-vpn-gateway` документируются в этом файле.
Формат основан на [Keep a Changelog](https://keepachangelog.com/ru/1.1.0/), версионирование следует [SemVer](https://semver.org/lang/ru/).

## [2.1.0] - 2026-12-30

### Интерфейс и удобство
- **Название NetGate в интерфейсе:** веб-дашборд и Telegram-бот переведены на нейтральное имя **NetGate** (заголовки, PWA-манифест, офлайн-баннер, имя экспортируемого снимка, подпись бэкапа и справка). Все системные пути, имена служб, переменные окружения и ключи совместимости сохранены без изменений.
- **Фильтр свежести для журнала (`24ч / Запуск / Всё`):** добавлено окно выборки по времени (`--since`) в дашборде и Telegram-боте (по умолчанию последние 24 часа для предупреждений и ошибок, чтобы старые разовые сбои не висели в статусе бесконечно). В боте фильтры служб переведены в компактную сетку по 2 кнопки в ряд с короткими понятными подписями (`Веб-панель`, `Tailscale`, `База РФ`, `TLS`).
- **Улучшения веб-дашборда:**
  - список устройств обновляется на месте без сброса фокуса, прокрутки и состояния переключателей во время фонового опроса и активных запросов;
  - при загрузке страницы сначала уходит один запрос `/api`, чтобы устаревший PIN в браузере не сжигал несколько попыток лимита сразу; добавлены корректная обработка `429`, очистка кэша при выходе и понятные раздельные сообщения для обрыва сети, паузы по PIN и саморестарта панели;
  - на графиках разделены автоследование за последней точкой и ручной выбор курсором (со сбросом при уходе мыши), добавлена перемотка пальцем по экрану, подпись фактического окна на холодном старте и нейтральная метка внешнего пинга до первого замера;
  - улучшена мобильная версия и доступность: увеличен контраст подписей, `16px` на полях ввода (без автозума в iOS Safari), увеличенные зоны нажатия на сенсорных экранах, мгновенное обновление цвета системной панели в светлой теме и ограничение `sw.js` рамками своего origin;
  - приведены в порядок тексты, подсказки, пустые состояния с кнопкой сброса фильтра и группировка опасных действий в палитре команд (`Ctrl+K`).
- **Улучшения Telegram-бота:**
  - увеличено время жизни длинных текстовых ответов (`/diag`, `/speed`, `/nettop`, `/guide`, `/features`, `/links`, `/updates`) до 30 минут; дополнительные части длинных сообщений теперь всегда удаляются автоматически;
  - устройства с одинаковым началом имени различаются в кнопках по последнему октету IP;
  - в режиме «Всё через Xray» скрыта неработающая кнопка перевода Telegram на `wg0`, добавлены пояснения автовыбора узлов;
  - добавлены кнопки возврата к статусу на тупиковых экранах, кнопка открытия логов в алерте `ru.zone`, причина сбоя и переход к диагностике в алерте рестарта VPN, кнопка «Не беспокоить» в массовом уведомлении о новых устройствах, сворачиваемый предпросмотр обновления;
  - для температурного предупреждения (60 °C) убрана кнопка выключения (остаётся от 70 °C) и добавлен гистерезис сброса ниже 55 °C; тексты выровнены по стилю и освобождены от лишних технических имён.

### Надёжность, сеть и безопасность
- Закрыта утечка DNS мимо `wg0` при паузе AdGuard Home и добавлена подсеть Tailscale `100.64.0.0/10` в локальные сети AdGuard Home.
- Реализована каскадная загрузка базы `ru.zone` через Xray/WG с защитой от обрезанных и слишком больших ответов.
- Конфигурация и генераторы Xray переведены с устаревшего `blackhole` на `freedom` с `firewall` (актуально для `Xray-core v26.12.22`); понижен приоритет устаревающего транспорта `gRPC`.
- Усилены SSRF- и DNS-проверки подписок, проверки целостности при обновлении и восстановлении (`restore.sh`: безопасный `tar -C` и дедупликация `crontab`).
- Устранены холостой цикл (busy-loop) таймера паузы AdGuard, гонки в проверке `wg_ok()` и утечки таймаутов сокетов/IPC; доработан откат профилей `wg0`.
- В `update.sh` добавлены поддержка `--sha` и автоопределение ветки репозитория при обновлении.

### Внутреннее устройство и обслуживание
- Модуль `opt/bot_ext.py` разделён на тонкий фасад и 12 тематических модулей в `opt/vpnpi_core/`.
- Фронтенд дашборда вынесен из `opt/pi-dash.py` в отдельные файлы `opt/pi_dash_static/` со строгим CSP `script-src 'self'` (без встроенных скриптов и стилей) и кэшированием по хэшу содержимого.
- Обработчики `POST` в `opt/pi-dash.py`, а также callback'и и текстовые команды в `opt/tg-bot.py` переведены на таблицы маршрутизации.
- Общие Bash-фрагменты вынесены в `scripts/bash_common/` и синхронизируются через `scripts/gen_bash.py`.
- Расширена база тестов (добавлены общие хелперы `tests/_helpers.py` и новые регрессионные наборы — всего 481 тест в 22 модулях), в CI добавлена проверка синтаксиса JS (`node --check`) и отсутствия встроенных `<script>`/`<style>`.
- Исправлен тест проверки свежести подтверждающих кнопок (`tests/test_bot_ui.py`), чтобы он не зависел от аптайма машины в CI.

## [2.0.0] - 2026-12-29

Релиз превращает шлюз в универсальную ARM64 / `x86_64` платформу (Debian 12–13, Ubuntu 22.04–24.04, Raspberry Pi OS, Armbian) с идемпотентным установщиком, атомарным апдейтером с пинами версий и селективным рестартом, полными профилями памяти `low-mem` / `standard`, автомиграцией VLESS, усилением безопасности `pi-dash` и чистой установкой без привязки к конкретному железу.

### Added
- **Универсальный установщик [`install.sh`](install.sh):** ARM64 + `x86_64`, флаги `--from-dir`, `--dry-run`, `--yes` (`-y`, `--non-interactive`), `--profile <auto|low-mem|standard>`, `--lan-if`, `--gw-ip`, `--lan-ip`, `--lan-cidr`, `--skip-tailscale`, `--with-tailscale`, opt-in `--with-ssh-hardening` (валидные ключи `authorized_keys` + `sshd -t`, автооткат), `-h`/`--help`, форма `--flag=value`.
  - Автогенерация `DASH_PIN` (`secrets.token_hex(8)`, через файл `0600` без `argv`) и bcrypt-пароля AdGuard Home (`python3-bcrypt`).
  - Освобождение `:53` в `systemd-resolved` (`/etc/systemd/resolved.conf.d/10-vpnpi-no-stub.conf`, `DNSStubListener=no`, переключение `stub-resolv.conf`) строго после загрузок.
  - Дефолт `dhcp.enabled: false`, `allowed_clients` (RFC1918 + `100.64.0.0/10` + `127.0.0.0/8`), `/etc/sysctl.d/99-vpnpi-lan-ipv6.conf` (`accept_ra=0`), `nf_conntrack.conf` (`nf_conntrack` + `tcp_bbr`), условный старт служб (`waiting for config`), `/etc/cron.d/vpnpi` с дедупликацией против root-crontab.
- **Атомарный апдейтер [`update.sh`](update.sh) и пины [`versions.env`](versions.env):** флаги `--from-dir`, `--dry-run`, `--upgrade-bins` (пропуск отсутствующих бинарников с `WARN`, валидация архива `xray`), `--no-restart`, `--yes`/`-y`, `-h`/`--help`; pre-flight (`py_compile`, `bash -n`), бэкап `/var/backups/vpnpi-update-*` с ротацией **3 последних** (`VPNPI_BACKUP_KEEP=3`), проверка SHA-256 и автооткат. Закреплены **`AdGuardHome v1.0.3`** и **`Xray-core v26.12.22`** (`arm64`/`amd64`).
- **Полные профили `low-mem` / `standard` ([`etc/vpnpi/install.env.example`](etc/vpnpi/install.env.example)):**
  - `low-mem` (`<= 1.5 GiB` RAM): [`98-low-mem.conf`](etc/sysctl.d/98-low-mem.conf), `zram` (`zstd`), [`00-volatile.conf`](etc/systemd/journald.conf.d/00-volatile.conf), `XRAY_TEMP_GOMEMLIMIT=24MiB`, [`10-watchdog.conf`](etc/systemd/system.conf.d/10-watchdog.conf) (`15s`).
  - `standard` (`> 1.5 GiB` RAM): **4× `90-standard-mem.conf`** (`tg-bot`, `AdGuardHome`, `xray-ai`, `pi-dash`), `10-standard-journal.conf` (`100M` / `14day`, `SystemKeepFree=500M`), `20-standard-watchdog.conf` (`60s` на `standard` или любом не-RPi хосте), `XRAY_TEMP_GOMEMLIMIT=64MiB`, удаление `98-low-mem.conf`/`00-volatile.conf`/`98-rpi.conf` с откатом.
- **Аппаратные гейты:** oneshot [`usb-eth-recover.service`](etc/systemd/system/usb-eth-recover.service) + [`usr/local/bin/usb-eth-recover.sh`](usr/local/bin/usb-eth-recover.sh) и `dtoverlay=dwc2,dr_mode=host` (бэкап `.pre-dwc2`, проверка голого `dwc2`) строго для Raspberry Pi Zero; `usbcore.autosuspend=-1` строго для USB NIC на `LAN_IF`.
- **Универсальная телеметрия:** температура CPU из `hwmon` / `thermal_zone*` (`None`/`н/д` в VM), динамическая модель устройства (в `pi-dash.py` без утечки `hostname`), опциональный `vcgencmd`.
- **Миграция на другое железо (`restore.sh --keep-network`):** флаги `--keep-network`, `--overwrite-network`, `--with-tailscale-state`, `-h`/`--help`, автопоиск архива, авто-`--keep-network` в non-interactive при несовпадении сети, сохранение NetworkManager / netplan / systemd-networkd / `ifupdown` + `/etc/vpnpi/install.env` + `/etc/vpnpi-installed.env`, allowlist для `etc/tg-bot.env` (`0600`).
- **Эксплуатация и диагностика:** `isp_direct_ok()` в `wg_guard`, профили WireGuard (`/etc/wireguard/profiles/*.conf`, `O_NOFOLLOW`, автооткат), «Кто шумит» (`AF_NETLINK` conntrack, `POST /api/net_top`), блок P2P (`/etc/wireguard/p2p-block.flag`), `probe_routes()` (вкл. жёлтый `warn` для холодного `ai_ips`), живой `journalctl` (`POST /api/logs` с фильтрами служб и `SYSLOG_IDENTIFIER`-тегов), флаги `--flush-conntrack` / `--flush-only` в [`vpn-route.sh`](etc/wireguard/vpn-route.sh).
- **Веб-дашборд (`opt/pi-dash.py`):** модалка `#confirm-modal` с ловушкой фокуса (0 `confirm()`/`alert()`), возврат фокуса командной палитры, `POST /api/service/restart` (через IPC для 4 служб под `_svc_restart_lock` → `409` + отложенный саморестарт `pi-dash` с cooldown `15` с), `POST /api/system/reboot` (cooldown `30` с), неблокирующий `GET /api/updates` (кэш в памяти) + `POST /api/updates/check` (read-only **Проект (Git)**), изолированный read-only HTTP `:8888` demo-режим (`DASH_HTTP_DEMO=1`: без MAC и `wg_profiles`, заглушка `/api/updates`, `POST /probe` без PIN с cooldown `10` с → `429` / `409`, остальные `POST` → `403 Demo Mode`).
- **Telegram-бот (`opt/tg-bot.py`, `opt/bot_ext.py`):** симметричный хаб `📊 Статус` (4×2), разделы `🌐 VPN и DNS` (`/vpn`, двухшаговое подтверждение `xray-all`, `ag:resume`), `⚡ Узлы Xray` (`/ai`, 4 ряда + условный `Найденный`), `📱 Устройства` (с `🔔 Новые устр.`), `🩺 Диагностика` (топология «звезда»), `🖥 Система` (`/system`, подменю `🔧 Службы и питание` с 5 службами и `🔌 Выключить`), 9 команд в `BOT_COMMANDS`.
- **Обновления и самообновление из GitHub:** `check_bin_updates()`, `bin_updates_tick()` (`24` ч, HTTPS-only, fallback `:10810`/`:10808`, `403`/`429`, TTL `15` мин, cooldown `60` с) и двухшаговое самообновление проекта (`VPNPI_GIT_*`, токен через stdin `curl -K -`, потоковая распаковка tarball `<= 15` МБ, `systemd-run` runner-файл `0700`, учёт версии/SHA в `/etc/vpnpi-installed.env`).
- **Тесты и усиленный CI:** LF (вкл. `VERSION`/`LICENSE`), сверка `VERSION` ↔ `CHANGELOG.md`, права `100755` на `*.sh`, усиленный **Privacy & Secret Scan** и расширенные правила `.gitignore`, `ast.parse` **37 встроенных Python heredoc-блоков** (`install.sh`: 15, `restore.sh`: 12, `update.sh`: 7, `ai-node.sh`: 3), `--dry-run` smoke-проверки, `shellcheck -S warning` (исправлены предупреждения `SC2155`) и **454 unit-теста в 19 модулях** (обобщены фикстуры не-Zero хостов).

### Changed
- **Селективный рестарт и идемпотентные миграции в `update.sh`:** перезапускаются только активные службы, чьи файлы/юниты или бинарники изменились; проверка `PostUp` (`SKIP_RU_DOWNLOAD=1`, безопасная обработка `sudo`/подшеллов/`if-then`), `usb-eth-recover.service` и `99-vpnpi-lan-ipv6.conf` выполняется даже при `TOTAL_CHANGES=0`.
- **Разделение ipset и watchdog:** `ru_zone` (`maxelem 100000`, `ipset swap`, `--http1.1 -m20`) отделён от динамического `ru_ips`; watchdog вынесен в [`10-watchdog.conf`](etc/systemd/system.conf.d/10-watchdog.conf), профиль `low-mem` — в [`98-low-mem.conf`](etc/sysctl.d/98-low-mem.conf) вместо `98-rpi.conf`; в `XRAY_ALL=0` `bal-tg.fallbackTag` = `wg-direct`, в `XRAY_ALL=1` = `fast` (fallback `best`).
- **Чистый ASCII-вывод и документация:** ASCII-сообщения в `install.sh` / `update.sh` / `restore.sh`; переписана документация установки с нуля (NetworkManager, `systemd-networkd`, `ifupdown`), синхронизированы `etc/bot-guide.txt`, `etc/bot-features.txt`, `etc/bot-links.example.txt` и `*.example*`.
- **Очистка:** удалены мёртвая `get_logs_tail()`, устаревшие callback'и и `U+23FB` (заменён на `🔌`); `/etc/vpnpi-installed.env` добавлен в бэкап.

### Fixed
- **Защита от DNS-утечки при паузе AdGuard ([`vpn-route.sh`](etc/wireguard/vpn-route.sh)):** в `XRAY_ALL=0` при активном `/run/ag-pause.ts` DNS-запросы к `<LAN_IP>:53` маркируются `0x64/0xff` **до** исключения `ru_zone` (уходят строго в `wg0`); в `XRAY_ALL=1` DNAT на `8.8.8.8:53` закрыт запретом не-РФ транзита в `VPN_FORWARD`.
- **Защита от дубля DHCP (`restore.sh --keep-network`):** автоматически выставляется `dhcp.enabled: false` в адаптированном `AdGuardHome.yaml`, если IP/подсеть хоста не совпадают с `gateway_ip`/`LAN_IP` бэкапа или не удалось определить адрес/интерфейс.
- **Чистый `vpn-route.sh` без `wg0` и DoH:** при отсутствии `wg0.conf`, `wg0` и `xray-all.flag` встроенные `*mangle`/`*nat` хоста не сбрасываются; `ip6tables-restore` применяется отдельно после IPv4 с нефатальным `WARN`; `ip rule 5100..5102` поддерживаются для любого `VPN_KILLSWITCH_ACTIVE=1`; добавлены Quad9 DoH-IP (`9.9.9.9`, `149.112.112.112`, всего 6 IP); исправлены проверки `FORWARD`/`POSTROUTING`, `SIGPIPE` и `custom.sh`/`custom.example.sh` `LAN_IF` fallback.
- **Плоский VLESS `settings` и автомиграция `vnext`:** переведены шаблоны и генераторы на плоский формат `Xray-core v26.12.22`; автомиграция с бэкапом и `xray run -test` в `update.sh --upgrade-bins` и `restore.sh`; обрезка `\r` (`_trim_reply()`), пин `AdGuardHome v1.0.3` + `schema_version: 35`.
- **Честные HTTP / TLS / `direct` RTT-пробы и надёжность бэкенда:** pure-Python HTTP HEAD (`2xx`/`3xx`) через `SO_BINDTODEVICE` (`wg0`, fail-closed) в `_wg_probe()` без `curl`, ступенчатый backoff возврата `wg0` (`10м → 30м → 60м`, сброс после `60м` стабильности), `direct`-пинг без `wg0` в `pi-dash`, переиспользуемый SSL-контекст и `_recv_status_line`, ограниченные таймауты `probe_routes()`, handoff `_probe_lock` в reaper-поток, бюджет `journalctl` stdout/stderr и kill при зависании, сброс cooldown саморестарта `pi-dash` при ошибке таймера, изоляция окружения подпроцессов (`_sanitized_subprocess_env`), освобождение IPC-локов при `False`, защита `devices.json` и `wg_switch_profile()` (`O_NOFOLLOW`, откат), UTF-16/суррогатные границы и свежесть callback'ов (`edit_date` + monotonic).
- **UX/UI-фиксы панели и бота:** пороги RTT **`>= 350 мс`** (удалённые) и **`>= 120 мс`** (локальные), непрозрачный `#logunitmenu` (`--dd-bg`, `.card.dd-open` / `#sysbottom.dd-open` z-index), синхронизация точек пробы, единые подписи 6 служб, адаптивный RAM без swap/ZRAM, `ag:resume`, `confirm`-подтверждения и `409`/`429` warn-тосты, лимиты `pi-dash` `72M`/`96M`.

### Security
- **`DASH_REQUIRE_AUTH_GET=1` по умолчанию** на `GET /api`, `GET /api/history`, `GET /api/updates` (старый `/etc/default/pi-dash` при `update.sh` не перезаписывается); отключение `:8888` при HTTPS `:443` и `DASH_HTTP_DEMO=0`; независимая от `_tls_active` изоляция demo-режима.
- **Изоляция секретов и окружения:** `os.environ.pop` для `TG_BOT_TOKEN`, `VPNPI_GIT_TOKEN` и `DASH_PIN`, `_sanitized_subprocess_env` для временных `xray`/`vpn-route.sh`/`swap_wg`, маскирование 4–5-символьного `DASH_PIN` в логах самообновления, токены/PIN без `argv`, маскирование `PresharedKey`.
- **Защита `pi-dash`, `restore.sh`, самообновления и периметра:** CSP `script-src 'sha256-...'`, `0` `innerHTML`, `X-Frame-Options: DENY`, защита от Slowloris/`431`, проверка единственности `Host`, `Origin`/`Sec-Fetch-Site`, запрет дубликатов `X-Auth-Token`/`Content-Length`/`Transfer-Encoding`, `429` rate-limit, fail-closed IPC `/run/vpnpi-ctl.sock`; staging `0700` и строгий allowlist в `restore.sh`; потоковая распаковка tarball без симлинков/хардлинков/`..`; HTTPS-only редиректы и проверка SHA-256; блок не-DNAT `:12345`, транзитного IPv6 (`VPN_FORWARD6`), SSRF в Xray и opt-in `00-no-password.conf`.

---

## [1.3.0] - 2026-12-23

- Атомарное применение firewall через `iptables-restore -w 5 --noflush` / `ip6tables-restore -w 5 --noflush` и IPC-сокет `/run/vpnpi-ctl.sock`.
- Локальный прокси `socks-fast-in` (`127.0.0.1:10810`) для слота `fast`, наблюдаемость `ru.zone`, рефакторинг `custom.sh` на `CUSTOM_MANGLE`.
- Удалён устаревший DNS fallback, автоподбор/автозамена мёртвого ИИ-узла, ускорены сканеры.
- Усилена безопасность (`wg_guard`, DoS/CSP/ICMP в `pi-dash`, SSRF в Xray, `:12345`, `ratelimit` в AdGuard Home, исключён `::ffff:0:0/96` из шаблона Xray).
