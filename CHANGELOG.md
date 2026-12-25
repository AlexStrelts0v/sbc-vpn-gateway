# Changelog

Все заметные изменения проекта `sbc-vpn-gateway` документируются в этом файле.
Формат основан на [Keep a Changelog](https://keepachangelog.com/ru/1.1.0/), версионирование следует [SemVer](https://semver.org/lang/ru/).

## [2.0.0] - 2026-12-25

Релиз делает шлюз переносимой ARM64 / `x86_64` платформой с идемпотентным установщиком, атомарным апдейтером с пинами версий, профилями памяти, автомиграцией VLESS, усилением безопасности дашборда и комплексной проверкой на чистой Debian 13 VM.

### Added
- **Универсальный установщик [`install.sh`](install.sh):** установка на ARM64 и `x86_64` (Debian 12–13, Ubuntu 22.04–24.04, Raspberry Pi OS, Armbian) с флагами `--dry-run`, `--yes` (`-y`, `--non-interactive`), `--profile <auto|low-mem|standard>`, `--lan-if`, `--gw-ip`, `--lan-ip`, `--lan-cidr`, `--with-tailscale`, `--skip-tailscale`, `--with-ssh-hardening` (opt-in, проверяет валидные SSH-ключи и `sshd -t`), `--from-dir`.
  - Автоматическая генерация `DASH_PIN` (`secrets.token_hex(8)`, передача через временный файл `0600`, без `argv`) и bcrypt-пароля AdGuard Home (`python3-bcrypt`).
  - Автоматическое разруливание `systemd-resolved` на `:53` (`/etc/systemd/resolved.conf.d/10-vpnpi-no-stub.conf`, `DNSStubListener=no`, вкл. переключение `stub-resolv.conf`) строго после загрузок.
  - Безопасный дефолт `dhcp.enabled: false` и `allowed_clients` (RFC1918 + `100.64.0.0/10` + `127.0.0.0/8`), условный старт служб (`waiting for config`), идемпотентный `/etc/cron.d/vpnpi` с защитой от дубля с root-crontab.
- **Атомарный апдейтер [`update.sh`](update.sh) и пины версий [`versions.env`](versions.env):** флаги `--dry-run`, `--yes`, `--no-restart`, `--upgrade-bins`, `--from-dir`; pre-flight (`py_compile`, `bash -n`), бэкап в `/var/backups/vpnpi-update-*`, атомарная установка с проверкой SHA-256 и автооткатом. Закреплены релизы и SHA-256 (`arm64`/`amd64`): `AdGuardHome v1.0.3` и `Xray-core v26.12.22`.
- **Профили памяти и переносимость ([`etc/vpnpi/install.env.example`](etc/vpnpi/install.env.example)):** `low-mem` (`<= 1.5 GiB` RAM: [`98-low-mem.conf`](etc/sysctl.d/98-low-mem.conf), `zram` `zstd`, `00-volatile.conf`, `XRAY_TEMP_GOMEMLIMIT=24MiB`) и `standard` (`90-standard-mem.conf`, `64MiB`), динамические `LAN_IF`/`GW_IP`/`LAN_IP`/`LAN_CIDR`/`DEVICE_MODEL`.
- **Универсальная телеметрия:** чтение температуры CPU из `hwmon` (AMD/Intel/ARM) с откатом на `thermal_zone*` (`None` / `н/д` в VM без датчиков), динамическое имя модели устройства (install.env → device-tree → DMI → hostname), опциональный `vcgencmd`.
- **Read-only HTTP `:8888` demo-режим (`DASH_HTTP_DEMO=1`):** гостевая витрина с агрегатами и графиками `/api/history` без секретов, MAC-адресов и кнопок управления (изолирован независимо от `_tls_active`; любой `POST` → `403 Demo Mode`).
- **Миграция на другое железо (`restore.sh --keep-network`):** сохранение текущих конфигов NetworkManager, netplan, systemd-networkd, ifupdown, а также хостовых `/etc/vpnpi/install.env` и `/etc/vpnpi-installed.env`.
- **Новые возможности эксплуатации:**
  - `isp_direct_ok()` в `wg_guard` (отличает обрыв провайдера от падения `wg0`).
  - Переключатель профилей WireGuard (`/etc/wireguard/profiles/*.conf`, загрузка `.conf` через бота с подписью `профиль <имя>`, автооткат при сбое).
  - «Кто шумит» (`get_net_top()` через pure-Python `AF_NETLINK` conntrack, кнопка в боте и `POST /api/net_top`) и рубильник блокировки P2P на `wg0` (`/etc/wireguard/p2p-block.flag`, `POST /p2p_block`).
  - 4 проверки маршрутов `probe_routes()` в Smoke Probe и живой `journalctl` (`POST /api/logs`, HTTPS+PIN) в дашборде со стилизованным скроллбаром.
  - Флаги `--flush-conntrack` и `--flush-only` в [`etc/wireguard/vpn-route.sh`](etc/wireguard/vpn-route.sh) для безопасного сброса транзитного conntrack.
- **Веб-дашборд — модалка подтверждения, рестарт служб, ребут и обновления (`opt/pi-dash.py`):**
  - Кастомная модалка `#confirm-modal` (`openConfirmModal()` -> `Promise<boolean>`, закрытие по `Escape`, подложке и «Отмена»); полностью удалены нативные `confirm()` / `alert()`.
  - Во вкладке «Система»: `POST /api/service/restart` (через IPC `/run/vpnpi-ctl.sock` `service_restart` для `AdGuardHome`, `xray-ai`, `wg-quick@wg0`, `tg-bot` + отложенный саморестарт `pi-dash` с cooldown 15 с), `POST /api/system/reboot` (отложенный запуск `~1.5` с, cooldown 30 с, `403 Demo Mode` в demo), неблокирующий `GET /api/updates` (читает кэш в памяти без сетевых вызовов) и `POST /api/updates/check` с read-only строкой **Проект (Git)** в `#updcard`.
- **Двухшаговое подтверждение `xray-all` в Telegram-боте (`opt/tg-bot.py`):** кнопка `vpn:xall:toggle` (в разделе `🌐 VPN и DNS`) и команды (`/xrayall`, `/wgmode`) запрашивают подтверждение с кнопками `vpn:xall:confirm:on` / `vpn:xall:confirm:off`.
- **Реорганизация меню Telegram-бота (`opt/tg-bot.py`, `opt/bot_ext.py`):** главный хаб `📊 Статус` переведён в симметричную сетку 4×2 (`🌐 VPN и DNS` / `⚡ Узлы Xray`, `📱 Устройства` / `📜 Правила`, `🩺 Диагностика` / `🖥 Система`, `🔄 Обновить` / `ℹ️ Справка`); выделен сетевой раздел `🌐 VPN и DNS` (`/vpn`, 4 ряда: режим `xray-all`, профили WG, пауза/включение AdGuard, сброс DNS, блок торрентов, рестарт VPN); `⚡ Узлы Xray` сжат до 4 основных рядов (плюс условный ряд `Найденный` только когда `best` не активен); тумблер `🔔 Новые устр.` перенесён в `📱 Устройства`; `🩺 Диагностика` и её подэкраны переведены на чистую топологию «звезда»; `🖥 Система` (`/system`, `/manage` для совместимости) — 4 ряда с подменю `🔧 Службы и питание` для всех 5 служб (`wg-quick@wg0`, `AdGuardHome`, `xray-ai`, `tg-bot`, `pi-dash`), перезагрузки и `🔌 Выключить` (символ `U+23FB` заменён на `🔌`). Удалены мёртвые/дублирующиеся callback'и (`dev:`, `nd:hn:`, `ag:resume:mgr`, `devmac:refresh`, `pi:off_ask`), синхронизированы `_will_edit_cq_mid` и `BOT_COMMANDS` (9 команд).
- **Холодный `ai_ips` после ребута (`opt/bot_ext.py`, `opt/tg-bot.py`, `opt/pi-dash.py`):** существующий пустой ipset `ai_ips` при наличии правила `REDIRECT :12345` отдаёт статус `warn` / `WARN` (`ai_ips пуст (ждёт DNS-запрос)`) вместо красного сбоя.
- **Проверка обновлений `AdGuard Home` / `Xray-core` и самообновление проекта из GitHub:**
  - `check_bin_updates()`, `format_bin_updates_html()`, `bin_updates_tick()` в [`opt/bot_ext.py`](opt/bot_ext.py) (HTTPS-only GitHub Releases API, fallback через `:10810`/`:10808`, обработка `403`/`429`, валидация `html_url`, TTL-кэш `15` мин, cooldown `60` с) и кнопка `🔄 Обновления` (`/updates`, раз в `24` ч в фоне).
  - Самообновление проекта (`check_project_update()`, `prepare_project_update()`, `apply_prepared_project_update()`, `cancel_prepared_project_update()`, `pop_self_update_result()`): конфиг `VPNPI_GIT_*` из `/etc/default/tg-bot` (fallback `/etc/tg-bot.env`), токен строго через stdin `curl -K -`, потоковая распаковка tarball (`<= 15` МБ, запрет `..`, абсолютных путей, симлинков/хардлинков и device/fifo), двухшаговый поток в боте (`act:selfupd:prep` -> `update.sh --dry-run` -> `systemd-run --unit=vpnpi-self-update --collect --no-block`), учёт версии/SHA в `/etc/vpnpi-installed.env` (из [`VERSION`](VERSION)).
- **Усиленный CI и консолидированный набор тестов:** LF-проверка (вкл. `VERSION`/`LICENSE`), сверка `VERSION` с `CHANGELOG.md`, проверка прав `100755` на `*.sh`, Privacy & Secret Scan, `ast.parse` всех 26 встроенных Python heredoc-блоков, `--dry-run` smoke-проверки `install.sh`/`update.sh`, `shellcheck -S warning`; тесты консолидированы (**33 → 19 файлов, 430 → 401 тест** без потери реальных проверок).

### Changed
- **Sysctl и systemd watchdog:** watchdog вынесен в drop-in [`etc/systemd/system.conf.d/10-watchdog.conf`](etc/systemd/system.conf.d/10-watchdog.conf) (`RuntimeWatchdogSec=15s`); профиль памяти `low-mem` перенесён в [`etc/sysctl.d/98-low-mem.conf`](etc/sysctl.d/98-low-mem.conf) вместо устаревшего `98-rpi.conf` (`update.sh` автоматически удаляет старый файл с предварительным бэкапом).
- **Разделение ipset `ru_zone` и `ru_ips`:** база РФ и RFC1918/CGNAT хранятся в `ru_zone` (`maxelem 100000`, атомарный `ipset swap`), динамический `ru_ips` (`maxelem 100000`) не свайпается и не теряет записи из `ag-ipset.txt` / `custom.sh`; все `ipset create` защищены `ipset list -t`.
- **Чистый ASCII CLI-вывод:** сообщения `install.sh`, `update.sh` и `restore.sh` приведены к ASCII для надёжной работы в любой локали и консоли.
- **Интерфейс бота, бэкапы и очистка мёртвого кода:** кнопка/меню переименованы в `⚡ Узлы Xray`, синхронизированы [`etc/bot-guide.txt`](etc/bot-guide.txt) и [`etc/bot-features.txt`](etc/bot-features.txt), удалена неиспользуемая `get_logs_tail()` из [`opt/bot_ext.py`](opt/bot_ext.py), `/etc/vpnpi-installed.env` включён в `bot_ext.backup()` и `restore.sh` (исключается при `--keep-network`).
- **Вечный хаб и PWA/HTTPS:** HTML inline-хаб «Статус», `ThreadedTLSServer` на `:443`, PWA (`/manifest.webmanifest`, `/sw.js`, иконки).

### Fixed
- **Плоский формат VLESS `settings` для `Xray-core v26.12.22` и автомиграция `vnext`:**
  - [`etc/xray/config.example.json`](etc/xray/config.example.json) и генераторы в [`opt/bot_ext.py`](opt/bot_ext.py) переведены на плоский `settings`; добавлена идемпотентная `migrate_xray_vnext_to_flat(cfg)` и чтение `_read_vless_settings(ob)`.
  - [`update.sh`](update.sh) (`--upgrade-bins`) и [`restore.sh`](restore.sh) автоматически мигрируют `settings.vnext` → плоский `settings` с бэкапом и проверкой `xray run -test`; [`install.sh`](install.sh) проверяет созданный `config.json` через `xray run -test`.
- **Обрезка `\r` и пробелов (`_trim_reply()`), дубли в плане `install.sh --dry-run`:** исправлены все интерактивные `read -r -p` (Windows OpenSSH `ssh -t`) и убран повторный вывод drop-in'ов в `print_plan()`.
- **Совместимость чистой установки и переносимость:** пин `AdGuardHome v1.0.3` + `schema_version: 35` + `--check-config -w /opt/AdGuardHome`; `get_temp()` -> `None` (`н/д` в VM); проверка реальной настройки `best`/`fast` (без плейсхолдеров) и активности `xray-ai`; `--http1.1 -m20` для `ru.zone`; чистый пропуск `ip6tables` при отсутствии `/proc/net/if_inet6`; `usbcore.autosuspend` только для USB NIC.
- **Стабильность `pi-dash`:** останов TLS-сервера по `SIGTERM`, удержание лока Smoke Probe до выхода зависшего потока, изоляция семафора мутаций от `GET /api`, TTL-кэш и локи `/api/logs` и `/api/net_top`, сохранение валидного кэша при ошибках, `export`-префикс при смене PIN, `math.isfinite()` для скорости `fast`, доступность `/api/history` и полировка UI в HTTP `:8888` demo-режиме.
- **Надёжность `tg-bot` / `bot_ext`:** освобождение IPC-локов при возврате `False`, запрет вложенных вызовов `_HEAVY_POOL` из `handle_document`, обработка `resume_ag=False`, сброс `_ag_pause_timer_alive` и кап паузы AdGuard до 86400 с, IPv6-устойчивость списка устройств, потоковое чтение ChatGPT и бэкапа, лимит выборки `conntrack`, `O_NOFOLLOW` и откат в `wg_switch_profile()` (запрет IPv6 endpoint), защита `devices.json` от ложного `.corrupt`, нормализация завершающей точки в подписках, фикс `ru_zone_health` и HTML-диагностики.
- **Тесты:** исправлена утечка `ag_pause_until_mono` в `test_bot_core.py`, убрано затенённое дублирование `fake_popen`, неверный комментарий `204` у `/dns` и тестовый unicast MAC; `test_m1_dash_pin_popped_and_startup_validated` стал независимым от порядка запуска.

### Security
- **`DASH_REQUIRE_AUTH_GET=1` по умолчанию** на `GET /api`, `GET /api/history` и `GET /api/updates` (старый `/etc/default/pi-dash` при обновлении с `v1.x` не перезаписывается); при активном HTTPS `:443` и `DASH_HTTP_DEMO=0` порт `:8888` отключается полностью; demo-режим изолирован независимо от `_tls_active`.
- **Усиление `pi-dash`:** строгий CSP (`script-src 'sha256-...'`, без `'unsafe-inline'`, `base-uri 'none'`, `form-action 'self'`, `frame-ancestors 'none'`), `0` `innerHTML`, `0` нативных `confirm()`/`alert()`, `X-Frame-Options: DENY` на всех ответах, защита от Slowloris и HTTP 431, единственность `Host` и проверка `Origin`/`Sec-Fetch-Site` (схема/порт), отказ от дубликатов `X-Auth-Token` (`400`), `429` rate-limit на PIN с сохранением активных банов, fail-closed IPC `/run/vpnpi-ctl.sock` (включая `service_restart`).
- **Изоляция `restore.sh` и самообновления:** staging-каталог `0700` (TOCTOU-защита), строгий allowlist путей и типов записей, потоковая распаковка архивов без симлинков/хардлинков и path traversal, валидация root-crontab, распаковка под `umask 077`, автооткат.
- **Безопасные парсеры и бинарники:** построчные парсеры `KEY=VALUE` без `source`/`eval`, проверка SHA-256, HTTPS-only редиректы (`--proto '=https' --proto-redir '=https'`), передача секретов (`VPNPI_GIT_TOKEN`, `DASH_PIN`) без `argv`/`ps`.
- **Секреты и периметр:** маскирование `PresharedKey`, блокировка прямых не-DNAT подключений на `:12345` (`VPN_INPUT`/`VPN_INPUT6`), запрет транзитного IPv6 (`VPN_FORWARD6`), SSRF-блок в Xray (`:10808`/`:10809`/`:10810`), opt-in `00-no-password.conf` строго после проверки валидных ключей `authorized_keys` и `sshd -t`.

---

## [1.3.0] - 2026-12-23

- Атомарное применение firewall через `iptables-restore -w 5 --noflush` / `ip6tables-restore -w 5 --noflush` и IPC-сокет `/run/vpnpi-ctl.sock`.
- Локальный прокси `socks-fast-in` (`127.0.0.1:10810`) для слота `fast`, наблюдаемость `ru.zone`, рефакторинг `custom.sh` на `CUSTOM_MANGLE`.
- Удалён устаревший DNS fallback, автоподбор/автозамена мёртвого ИИ-узла, ускорены сканеры.
- Усилена безопасность (`wg_guard`, DoS/CSP/ICMP в `pi-dash`, SSRF в Xray, `:12345`, `ratelimit` в AdGuard Home, исключён `::ffff:0:0/96` из шаблона Xray).
