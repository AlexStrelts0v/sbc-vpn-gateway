# Changelog

Все заметные изменения проекта `vpnpi` документируются в этом файле.
Формат основан на [Keep a Changelog](https://keepachangelog.com/ru/1.1.0/), версионирование следует [SemVer](https://semver.org/lang/ru/).

## [2.0.0] - 2026-12-25

Релиз делает шлюз переносимой ARM64 / `x86_64` платформой с идемпотентным установщиком, атомарным апдейтером с пинами версий, профилями памяти, усилением безопасности дашборда и комплексной проверкой на чистой Debian 13 VM.

### Added
- **Универсальный установщик [`install.sh`](install.sh):** установка на ARM64 и `x86_64` (Debian 12–13, Ubuntu 22.04–24.04, Raspberry Pi OS, Armbian) с флагами `--dry-run`, `--yes` (`-y`, `--non-interactive`), `--profile <auto|low-mem|standard>`, `--lan-if`, `--gw-ip`, `--lan-ip`, `--lan-cidr`, `--with-tailscale`, `--skip-tailscale`, `--with-ssh-hardening` (opt-in, проверяет `authorized_keys` и `sshd -t`), `--from-dir`.
  - Автоматическая генерация `DASH_PIN` (`secrets.token_hex(8)`) и bcrypt-пароля AdGuard Home (`python3-bcrypt`).
  - Автоматическое разруливание `systemd-resolved` на `:53` (`/etc/systemd/resolved.conf.d/10-vpnpi-no-stub.conf`, `DNSStubListener=no`) строго после загрузок.
  - Безопасный дефолт `dhcp.enabled: false` и `allowed_clients` (RFC1918 + `100.64.0.0/10` + `127.0.0.0/8`), условный старт служб (`waiting for config`), идемпотентный `/etc/cron.d/vpnpi` с защитой от дубля с root-crontab.
- **Атомарный апдейтер [`update.sh`](update.sh) и пины версий [`versions.env`](versions.env):** флаги `--dry-run`, `--yes`, `--no-restart`, `--upgrade-bins`, `--from-dir`; pre-flight (`py_compile`, `bash -n`), бэкап в `/var/backups/vpnpi-update-*`, атомарная установка с проверкой SHA-256 и автооткатом. Закреплены релизы и SHA-256 (`arm64`/`amd64`): `AdGuardHome v1.0.3` и `Xray-core v26.12.22`.
- **Профили памяти и переносимость ([`etc/vpnpi/install.env.example`](etc/vpnpi/install.env.example)):** `low-mem` (`<= 1.5 GiB` RAM: [`98-low-mem.conf`](etc/sysctl.d/98-low-mem.conf), `zram`, `00-volatile.conf`, `XRAY_TEMP_GOMEMLIMIT=24MiB`) и `standard` (`64MiB`), динамические `LAN_IF`/`GW_IP`/`LAN_IP`/`LAN_CIDR`/`DEVICE_MODEL`.
- **Универсальная телеметрия:** чтение температуры CPU из `hwmon` (AMD/Intel/ARM) с откатом на `thermal_zone*` (`None` / `н/д` в VM без датчиков), динамическое имя модели устройства (install.env → device-tree → DMI → hostname), опциональный `vcgencmd`.
- **Read-only HTTP `:8888` demo-режим (`DASH_HTTP_DEMO=1`):** гостевая витрина с агрегатами и графиками `/api/history` без секретов, MAC-адресов и кнопок управления при активном HTTPS `:443` (`POST` → `403 HTTPS Required`).
- **Миграция на другое железо (`restore.sh --keep-network`):** сохранение текущих конфигов NetworkManager, netplan, systemd-networkd и ifupdown при переносе между разными платами и дистрибутивами.
- **Новые возможности эксплуатации:**
  - `isp_direct_ok()` в `wg_guard` (отличает обрыв провайдера от падения `wg0`).
  - Переключатель профилей WireGuard (`/etc/wireguard/profiles/*.conf`, загрузка `.conf` через бота с подписью `профиль <имя>`, автооткат при сбое).
  - «Кто шумит» (`get_net_top()` через pure-Python `AF_NETLINK` conntrack, кнопка в боте и `POST /api/net_top`) и рубильник блокировки P2P на `wg0` (`/etc/wireguard/p2p-block.flag`, `POST /p2p_block`).
  - 4 проверки маршрутов `probe_routes()` в Smoke Probe и живой `journalctl` (`POST /api/logs`, HTTPS+PIN) в дашборде со стилизованным скроллбаром.
  - Флаг `--flush-only` в [`etc/wireguard/vpn-route.sh`](etc/wireguard/vpn-route.sh) для сброса транзитного conntrack без пересоздания таблиц iptables.
- **Веб-дашборд — модалка подтверждения, рестарт служб, ребут и обновления (`opt/pi-dash.py`):**
  - Добавлена стилизованная под тёмную/светлую тему модалка `#confirm-modal` (`openConfirmModal()` -> `Promise<boolean>`, закрытие по `Escape`, подложке и «Отмена»); полностью удалены нативные `confirm()` / `alert()` при сохранении строгого CSP SHA-256 и `0` `innerHTML`. Подтверждение подключено на обе точки переключения `xray-all` (`#modepill` и `#xallbtn`), смену профиля WireGuard, палитру команд, рестарты служб и ребут.
  - Во вкладку «Система» добавлены `POST /api/service/restart` (строгий whitelist из `AdGuardHome`, `xray-ai`, `wg-quick@wg0`, `tg-bot`, `pi-dash`; HTTP `400` на остальные юниты), `POST /api/system/reboot` (с отложенным запуском `~1.5` с через `threading.Timer` после отдачи HTTP `200` JSON для `pi-dash` и `reboot`, жёсткой блокировкой `403` в demo-режиме и cooldown `10` с), а также карточка «Обновления компонентов» (`GET /api/updates` и `POST /api/updates/check` поверх `bot_ext.check_bin_updates()` с валидацией GitHub URL и безопасной заглушкой в demo-режиме).
- **Двухшаговое подтверждение `xray-all` в Telegram-боте (`opt/tg-bot.py`):** кнопка `vpn:xall:toggle` (меню `⚙️ Управление` сохраняет ровно 6 строк) и текстовые команды (`/xrayall`, `/wgmode` и др.) теперь запрашивают подтверждение с предупреждением и кнопками `vpn:xall:confirm:on` / `vpn:xall:confirm:off` / `❌ Отмена`.
- **Холодный `ai_ips` после ребута (`opt/bot_ext.py`, `opt/tg-bot.py`, `opt/pi-dash.py`):** существующий пустой ipset `ai_ips` при наличии правила `REDIRECT :12345` отдаёт статус `warn` / `WARN` (`ai_ips пуст (ждёт DNS-запрос)`, жёлтый маркер в боте и дашборде) вместо красного сбоя; отсутствующий сет или правило по-прежнему считаются `fail`.
- **Проверка обновлений `AdGuard Home` и `Xray-core` (read-only) и самообновление проекта из Telegram-бота:**
  - `check_bin_updates(force=False)`, `format_bin_updates_html(res)` и `bin_updates_tick()` в [`opt/bot_ext.py`](opt/bot_ext.py): локальные версии из `AdGuardHome --version` / `xray version`, запросы к GitHub Releases API (`curl --proto '=https' --proto-redir '=https' --max-time 10 --max-filesize 262144`, fallback через SOCKS5 `:10810`/`:10808`), отдельная обработка HTTP `403`/`429` rate limit, валидация `html_url`, TTL-кэш `15` мин и `60` с cooldown на `force=True`.
  - Самообновление проекта из GitHub (`check_project_update()`, `prepare_project_update()`, `apply_prepared_project_update()`, `cancel_prepared_project_update()`, `pop_self_update_result()`): конфиг `VPNPI_GIT_REPO` / `VPNPI_GIT_MODE` (`releases`/`branch`) / `VPNPI_GIT_REF` / `VPNPI_GIT_TOKEN` из `/etc/default/tg-bot` (fallback `/etc/tg-bot.env`), токен строго через stdin `curl -K -` без argv/`ps`, безопасная распаковка tarball (запрет `..`, абсолютных путей, опасных симлинков/хардлинков и device/fifo), лимит `15` МБ, двухшаговый поток в [`opt/tg-bot.py`](opt/tg-bot.py) (`act:selfupd:prep` -> `update.sh --dry-run` -> `act:selfupd:apply:code` / `act:selfupd:apply:bins` / `act:selfupd:cancel`), отвязанный запуск через `systemd-run --unit=vpnpi-self-update --collect --no-block` с отчётом в чат после завершения, учёт версии/SHA в `/etc/vpnpi-installed.env` (файл `VERSION`, обновление в `install.sh` и `update.sh` с автооткатом), дедупликация в `/run/vpnpi-update-notified.json`.
  - В [`opt/pi-dash.py`](opt/pi-dash.py): read-only строка **Проект (Git)** в карточке `#updcard` (`GET /api/updates`, `POST /api/updates/check`, безопасная заглушка в demo-режиме; установка выполняется только из Telegram-бота).
  - В [`opt/tg-bot.py`](opt/tg-bot.py): кнопка `🔄 Обновления` (`act:updates` / `act:updates:force`) в меню `⚙️ Управление` (ровно 6 строк), команды `/updates` и `обновления` (в `setMyCommands`), выполнение через `_HEAVY_POOL`, фоновая проверка раз в `24` ч в `ai_watchdog_loop()` (старт через `12` мин).
- **CI и тесты:** проверка `versions.env`, `install.sh`, `update.sh`, веток `feat/*` и ShellCheck `-S warning` в `.github/workflows/ci.yml`; **424 unit-теста** в 33 файлах.

### Changed
- **Sysctl и systemd watchdog:** watchdog вынесен в drop-in [`etc/systemd/system.conf.d/10-watchdog.conf`](etc/systemd/system.conf.d/10-watchdog.conf) (`RuntimeWatchdogSec=15s`) вместо полного `/etc/systemd/system.conf`; профиль памяти `low-mem` перенесён в [`etc/sysctl.d/98-low-mem.conf`](etc/sysctl.d/98-low-mem.conf) вместо устаревшего `98-rpi.conf` (`update.sh` автоматически удаляет старый файл в `low-mem` с предварительным бэкапом).
- **Разделение ipset `ru_zone` и `ru_ips`:** база РФ и RFC1918/CGNAT хранятся в `ru_zone` (`maxelem 100000`, атомарный `ipset swap`), динамический `ru_ips` (`maxelem 100000`) не свайпается и не теряет записи из `ag-ipset.txt` / `custom.sh`; все `ipset create` защищены `ipset list -t`.
- **Чистый ASCII CLI-вывод:** сообщения `install.sh`, `update.sh` и `restore.sh` приведены к ASCII для надёжной работы в любой локали и консоли.
- **Интерфейс бота и тексты:** кнопка/меню переименованы в `⚡ Узлы Xray`, обновлены [`etc/bot-guide.txt`](etc/bot-guide.txt) и [`etc/bot-features.txt`](etc/bot-features.txt), вычищен хардкод «Raspberry Pi» из пользовательских сообщений.
- **Вечный хаб и PWA/HTTPS:** HTML inline-хаб «Статус», `ThreadedTLSServer` на `:443`, PWA (`/manifest.webmanifest`, `/sw.js`, иконки).

### Fixed
- **Плоский формат VLESS `settings` для `Xray-core v26.12.22` и автомиграция `vnext`:**
  - [`etc/xray/config.example.json`](etc/xray/config.example.json) и генераторы в [`opt/bot_ext.py`](opt/bot_ext.py) (`_parse_vless_uri()`, `_extract_xray_json_nodes()`, `_sanitize_outbound()`) переведены с удалённого `settings.vnext` на плоский `settings` (`address`, `port`, `id`, `encryption`, опционально непустой `flow` и `level`).
  - Добавлена идемпотентная миграция `migrate_xray_vnext_to_flat(cfg)` и универсальное чтение `_read_vless_settings(ob)` с fallback на legacy `vnext`; автомиграция выполняется при сохранении `config.json` через `bot_ext.py` (`_ensure_xray_wg_direct_and_youtube_rule()`, `ai_sub_update()`, `rollback_xray()`).
  - [`update.sh`](update.sh) в `--upgrade-bins` прогоняет `xray run -test` на новом бинарнике до подмены на диске, автоматически мигрирует `settings.vnext` → плоский `settings`, сохраняет старый `config.json` в `$BACKUP_DIR` (`.backed-up`) для полного отката и останавливается до записи на диск при ошибке теста (вкл. уже плоский настроенный конфиг).
  - [`restore.sh`](restore.sh) допускает legacy `vnext` в `pre-check`, после распаковки автоматически мигрирует `/etc/xray/config.json` (`0600 root:root`, `[MIGRATE] ...`) и проверяет его через `xray run -test` при наличии бинарника; `xray_is_configured()` в `install.sh` и `restore.sh` понимает плоский и legacy `vnext` форматы.
  - [`install.sh`](install.sh) после установки `Xray-core` и создания `/etc/xray/config.json` запускает `xray run -test -c /etc/xray/config.json` с выводом stderr при ошибке.
- **Обрезка `\r` и пробелов в интерактивных запросах (`ssh -t` из Windows OpenSSH):** добавлен helper `_trim_reply()` во все `read -r -p` запросы `install.sh`, `update.sh` и `restore.sh`.
- **Дубли строк в плане `install.sh --dry-run`:** удалён повторный вывод `wg-quick@wg0.service.d/restart.conf` и `journald.conf.d/00-volatile.conf` (и неиспользуемая переменная `WG_DROPIN_SRC`).
- **Исправления совместимости и валидации при чистой установке (`v2.0.0`):** пин `AdGuardHome v1.0.3` + `schema_version: 35` + `--check-config -w /opt/AdGuardHome`; `get_temp()` возвращает `None` (в UI `н/д` вместо `0.0 °C`); индикатор `fast` проверяет реальную настройку outbound (без плейсхолдеров) и активность `xray-ai`; в `restore.sh` устранён ложный статус `not-found` и добавлен пропуск ненастроенных служб (`[SKIP]` вместо `[FAIL]`); CLI-вывод установщика/апдейтера/`restore.sh` приведён к ASCII.
- **Загрузка `ru.zone`:** `--http1.1 -m20` для `curl`.
- **Переносимость `vpn-route.sh`:** чистый пропуск `ip6tables` при отсутствии `/proc/net/if_inet6`; `usbcore.autosuspend` применяется только для USB NIC.
- **Стабильность `pi-dash`:** останов TLS-сервера по `SIGTERM`, удержание лока Smoke Probe до выхода зависшего потока, изоляция семафора мутаций от `GET /api`, TTL-кэш и локи `/api/logs` и `/api/net_top`, сохранение валидного кэша при ошибках, `export`-префикс при смене PIN, `math.isfinite()` для скорости `fast`, доступность `/api/history` и полировка UI в HTTP `:8888` demo-режиме.
- **Надёжность `tg-bot` / `bot_ext`:** освобождение IPC-локов при возврате `False`, запрет вложенных вызовов `_HEAVY_POOL` из `handle_document`, обработка `resume_ag=False`, сброс `_ag_pause_timer_alive` и кап паузы AdGuard до 86400 с, IPv6-устойчивость списка устройств, потоковое чтение ChatGPT и бэкапа, лимит выборки `conntrack`, `O_NOFOLLOW` и откат в `wg_switch_profile()` (запрет IPv6 endpoint), защита `devices.json` от ложного `.corrupt`, нормализация завершающей точки в подписках, фикс `ru_zone_health` и HTML-диагностики.
- **Тесты:** мок `SO_PEERCRED`, изоляция `--dry-run` от `__pycache__`, закрытие файлов.

### Security
- **`DASH_REQUIRE_AUTH_GET=1` по умолчанию** на `GET /api` и `GET /api/history`; при активном HTTPS `:443` и `DASH_HTTP_DEMO=0` порт `:8888` отключается полностью.
- **Усиление `pi-dash`:** строгий CSP (`script-src 'sha256-...'`, без `'unsafe-inline'`, `base-uri 'none'`, `form-action 'self'`, `frame-ancestors 'none'`), `0` `innerHTML`, `X-Frame-Options: DENY` на всех ответах (вкл. `send_error()`), защита от Slowloris и HTTP 431, единственность `Host` и проверка `Origin`/`Sec-Fetch-Site` (схема/порт), отказ от дубликатов `X-Auth-Token` (`400`), `429` rate-limit на PIN с сохранением активных банов, fail-closed IPC `/run/vpnpi-ctl.sock`.
- **Изоляция `restore.sh`:** staging-каталог `0700` (TOCTOU-защита), строгий allowlist путей и типов записей, валидация root-crontab, распаковка под `umask 077`, автооткат.
- **Безопасные парсеры и бинарники:** построчные парсеры `KEY=VALUE` без `source`/`eval`, проверка SHA-256 и защита от path traversal / симлинков при распаковке архивов, HTTPS-only редиректы (`--proto '=https' --proto-redir '=https'`).
- **Секреты и периметр:** маскирование `PresharedKey`, блокировка прямых не-DNAT подключений на `:12345` (`VPN_INPUT`/`VPN_INPUT6`), запрет транзитного IPv6 (`VPN_FORWARD6`), SSRF-блок в Xray (`:10808`/`:10809`/`:10810`), opt-in `00-no-password.conf` строго после проверки `authorized_keys` и `sshd -t`.

---

## [1.3.0] - 2026-12-23

- Атомарное применение firewall через `iptables-restore -w 5 --noflush` / `ip6tables-restore -w 5 --noflush` и IPC-сокет `/run/vpnpi-ctl.sock`.
- Локальный прокси `socks-fast-in` (`127.0.0.1:10810`) для слота `fast`, наблюдаемость `ru.zone`, рефакторинг `custom.sh` на `CUSTOM_MANGLE`.
- Удалён устаревший DNS fallback, автоподбор/автозамена мёртвого ИИ-узла, ускорены сканеры.
- Усилена безопасность (`wg_guard`, DoS/CSP/ICMP в `pi-dash`, SSRF в Xray, `:12345`, `ratelimit` в AdGuard Home, исключён `::ffff:0:0/96` из шаблона Xray).
