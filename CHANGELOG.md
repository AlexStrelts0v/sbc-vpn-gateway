# Changelog

Все заметные изменения проекта `sbc-vpn-gateway` документируются в этом файле.
Формат основан на [Keep a Changelog](https://keepachangelog.com/ru/1.1.0/), версионирование следует [SemVer](https://semver.org/lang/ru/).

## [2.0.0] - 2026-12-25

Релиз превращает шлюз в переносимую ARM64 / `x86_64` платформу с идемпотентным установщиком, атомарным апдейтером с пинами версий, профилями памяти, жёстким hardening дашборда и комплексной проверкой на чистой Debian 13 VM.

### Added
- **Универсальный установщик [`install.sh`](install.sh):** одна команда для ARM64 и `x86_64` (Debian 12–13, Ubuntu 22.04–24.04, Raspberry Pi OS, Armbian) с флагами `--dry-run`, `--yes` (`-y`, `--non-interactive`), `--profile <auto|low-mem|standard>`, `--lan-if`, `--gw-ip`, `--lan-ip`, `--lan-cidr`, `--with-tailscale`, `--skip-tailscale`, `--with-ssh-hardening` (opt-in при наличии `authorized_keys` и успешном `sshd -t`), `--from-dir`.
  - Автоматическая генерация `DASH_PIN` (`secrets.token_hex(8)`) и пароля администратора AdGuard Home (`python3-bcrypt`).
  - Автоматическое разрешение конфликта `systemd-resolved` на `:53` (`/etc/systemd/resolved.conf.d/10-vpnpi-no-stub.conf`, `DNSStubListener=no`) строго после загрузки пакетов и бинарников.
  - Безопасный дефолт `dhcp.enabled: false` и заполнение `allowed_clients` (RFC1918 + `100.64.0.0/10` + `127.0.0.0/8`), условный старт ненастроенных служб (`waiting for config`), идемпотентный `/etc/cron.d/vpnpi` с защитой от дубля с root-crontab.
- **Атомарный апдейтер [`update.sh`](update.sh) и пины версий [`versions.env`](versions.env):** флаги `--dry-run`, `--yes`, `--no-restart`, `--upgrade-bins`, `--from-dir`; pre-flight (`py_compile`, `bash -n`), бэкап в `/var/backups/vpnpi-update-*`, атомарная установка с проверкой SHA-256 и автооткатом при сбое. Закреплены официальные релизы и SHA-256 (`arm64`/`amd64`): `AdGuardHome v1.0.3` и `Xray-core v26.12.22`.
- **Профили памяти и переносимость ([`etc/vpnpi/install.env.example`](etc/vpnpi/install.env.example)):** автодетект `low-mem` (`<= 1.5 GiB` RAM, [`98-low-mem.conf`](etc/sysctl.d/98-low-mem.conf), `zram`, `00-volatile.conf`, `XRAY_TEMP_GOMEMLIMIT=24MiB`) и `standard` (`XRAY_TEMP_GOMEMLIMIT=64MiB`), динамические `LAN_IF`/`GW_IP`/`LAN_IP`/`LAN_CIDR`/`DEVICE_MODEL`.
- **Универсальная телеметрия:** чтение температуры CPU из `hwmon` (AMD/Intel/ARM) с откатом на `thermal_zone*` (`None` / `н/д` в VM без датчиков), определение модели устройства (install.env → device-tree → DMI → hostname), опциональный `vcgencmd`.
- **Read-only HTTP `:8888` demo-режим дашборда (`DASH_HTTP_DEMO=1`):** гостевая витрина с агрегатами и графиками `/api/history` без секретов, MAC-адресов и кнопок управления при активном HTTPS `:443` (любой `POST` по plain HTTP отклоняется с `403 HTTPS Required`).
- **Перенос на другое железо (`restore.sh --keep-network`):** сохранение текущих сетевых конфигов NetworkManager, netplan, systemd-networkd и ifupdown при миграции между разными платами и дистрибутивами.
- **Сетевая наблюдаемость, профили WG и журнал:**
  - `isp_direct_ok()` в стороже `wg_guard` отличает обрыв провайдера от падения `wg0` (не рестартит WG и не включает `xray-all` при падении провайдера, одно уведомление о восстановлении).
  - Переключатель профилей WireGuard (`/etc/wireguard/profiles/*.conf`, загрузка `.conf` через бота с подписью `профиль <имя>`, валидация/нормализация и автооткат).
  - «Кто шумит» (`get_net_top()` через pure-Python `AF_NETLINK` conntrack, кнопка `📊 Кто шумит` в боте и `POST /api/net_top` в дашборде) и тумблер блокировки торрентов P2P на `wg0` (`/etc/wireguard/p2p-block.flag`, `POST /p2p_block`).
  - 4 быстрые проверки маршрутов `probe_routes()` (`route_ru`, `route_world`, `route_ai`, `route_ipv6`) в Smoke Probe бота и дашборда.
  - Живой просмотр системного журнала `journalctl` (`POST /api/logs`, HTTPS+PIN) в дашборде со стилизованным скроллбаром под тёмную/светлую тему.
  - Флаг `--flush-only` в [`etc/wireguard/vpn-route.sh`](etc/wireguard/vpn-route.sh) для сброса транзитного conntrack без пересоздания таблиц iptables.
- **Проверка обновлений `AdGuard Home` и `Xray-core` (read-only) в Telegram-боте:**
  - `check_bin_updates(force=False)`, `format_bin_updates_html(res)` и `bin_updates_tick()` в [`opt/bot_ext.py`](opt/bot_ext.py): локальные версии из `AdGuardHome --version` / `xray version`, запросы к GitHub Releases API (`curl --proto '=https' --proto-redir '=https' --max-time 10 --max-filesize 262144`, fallback через SOCKS5 `:10810`/`:10808`), отдельная обработка HTTP `403`/`429` rate limit, валидация `html_url`, TTL-кэш `15` мин и `60` с cooldown на `force=True`.
  - В [`opt/tg-bot.py`](opt/tg-bot.py): кнопка `🔄 Обновления` (`act:updates` / `act:updates:force`) в меню `⚙️ Управление`, команды `/updates` и `обновления` (в `setMyCommands`), выполнение через `_HEAVY_POOL`, фоновая проверка раз в `24` ч в `ai_watchdog_loop()` (старт через `12` мин) с дедупликацией в volatile `/run/vpnpi-update-notified.json`.
- **CI и тесты:** расширена проверка `.github/workflows/ci.yml` (ветки `feat/*`, валидация `versions.env`, `install.sh`, `update.sh`, ShellCheck `-S warning`); набор unit-тестов вырос до **409 тестов** в 31 файле (включая регрессионные тесты совместимости, валидации служб, миграции плоского VLESS `settings` и проверки обновлений бинарников).

### Changed
- **Sysctl и systemd watchdog разделены для переносимости:** аппаратный watchdog вынесен в drop-in [`etc/systemd/system.conf.d/10-watchdog.conf`](etc/systemd/system.conf.d/10-watchdog.conf) (`RuntimeWatchdogSec=15s`) вместо полного файла `/etc/systemd/system.conf`; профиль памяти `low-mem` перенесён в [`etc/sysctl.d/98-low-mem.conf`](etc/sysctl.d/98-low-mem.conf) вместо устаревшего `98-rpi.conf` (`update.sh` автоматически удаляет старый файл в `low-mem` с предварительным бэкапом).
- **Разделение ipset `ru_zone` и `ru_ips`:** база РФ и RFC1918/CGNAT хранятся в `ru_zone` (`maxelem 100000`, атомарный `ipset swap`), тогда как `ru_ips` (`maxelem 100000`) не свайпается и не теряет динамические записи `ag-ipset.txt` / `custom.sh`; все `ipset create` защищены `ipset list -t`.
- **`AdGuardHome.example.yaml`:** обновлён до `schema_version: 35` для совместимости с `AdGuardHome v1.0.3`.
- **Обновление CLI-вывода установщика, апдейтера и `restore.sh`:** сообщения приведены к чистому ASCII для корректного отображения в любой локали и VM-консоли.
- **Интерфейс бота и тексты:** меню `⚡ Узлы Xray` (объединяет ИИ/Fast/TG), обновлены человекочитаемые тексты [`etc/bot-guide.txt`](etc/bot-guide.txt) и [`etc/bot-features.txt`](etc/bot-features.txt), удалён хардкод «Raspberry Pi» из пользовательских сообщений.
- **Вечный хаб и PWA/HTTPS:** переработан вечный HTML inline-хаб «Статус» в `tg-bot`, добавлен опциональный `ThreadedTLSServer` на `:443` и PWA (`/manifest.webmanifest`, `/sw.js`, иконки).

### Fixed
- **Плоский формат VLESS `settings` для `Xray-core v26.12.22` и автомиграция `vnext`:**
  - [`etc/xray/config.example.json`](etc/xray/config.example.json) и генераторы в [`opt/bot_ext.py`](opt/bot_ext.py) (`_parse_vless_uri()`, `_extract_xray_json_nodes()`, `_sanitize_outbound()`) переведены с удалённого `settings.vnext` на плоский `settings` (`address`, `port`, `id`, `encryption`, опционально непустой `flow` и `level`).
  - Добавлена идемпотентная миграция `migrate_xray_vnext_to_flat(cfg)` и универсальное чтение `_read_vless_settings(ob)` с fallback на legacy `vnext`; автомиграция выполняется при сохранении `config.json` через `bot_ext.py` (`_ensure_xray_wg_direct_and_youtube_rule()`, `ai_sub_update()`, `rollback_xray()`).
  - [`update.sh`](update.sh) в `--upgrade-bins` прогоняет `xray run -test` на новом бинарнике до подмены на диске, автоматически мигрирует `settings.vnext` → плоский `settings`, сохраняет старый `config.json` в `$BACKUP_DIR` (`.backed-up`) для полного отката и останавливается до записи на диск при ошибке теста (вкл. уже плоский настроенный конфиг).
  - [`restore.sh`](restore.sh) допускает legacy `vnext` в `pre-check`, после распаковки автоматически мигрирует `/etc/xray/config.json` (`0600 root:root`, `[MIGRATE] ...`) и проверяет его через `xray run -test` при наличии бинарника; `xray_is_configured()` в `install.sh` и `restore.sh` понимает плоский и legacy `vnext` форматы.
  - [`install.sh`](install.sh) после установки `Xray-core` и создания `/etc/xray/config.json` запускает `xray run -test -c /etc/xray/config.json` с выводом stderr при ошибке.
- **Обрезка `\r` и пробелов в интерактивных запросах (`ssh -t` из Windows OpenSSH):** добавлен helper `_trim_reply()` во все `read -r -p` запросы `install.sh`, `update.sh` и `restore.sh`.
- **Дубли строк в плане `install.sh --dry-run`:** удалён повторный вывод `wg-quick@wg0.service.d/restart.conf` и `journald.conf.d/00-volatile.conf` (и неиспользуемая переменная `WG_DROPIN_SRC`).
- **Исправления совместимости и валидации при чистой установке:**
  1. Пин `AdGuardHome v1.0.3` с актуальными SHA-256, `schema_version: 35`, запуск `--check-config` с `-w /opt/AdGuardHome` и выводом stderr в `install.sh`.
  2. Возврат `None` в `get_temp()` при отсутствии датчиков температуры и нейтральное отображение `н/д` в дашборде (вместо `0.0 °C`).
  3. Индикатор слота `fast` проверяет реальную настроенность outbound (отсекает шаблонные плейсхолдеры `example.com` / `00000000-...` / `CHANGE_ME`) и активность `xray-ai`.
  4. Исправлена итоговая проверка статусов служб в `restore.sh` — устранён ложный статус `not-found` и добавлен пропуск ненастроенных служб (`wg-quick@wg0`, `tg-bot`, `xray-ai`) как `[SKIP]` вместо `[FAIL]`.
  5. Устранены не-ASCII строки в CLI-выводе и справке `install.sh` / `update.sh` / `restore.sh`.
- **Загрузка `ru.zone`:** добавлены `--http1.1` и `-m20` в `curl` для устойчивого скачивания `ru.zone`.
- **IPv6 в окружениях без IPv6:** `vpn-route.sh` корректно пропускает `ip6tables` при отсутствии `/proc/net/if_inet6`; `usbcore.autosuspend` меняется только для USB NIC.
- **Стабильность `pi-dash`:** корректный останов TLS-сервера по `SIGTERM`, удержание блокировки Smoke Probe до завершения зависшего потока, изоляция семафора мутаций от `GET /api`, TTL-кэш и локи для `/api/logs` и `/api/net_top`, сохранение последнего валидного кэша при ошибках, фикс `export`-префикса при смене PIN, проверка `math.isfinite()` для скорости `fast`, разрешение `/api/history` в HTTP `:8888` demo-режиме и аккуратные заглушки UI.
- **Надёжность `tg-bot` / `bot_ext`:** гарантированное освобождение IPC-локов при возврате `False`, запрет вложенных вызовов `_HEAVY_POOL` из `handle_document`, корректная обработка `resume_ag=False`, сброс `_ag_pause_timer_alive` и ограничение паузы AdGuard до 86400 с, устойчивость списка устройств к IPv6/битым IP, потоковое чтение ChatGPT и бэкапа, ограничение выборки `conntrack`, `O_NOFOLLOW` и откат в `wg_switch_profile()` (запрет IPv6 endpoint), защита `devices.json` от ложного `.corrupt` при `OSError`, нормализация завершающей точки в подписках, учёт `ru_zone_health` и HTML-рендеринг диагностики.
- **Тестовая изоляция:** мок `SO_PEERCRED`, изоляция `--dry-run` от создания `__pycache__`, закрытие файловых дескрипторов в тестах.

### Security
- **`DASH_REQUIRE_AUTH_GET=1` по умолчанию:** `GET /api` и `GET /api/history` требуют `X-Auth-Token` (`DASH_PIN`); при активном HTTPS `:443` и `DASH_HTTP_DEMO=0` незашифрованный порт `:8888` полностью отключается.
- **Усиление HTTP/TLS в `pi-dash`:** строгий CSP (`script-src 'sha256-...'`, без `'unsafe-inline'`, `base-uri 'none'`, `form-action 'self'`, `frame-ancestors 'none'`), `0` `innerHTML`, `X-Frame-Options: DENY` на всех ответах (вкл. `send_error()`), защита от Slowloris и HTTP 431, проверка единственного `Host` и `Origin`/`Sec-Fetch-Site` (схема/порт), отказ от дубликатов `X-Auth-Token` (`400`), `429` rate-limit на PIN без вытеснения активных банов, fail-closed IPC `/run/vpnpi-ctl.sock` (`503` без локального fallback).
- **Изоляция `restore.sh`:** копирование входного архива в приватный staging-каталог `0700` (защита от TOCTOU), строгий allowlist путей, проверка типов записей (без симлинков/устройств), валидация root-crontab, распаковка под `umask 077` и автоматический откат.
- **Безопасные парсеры и работа с архивами:** построчные парсеры `KEY=VALUE` без `source`/`eval` в `install.sh`, `update.sh`, `restore.sh` и `vpn-route.sh`; проверка SHA-256 и защита от path traversal / симлинков при распаковке `AdGuardHome` и `Xray-core`; HTTPS-only редиректы (`--proto '=https' --proto-redir '=https'`).
- **Секреты и периметр:** маскирование `PresharedKey` в логах (`_redact_sub_secrets()`), защита от обрыва сети через прямой доступ к `:12345` (`VPN_INPUT`/`VPN_INPUT6`), запрет транзитного IPv6 (`VPN_FORWARD6`), SSRF-блок на локальных прокси Xray (`:10808`/`:10809`/`:10810`), опциональный `00-no-password.conf` в `install.sh` строго при наличии `authorized_keys` и успешном `sshd -t`.

---

## [1.3.0] - 2026-12-23

- Атомарное применение firewall через `iptables-restore -w 5 --noflush` / `ip6tables-restore -w 5 --noflush` и IPC-сокет `/run/vpnpi-ctl.sock`.
- Отдельный локальный прокси `socks-fast-in` (`127.0.0.1:10810`) для слота `fast`, наблюдаемость возраста/статуса `ru.zone`, шаблон `CUSTOM_MANGLE` в `custom.example.sh`.
- Удаление устаревшего DNS fallback, автоподбор/автозамена мёртвого ИИ-узла из подписки, ускорение сканеров.
- Закрыты находки аудита безопасности (wg_guard, DoS/CSP/ICMP в `pi-dash`, SSRF в Xray, защита `:12345`, `ratelimit` в AdGuard Home, исправлен `::ffff:0:0/96` в шаблоне Xray).

## [1.2.1] - 2026-12-21

- Упрощена эскалация сторожа `wg0` (20 с цикл, прямой DNS для endpoint, увеличенные таймауты UDP conntrack).
- Усилены откаты, санитайзер Xray, блокировки сторожей и проверка `Host` в `pi-dash`.

## [1.2.0] - 2026-12-20

- GitHub Actions CI и бейджи в README.
- Полноценные P1/P2-фиксы аудита и санитизация тестовых фикстур.

## [1.1.1] - 2026-12-19

- Безопасное выключение шлюза через Telegram-бота с подтверждением.
- Серверная смена `DASH_PIN` (`POST /change_pin`) без перезапуска `pi-dash`.

## [1.1.0] - 2026-12-19

- Быстрый слот `fast` для режима `xray-all` и автоматический failover `wg0` → `xray-all` с гистерезисом.
- Обновление `pi-dash` (графики скорости/пинга, карточка `fast`, тумблеры обхода по MAC, мобильный UI).
- Автоопределение сетевого интерфейса, fallback при отсутствии `vcgencmd`, `--accept-dns=false` для Tailscale.

## [1.0.0] - 2026-12-14

- Первый стабильный релиз: долговечная атомарная запись, лимиты памяти, иерархия файл-локов, split-tunnel WireGuard + Xray-core + AdGuard Home, Telegram-бот, веб-дашборд и базовый набор тестов.
