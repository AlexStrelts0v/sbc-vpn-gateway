# sbc-vpn-gateway — домашний VPN/AI/DNS-шлюз на одноплатнике

[![CI](https://github.com/AlexStrelts0v/sbc-vpn-gateway/actions/workflows/ci.yml/badge.svg)](https://github.com/AlexStrelts0v/sbc-vpn-gateway/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Автономный сетевой шлюз на базе Linux (Raspberry Pi / Orange Pi / мини-ПК) для всей домашней сети и удалённых устройств через Tailscale. Объединяет split-tunnel WireGuard, точечное проксирование нейросетей и Telegram через Xray-core, фильтрацию рекламы и DHCP на AdGuard Home, веб-дашборд и управление через Telegram-бота — при потреблении **~290–300 МБ RAM**.

## Содержание

- [О проекте](#о-проекте)
- [Требования к железу](#требования-к-железу)
- [Архитектура и схема маршрутизации](#архитектура-и-схема-маршрутизации)
- [Ключевые возможности](#ключевые-возможности)
- [Структура репозитория](#структура-репозитория)
- [Установка и настройка с нуля](#установка-и-настройка-с-нуля)
- [Бэкап, восстановление и тесты](#бэкап-восстановление-и-тесты)

---

## О проекте

Вместо установки отдельных VPN-клиентов и прокси на каждый компьютер, смартфон или Smart TV в доме шлюз берёт на себя DHCP, DNS и маршрутизацию всей локальной сети:

- Российские сайты и сервисы идут **напрямую** без потери скорости и без поломки банков/госуслуг.
- Зарубежный трафик идёт через **WireGuard (`wg0`)** с жёстким Kill Switch в `table 100` (`blackhole` при падении туннеля); при блокировке WireGuard доступен аварийный режим **«Всё через Xray»** (`xray-all`).
- Нейросети (`ai_ips`) и Telegram (`tg_ips` + API самого бота) маршрутизируются через **Xray-core (VLESS)** с автопоиском живых узлов, 6-часовым автолечением канала Telegram и 12-часовым сторожем ИИ с авто-подбором и заменой узла `best` из подписки.
- YouTube отводится из `Xray` обратно в `wg0` (`wg-direct`), чтобы сохранять чистый маршрут без ложных срабатываний на общих IP Google.
- Вся настройка правил, аварийный режим `xray-all`, смена серверов Xray, управление обходом по MAC-адресам и бэкапы доступны из **Telegram-бота** и **веб-дашборда (`:8888`)**.

---

## Требования к железу

| Параметр | Минимум (проверено в бою) | Рекомендуемое |
| --- | --- | --- |
| **Плата / CPU** | 4 ядра ARM64 от 1 ГГц (Raspberry Pi Zero 2 W, Orange Pi Zero 2W) | Orange Pi Zero 3 (1–2 ГБ), NanoPi R2S/R4S, Raspberry Pi 3B+/4/5, мини-ПК `x86_64` или VM (Proxmox) |
| **Оперативная память** | **512 МБ RAM** + ZRAM ~460 МБ (`zstd`); реальный расход ~290–300 МБ (256 МБ не хватит) | 1–2 ГБ+ RAM |
| **Сеть** | Проводной Ethernet 100 Мбит/с (в т.ч. USB-Ethernet; **строго кабель, не Wi-Fi**) | 1 Гбит/с Ethernet |
| **Накопитель** | microSD 8–16 ГБ (Class 10 / A1) | High Endurance microSD 16–32 ГБ, eMMC или SSD |
| **Питание и охлаждение** | Качественный БП 5 В / 2 А+ | БП 5 В / 2.5–3 А + пассивный радиатор |
| **ОС и ядро** | 64-bit Debian 12/13 / Raspberry Pi OS Lite / Armbian, ядро 6.1+ (`wireguard`, `ipset`, `BBR`) | 64-bit Debian 12/13 / Armbian / Ubuntu Server, ядро 6.1+ |
| **Ожидаемая скорость VPN** | ~70–90 Мбит/с (упирается в USB-шину / 100 Мбит/с NIC и CPU) | 150–500+ Мбит/с |

### Нюансы для Orange Pi / Armbian / x86

- **Имя сетевого интерфейса:** на Armbian и `x86_64` проводной адаптер часто называется `end0` или `enp*` вместо `eth0`. Скрипт [`vpn-route.sh`](etc/wireguard/vpn-route.sh) определяет `LAN_IF` автоматически по default-маршруту, а `opt/bot_ext.py` — через `_lan_if_name()`, поэтому руками нужно указать актуальное имя интерфейса только в конфиге AdGuard Home (`dhcp.interface_name`) и профиле NetworkManager (или закрепить `eth0` через `net.ifnames=0` / правило udev).
- **Отсутствие `vcgencmd`:** на не-Raspberry Pi утилиты `vcgencmd` нет. Все службы работают без неё; дашборд и диагностика просто вернут `Н/Д` для флага питания вместо значения датчика RPi.
- **Охлаждение Allwinner H616/H618:** для Orange Pi Zero 2W / Zero 3 **обязателен пассивный радиатор** — при обновлении фильтров AdGuard Home и сканировании Xray температура без радиатора быстро уходит в троттлинг.

---

## Архитектура и схема маршрутизации

```text
LAN-клиенты (Wi-Fi / Ethernet) ──► BYPASS_MAC_DNS (bypass-macs) ──► 192.168.0.1:53 (чистый DNS провайдера)
       │                                                                    │
       ├──► Шлюз (192.168.0.2, порт 53 перехвачен) ◄── Tailscale-клиенты (tailscale+, TS_ISOLATE / TS_ISOLATE6)
       │         │
       │         ▼
       │    AdGuard Home (3 DoH: Google + Cloudflare + Quad9; bootstrap: 77.88.8.8 first)
       │    └─► заполняет ipset: ai_ips / tg_ips / vpn_ips / ru_ips
       │         │
       ▼         ▼
     iptables (mangle + nat PREROUTING + FORWARD)
      ┌───────────────────────────────────┼───────────────────────────────────┐
      │                                   │                                   │
      ▼                                   ▼                                   ▼
BYPASS_MAC (xt_mac)            ai_ips / tg_ips (TCP)             Все остальные IP
(bypass-macs.txt)              (в xray-all: весь не-РФ TCP)      ├─► в ru_ips (~11.5k) ─► eth0 (РФ)
      │                        ──► REDIRECT :12345               └─► не в ru_ips / vpn_ips ─► wg0
      ▼                                   │                           (Kill Switch: table 100 blackhole)
Напрямую (eth0)                    Xray-core (mark 255)
без AdGuard/DoH                    ├─► YouTube домены ──────► wg-direct (в xray-all -> fast / fallback best)
                                   ├─► tg_ips / :10809 ─────► bal-tg (tg1, tg2; leastPing)
                                   ├─► ai_ips / socks :10808 ► best (активный ИИ-узел VLESS)
                                   └─► :10810 / TCP (xray-all) ► fast (быстрый безлимитный слот)
```

Ключевые принципы маршрутизации:
- **`ru_ips`:** около 11 500 российских подсетей из `ipdeny.com` + RFC1918/CGNAT/`169.254.0.0/16`/`127.0.0.0/8` — идут напрямую через `eth0` (`LAN_IF`). Скрипт [`vpn-route.sh`](etc/wireguard/vpn-route.sh) работает со `strict`-режимом (`set -euo pipefail`, блокировка `-w 5` во всех `iptables`/`ip6tables`), по умолчанию использует локальный кэш `/etc/wireguard/ru.zone` без обращения в сеть (качает базу только при отсутствии файла или с `UPDATE_RU_ZONE=1` в ночном кроне с записью статуса в `/run/ru-zone.status` и ошибок в `logger -t ru-zone`), проверяет октеты/маску CIDR и `cmp -s`, а саму таблицу `ru_ips` обновляет атомарно через `ipset swap ru_ips_new ru_ips`. Возраст базы и ошибки обновления показываются в `📊 Статус` бота и контролируются фоновым алертом (`> 14` дн. или `status=error`).
- **Остальной мир и Kill Switch (`table 100`):** трафик вне `ru_ips` (и из `vpn_ips`) маркируется `fwmark 100` и уходит в `table 100` через `wg0` (`metric 100`). В `table 100` всегда держится `blackhole default metric 1000`: при падении `wg0` зарубежный трафик дропается, а не утекает в `eth0`.
- **Аварийный режим `xray-all` и авто-failover `wg0` → `xray-all`:** включается вручную из веб-дашборда (`#xallbtn`) или бота (`⚙️ Управление` / `всё через xray`, `/xrayall`; возврат — `штатный режим` / `/wgmode`), либо автоматически отдельным 20-секундным сторожем `wg_watchdog_loop()` (гистерезис `fail = max(0, fail - 2)` при успехе `wg_ok()`, cooldown 120 с между авто-рестартами `wg0`, TOCTOU-повторная проверка режима под `_try_wg_file_lock()`; рестарт `wg0` на `fail==2` / ~40 с и повторно на `fail==6` при истечении cooldown, переход в `xray-all` на `fail>=10` / ~3 мин 20 с; маркер `/etc/wireguard/xray-all-auto.flag`). В `vpn-route.sh` снимает `MARK 100` в `PREROUTING`, добавляет правило `from <WG_IP>/32 lookup 100` (рядом с `oif wg0`) для корректной проверки `wg_ok()` с сохранением Kill Switch, перенаправляет весь не-РФ TCP (`! ru_ips`, `tg_ips`, `ai_ips`, `vpn_ips`) через Xray `:12345`, а лишний не-РФ UDP (кроме `53, 123`, `224.0.0.0/4`) реджектит в `FORWARD`. В Xray используется отдельный быстрый безлимитный слот `fast` (`/etc/wireguard/ai-fast-meta.json`, fallback на `best`): YouTube, `bal-tg.fallbackTag`, общий `redir-in` и локальный `socks-fast-in` (`127.0.0.1:10810`, используется пингом `pi-dash` и спидтестом `tg-bot` в `xray-all` с fallback на `:10808`) идут через `fast`, а AI-домены (`ag-ipset.txt`, `routeOnly: true`) и `socks-in` (`:10808`) остаются на `best`; кроме того, правило выше `bal-tg`/`fast`/`best` блокирует приватные/локальные IPv4 и IPv6 для `socks-in`/`tg-http-in`/`socks-fast-in` (защита от SSRF через `:10808`/`:10809`/`:10810`). Ручной `xray-all` сторож не сбрасывает и не перезапускает `wg0`; авто-failover возвращается на штатный `wg0` после 18/18 подряд успехов `wg_ok()` (6 мин) и >= 10 мин работы.
- **YouTube (`wg-direct`):** из-за общих edge-IP Google трафик YouTube иногда попадает в `ai_ips`; правило Xray с `sniffing.routeOnly: true` и доменами YouTube в штатном режиме отправляет его обратно в `wg0` с `mark 100` (без рекламы).
- **Нейросети (`ai_ips`):** Gemini, ChatGPT, Claude, NotebookLM, Copilot, Grok, Antigravity и др. идут через слот `best` в Xray. Раз в 12 ч фоновый сторож проверяет доступность Google/Gemini через `127.0.0.1:10808` (валидные `partial`-узлы с `gem_ok` и `ChatGPT`/`Claude` сохраняются): при 2/2 сбоях с интервалом 60 с автоматически запускает AI-сканер и ставит лучший живой узел из подписок в слот `best` (с записью meta после рестарта, сбросом пула соединений и уведомлением админа; если живых не найдено — шлёт алерт с cooldown 6 ч без поломки маршрута).
- **Telegram (`tg_ips` + `127.0.0.1:10809`):** 9 официальных подсетей Telegram и HTTP-соединения самого бота (Keep-Alive пулы с ретраем через прокси при разрыве idle-сокета) направляются в балансировщик `bal-tg` (`tg1`/`tg2`, `leastPing`, fallback `wg-direct` или `fast` с откатом на `best` в `xray-all`). Раз в 6 ч сторож проверяет `tg1`/`tg2` через временный `xray` (`GOMEMLIMIT=24MiB`) и при подтверждённом падении автоматически запускает быстрый TG-сканер (`tcp/reality` в приоритете).
- **Обход по MAC (`bypass-macs.txt`):** устройства из списка идут мимо `wg0` и `Xray` через цепочки `BYPASS_MAC` (`xt_mac`), а их DNS-запросы (UDP/TCP 53) через `BYPASS_MAC_DNS` (первое правило в `nat PREROUTING`) направляются напрямую на шлюз (`192.168.0.1:53`) в обход AdGuard Home, DoH и правила временной паузы AdGuard (`DNAT 8.8.8.8:53`) — чтобы российские сервисы (например, MAX) не определяли использование DoH.
- **Изоляция Tailscale Exit Node (`TS_ISOLATE` / `TS_ISOLATE6` / `VPN_INPUT6`) и атомарный `iptables-restore --noflush`:** клиентский трафик `-i tailscale+` проходит через перехват DNS (`:53`), `AI_DIRECT`/`TG_DIRECT`, `:12345` и Kill Switch `MARK 100`. Скрипт [`vpn-route.sh`](etc/wireguard/vpn-route.sh) применяет `*mangle`, `*nat`, `*filter` и IPv6 `*filter` одной транзакцией `iptables-restore -w 5 --noflush` / `ip6tables-restore -w 5 --noflush` с обязательной предпроверкой `--test --noflush` (без сброса `filter INPUT`/`filter FORWARD`/`nat POSTROUTING` и цепочек `ts-*`; `mangle PREROUTING/OUTPUT/POSTROUTING` и `nat PREROUTING` пересобираются атомарно, `tg_ips` обновляется через `ipset swap`, `/run/vpn-route.lock` создаётся с `0600`). Собственные правила вынесены в идемпотентные подцепочки `VPN_INPUT` (позиция `1` в `INPUT`), `VPN_INPUT6` (позиция `1` в `ip6tables INPUT`), `VPN_POSTROUTING` (в `nat POSTROUTING` после `ts-postrouting`), `TS_ISOLATE` (позиция `1` в `FORWARD`), `VPN_FORWARD` (позиция `2` в `FORWARD`, до `ts-forward`; `BYPASS_MAC` идёт выше QUIC/DoT/DoQ, метка `0x66/0xff` из `CUSTOM_MANGLE` пропускается в `xray-all`) и `TS_ISOLATE6` (позиция `1` в `ip6tables FORWARD`); drop-in `tailscaled.service.d/vpn-route.conf` (`ExecStartPost=+/usr/bin/env SKIP_RU_DOWNLOAD=1 /etc/wireguard/vpn-route.sh`) гарантирует возврат их приоритета при любом рестарте/обновлении `tailscaled`:
  - `TS_ISOLATE` (IPv4): блокирует DoT/DoQ (`tcp,udp/853`), лишний не-РФ UDP в `xray-all` и утечку QUIC (`udp/443`, кроме того `VPN_FORWARD` блокирует `udp/443` целиком для всех не-`BYPASS_MAC`, включая РФ), затем (пропуская `ESTABLISHED,RELATED`) запрещает форвардинг в частные сети LAN (`192.168.0.0/16`, `10.0.0.0/8`, `172.16.0.0/12`, `169.254.0.0/16`) через `REJECT --reject-with icmp-admin-prohibited`;
  - `TS_ISOLATE6` / `VPN_FORWARD6` / `VPN_INPUT6` (IPv6 `ip6tables`): [`vpn-route.sh`](etc/wireguard/vpn-route.sh) явно отключает IPv6-форвардинг (`net.ipv6.conf.all.forwarding=0`, `net.ipv6.conf.default.forwarding=0`), блокирует любой транзитный IPv6-трафик с `LAN_IF` и `tailscale+` в `VPN_FORWARD6` (позиция `1` в `ip6tables FORWARD`, с сохранением `TS_ISOLATE6` на позиции `2`: `REJECT --reject-with icmp6-adm-prohibited`), а в `VPN_INPUT6` (позиция `1` в `ip6tables INPUT`) отклоняет прямые не-DNAT TCP-подключения к `:12345` (`tcp-reset`), не затрагивая `INPUT`/`OUTPUT` самого `tailscaled` и локальные сокеты; в `VPN_INPUT` (IPv4, позиция `1` цепочки `filter INPUT`) стоит аналогичный запрет прямых не-DNAT TCP-подключений к `:12345` (`tcp-reset`) и фильтр входящего `-i wg0`, без ограничения `:22/:80/:8888/:53`.

> **Заметка по Tailscale ACL:** если вы делитесь Exit Node с другими пользователями (`autogroup:shared`), ограничьте их в Tailscale ACL правилом доступа только к `autogroup:internet:*` — тогда помимо изоляции LAN на уровне `TS_ISOLATE` у них не будет доступа и к локальным портам самого шлюза (`:22`, `:80`, `:8888`).

---

## Ключевые возможности

- **Сплит-туннелирование, Kill Switch и тюнинг ядра:** `TCP BBR`, `fq_codel`, `TCPMSS` clamping, `table 100` (`blackhole` при падении `wg0`), аварийный режим `xray-all`, блокировка QUIC (`UDP 443`) и DoT/DoQ (`853`) в `VPN_FORWARD`, изоляция `tailscale+` (`TS_ISOLATE` / `TS_ISOLATE6` + `ExecStartPost` drop-in `tailscaled`), автоперезапуск `wg-quick@wg0.service.d/restart.conf`, тюнинг ядра (`98-rpi.conf`, `99-net-tune.conf`, `nf_conntrack` на 32 768 записей), лимиты памяти (`AdGuardHome`: `GOMEMLIMIT=95MiB`, `MemoryHigh=120M`/`MemoryMax=180M`; `xray-ai`: `GOMEMLIMIT=56MiB`, `64M`/`96M`; `tg-bot`: `MALLOC_ARENA_MAX=2`, `96M`/`128M`; `pi-dash`: `MALLOC_ARENA_MAX=2`, `56M`/`72M`), volatile-журналы в RAM (`RuntimeMaxUse=16M`) и ZRAM — снижают износ SD-карты (ориентировочно ~80–110 МБ записи/сутки с учётом `stats.db` AdGuard Home).
- **Xray-сканер и менеджер подписок:** параллельная загрузка VLESS-подписок (v2rayN/Happ JSON/base64, передача URL в `curl` строго через stdin `-K -`), фильтр нежелательных стран (`RU/BY/CN/HK/IR`), проверка узлов пачками по `12` во временном `xray` (`GOMEMLIMIT=24MiB`, fail-fast `--connect-timeout 2`, до `6` воркеров для AI и `8` для TG), приоритет безлимитных узлов, затем `clean` (`NotebookLM 301 + Gemini 200`) выше `partial` (`Gemini 200 + ChatGPT/Claude` при RU-метке на NotebookLM) и пометка лимитных (`⚠️ лимит`), быстрый TG-скан, двухэтапный подбор `fast` (`cp.cloudflare.com`/`youtube.com` RTT → потоковый тест скорости `curl -o /dev/null --max-time 4` с приоритетом безлимитных и no-YT-ads стран при достаточной скорости) и автообновление подписок каждые 12 ч (перескан `fast` только если он отсутствует, лимитный или недоступен).
- **AdGuard Home + DHCP:** встроенный DHCPv4-сервер, `ratelimit: 120`, три независимых DoH-апстрима (`https://dns.google/dns-query`, `https://cloudflare-dns.com/dns-query`, `https://dns.quad9.net/dns-query`), устойчивый `bootstrap_dns` (`77.88.8.8` первым, затем `192.168.0.1`, `8.8.8.8`, `1.1.1.1`) и `fallback_dns` (Яндекс DNS `77.88.8.8` / `77.88.8.1` + `8.8.8.8` / `1.1.1.1`), подавление `TYPE65 (HTTPS)` для ИИ-доменов (`$dnstype=HTTPS`) и перехват порта `53` в `nat PREROUTING` (с обходом через `BYPASS_MAC_DNS` для устройств в `bypass-macs.txt`).
- **Telegram-пульт (`opt/tg-bot.py`):** вечный HTML inline-хаб «Статус» (хранит `hub_mid` в памяти и `/run/tg-hub.mid` с правами `0600`, без нижней reply-клавиатуры; команды зарегистрированы через `setMyCommands`). Все разделы открываются inline-кнопками:
  - **`📊 Статус`** — температура, RAM, аптайм, WireGuard (без утечки IP/ключей), ИИ-узел, TG-канал, база РФ, проверка связи и маршрутов (`DNS`/`wg0`/`best`/`fast`/`bal-tg` + 4 проверки маршрутизации), хвост системных логов и тест скорости.
  - **`⚡ Узлы Xray`** — активный узел `best`, слот `fast`, переключение канала Telegram (`Xray` / `wg0`), сканер ИИ, подбор `fast` (`Xray-All`), быстрый поиск TG, пинг узлов и обновление подписок.
  - **`📱 Устройства`** — объединённый список активных/сохранённых LAN-устройств с автоименованием (DHCP hostname -> локальный словарь OUI -> `api.macvendors.com`), переключением обхода VPN по MAC в 1 клик без рестарта служб (`BYPASS_MAC` + `BYPASS_MAC_DNS`), подавлением push-уведомлений для случайных MAC (`0x02`) и автоочисткой мёртвых записей старше 7 дней.
  - **`🩺 Диагностика`** — проверка роутера/VPN/ИИ/питания, Smoke Probe (`DNS`/`wg0`/`best`/`fast`/`TG` + маршруты `route_ru`, `route_world`, `route_ai`, `route_ipv6`), тест скорости и кнопка **`📊 Кто шумит`** (топ-10 самых активных LAN-устройств через pure-Python `AF_NETLINK` conntrack).
  - **`📜 Правила`** — просмотр и удаление пользовательских правил (`впн site.com` / `мимо site.com`) с пагинацией по 8 на страницу.
  - **`⚙️ Управление`** — рестарт VPN, **переключатель профилей WireGuard** (`/etc/wireguard/profiles/*.conf`, права `700`/`600`, авто-нормализация `Table = off`/`PostUp` и автооткат при сбое), целевые рестарты `xray-ai`/`pi-dash`, ручной откат из `.bak`, аварийный режим «Всё через Xray» и подбор слота `fast`, **тумблер блокировки торрентов (P2P) на `wg0`** (`/etc/wireguard/p2p-block.flag`), пауза AdGuard Home (с сохранением таймера в `/run/ag-pause.ts`), сброс DNS, ручной бэкап, переключатель уведомлений о новых устройствах, перезагрузка и безопасное выключение шлюза (`выключить` / `/poweroff`) с подтверждением.
  - **`ℹ️ Справка`** — инструкция, возможности и ссылки.
  - **Автоудаление сообщений и алертов:** команды и ответы бота удаляются через 5 минут; фоновые предупреждения и алерты приходят с кнопкой `✅ Прочитано` и автоматически удаляются через 5 минут после нажатия (или после следующего действия админа в боте), при этом вечный хаб «Статус» и бэкапы не удаляются.
- **Автономный веб-дашборд (`opt/pi-dash.py`, порт `8888` + опциональный HTTPS `:443`):** мобильный 4-вкладочный интерфейс **Liquid Glass** (**Обзор**, **Телеметрия**, **Устройства**, **Система**, 360–430 px) полностью без внешних CDN; включает установку как **PWA** (`/manifest.webmanifest`, `/sw.js`, `/icon-192.png`, `/icon-512.png`, без кэширования `caches.open`), 2-уровневую 24-часовую SVG-историю в RAM (`?range=15m|1h|6h|24h`: 120 точек по 30 с + 288 5-минутных бакетов, откат на сырые точки при `< 2` бакетах и сохранение пиков `temp`/`ram`/`pext`) с тап-тултипами (**Система**, **Скорость** `LAN`/`wg0`, **Пинг** — с TCP-RTT fallback по `wg0` в штатном режиме и SOCKS5 `:10810`/`:10808` в `xray-all`), бейдж режима (`WG`, `XRAY-ALL`, `XRAY-ALL · АВТО`), карточку слота `fast`, 5-контурный Smoke Probe (`POST /probe`), паузу AdGuard (`POST /ag_pause`, строго через IPC `/run/vpnpi-ctl.sock` в `tg-bot`, без локального fallback → `503`), интерактивные тумблеры «Мимо VPN» (`POST /bypass` с валидацией unicast MAC и fail-closed `503` при пустом MAC шлюза на `enable=true`) и PIN-защищённые действия (`/xray_all` с атомарным toggle без явного `enable`, `/dns`, `/restart`, `/routes`, `/change_pin`; `/xray_all`, `/dns`, `/restart`, `/routes` и `/ag_pause` делегируются строго через IPC `/run/vpnpi-ctl.sock` в `tg-bot` в режиме fail-closed — без локального fallback, с ответом `503` при недоступном сокете). При наличии сертификата `/etc/ssl/vpnpi/cert.pem` и `/etc/ssl/vpnpi/key.pem` (выпуск Let's Encrypt через `tailscale cert` и ежемесячное автообновление по cron) поднимается `ThreadedTLSServer` на `:443` (без HSTS, отдельный семафор `_req_sem = BoundedSemaphore(6)`), а HTTP-порт `:8888` автоматически переводится в режим **read-only**: `GET`-ручки (`/`, `/api`, `/api/history`, PWA) остаются доступными, а любые `POST`-запросы по plain HTTP отклоняются до проверки PIN с кодом `403` (`HTTPS Required`). **Усиление HTTP и модель безопасности:** `DASH_PIN` извлекается из `os.environ.pop("DASH_PIN")` и валидируется при старте (`_validate_new_pin()`); строгий CSP (`script-src 'sha256-...'` для всех inline `<script>` без `'unsafe-inline'`, `base-uri 'none'`, `form-action 'self'`, `frame-ancestors 'none'`) и `X-Frame-Options: DENY` на всех ответах (включая `send_error()`), отклонённые дубли `Host`/`Origin`/`Sec-Fetch-Site` (`403`) и `X-Auth-Token` (`400`), защита от Slowloris (дедлайн `5.0` с на заголовки и тело с `408`, лимит `64` строк / `8` КБ заголовков с ответом `HTTP/1.0 431`, `request_queue_size = 16`, `503` с `Pragma: no-cache`), лимит `429` после 5 ошибок PIN на 5 минут (`MemoryHigh=56M`, `MemoryMax=72M`). Читающие `GET /api` и `GET /api/history` осознанно открыты в LAN/Tailscale без PIN (не содержат ключей, токенов или PIN), а удалённый доступ снаружи допускается только через Tailscale Exit Node. Серверная смена PIN (`POST /change_pin`) проверяет текущий PIN, валидирует новый (`4..32` безопасных печатных ASCII), атомарно обновляет `/etc/default/pi-dash` (`0600`) и сразу применяет его в памяти без рестарта службы (кнопка «Выйти» очищает PIN в браузере).
- **Безопасность, долговечность и обслуживание:** отключение входа по паролю SSH (`00-no-password.conf`), изолированный доступ с улицы через Tailscale Exit Node, `flush`/`os.fsync` файла и директории в `_atomic_write()`, еженедельный авто-бэкап в Telegram (включая `tailscaled.service.d` и `wg-quick@wg0.service.d`) и скрипт аварийного восстановления `restore.sh`.

---

## Структура репозитория

```text
.
├── .github/workflows/ci.yml                 # GitHub Actions CI (LF, py_compile, bash -n, shellcheck, unittest)
├── LICENSE                                  # Лицензия MIT
├── README.md                                # Документация проекта
├── restore.sh                               # Аварийное восстановление из tar.gz-бэкапа
├── etc/
│   ├── bot-features.txt                     # Текст раздела «Возможности» для бота
│   ├── bot-guide.txt                        # Текст раздела «Инструкция» для бота
│   ├── bot-links.example.txt                # Шаблон полезных ссылок (локалка + Tailscale)
│   ├── NetworkManager/system-connections/
│   │   └── Wired connection 1.nmconnection.example  # Шаблон статики для проводного порта
│   ├── default/
│   │   ├── ai-sub.example                   # Шаблон URL подписок VLESS
│   │   ├── pi-dash.example                  # Шаблон PIN-кода веб-дашборда
│   │   └── tg-bot.example                   # Шаблон токена и ID админа Telegram-бота
│   ├── modules-load.d/nf_conntrack.conf     # Автозагрузка модуля conntrack
│   ├── ssh/sshd_config.d/00-no-password.conf # Запрет парольного входа по SSH
│   ├── sysctl.d/
│   │   ├── 98-rpi.conf                      # Параметры консоли, резерва памяти (min_free_kbytes) и ping
│   │   └── 99-net-tune.conf                 # Сетевой тюнинг ядра (BBR, conntrack, swappiness)
│   ├── systemd/
│   │   ├── journald.conf.d/00-volatile.conf # Журнал systemd в RAM (до 16 МБ)
│   │   ├── system.conf                      # Аппаратный watchdog systemd
│   │   └── system/*.service{,.d/*.conf}     # Юниты и drop-in'ы (AdGuard, Xray, бот, дашборд, Tailscale, WG)
│   ├── wireguard/
│   │   ├── ag-ipset.example.txt             # Шаблон доменов для ipset (ai_ips / tg_ips / ru_ips)
│   │   ├── bypass-macs.txt                  # Список MAC-адресов устройств, идущих мимо VPN/Xray
│   │   ├── custom.example.sh                # Шаблон пользовательских правил iptables/ipset
│   │   └── vpn-route.sh                     # Основной скрипт маршрутизации iptables + ipset
│   └── xray/config.example.json             # Шаблон конфига Xray-core (best, fast, tg1/tg2, wg-direct)
├── opt/
│   ├── AdGuardHome/AdGuardHome.example.yaml # Шаблон конфига AdGuard Home (DHCP + DoH + фильтры)
│   ├── bot_ext.py                           # Модуль маршрутизации, Xray-сканера, бэкапов и устройств
│   ├── pi-dash.py                           # Веб-дашборд (:8888) и сборщик истории в RAM
│   └── tg-bot.py                            # Telegram-бот управления шлюзом
├── tests/                                   # Набор unit-тестов (unittest, без зависимостей)
└── usr/local/bin/ai-node.sh                 # CLI-управление режимом ИИ (best | status)
```

---

## Установка и настройка с нуля

### 1. Подготовка ОС и сети

1. Установите 64-битную ОС (**Debian 12/13 / Raspberry Pi OS Lite 64-bit / Armbian**) и подключите одноплатник **кабелем** к домашнему роутеру.
2. Настройте статический IPv4 (по умолчанию в шаблонах используется `192.168.0.2/24` при роутере `192.168.0.1`). Через NetworkManager:
   ```bash
   sudo cp "etc/NetworkManager/system-connections/Wired connection 1.nmconnection.example" \
     "/etc/NetworkManager/system-connections/Wired connection 1.nmconnection"
   # Замените uuid= на результат `uuidgen`, а eth0/IP — при иной сети
   sudo sed -i "s/00000000-0000-0000-0000-000000000000/$(uuidgen)/" \
     "/etc/NetworkManager/system-connections/Wired connection 1.nmconnection"
   sudo chmod 600 "/etc/NetworkManager/system-connections/Wired connection 1.nmconnection"
   sudo nmcli connection reload
   sudo nmcli connection up "Wired connection 1"
   ```
   > **Примечание:** если адрес шлюза при этом сменился на `192.168.0.2`, текущая SSH-сессия оборвётся — переподключайтесь уже на новый статический IP.
3. **Отключите DHCP-сервер на домашнем роутере**, чтобы адреса и DNS (`192.168.0.2`) раздавал только AdGuard Home на шлюзе.

### 2. Установка системных пакетов и тюнинг ядра

```bash
sudo apt update && sudo apt install -y \
  wireguard iptables ipset curl dnsutils python3 git unzip apache2-utils zram-tools

sudo mkdir -p /etc/systemd/journald.conf.d
sudo cp etc/modules-load.d/nf_conntrack.conf /etc/modules-load.d/
sudo cp etc/sysctl.d/98-rpi.conf etc/sysctl.d/99-net-tune.conf /etc/sysctl.d/
sudo cp etc/systemd/journald.conf.d/00-volatile.conf /etc/systemd/journald.conf.d/
sudo cp etc/systemd/system.conf /etc/systemd/system.conf

sudo modprobe nf_conntrack
sudo sysctl --system
sudo systemctl restart systemd-journald
```

При необходимости настройте ZRAM (`zstd`, ~50–100% от объёма RAM в `/etc/default/zramswap`) и перезапустите `zramswap`.

> **Для Raspberry Pi OS:** чтобы в systemd реально работали лимиты `MemoryHigh`/`MemoryMax`, добавьте `cgroup_memory=1 cgroup_enable=memory` в ту же единственную строку в `/boot/firmware/cmdline.txt` и перезагрузите плату.

### 3. Установка бинарников: AdGuard Home, Xray-core, Tailscale

1. **AdGuard Home** — скачайте бинарник под вашу архитектуру (`arm64` или `amd64`) с официального GitHub Releases в `/opt/AdGuardHome/AdGuardHome` (`chmod 755`).
2. **Xray-core** — скачайте релиз `Xray-linux-arm64-v8a.zip` (или `Xray-linux-64.zip`) из `XTLS/Xray-core` и распакуйте `xray` в `/usr/local/bin/xray` (`chmod 755`).
3. **Tailscale** — установите по официальной инструкции (`curl -fsSL https://tailscale.com/install.sh | sh`) и включите Exit Node:
   ```bash
   sudo tailscale up --advertise-exit-node --accept-dns=false
   ```
   Подтвердите роль Exit Node в веб-консоли Tailscale и запомните выданный Tailscale IP.

### 4. Заполнение `.example`-шаблонов и конфигов

Создайте рабочие файлы из шаблонов:

| Шаблон в репозитории | Целевой путь в системе | Что заполнить |
| --- | --- | --- |
| `opt/AdGuardHome/AdGuardHome.example.yaml` | `/opt/AdGuardHome/AdGuardHome.yaml` | Заменить `CHANGE_ME_BCRYPT_HASH` на bcrypt-хэш (`htpasswd -nbBC 10 "" 'ВАШ_ПАРОЛЬ' \| cut -d: -f2`), при необходимости подправить `interface_name` и диапазон DHCP |
| `etc/xray/config.example.json` | `/etc/xray/config.json` | Указать стартовый VLESS-узел для `best`/`fast`/`tg1`/`tg2` (либо настроить подписку и сканер после старта; не удаляйте `sockopt.mark: 255` и `wg-direct`) |
| `etc/default/tg-bot.example` | `/etc/default/tg-bot` | `TG_BOT_TOKEN` (от `@BotFather`) и `TG_ADMIN_ID` (числовой ID администратора) |
| `etc/default/pi-dash.example` | `/etc/default/pi-dash` | Непустой `DASH_PIN` для управления дашбордом |
| `etc/default/ai-sub.example` | `/etc/default/ai-sub` | URL основной VLESS-подписки `AI_SUB_URL` (или задать позже командой бота `подписка <url>`) |
| `etc/wireguard/ag-ipset.example.txt` | `/etc/wireguard/ag-ipset.txt` | Базовые `ai_ips`/`tg_ips` уже заполнены; при желании добавьте свои домены |
| `etc/wireguard/custom.example.sh` | `/etc/wireguard/custom.sh` | Опциональные правила iptables/ipset (`chmod 755`) |
| `etc/bot-links.example.txt` | `/etc/bot-links.txt` | Замените `<TAILSCALE_IP>` на Tailscale IP вашего шлюза |

Подготовьте рабочий `/etc/wireguard/wg0.conf`:
- В секции `[Interface]` обязательно должны присутствовать:
  ```ini
  Table = off
  MTU = 1280
  PostUp = /etc/wireguard/vpn-route.sh
  ```
- Удалите строки `DNS = ...` и IPv6-адреса/маршруты `::/0`, чтобы не ломать перехват DNS и `table 100`.

### 5. Копирование скриптов, загрузка базы РФ, права и запуск служб

```bash
sudo mkdir -p /opt/AdGuardHome/data /etc/wireguard /etc/xray
sudo cp opt/*.py /opt/
sudo cp etc/bot-guide.txt etc/bot-features.txt /etc/
sudo cp etc/bot-links.example.txt /etc/bot-links.txt
sudo cp etc/wireguard/bypass-macs.txt etc/wireguard/vpn-route.sh /etc/wireguard/
sudo cp usr/local/bin/ai-node.sh /usr/local/bin/ai-node.sh

sudo cp etc/systemd/system/*.service /etc/systemd/system/
sudo cp -r etc/systemd/system/*.service.d /etc/systemd/system/

# Права доступа
sudo chmod 700 /etc/wireguard /opt/AdGuardHome/data
sudo chmod 700 /etc/wireguard/vpn-route.sh
sudo chmod +x /usr/local/bin/ai-node.sh
sudo chmod 600 /etc/wireguard/wg0.conf /etc/xray/config.json /etc/default/tg-bot /etc/default/pi-dash /etc/default/ai-sub /opt/AdGuardHome/AdGuardHome.yaml
sudo chmod 644 /opt/*.py /etc/bot-*.txt /etc/wireguard/ag-ipset.txt /etc/wireguard/bypass-macs.txt
sudo chown -R root:root /opt/*.py /etc/wireguard /etc/xray /etc/default/tg-bot /etc/default/pi-dash /etc/default/ai-sub

# Проверка конфигов и запуск
sudo /opt/AdGuardHome/AdGuardHome --check-config -c /opt/AdGuardHome/AdGuardHome.yaml
sudo /usr/local/bin/xray run -test -c /etc/xray/config.json
sudo systemctl daemon-reload
sudo systemctl enable --now tailscaled wg-quick@wg0 AdGuardHome xray-ai tg-bot pi-dash
```

База подсетей РФ (`/etc/wireguard/ru.zone`) скачивается автоматически при первом запуске `wg-quick@wg0` (если файл отсутствует или пуст) или при явном запуске с `UPDATE_RU_ZONE=1`; в штатном режиме `vpn-route.sh` использует локальный кэш без обращения в сеть и обновляет `ru_ips` атомарно через `ipset swap` (проверить наполнение вручную: `sudo ipset -t list ru_ips`).

Добавьте в root-crontab (`sudo crontab -e`) ночное обновление базы подсетей РФ (ошибки пишутся в syslog `journalctl -t ru-zone`, статус — в `/run/ru-zone.status`), еженедельный авто-бэкап в Telegram и (при использовании HTTPS `:443` / PWA) ежемесячное продление сертификата Tailscale в `/etc/ssl/vpnpi/`:
```cron
0 4 * * * UPDATE_RU_ZONE=1 /etc/wireguard/vpn-route.sh 2>&1 | /usr/bin/logger -t ru-zone
0 12 * * 0 /usr/bin/python3 -c 'import sys; sys.path.insert(0, "/opt"); import bot_ext; bot_ext.backup()' >/dev/null 2>&1
20 4 1 * * mkdir -p /etc/ssl/vpnpi && chmod 700 /etc/ssl/vpnpi && tailscale cert --cert-file /etc/ssl/vpnpi/cert.pem --key-file /etc/ssl/vpnpi/key.pem <TS_DOMAIN> && chmod 644 /etc/ssl/vpnpi/cert.pem && chmod 600 /etc/ssl/vpnpi/key.pem && systemctl restart pi-dash >/dev/null 2>&1
```

### 6. Проверка после запуска

1. Убедитесь, что все 6 служб активны:
   ```bash
   systemctl is-active wg-quick@wg0 AdGuardHome xray-ai tg-bot pi-dash tailscaled
   ```
2. Проверьте, что есть рукопожатие WireGuard (`sudo wg show wg0`) и резолв через локальный AdGuard (`dig +short google.com @127.0.0.1`).
3. Откройте Telegram-бота и отправьте `/start` — должен появиться вечный HTML inline-хаб «Статус» (без нижней клавиатуры).
4. Откройте дашборд `http://192.168.0.2:8888` и проверьте 4 вкладки, 24ч историю, Smoke Probe, тумблеры «Мимо VPN» и карточки состояния.
5. **Только после того как убедитесь, что вход по SSH-ключу работает** в новой сессии, отключите парольный вход SSH:
   ```bash
   sudo cp etc/ssh/sshd_config.d/00-no-password.conf /etc/ssh/sshd_config.d/
   sudo sshd -t && sudo systemctl reload ssh
   ```

---

- **Новые возможности (`feat/dash-ui`):**
  - **Разделение «лёг провайдер» vs «лёг VPN»:** `isp_direct_ok()` проверяет прямой TCP/443 до российских IP (`ru_ips`) мимо `wg0`; при обрыве провайдера сторож `wg_guard` ставит на паузу счётчик падений WG, не рестартит `wg-quick@wg0` и не переходит в `xray-all`, а при восстановлении шлёт одно короткое уведомление с длительностью простоя.
  - **Переключатель профилей WireGuard:** профили хранятся в `/etc/wireguard/profiles/*.conf` (`700`/`600`), активный — в `/etc/wireguard/wg-profile.name`; поддерживаются `wg_list_profiles()`, `wg_switch_profile()` (валидация имени, запрет IPv6, нормализация копии `Table = off`/`PostUp`, автооткат при сбое), загрузка нового профиля через бота (`.conf` с подписью `профиль <имя>` без перезаписи `wg0.conf`), меню `🛡 Профили WG` в боте с подтверждением, IPC `wg_profiles`/`wg_switch`, `POST /wg_profile` (HTTPS+PIN+fail-closed IPC `503`) и селектор в веб-панели.
  - **«Кто шумит в сети» и блок P2P на `wg0`:** `get_net_top()` снимает срез активных IPv4 conntrack-потоков через pure-Python `AF_NETLINK` (`NETLINK_NETFILTER`, без внешних утилит и `/proc/net/nf_conntrack`), группирует по LAN-устройствам и считает TCP/UDP/нестандартные/торрент-порты (кнопка `📊 Кто шумит` в боте и `POST /api/net_top` строго за HTTPS+PIN по клику на вкладке «Устройства»); флаг `/etc/wireguard/p2p-block.flag` включает `REJECT` TCP/UDP `6881:6889,6969,51413,1337` на `-o wg0` (IPC `p2p_block`, `POST /p2p_block`, тумблеры в боте и дашборде).
  - **Проверка маршрутов в Smoke Probe и журнал `journalctl`:** `probe_routes()` добавляет 4 быстрые read-only проверки (`route_ru`, `route_world`, `route_ai`, `route_ipv6`, < 200 мс) в бота и дашборд; на вкладке «Система» работает живой системный журнал `journalctl` (`POST /api/logs`, HTTPS+PIN) со стилизованным скроллбаром под тёмную/светлую тему.

## Бэкап, восстановление и тесты

- **Бэкап:** через кнопку `💾 Бэкап в чат` в боте (или по cron раз в неделю) формируется обычный `tar.gz`-архив конфигов, скриптов, `/etc/ssl/vpnpi` (при наличии), systemd-юнитов, `/etc/devices.json`, `leases.json`, `tailscaled.state` и root-crontab (без пароля на самом файле — содержит ключи и токены, поэтому хранить его нужно аккуратно). Бот отправляет архив напрямую в личный чат администратора.
- **Восстановление:** положите `vpnpi-backup.tar.gz` рядом со скриптом `restore.sh` (или в `/tmp/`), либо передайте путь к архиву аргументом:
  ```bash
  sudo ./restore.sh /путь/к/vpnpi-backup.tar.gz
  ```
  > **Внимание:** `restore.sh` останавливает `tailscaled` и `wg-quick@wg0` — запускайте его только по локальному LAN SSH или напрямую с консоли, иначе активная сессия через Tailscale/VPN оборвётся.
- **Запуск unit-тестов (279 тестов в 21 файле, без сторонних библиотек):**
  ```bash
  python3 -m unittest discover -s tests -v
  ```
