#!/bin/bash
set -euo pipefail

# ==============================================================================
# vpnpi: Скрипт аварийного восстановления из бэкапа
# Использование: sudo ./restore.sh [путь_к_архиву.tar.gz]
# ==============================================================================

if [ "$(id -u)" -ne 0 ]; then
    echo "❌ Ошибка: скрипт должен быть запущен с правами root (sudo ./restore.sh)" >&2
    exit 1
fi

ARCHIVE="${1:-}"
if [ -z "$ARCHIVE" ]; then
    for candidate in ./vpnpi-backup.tar.gz /home/vpnpi/vpnpi-backup.tar.gz /tmp/vpnpi-backup.tar.gz; do
        if [ -f "$candidate" ]; then
            ARCHIVE="$candidate"
            break
        fi
    done
fi

if [ -z "$ARCHIVE" ] || [ ! -f "$ARCHIVE" ]; then
    echo "❌ Архив бэкапа не найден!" >&2
    echo "Укажите путь к архиву: sudo ./restore.sh /путь/к/vpnpi-backup.tar.gz" >&2
    exit 1
fi

echo "📦 Восстановление из архива: $ARCHIVE"

echo "🔍 Проверка целостности и безопасности архива..."
if ! tar_list=$(tar -tzf "$ARCHIVE" 2>/dev/null); then
    echo "❌ Ошибка: архив бэкапа повреждён или нечитаем!" >&2
    exit 1
fi
if [ -z "$tar_list" ]; then
    echo "❌ Ошибка: архив бэкапа пуст!" >&2
    exit 1
fi
if printf '%s\n' "$tar_list" | grep -qE '^/|(^|/)\.\.(/|$)'; then
    echo "❌ Ошибка: в архиве обнаружены небезопасные пути (абсолютный путь или ..)!" >&2
    exit 1
fi
if ! tar_verbose=$(tar -tvzf "$ARCHIVE" 2>/dev/null); then
    echo "❌ Ошибка: не удалось проверить типы записей в архиве!" >&2
    exit 1
fi
if printf '%s\n' "$tar_verbose" | awk '!/^[-d]/ { bad=1 } END { exit bad ? 0 : 1 }'; then
    echo "❌ Ошибка: в архиве обнаружены запрещённые типы записей (symlink/hardlink/device/fifo)!" >&2
    exit 1
fi

STAGE_DIR=""
cleanup_tmp() {
    rm -f /etc/vpnpi-root.crontab
    [ -n "${STAGE_DIR:-}" ] && rm -rf "$STAGE_DIR"
}
trap 'cleanup_tmp' EXIT
trap 'cleanup_tmp; exit 130' INT
trap 'cleanup_tmp; exit 143' TERM

echo "🔍 Предпроверка критичных конфигов в архиве до остановки служб..."
STAGE_DIR=$(mktemp -d /tmp/vpnpi-restore-XXXXXX)
chmod 700 "$STAGE_DIR"
extract_staged() {
    local member="$1"
    if printf '%s\n' "$tar_list" | grep -qxF "$member"; then
        (umask 077 && tar --no-same-owner --no-same-permissions -xzf "$ARCHIVE" -C "$STAGE_DIR" -- "$member")
        return 0
    fi
    return 1
}

if extract_staged "etc/wireguard/wg0.conf"; then
    if ! python3 - "$STAGE_DIR/etc/wireguard/wg0.conf" <<'PY'
import re, sys
with open(sys.argv[1], encoding="utf-8") as f:
    txt = f.read()
need = [
    ("[Interface]", r"^\s*\[interface\]\s*(?:#.*)?$"),
    ("PrivateKey", r"^\s*PrivateKey\s*=\s*\S+"),
    ("[Peer]", r"^\s*\[peer\]\s*(?:#.*)?$"),
    ("PublicKey", r"^\s*PublicKey\s*=\s*\S+"),
    ("Endpoint", r"^\s*Endpoint\s*=\s*\S+"),
]
missing = [k for k, p in need if not re.search(p, txt, re.I | re.M)]
if missing:
    print("missing: " + ", ".join(missing), file=sys.stderr)
    sys.exit(1)
PY
    then
        echo "❌ Ошибка: etc/wireguard/wg0.conf в архиве повреждён или неполон!" >&2
        exit 1
    fi
fi

if extract_staged "etc/xray/config.json"; then
    if ! python3 - "$STAGE_DIR/etc/xray/config.json" <<'PY'
import json, sys
with open(sys.argv[1], encoding="utf-8") as f:
    cfg = json.load(f)
if not isinstance(cfg, dict) or not cfg.get("outbounds"):
    sys.exit(1)
PY
    then
        echo "❌ Ошибка: etc/xray/config.json в архиве не является валидным конфигом Xray!" >&2
        exit 1
    fi
fi

if extract_staged "opt/AdGuardHome/AdGuardHome.yaml"; then
    if ! python3 - "$STAGE_DIR/opt/AdGuardHome/AdGuardHome.yaml" <<'PY'
import sys
with open(sys.argv[1], encoding="utf-8") as f:
    txt = f.read()
if not txt.strip() or "\t" in txt or "\ndns:" not in ("\n" + txt):
    sys.exit(1)
PY
    then
        echo "❌ Ошибка: opt/AdGuardHome/AdGuardHome.yaml в архиве повреждён!" >&2
        exit 1
    fi
fi

echo "⏹ Остановка служб перед распаковкой..."
echo "⚠️ Внимание: остановка служб включает tailscaled и wg-quick@wg0 — при подключении по Tailscale SSH сессия оборвётся."
systemctl stop tg-bot pi-dash xray-ai AdGuardHome wg-quick@wg0 tailscaled 2>/dev/null || true

# Распаковка файлов в корень файловой системы строго под umask 077 (без окна 0644 на секретах)
(umask 077 && tar --no-same-owner --no-same-permissions -xzf "$ARCHIVE" -C /)

echo "🔒 Настройка прав доступа к файлам и секретам..."
# Секреты и ключи
[ -d /etc/wireguard ] && chmod 700 /etc/wireguard && chown root:root /etc/wireguard
[ -f /etc/wireguard/wg0.conf ] && chmod 600 /etc/wireguard/wg0.conf && chown root:root /etc/wireguard/wg0.conf
[ -f /etc/wireguard/wg0.conf.bak ] && chmod 600 /etc/wireguard/wg0.conf.bak && chown root:root /etc/wireguard/wg0.conf.bak
if [ -d /etc/wireguard/profiles ]; then
    chmod 700 /etc/wireguard/profiles && chown root:root /etc/wireguard/profiles
    find /etc/wireguard/profiles -maxdepth 1 -type f -name '*.conf' -exec chmod 600 {} + -exec chown root:root {} +
fi
[ -f /etc/wireguard/wg-profile.name ] && chmod 600 /etc/wireguard/wg-profile.name && chown root:root /etc/wireguard/wg-profile.name
[ -f /etc/wireguard/p2p-block.flag ] && chmod 600 /etc/wireguard/p2p-block.flag && chown root:root /etc/wireguard/p2p-block.flag
[ -f /etc/wireguard/vpn-route.sh ] && chmod 700 /etc/wireguard/vpn-route.sh && chown root:root /etc/wireguard/vpn-route.sh
[ -f /etc/wireguard/custom.sh ] && chmod 755 /etc/wireguard/custom.sh && chown root:root /etc/wireguard/custom.sh
[ -f /usr/local/bin/ai-node.sh ] && chmod +x /usr/local/bin/ai-node.sh && chown root:root /usr/local/bin/ai-node.sh
[ -d /etc/xray ] && chmod 700 /etc/xray && chown root:root /etc/xray
[ -f /etc/xray/config.json ] && chmod 600 /etc/xray/config.json && chown root:root /etc/xray/config.json
[ -f /etc/xray/config.json.bak ] && chmod 600 /etc/xray/config.json.bak && chown root:root /etc/xray/config.json.bak
[ -d /etc/wireguard ] && [ ! -f /etc/wireguard/ag-ipset.txt ] && touch /etc/wireguard/ag-ipset.txt
[ -f /etc/wireguard/ag-ipset.txt ] && chmod 644 /etc/wireguard/ag-ipset.txt && chown root:root /etc/wireguard/ag-ipset.txt
if [ -d /etc/wireguard ] && [ ! -f /etc/wireguard/bypass-macs.txt ]; then
    printf '# MAC-адреса устройств (по одному на строку, в нижнем регистре), идущих мимо VPN и Xray\n' > /etc/wireguard/bypass-macs.txt
fi
[ -f /etc/wireguard/bypass-macs.txt ] && chmod 644 /etc/wireguard/bypass-macs.txt && chown root:root /etc/wireguard/bypass-macs.txt
[ -f /etc/wireguard/tg-via-wg ] && chmod 644 /etc/wireguard/tg-via-wg && chown root:root /etc/wireguard/tg-via-wg
[ -f /etc/wireguard/xray-all.flag ] && chmod 644 /etc/wireguard/xray-all.flag && chown root:root /etc/wireguard/xray-all.flag
[ -f /etc/wireguard/xray-all-auto.flag ] && chmod 644 /etc/wireguard/xray-all-auto.flag && chown root:root /etc/wireguard/xray-all-auto.flag
[ -f /etc/wireguard/ai-best-meta.json ] && chmod 644 /etc/wireguard/ai-best-meta.json && chown root:root /etc/wireguard/ai-best-meta.json
[ -f /etc/wireguard/ai-fast-meta.json ] && chmod 644 /etc/wireguard/ai-fast-meta.json && chown root:root /etc/wireguard/ai-fast-meta.json
[ -f /etc/wireguard/ai-tg-meta.json ] && chmod 644 /etc/wireguard/ai-tg-meta.json && chown root:root /etc/wireguard/ai-tg-meta.json
[ -f /etc/wireguard/ai-sub-fp.json ] && chmod 644 /etc/wireguard/ai-sub-fp.json && chown root:root /etc/wireguard/ai-sub-fp.json
[ -f /etc/wireguard/mute-new-devices ] && chmod 644 /etc/wireguard/mute-new-devices && chown root:root /etc/wireguard/mute-new-devices
[ -f /etc/wireguard/ru.zone ] && chmod 644 /etc/wireguard/ru.zone && chown root:root /etc/wireguard/ru.zone
[ -f /etc/default/tg-bot ] && chmod 600 /etc/default/tg-bot && chown root:root /etc/default/tg-bot
[ -f /etc/default/pi-dash ] && chmod 600 /etc/default/pi-dash && chown root:root /etc/default/pi-dash
[ -f /etc/default/ai-sub ] && chmod 600 /etc/default/ai-sub && chown root:root /etc/default/ai-sub
if [ -d /etc/ssl/vpnpi ]; then
    chmod 700 /etc/ssl/vpnpi && chown root:root /etc/ssl/vpnpi
    [ -f /etc/ssl/vpnpi/cert.pem ] && chmod 644 /etc/ssl/vpnpi/cert.pem && chown root:root /etc/ssl/vpnpi/cert.pem
    [ -f /etc/ssl/vpnpi/key.pem ] && chmod 600 /etc/ssl/vpnpi/key.pem && chown root:root /etc/ssl/vpnpi/key.pem
fi
[ -f "/etc/NetworkManager/system-connections/Wired connection 1.nmconnection" ] && chmod 600 "/etc/NetworkManager/system-connections/Wired connection 1.nmconnection" && chown root:root "/etc/NetworkManager/system-connections/Wired connection 1.nmconnection"
command -v nmcli >/dev/null 2>&1 && nmcli connection reload 2>/dev/null || true
if [ -f /etc/ssh/sshd_config.d/00-no-password.conf ]; then
    chmod 644 /etc/ssh/sshd_config.d/00-no-password.conf && chown root:root /etc/ssh/sshd_config.d/00-no-password.conf
    rm -f /etc/ssh/sshd_config.d/99-no-password.conf
    if sshd -t 2>/dev/null; then
        systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true
    fi
fi
[ -d /var/lib/tailscale ] && chmod 700 /var/lib/tailscale && chown root:root /var/lib/tailscale
[ -f /var/lib/tailscale/tailscaled.state ] && chmod 600 /var/lib/tailscale/tailscaled.state && chown root:root /var/lib/tailscale/tailscaled.state
[ -f /etc/devices.json ] && chmod 644 /etc/devices.json && chown root:root /etc/devices.json
[ -f /opt/AdGuardHome/AdGuardHome.yaml ] && chmod 600 /opt/AdGuardHome/AdGuardHome.yaml && chown root:root /opt/AdGuardHome/AdGuardHome.yaml
[ -d /opt/AdGuardHome/data ] && chmod 700 /opt/AdGuardHome/data && chown root:root /opt/AdGuardHome/data
[ -f /opt/AdGuardHome/data/leases.json ] && chmod 600 /opt/AdGuardHome/data/leases.json && chown root:root /opt/AdGuardHome/data/leases.json

# Скрипты, модули и службы
chmod 644 /opt/*.py 2>/dev/null || true
chown root:root /opt/*.py 2>/dev/null || true
chmod 644 /etc/bot-*.txt 2>/dev/null || true
chown root:root /etc/bot-*.txt 2>/dev/null || true
[ -f /etc/modules-load.d/nf_conntrack.conf ] && chmod 644 /etc/modules-load.d/nf_conntrack.conf && chown root:root /etc/modules-load.d/nf_conntrack.conf
[ -f /etc/sysctl.d/98-rpi.conf ] && chmod 644 /etc/sysctl.d/98-rpi.conf && chown root:root /etc/sysctl.d/98-rpi.conf
[ -f /etc/sysctl.d/99-net-tune.conf ] && chmod 644 /etc/sysctl.d/99-net-tune.conf && chown root:root /etc/sysctl.d/99-net-tune.conf
[ -f /etc/systemd/journald.conf.d/00-volatile.conf ] && chmod 644 /etc/systemd/journald.conf.d/00-volatile.conf && chown root:root /etc/systemd/journald.conf.d/00-volatile.conf
[ -f /etc/systemd/system.conf ] && chmod 644 /etc/systemd/system.conf && chown root:root /etc/systemd/system.conf
chmod 644 /etc/systemd/system/*.service 2>/dev/null || true
chown root:root /etc/systemd/system/*.service 2>/dev/null || true
chmod 755 /etc/systemd/system/*.service.d 2>/dev/null || true
chown root:root /etc/systemd/system/*.service.d 2>/dev/null || true
chmod 644 /etc/systemd/system/*.service.d/*.conf 2>/dev/null || true
chown root:root /etc/systemd/system/*.service.d/*.conf 2>/dev/null || true
[ -f /etc/systemd/system/tailscaled.service.d/vpn-route.conf ] && chmod 644 /etc/systemd/system/tailscaled.service.d/vpn-route.conf && chown root:root /etc/systemd/system/tailscaled.service.d/vpn-route.conf
[ -f /etc/systemd/system/wg-quick@wg0.service.d/restart.conf ] && chmod 644 /etc/systemd/system/wg-quick@wg0.service.d/restart.conf && chown root:root /etc/systemd/system/wg-quick@wg0.service.d/restart.conf
[ -d /opt/AdGuardHome ] && chmod 755 /opt/AdGuardHome

if [ -s /etc/vpnpi-root.crontab ]; then
    chmod 600 /etc/vpnpi-root.crontab && chown root:root /etc/vpnpi-root.crontab
    crontab /etc/vpnpi-root.crontab || true
fi
rm -f /etc/vpnpi-root.crontab

echo "⚙️ Применение параметров ядра (sysctl)..."
modprobe nf_conntrack 2>/dev/null || true
sysctl --system >/dev/null 2>&1 || true

echo "🔄 Перезапуск служб..."
systemctl daemon-reload
systemctl restart systemd-journald 2>/dev/null || true
systemctl enable tailscaled wg-quick@wg0 AdGuardHome xray-ai tg-bot pi-dash 2>/dev/null || true
systemctl restart tailscaled || true
systemctl restart wg-quick@wg0 || true
systemctl restart AdGuardHome xray-ai tg-bot pi-dash || true

echo "✅ Проверка статуса служб:"
for svc in wg-quick@wg0 AdGuardHome xray-ai tg-bot pi-dash tailscaled; do
    status=$(systemctl is-active "$svc" 2>/dev/null) || status="not-found"
    if [ "$status" = "active" ]; then
        echo "   [OK] $svc: $status"
    else
        echo "   [⚠️] $svc: $status"
    fi
done

echo ""
echo "🎉 Восстановление vpnpi успешно завершено!"
