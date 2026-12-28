#!/bin/bash
# Дополнительные правила маршрутизации (подключается из /etc/wireguard/vpn-route.sh)
# Скопируйте в /etc/wireguard/custom.sh и раскомментируйте нужные секции.

if [ -z "${LAN_IF:-}" ] && [ -f /etc/vpnpi/install.env ]; then
    while IFS='=' read -r _k _v || [ -n "${_k:-}" ]; do
        _k="${_k%$'\r'}"
        _v="${_v%$'\r'}"
        _k="${_k#"${_k%%[![:space:]]*}"}"
        _k="${_k%"${_k##*[![:space:]]}"}"
        _v="${_v#"${_v%%[![:space:]]*}"}"
        _v="${_v%"${_v##*[![:space:]]}"}"
        if [ "${#_v}" -ge 2 ] && { { [ "${_v:0:1}" = '"' ] && [ "${_v: -1}" = '"' ]; } || { [ "${_v:0:1}" = "'" ] && [ "${_v: -1}" = "'" ]; }; }; then
            _v="${_v:1:${#_v}-2}"
        fi
        if [ "$_k" = "LAN_IF" ] && [ -n "$_v" ] && [[ "$_v" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,14}$ ]]; then
            LAN_IF="$_v"
        fi
    done < /etc/vpnpi/install.env
fi
if [ -z "${LAN_IF:-}" ]; then
    LAN_IF=$(ip -4 route show default 2>/dev/null | awk '
        {
            dev = ""; has_via = 0
            for (i = 1; i <= NF; i++) {
                if ($i == "dev" && i + 1 <= NF) dev = $(i + 1)
                if ($i == "via") has_via = 1
            }
            if (dev == "" || dev ~ /^(wg|tailscale|tun|lo)/) next
            if (has_via) { print dev; found = 1; exit }
            if (!fallback) fallback = dev
        }
        END { if (!found && fallback) print fallback }
    ' || true)
fi
if [ -z "${LAN_IF:-}" ] || [[ ! "${LAN_IF}" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,14}$ ]]; then
    LAN_IF="eth0"
fi
# CLIENT_MAC="aa:bb:cc:dd:ee:ff"

# Пример: прямой обход wg0 для игровых UDP-портов выбранного ПК по MAC
# через отдельную идемпотентную цепочку CUSTOM_MANGLE строго ПОСЛЕ BYPASS_MAC, TG_DIRECT и AI_DIRECT и ДО MARK 100.
# Метка 0x66/0xff сохраняет проход через VPN_FORWARD в режиме XRAY_ALL=1 (не конфликтует с 0x64 wg0 и 0xff Xray).
# Порт 3478 (общий STUN) намеренно исключён, чтобы звонки/STUN Telegram не утекали мимо VPN/Xray.
# ipset list -t ru_ips >/dev/null 2>&1 || ipset create ru_ips hash:net maxelem 100000 -exist
# if ! ipset restore <<'EOF'
# add ru_ips 198.51.100.0/24 -exist
# EOF
# then
#     echo "WARN: custom.sh: ipset restore failed" >&2
# fi
# iptables -w 5 -t mangle -N CUSTOM_MANGLE 2>/dev/null || true
# iptables -w 5 -t mangle -F CUSTOM_MANGLE
# iptables -w 5 -t mangle -A CUSTOM_MANGLE -m mac --mac-source "$CLIENT_MAC" -p udp -m multiport --dports 4379:4380,27000:27100 -j MARK --set-xmark 0x66/0xff
# iptables -w 5 -t mangle -A CUSTOM_MANGLE -m mac --mac-source "$CLIENT_MAC" -p udp -m multiport --dports 4379:4380,27000:27100 -j ACCEPT
# while iptables -w 5 -t mangle -D PREROUTING -i "$LAN_IF" -j CUSTOM_MANGLE 2>/dev/null; do :; done
# cm_pos=$(iptables -w 5 -t mangle -S PREROUTING | awk '
#     /^-A PREROUTING / {
#         idx++
#         if ($0 ~ /-j (BYPASS_MAC|TG_DIRECT|AI_DIRECT)([[:space:]]|$)/) after = idx + 1
#         if (!first_mark && $0 ~ /-j MARK([[:space:]]|$)/) first_mark = idx
#     }
#     END {
#         if (first_mark && after && after > first_mark) print first_mark
#         else if (after) print after
#         else if (first_mark) print first_mark
#     }
# ' || true)
# if [ -n "${cm_pos:-}" ]; then
#     iptables -w 5 -t mangle -I PREROUTING "$cm_pos" -i "$LAN_IF" -j CUSTOM_MANGLE
# else
#     iptables -w 5 -t mangle -A PREROUTING -i "$LAN_IF" -j CUSTOM_MANGLE
# fi
