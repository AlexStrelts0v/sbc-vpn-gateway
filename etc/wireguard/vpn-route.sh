#!/bin/bash
set -euo pipefail
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

LAN_IF=$(ip -4 route show default 2>/dev/null | awk 'NR==1 {for (i = 1; i <= NF; i++) if ($i == "dev") dev = $(i + 1)} END {if (dev) print dev}' || true)
LAN_IF=${LAN_IF:-eth0}
GW_IP=$(ip -4 route show default dev "$LAN_IF" 2>/dev/null | awk '!gw {for (i = 1; i <= NF; i++) if ($i == "via") gw = $(i + 1)} END {if (gw) print gw}' || true)
GW_IP=${GW_IP:-192.168.0.1}
sysctl -w net.ipv4.ip_forward=1 >/dev/null
ip link set dev wg0 mtu 1280 2>/dev/null || true

XRAY_ALL=0
if [ -f /etc/wireguard/xray-all.flag ]; then
    XRAY_ALL=1
fi

filter_valid_cidrs() {
    tr -d '\r' | awk '
        function valid_octet(o) {
            return (o ~ /^(0|[1-9][0-9]{0,2})$/ && o + 0 <= 255)
        }
        /^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\/[0-9]{1,2}$/ {
            split($0, p, "/")
            if (p[2] !~ /^([89]|[12][0-9]|3[0-2])$/) next
            split(p[1], o, ".")
            if (valid_octet(o[1]) && valid_octet(o[2]) && valid_octet(o[3]) && valid_octet(o[4])) {
                print $0
            }
        }
    '
}

U="https://www.ipdeny.com/ipblocks/data/countries/ru.zone"
RU_ZONE_FILE="/etc/wireguard/ru.zone"
RU_ZONE_STATUS="/run/ru-zone.status"
RU_TMP=""
RU_CLEAN=""
RU_STAGE=""
RU_STATUS_TMP=""
RU_READY=0
RU_UPDATE_ATTEMPTED=0
RU_UPDATE_ERR=""
RU_COUNT=0
trap 'rm -f "${RU_TMP:-}" "${RU_CLEAN:-}" "${RU_STAGE:-}" "${RU_STATUS_TMP:-}"' EXIT

write_ru_zone_status() {
    local st="$1"
    local cnt="${2:-0}"
    local now_ts
    now_ts=$(date +%s)
    RU_STATUS_TMP=$(mktemp /run/.ru-zone.status.XXXXXX 2>/dev/null || true)
    if [ -n "$RU_STATUS_TMP" ]; then
        printf 'ts=%s status=%s count=%s\n' "$now_ts" "$st" "$cnt" > "$RU_STATUS_TMP"
        chmod 644 "$RU_STATUS_TMP"
        mv -f "$RU_STATUS_TMP" "$RU_ZONE_STATUS"
        RU_STATUS_TMP=""
    fi
}

log_ru_zone() {
    local msg="$1"
    echo "$msg" >&2
    if command -v logger >/dev/null 2>&1; then
        logger -t ru-zone "$msg" || true
    fi
}

if [ "${SKIP_RU_DOWNLOAD:-0}" = "1" ]; then
    if [ ! -s "$RU_ZONE_FILE" ]; then
        log_ru_zone "WARN: SKIP_RU_DOWNLOAD=1 и $RU_ZONE_FILE отсутствует/пуст; пропуск загрузки"
    fi
elif [ "${UPDATE_RU_ZONE:-0}" = "1" ] || [ ! -s "$RU_ZONE_FILE" ]; then
    RU_UPDATE_ATTEMPTED=1
    RU_TMP=$(mktemp /tmp/ru.XXXXXX)
    RU_CLEAN=$(mktemp /tmp/ru-clean.XXXXXX)
    if curl -4fsSLm10 --proto '=https' --proto-redir '=https' --max-filesize 5M "$U" -o "$RU_TMP" || curl -4fsSLm10 --proto '=https' --proto-redir '=https' --max-filesize 5M --interface wg0 "$U" -o "$RU_TMP"; then
        filter_valid_cidrs < "$RU_TMP" > "$RU_CLEAN" || true
        cnt=$(wc -l < "$RU_CLEAN" | tr -d '[:space:]')
        if [ "${cnt:-0}" -gt 5000 ]; then
            RU_READY=1
            RU_COUNT="$cnt"
        else
            RU_UPDATE_ERR="invalid line count (${cnt:-0} <= 5000)"
            log_ru_zone "ERROR: ru.zone validation failed: $RU_UPDATE_ERR"
        fi
    else
        RU_UPDATE_ERR="download failed"
        log_ru_zone "ERROR: failed to download ru.zone"
    fi
fi

if [ "${VPN_ROUTE_LOCK_HELD:-0}" != "1" ]; then
    exec 9>/run/vpn-route.lock
    flock -x 9
    export VPN_ROUTE_LOCK_HELD=1
fi
ipset create ai_ips hash:net maxelem 10000 -exist
ipset create ru_ips hash:net maxelem 100000 -exist
ipset create vpn_ips hash:net maxelem 10000 -exist
ipset create tg_ips hash:net maxelem 1024 -exist

if [ "$RU_READY" = "1" ] && [ -s "$RU_CLEAN" ]; then
    if [ ! -f "$RU_ZONE_FILE" ] || ! cmp -s "$RU_CLEAN" "$RU_ZONE_FILE"; then
        RU_STAGE=$(mktemp /etc/wireguard/.ru.zone.XXXXXX)
        cp -f "$RU_CLEAN" "$RU_STAGE"
        chmod 644 "$RU_STAGE"
        mv -f "$RU_STAGE" "$RU_ZONE_FILE"
        RU_STAGE=""
        if [ "${UPDATE_RU_ZONE:-0}" = "1" ] || [ "$RU_UPDATE_ATTEMPTED" = "1" ]; then
            write_ru_zone_status "updated" "$RU_COUNT"
        fi
    elif [ "${UPDATE_RU_ZONE:-0}" = "1" ] || [ "$RU_UPDATE_ATTEMPTED" = "1" ]; then
        write_ru_zone_status "unchanged" "$RU_COUNT"
    fi
elif [ "$RU_UPDATE_ATTEMPTED" = "1" ]; then
    existing_cnt=0
    if [ -s "$RU_ZONE_FILE" ]; then
        existing_cnt=$(wc -l < "$RU_ZONE_FILE" | tr -d '[:space:]')
    fi
    write_ru_zone_status "error" "${existing_cnt:-0}"
fi
rm -f "${RU_TMP:-}" "${RU_CLEAN:-}"
RU_TMP=""
RU_CLEAN=""

ipset destroy ru_ips_new 2>/dev/null || true
ipset create ru_ips_new hash:net maxelem 100000
{
    echo "add ru_ips_new 10.0.0.0/8 -exist"
    echo "add ru_ips_new 100.64.0.0/10 -exist"
    echo "add ru_ips_new 172.16.0.0/12 -exist"
    echo "add ru_ips_new 192.168.0.0/16 -exist"
    echo "add ru_ips_new 169.254.0.0/16 -exist"
    echo "add ru_ips_new 127.0.0.0/8 -exist"
    if [ -s /etc/wireguard/ru.zone ]; then
        filter_valid_cidrs < /etc/wireguard/ru.zone | sed 's/^/add ru_ips_new /; s/$/ -exist/'
    fi
} | ipset restore
ipset swap ru_ips_new ru_ips
ipset destroy ru_ips_new

ipset flush tg_ips
{
    for net in 91.108.4.0/22 91.108.8.0/22 91.108.12.0/22 91.108.16.0/22 91.108.20.0/22 91.108.56.0/22 149.154.160.0/20 91.105.192.0/23 185.76.151.0/24; do
        echo "add tg_ips $net -exist"
    done
} | ipset restore

iptables -w 5 -t mangle -F PREROUTING
iptables -w 5 -t mangle -F OUTPUT
iptables -w 5 -t mangle -F POSTROUTING
iptables -w 5 -t mangle -N BYPASS_MAC 2>/dev/null || true
iptables -w 5 -t mangle -N TG_DIRECT 2>/dev/null || true
iptables -w 5 -t mangle -N AI_DIRECT 2>/dev/null || true
iptables -w 5 -t mangle -F TG_DIRECT
iptables -w 5 -t mangle -F AI_DIRECT
iptables -w 5 -t mangle -A PREROUTING -m mark --mark 255/0xff -j ACCEPT
iptables -w 5 -t mangle -A PREROUTING -i "$LAN_IF" -j BYPASS_MAC
if [ "$XRAY_ALL" -eq 0 ]; then
    iptables -w 5 -t mangle -A PREROUTING -i "$LAN_IF" -j TG_DIRECT
    iptables -w 5 -t mangle -A PREROUTING -i tailscale+ -j TG_DIRECT
    iptables -w 5 -t mangle -A PREROUTING -i "$LAN_IF" -j AI_DIRECT
    iptables -w 5 -t mangle -A PREROUTING -i tailscale+ -j AI_DIRECT
    if [ ! -f /etc/wireguard/tg-via-wg ]; then
        iptables -w 5 -t mangle -A TG_DIRECT -p tcp -m set --match-set tg_ips dst -j ACCEPT
    fi
    iptables -w 5 -t mangle -A AI_DIRECT -p tcp -m set --match-set ai_ips dst -j ACCEPT
    iptables -w 5 -t mangle -A PREROUTING -i "$LAN_IF" -m set ! --match-set ru_ips dst -j MARK --set-mark 100
    iptables -w 5 -t mangle -A PREROUTING -i tailscale+ -m set ! --match-set ru_ips dst -j MARK --set-mark 100
    iptables -w 5 -t mangle -A PREROUTING -i "$LAN_IF" -m set --match-set vpn_ips dst -j MARK --set-mark 100
    iptables -w 5 -t mangle -A PREROUTING -i tailscale+ -m set --match-set vpn_ips dst -j MARK --set-mark 100
    for ip in 1.1.1.1 1.0.0.1 8.8.8.8 8.8.4.4; do
        iptables -w 5 -t mangle -A OUTPUT -m mark ! --mark 255/0xff -p tcp --dport 443 -d "$ip" -j MARK --set-mark 100
    done
fi
iptables -w 5 -t mangle -A OUTPUT -m mark ! --mark 255/0xff -m set --match-set tg_ips dst -j MARK --set-mark 100
iptables -w 5 -t mangle -A POSTROUTING -o wg0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu

iptables -w 5 -t nat -N BYPASS_MAC 2>/dev/null || true
iptables -w 5 -t nat -N BYPASS_MAC_DNS 2>/dev/null || true
iptables -w 5 -t nat -F PREROUTING
iptables -w 5 -t nat -A PREROUTING -i "$LAN_IF" -j BYPASS_MAC_DNS
if [ -s /run/ag-pause.ts ]; then
    ag_until=$(cat /run/ag-pause.ts 2>/dev/null || true)
    ag_until=${ag_until%%.*}
    now_ts=$(date +%s)
    if [[ "$ag_until" =~ ^[0-9]+$ ]] && [ "$ag_until" -gt "$now_ts" ]; then
        iptables -w 5 -t nat -A PREROUTING -i "$LAN_IF" -p udp --dport 53 -j DNAT --to-destination 8.8.8.8:53
        iptables -w 5 -t nat -A PREROUTING -i "$LAN_IF" -p tcp --dport 53 -j DNAT --to-destination 8.8.8.8:53
    fi
fi
for i in "$LAN_IF" tailscale+; do
    iptables -w 5 -t nat -A PREROUTING -i "$i" -p udp --dport 53 -j REDIRECT --to-ports 53
    iptables -w 5 -t nat -A PREROUTING -i "$i" -p tcp --dport 53 -j REDIRECT --to-ports 53
done
iptables -w 5 -t nat -A PREROUTING -i "$LAN_IF" -j BYPASS_MAC
if [ "$XRAY_ALL" -eq 1 ]; then
    iptables -w 5 -t nat -A PREROUTING -m addrtype --dst-type LOCAL -j ACCEPT
    iptables -w 5 -t nat -A PREROUTING -d 224.0.0.0/4 -j ACCEPT
    for i in "$LAN_IF" tailscale+; do
        iptables -w 5 -t nat -A PREROUTING -i "$i" -p tcp -m mark ! --mark 255/0xff -m set --match-set tg_ips dst -j REDIRECT --to-ports 12345
        iptables -w 5 -t nat -A PREROUTING -i "$i" -p tcp -m mark ! --mark 255/0xff -m set --match-set ai_ips dst -j REDIRECT --to-ports 12345
        iptables -w 5 -t nat -A PREROUTING -i "$i" -p tcp -m mark ! --mark 255/0xff -m set --match-set vpn_ips dst -j REDIRECT --to-ports 12345
        iptables -w 5 -t nat -A PREROUTING -i "$i" -p tcp -m mark ! --mark 255/0xff -m set ! --match-set ru_ips dst -j REDIRECT --to-ports 12345
    done
else
    if [ ! -f /etc/wireguard/tg-via-wg ]; then
        iptables -w 5 -t nat -A PREROUTING -i "$LAN_IF" -p tcp -m mark ! --mark 255/0xff -m set --match-set tg_ips dst -j REDIRECT --to-ports 12345
        iptables -w 5 -t nat -A PREROUTING -i tailscale+ -p tcp -m mark ! --mark 255/0xff -m set --match-set tg_ips dst -j REDIRECT --to-ports 12345
    fi
    iptables -w 5 -t nat -A PREROUTING -i "$LAN_IF" -p tcp -m mark ! --mark 255/0xff -m set --match-set ai_ips dst -j REDIRECT --to-ports 12345
    iptables -w 5 -t nat -A PREROUTING -i tailscale+ -p tcp -m mark ! --mark 255/0xff -m set --match-set ai_ips dst -j REDIRECT --to-ports 12345
fi

iptables -w 5 -t mangle -F BYPASS_MAC
iptables -w 5 -t nat -F BYPASS_MAC
iptables -w 5 -t nat -F BYPASS_MAC_DNS
iptables -w 5 -t filter -N BYPASS_MAC 2>/dev/null || true
iptables -w 5 -t filter -F BYPASS_MAC
if [ -s /etc/wireguard/bypass-macs.txt ]; then
    while IFS= read -r mac; do
        if [ -n "$mac" ]; then
            iptables -w 5 -t mangle -A BYPASS_MAC -m mac --mac-source "$mac" -j ACCEPT
            iptables -w 5 -t nat -A BYPASS_MAC -m mac --mac-source "$mac" -j ACCEPT
            iptables -w 5 -t nat -A BYPASS_MAC_DNS -p udp --dport 53 -m mac --mac-source "$mac" -j DNAT --to-destination "${GW_IP}:53"
            iptables -w 5 -t nat -A BYPASS_MAC_DNS -p tcp --dport 53 -m mac --mac-source "$mac" -j DNAT --to-destination "${GW_IP}:53"
            iptables -w 5 -t filter -A BYPASS_MAC -m mac --mac-source "$mac" -j ACCEPT
        fi
    done < <(awk '{sub(/#.*/, ""); gsub(/[[:space:]]/, ""); m=tolower($0); if (m ~ /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/ && !seen[m]++) print m}' /etc/wireguard/bypass-macs.txt)
fi

while iptables -w 5 -t nat -D POSTROUTING -o wg0 -j MASQUERADE 2>/dev/null; do :; done
while iptables -w 5 -t nat -D POSTROUTING -o "$LAN_IF" -j MASQUERADE 2>/dev/null; do :; done
if iptables -w 5 -t nat -L ts-postrouting -n >/dev/null 2>&1; then
    iptables -w 5 -t nat -C POSTROUTING -j ts-postrouting 2>/dev/null || iptables -w 5 -t nat -I POSTROUTING 1 -j ts-postrouting
fi
iptables -w 5 -t nat -A POSTROUTING -o wg0 -j MASQUERADE
iptables -w 5 -t nat -A POSTROUTING -o "$LAN_IF" -j MASQUERADE

while iptables -w 5 -D INPUT -p tcp --dport 12345 -m conntrack ! --ctstate DNAT -j REJECT --reject-with tcp-reset 2>/dev/null; do :; done
while iptables -w 5 -D INPUT -i wg0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null; do :; done
while iptables -w 5 -D INPUT -i wg0 -j DROP 2>/dev/null; do :; done
iptables -w 5 -I INPUT 1 -p tcp --dport 12345 -m conntrack ! --ctstate DNAT -j REJECT --reject-with tcp-reset
iptables -w 5 -A INPUT -i wg0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -w 5 -A INPUT -i wg0 -j DROP

iptables -w 5 -N TS_ISOLATE 2>/dev/null || true
iptables -w 5 -F TS_ISOLATE
iptables -w 5 -A TS_ISOLATE -i tailscale+ -p udp --dport 443 -m set ! --match-set ru_ips dst -j REJECT --reject-with icmp-port-unreachable
iptables -w 5 -A TS_ISOLATE -i tailscale+ -p tcp --dport 853 -j REJECT --reject-with tcp-reset
iptables -w 5 -A TS_ISOLATE -i tailscale+ -p udp --dport 853 -j REJECT --reject-with icmp-port-unreachable
if [ "$XRAY_ALL" -eq 1 ]; then
    iptables -w 5 -A TS_ISOLATE -i tailscale+ -p udp -m multiport ! --dports 53,123 -m set ! --match-set ru_ips dst ! -d 224.0.0.0/4 -j REJECT --reject-with icmp-port-unreachable
fi
iptables -w 5 -A TS_ISOLATE -i tailscale+ -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
for net in 192.168.0.0/16 10.0.0.0/8 172.16.0.0/12 169.254.0.0/16; do
    iptables -w 5 -A TS_ISOLATE -i tailscale+ -d "$net" -j REJECT --reject-with icmp-admin-prohibited
done

iptables -w 5 -N VPN_FORWARD 2>/dev/null || true
iptables -w 5 -F VPN_FORWARD
iptables -w 5 -A VPN_FORWARD -p udp --dport 443 -j REJECT --reject-with icmp-port-unreachable
iptables -w 5 -A VPN_FORWARD -p tcp --dport 853 -j REJECT --reject-with tcp-reset
iptables -w 5 -A VPN_FORWARD -p udp --dport 853 -j REJECT --reject-with icmp-port-unreachable
iptables -w 5 -A VPN_FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
iptables -w 5 -A VPN_FORWARD -i wg0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -w 5 -A VPN_FORWARD -i wg0 -j DROP
iptables -w 5 -A VPN_FORWARD -i "$LAN_IF" -j BYPASS_MAC
if [ "$XRAY_ALL" -eq 1 ]; then
    for i in "$LAN_IF" tailscale+; do
        iptables -w 5 -A VPN_FORWARD -i "$i" -p udp -m multiport ! --dports 53,123 -m set ! --match-set ru_ips dst ! -d 224.0.0.0/4 -j REJECT --reject-with icmp-port-unreachable
    done
fi

while iptables -w 5 -D FORWARD -p udp --dport 443 -j REJECT --reject-with icmp-port-unreachable 2>/dev/null; do :; done
while iptables -w 5 -D FORWARD -p tcp --dport 853 -j REJECT --reject-with tcp-reset 2>/dev/null; do :; done
while iptables -w 5 -D FORWARD -p udp --dport 853 -j REJECT --reject-with icmp-port-unreachable 2>/dev/null; do :; done
while iptables -w 5 -D FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null; do :; done
while iptables -w 5 -D FORWARD -i wg0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null; do :; done
while iptables -w 5 -D FORWARD -i wg0 -j DROP 2>/dev/null; do :; done
while iptables -w 5 -D FORWARD -i "$LAN_IF" -j BYPASS_MAC 2>/dev/null; do :; done
for i in "$LAN_IF" tailscale+; do
    while iptables -w 5 -D FORWARD -i "$i" -p udp -m multiport ! --dports 53,123 -m set ! --match-set ru_ips dst ! -d 224.0.0.0/4 -j REJECT --reject-with icmp-port-unreachable 2>/dev/null; do :; done
done

while iptables -w 5 -D FORWARD -j TS_ISOLATE 2>/dev/null; do :; done
while iptables -w 5 -D FORWARD -j VPN_FORWARD 2>/dev/null; do :; done
while iptables -w 5 -D FORWARD -j ACCEPT 2>/dev/null; do :; done
if iptables -w 5 -L ts-forward -n >/dev/null 2>&1; then
    iptables -w 5 -C FORWARD -j ts-forward 2>/dev/null || iptables -w 5 -A FORWARD -j ts-forward
fi
iptables -w 5 -A FORWARD -j ACCEPT
iptables -w 5 -I FORWARD 1 -j VPN_FORWARD
iptables -w 5 -I FORWARD 1 -j TS_ISOLATE

if command -v ip6tables >/dev/null 2>&1; then
    ip6tables -w 5 -N TS_ISOLATE6 2>/dev/null || true
    ip6tables -w 5 -F TS_ISOLATE6
    ip6tables -w 5 -A TS_ISOLATE6 -i tailscale+ -o "$LAN_IF" -j REJECT --reject-with icmp6-adm-prohibited
    while ip6tables -w 5 -D FORWARD -j TS_ISOLATE6 2>/dev/null; do :; done
    ip6tables -w 5 -I FORWARD 1 -j TS_ISOLATE6
fi

if ip -4 rule show | grep -E 'lookup 200([[:space:]]|$)' >/dev/null; then
    while ip -4 rule del lookup 200 2>/dev/null; do :; done
fi
fw_total=$(ip -4 rule show | grep -cE 'fwmark 0x64 lookup 100([[:space:]]|$)' || true)
fw_pref=$(ip -4 rule show | grep -cE '^5102:[[:space:]].*fwmark 0x64 lookup 100([[:space:]]|$)' || true)
if [ "$fw_total" -ne 1 ] || [ "$fw_pref" -ne 1 ]; then
    while ip -4 rule del fwmark 100 table 100 2>/dev/null; do :; done
    ip rule add fwmark 100 table 100 pref 5102
fi
oif_total=$(ip -4 rule show | grep -cE 'oif wg0 lookup 100([[:space:]]|$)' || true)
oif_pref=$(ip -4 rule show | grep -cE '^5101:[[:space:]].*oif wg0 lookup 100([[:space:]]|$)' || true)
if [ "$oif_total" -ne 1 ] || [ "$oif_pref" -ne 1 ]; then
    while ip -4 rule del oif wg0 table 100 2>/dev/null; do :; done
    ip rule add oif wg0 table 100 pref 5101
fi
WG_IP=$(ip -4 addr show dev wg0 2>/dev/null | awk '/inet /{split($2,a,"/"); print a[1]; exit}' || true)
while IFS= read -r stale_from; do
    stale_ip="${stale_from%/32}"
    if [ -n "$stale_from" ] && { [ -z "$WG_IP" ] || [ "$stale_ip" != "$WG_IP" ]; }; then
        while ip -4 rule del from "$stale_from" table 100 2>/dev/null; do :; done
    fi
done < <(ip -4 rule show | awk '/lookup 100([[:space:]]|$)/ && /from / {for (i = 1; i <= NF; i++) if ($i == "from" && $(i + 1) != "all") print $(i + 1)}' || true)
if [ -n "$WG_IP" ]; then
    src_total=$(ip -4 rule show | awk -v ip="$WG_IP" '($0 ~ /lookup 100([[:space:]]|$)/) {for (i = 1; i <= NF; i++) if ($i == "from" && ($(i + 1) == ip || $(i + 1) == ip "/32")) c++} END {print c + 0}')
    src_pref=$(ip -4 rule show | awk -v ip="$WG_IP" '($1 == "5100:") && ($0 ~ /lookup 100([[:space:]]|$)/) {for (i = 1; i <= NF; i++) if ($i == "from" && ($(i + 1) == ip || $(i + 1) == ip "/32")) c++} END {print c + 0}')
    if [ "$src_total" -ne 1 ] || [ "$src_pref" -ne 1 ]; then
        while ip -4 rule del from "${WG_IP}/32" table 100 2>/dev/null; do :; done
        ip rule add from "${WG_IP}/32" table 100 pref 5100
    fi
fi
ip route replace blackhole default metric 1000 table 100
ip route del default dev wg0 metric 0 table 100 2>/dev/null || true
if ip link show dev wg0 >/dev/null 2>&1; then
    ip route replace default dev wg0 metric 100 table 100
else
    ip route del default dev wg0 metric 100 table 100 2>/dev/null || true
fi
ip route del 149.154.160.0/20 dev wg0 2>/dev/null || true
ip route del 91.108.4.0/22 dev wg0 2>/dev/null || true
if [ -f /etc/sysctl.d/99-net-tune.conf ]; then
    sysctl -p /etc/sysctl.d/99-net-tune.conf >/dev/null 2>&1 || true
fi
tc qdisc replace dev "$LAN_IF" root fq_codel 2>/dev/null || true
echo -1 > /sys/module/usbcore/parameters/autosuspend 2>/dev/null || true
if [ -f /etc/wireguard/custom.sh ]; then
    . /etc/wireguard/custom.sh
fi
