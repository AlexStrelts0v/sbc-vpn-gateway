#!/bin/bash
LAN_IF=$(ip route | grep default | awk "{print \$5}" | head -n1)
LAN_IF=${LAN_IF:-eth0}
GW_IP=$(ip -4 route show default dev "$LAN_IF" 2>/dev/null | awk '/via /{print $3; exit}')
GW_IP=${GW_IP:-192.168.0.1}
sysctl -w net.ipv4.ip_forward=1 >/dev/null
ip link set dev wg0 mtu 1280 2>/dev/null || true
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

XRAY_ALL=0
[ -f /etc/wireguard/xray-all.flag ] && XRAY_ALL=1

U="https://www.ipdeny.com/ipblocks/data/countries/ru.zone"
RU_TMP=$(mktemp /tmp/ru.XXXXXX)
RU_CLEAN=$(mktemp /tmp/ru-clean.XXXXXX)
RU_STAGE=""
RU_READY=0
trap 'rm -f "$RU_TMP" "$RU_CLEAN" "$RU_STAGE"' EXIT
if [ "${SKIP_RU_DOWNLOAD:-0}" != "1" ] || [ ! -s /etc/wireguard/ru.zone ]; then
    if curl -4fsSLm10 "$U" -o "$RU_TMP" || curl -4fsSLm10 --interface wg0 "$U" -o "$RU_TMP"; then
        grep -E '^[0-9]{1,3}(\.[0-9]{1,3}){3}/[0-9]{1,2}$' "$RU_TMP" > "$RU_CLEAN" || true
        cnt=$(wc -l < "$RU_CLEAN")
        if [ "${cnt:-0}" -gt 5000 ]; then
            RU_READY=1
        fi
    fi
fi

MALW_IPS=""
if [ -f /etc/wireguard/ai-dns-bypass ]; then
    MALW_IPS=$({ dig +short +time=2 +tries=1 A dns.malw.link @127.0.0.1 2>/dev/null; dig +short +time=2 +tries=1 A dns.malw.link @8.8.8.8 2>/dev/null; } | grep -E '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' | awk '!seen[$0]++')
fi

if [ "${VPN_ROUTE_LOCK_HELD:-0}" != "1" ]; then
    exec 9>/run/vpn-route.lock
    flock -x 9
    export VPN_ROUTE_LOCK_HELD=1
fi
ipset create ai_ips hash:net maxelem 10000 -exist
ipset create ru_ips hash:net maxelem 100000 -exist
ipset create vpn_ips hash:net maxelem 10000 -exist
ipset create vpn_out_ips hash:ip maxelem 1024 -exist
ipset create tg_ips hash:net maxelem 1024 -exist

if [ "$RU_READY" = "1" ] && [ -s "$RU_CLEAN" ]; then
    RU_STAGE=$(mktemp /etc/wireguard/.ru.zone.XXXXXX)
    cp -f "$RU_CLEAN" "$RU_STAGE"
    chmod 644 "$RU_STAGE"
    mv -f "$RU_STAGE" /etc/wireguard/ru.zone
    RU_STAGE=""
fi
rm -f "$RU_TMP" "$RU_CLEAN"
trap - EXIT

ipset flush ru_ips
{
    echo "add ru_ips 10.0.0.0/8 -exist"
    echo "add ru_ips 100.64.0.0/10 -exist"
    echo "add ru_ips 172.16.0.0/12 -exist"
    echo "add ru_ips 192.168.0.0/16 -exist"
    echo "add ru_ips 169.254.0.0/16 -exist"
    echo "add ru_ips 127.0.0.0/8 -exist"
    [ -s /etc/wireguard/ru.zone ] && grep -E '^[0-9]{1,3}(\.[0-9]{1,3}){3}/[0-9]{1,2}$' /etc/wireguard/ru.zone | sed 's/^/add ru_ips /; s/$/ -exist/'
} | ipset restore

ipset flush tg_ips
{
    for net in 91.108.4.0/22 91.108.8.0/22 91.108.12.0/22 91.108.16.0/22 91.108.20.0/22 91.108.56.0/22 149.154.160.0/20 91.105.192.0/23 185.76.151.0/24; do
        echo "add tg_ips $net -exist"
    done
} | ipset restore

ipset flush vpn_out_ips
if [ -f /etc/wireguard/ai-dns-bypass ] && [ -n "$MALW_IPS" ]; then
    while IFS= read -r malw_ip; do
        [ -n "$malw_ip" ] && ipset add vpn_out_ips "$malw_ip" -exist
    done <<< "$MALW_IPS"
fi

iptables -t mangle -F PREROUTING
iptables -t mangle -F OUTPUT
iptables -t mangle -F POSTROUTING
iptables -t mangle -N BYPASS_MAC 2>/dev/null || true
iptables -t mangle -N TG_DIRECT 2>/dev/null || true
iptables -t mangle -N AI_DIRECT 2>/dev/null || true
iptables -t mangle -F TG_DIRECT
iptables -t mangle -F AI_DIRECT
iptables -t mangle -A PREROUTING -m mark --mark 255/0xff -j ACCEPT
iptables -t mangle -A PREROUTING -i "$LAN_IF" -j BYPASS_MAC
if [ "$XRAY_ALL" -eq 0 ]; then
    iptables -t mangle -A PREROUTING -i "$LAN_IF" -j TG_DIRECT
    iptables -t mangle -A PREROUTING -i tailscale+ -j TG_DIRECT
    iptables -t mangle -A PREROUTING -i "$LAN_IF" -j AI_DIRECT
    iptables -t mangle -A PREROUTING -i tailscale+ -j AI_DIRECT
    if [ ! -f /etc/wireguard/tg-via-wg ]; then
        iptables -t mangle -A TG_DIRECT -p tcp -m set --match-set tg_ips dst -j ACCEPT
    fi
    if [ ! -f /etc/wireguard/ai-dns-bypass ]; then
        iptables -t mangle -A AI_DIRECT -p tcp -m set --match-set ai_ips dst -j ACCEPT
    fi
    iptables -t mangle -A PREROUTING -i "$LAN_IF" -m set ! --match-set ru_ips dst -j MARK --set-mark 100
    iptables -t mangle -A PREROUTING -i tailscale+ -m set ! --match-set ru_ips dst -j MARK --set-mark 100
    iptables -t mangle -A PREROUTING -i "$LAN_IF" -m set --match-set vpn_ips dst -j MARK --set-mark 100
    iptables -t mangle -A PREROUTING -i tailscale+ -m set --match-set vpn_ips dst -j MARK --set-mark 100
    for ip in 1.1.1.1 1.0.0.1 8.8.8.8 8.8.4.4; do
        iptables -t mangle -A OUTPUT -m mark ! --mark 255/0xff -p tcp --dport 443 -d "$ip" -j MARK --set-mark 100
    done
    iptables -t mangle -A OUTPUT -m mark ! --mark 255/0xff -p tcp --dport 443 -m set --match-set vpn_out_ips dst -j MARK --set-mark 100
fi
iptables -t mangle -A OUTPUT -m mark ! --mark 255/0xff -m set --match-set tg_ips dst -j MARK --set-mark 100
iptables -t mangle -A POSTROUTING -o wg0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu

iptables -t nat -N BYPASS_MAC 2>/dev/null || true
iptables -t nat -N BYPASS_MAC_DNS 2>/dev/null || true
iptables -t nat -F PREROUTING
iptables -t nat -A PREROUTING -i "$LAN_IF" -j BYPASS_MAC_DNS
if [ -s /run/ag-pause.ts ]; then
    ag_until=$(cat /run/ag-pause.ts 2>/dev/null || true)
    ag_until=${ag_until%%.*}
    now_ts=$(date +%s)
    if [[ "$ag_until" =~ ^[0-9]+$ ]] && [ "$ag_until" -gt "$now_ts" ]; then
        iptables -t nat -A PREROUTING -p udp --dport 53 -j DNAT --to-destination 8.8.8.8:53
        iptables -t nat -A PREROUTING -p tcp --dport 53 -j DNAT --to-destination 8.8.8.8:53
    fi
fi
for i in "$LAN_IF" tailscale+; do
    iptables -t nat -A PREROUTING -i "$i" -p udp --dport 53 -j REDIRECT --to-ports 53
    iptables -t nat -A PREROUTING -i "$i" -p tcp --dport 53 -j REDIRECT --to-ports 53
done
iptables -t nat -A PREROUTING -i "$LAN_IF" -j BYPASS_MAC
if [ "$XRAY_ALL" -eq 1 ]; then
    iptables -t nat -A PREROUTING -m addrtype --dst-type LOCAL -j ACCEPT
    iptables -t nat -A PREROUTING -d 224.0.0.0/4 -j ACCEPT
    for i in "$LAN_IF" tailscale+; do
        iptables -t nat -A PREROUTING -i "$i" -p tcp -m mark ! --mark 255/0xff -m set --match-set tg_ips dst -j REDIRECT --to-ports 12345
        iptables -t nat -A PREROUTING -i "$i" -p tcp -m mark ! --mark 255/0xff -m set --match-set ai_ips dst -j REDIRECT --to-ports 12345
        iptables -t nat -A PREROUTING -i "$i" -p tcp -m mark ! --mark 255/0xff -m set --match-set vpn_ips dst -j REDIRECT --to-ports 12345
        iptables -t nat -A PREROUTING -i "$i" -p tcp -m mark ! --mark 255/0xff -m set ! --match-set ru_ips dst -j REDIRECT --to-ports 12345
    done
else
    if [ ! -f /etc/wireguard/tg-via-wg ]; then
        iptables -t nat -A PREROUTING -i "$LAN_IF" -p tcp -m mark ! --mark 255/0xff -m set --match-set tg_ips dst -j REDIRECT --to-ports 12345
        iptables -t nat -A PREROUTING -i tailscale+ -p tcp -m mark ! --mark 255/0xff -m set --match-set tg_ips dst -j REDIRECT --to-ports 12345
    fi
    if [ ! -f /etc/wireguard/ai-dns-bypass ]; then
        iptables -t nat -A PREROUTING -i "$LAN_IF" -p tcp -m mark ! --mark 255/0xff -m set --match-set ai_ips dst -j REDIRECT --to-ports 12345
        iptables -t nat -A PREROUTING -i tailscale+ -p tcp -m mark ! --mark 255/0xff -m set --match-set ai_ips dst -j REDIRECT --to-ports 12345
    fi
fi

iptables -t mangle -F BYPASS_MAC
iptables -t nat -F BYPASS_MAC
iptables -t nat -F BYPASS_MAC_DNS
iptables -t filter -N BYPASS_MAC 2>/dev/null || true
iptables -t filter -F BYPASS_MAC
if [ -s /etc/wireguard/bypass-macs.txt ]; then
    while IFS= read -r mac; do
        iptables -t mangle -A BYPASS_MAC -m mac --mac-source "$mac" -j ACCEPT
        iptables -t nat -A BYPASS_MAC -m mac --mac-source "$mac" -j ACCEPT
        iptables -t nat -A BYPASS_MAC_DNS -p udp --dport 53 -m mac --mac-source "$mac" -j DNAT --to-destination "${GW_IP}:53"
        iptables -t nat -A BYPASS_MAC_DNS -p tcp --dport 53 -m mac --mac-source "$mac" -j DNAT --to-destination "${GW_IP}:53"
        iptables -t filter -A BYPASS_MAC -m mac --mac-source "$mac" -j ACCEPT
    done < <(sed 's/#.*//; s/[[:space:]]//g' /etc/wireguard/bypass-macs.txt | grep -Eix '([0-9a-f]{2}:){5}[0-9a-f]{2}' | tr 'A-F' 'a-f' | awk '!seen[$0]++')
fi

while iptables -t nat -D POSTROUTING -o wg0 -j MASQUERADE 2>/dev/null; do :; done
while iptables -t nat -D POSTROUTING -o "$LAN_IF" -j MASQUERADE 2>/dev/null; do :; done
if iptables -t nat -L ts-postrouting -n >/dev/null 2>&1; then
    iptables -t nat -C POSTROUTING -j ts-postrouting 2>/dev/null || iptables -t nat -I POSTROUTING 1 -j ts-postrouting
fi
iptables -t nat -A POSTROUTING -o wg0 -j MASQUERADE
iptables -t nat -A POSTROUTING -o "$LAN_IF" -j MASQUERADE

while iptables -D INPUT -i wg0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null; do :; done
while iptables -D INPUT -i wg0 -j DROP 2>/dev/null; do :; done
iptables -A INPUT -i wg0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A INPUT -i wg0 -j DROP

iptables -N TS_ISOLATE 2>/dev/null || true
iptables -F TS_ISOLATE
while iptables -D FORWARD -j TS_ISOLATE 2>/dev/null; do :; done
iptables -A TS_ISOLATE -i tailscale+ -p udp --dport 443 -m set ! --match-set ru_ips dst -j REJECT --reject-with icmp-port-unreachable
iptables -A TS_ISOLATE -i tailscale+ -p tcp --dport 853 -j REJECT --reject-with tcp-reset
iptables -A TS_ISOLATE -i tailscale+ -p udp --dport 853 -j REJECT --reject-with icmp-port-unreachable
if [ "$XRAY_ALL" -eq 1 ]; then
    iptables -A TS_ISOLATE -i tailscale+ -p udp -m multiport ! --dports 53,123 -m set ! --match-set ru_ips dst ! -d 224.0.0.0/4 -j REJECT --reject-with icmp-port-unreachable
fi
iptables -A TS_ISOLATE -i tailscale+ -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
for net in 192.168.0.0/16 10.0.0.0/8 172.16.0.0/12 169.254.0.0/16; do
    iptables -A TS_ISOLATE -i tailscale+ -d "$net" -j REJECT --reject-with icmp-admin-prohibited
done

iptables -F FORWARD
iptables -A FORWARD -p udp --dport 443 -j REJECT --reject-with icmp-port-unreachable
iptables -A FORWARD -p tcp --dport 853 -j REJECT --reject-with tcp-reset
iptables -A FORWARD -p udp --dport 853 -j REJECT --reject-with icmp-port-unreachable
iptables -A FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
iptables -A FORWARD -i wg0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A FORWARD -i wg0 -j DROP
iptables -A FORWARD -i "$LAN_IF" -j BYPASS_MAC
if [ "$XRAY_ALL" -eq 1 ]; then
    for i in "$LAN_IF" tailscale+; do
        iptables -A FORWARD -i "$i" -p udp -m multiport ! --dports 53,123 -m set ! --match-set ru_ips dst ! -d 224.0.0.0/4 -j REJECT --reject-with icmp-port-unreachable
    done
fi
if iptables -L ts-forward -n >/dev/null 2>&1; then
    iptables -A FORWARD -j ts-forward
fi
iptables -A FORWARD -j ACCEPT
iptables -I FORWARD 1 -j TS_ISOLATE

if command -v ip6tables >/dev/null 2>&1; then
    ip6tables -N TS_ISOLATE6 2>/dev/null || true
    ip6tables -F TS_ISOLATE6
    while ip6tables -D FORWARD -j TS_ISOLATE6 2>/dev/null; do :; done
    ip6tables -A TS_ISOLATE6 -i tailscale+ -o "$LAN_IF" -j REJECT --reject-with icmp6-adm-prohibited
    ip6tables -I FORWARD 1 -j TS_ISOLATE6
fi

if ip -4 rule show | grep -qE 'lookup 200([[:space:]]|$)'; then
    while ip -4 rule del lookup 200 2>/dev/null; do :; done
fi
fw_cnt=$(ip -4 rule show | grep -cE 'fwmark 0x64 lookup 100([[:space:]]|$)' || true)
if [ "$fw_cnt" -ne 1 ]; then
    while ip -4 rule del fwmark 100 table 100 2>/dev/null; do :; done
    ip rule add fwmark 100 table 100
fi
oif_cnt=$(ip -4 rule show | grep -cE 'oif wg0 lookup 100([[:space:]]|$)' || true)
if [ "$oif_cnt" -ne 1 ]; then
    while ip -4 rule del oif wg0 table 100 2>/dev/null; do :; done
    ip rule add oif wg0 table 100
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
[ -f /etc/sysctl.d/99-net-tune.conf ] && sysctl -p /etc/sysctl.d/99-net-tune.conf >/dev/null 2>&1 || true
for i in "$LAN_IF"; do tc qdisc replace dev "$i" root fq_codel 2>/dev/null || true; done; echo -1 > /sys/module/usbcore/parameters/autosuspend 2>/dev/null || true
[ -f /etc/wireguard/custom.sh ] && . /etc/wireguard/custom.sh
