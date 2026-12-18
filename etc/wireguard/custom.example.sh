#!/bin/bash
# Дополнительные правила маршрутизации (подключается из /etc/wireguard/vpn-route.sh)
# Скопируйте в /etc/wireguard/custom.sh и раскомментируйте нужные секции.

LAN_IF="${LAN_IF:-$(ip route | awk '/^default /{print $5; exit}')}"
LAN_IF="${LAN_IF:-eth0}"
CLIENT_IP="192.168.0.100"

# Пример: прямой обход wg0 для игровых UDP-портов выбранного ПК (ACCEPT до MARK 100)
# iptables -w 5 -t mangle -C PREROUTING -i "$LAN_IF" -s "$CLIENT_IP" -p udp -m multiport --dports 3478,4379:4380,27000:27100 -j ACCEPT 2>/dev/null || \
#     iptables -w 5 -t mangle -I PREROUTING 1 -i "$LAN_IF" -s "$CLIENT_IP" -p udp -m multiport --dports 3478,4379:4380,27000:27100 -j ACCEPT
