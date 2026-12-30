#!/bin/bash
set -euo pipefail
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

FLUSH_CONNTRACK="${FLUSH_CONNTRACK:-0}"
FLUSH_ONLY=0
for arg in "$@"; do
    case "$arg" in
        --flush-conntrack) FLUSH_CONNTRACK=1 ;;
        --flush-only) FLUSH_ONLY=1 ;;
    esac
done

# BEGIN GENERATED: ip_validate
_is_valid_ipv4() {
    local ip="$1" o1 o2 o3 o4 o
    [[ "$ip" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] || return 1
    o1="${BASH_REMATCH[1]}"
    o2="${BASH_REMATCH[2]}"
    o3="${BASH_REMATCH[3]}"
    o4="${BASH_REMATCH[4]}"
    for o in "$o1" "$o2" "$o3" "$o4"; do
        if [[ "$o" =~ ^0[0-9] ]] || [ "$o" -gt 255 ]; then
            return 1
        fi
    done
    [ "$ip" != "0.0.0.0" ] && [ "$ip" != "255.255.255.255" ]
}

_is_valid_ipv4_cidr() {
    local cidr="$1" ip prefix
    [[ "$cidr" == */* ]] || return 1
    ip="${cidr%/*}"
    prefix="${cidr#*/}"
    [[ "$prefix" =~ ^([89]|[12][0-9]|3[0-2])$ ]] || return 1
    _is_valid_ipv4 "$ip"
}
# END GENERATED: ip_validate

# BEGIN GENERATED: net_route_detect
_detect_default_route_if() {
    command -v ip >/dev/null 2>&1 || return 0
    ip -4 route show default 2>/dev/null | awk '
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
    ' || true
}

_detect_default_route_if_gw() {
    command -v ip >/dev/null 2>&1 || return 0
    ip -4 route show default 2>/dev/null | awk '
        {
            dev = ""; via = ""
            for (i = 1; i <= NF; i++) {
                if ($i == "dev" && i + 1 <= NF) dev = $(i + 1)
                if ($i == "via" && i + 1 <= NF) via = $(i + 1)
            }
            if (dev == "" || dev ~ /^(wg|tailscale|tun|lo)/) next
            if (via != "") { print dev " " via; found = 1; exit }
            if (!fallback) fallback = dev " "
        }
        END { if (!found && fallback) print fallback }
    ' || true
}

_detect_default_route_gw() {
    local dev="${1:-}"
    command -v ip >/dev/null 2>&1 || return 0
    if [ -n "$dev" ]; then
        ip -4 route show default dev "$dev" 2>/dev/null | awk '!gw {for (i = 1; i <= NF; i++) if ($i == "via" && i + 1 <= NF) gw = $(i + 1)} END {if (gw) print gw}' || true
    else
        ip -4 route show default 2>/dev/null | awk '!gw {for (i = 1; i <= NF; i++) if ($i == "via" && i + 1 <= NF) gw = $(i + 1)} END {if (gw) print gw}' || true
    fi
}
# END GENERATED: net_route_detect

_load_install_env() {
    local env_file="/etc/vpnpi/install.env"
    local k v
    [ -f "$env_file" ] || return 0
    while IFS='=' read -r k v || [ -n "${k:-}" ]; do
        k="${k%$'\r'}"
        v="${v%$'\r'}"
        k="${k#"${k%%[![:space:]]*}"}"
        k="${k%"${k##*[![:space:]]}"}"
        [ -n "$k" ] || continue
        case "$k" in
            \#*) continue ;;
        esac
        v="${v#"${v%%[![:space:]]*}"}"
        v="${v%"${v##*[![:space:]]}"}"
        if [ "${#v}" -ge 2 ]; then
            if [ "${v:0:1}" = '"' ] && [ "${v: -1}" = '"' ]; then
                v="${v:1:${#v}-2}"
            elif [ "${v:0:1}" = "'" ] && [ "${v: -1}" = "'" ]; then
                v="${v:1:${#v}-2}"
            fi
        fi
        case "$k" in
            LAN_IF)
                if [ -n "$v" ] && [[ "$v" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,14}$ ]]; then
                    ENV_LAN_IF="$v"
                fi
                ;;
            GW_IP)
                if [ -n "$v" ] && _is_valid_ipv4 "$v"; then
                    ENV_GW_IP="$v"
                fi
                ;;
            LAN_IP)
                if [ -n "$v" ] && _is_valid_ipv4 "$v"; then
                    LAN_IP="$v"
                fi
                ;;
            LAN_CIDR)
                if [ -n "$v" ] && _is_valid_ipv4_cidr "$v"; then
                    LAN_CIDR="$v"
                fi
                ;;
            VPNPI_PROFILE)
                case "$v" in
                    low-mem|standard) VPNPI_PROFILE="$v" ;;
                esac
                ;;
        esac
    done < "$env_file"
}

ENV_LAN_IF=""
ENV_GW_IP=""
LAN_IP=""
LAN_CIDR=""
VPNPI_PROFILE="low-mem"
LAN_IF="eth0"
GW_IP="192.168.0.1"
XRAY_ALL=0
if [ "$FLUSH_ONLY" -eq 0 ]; then
    _load_install_env
    if [ -n "$ENV_LAN_IF" ]; then
        LAN_IF="$ENV_LAN_IF"
    else
        LAN_IF=$(_detect_default_route_if || true)
        LAN_IF=${LAN_IF:-eth0}
    fi
    if [ -n "$ENV_GW_IP" ]; then
        GW_IP="$ENV_GW_IP"
    else
        GW_IP=$(_detect_default_route_gw "$LAN_IF" || true)
        GW_IP=${GW_IP:-192.168.0.1}
    fi
    if [ ! -d "/sys/class/net/${LAN_IF}" ]; then
        msg="ERROR: LAN interface '${LAN_IF}' does not exist (/sys/class/net/${LAN_IF} missing)"
        echo "$msg" >&2
        if command -v logger >/dev/null 2>&1; then
            logger -t vpn-route "$msg" || true
        fi
        exit 1
    fi
    if [ -z "$LAN_IP" ]; then
        LAN_IP=$(ip -4 -o addr show dev "$LAN_IF" scope global 2>/dev/null | awk 'NR==1 {sub(/\/.*/, "", $4); print $4; exit}' || true)
        if [ -n "$LAN_IP" ] && ! _is_valid_ipv4 "$LAN_IP"; then
            LAN_IP=""
        fi
    fi
    export LAN_IF GW_IP LAN_IP LAN_CIDR VPNPI_PROFILE
    if [ -f /etc/wireguard/xray-all.flag ]; then
        XRAY_ALL=1
    fi
    VPN_KILLSWITCH_ACTIVE=0
    if [ -f /etc/wireguard/wg0.conf ] || ip link show dev wg0 >/dev/null 2>&1 || [ "$XRAY_ALL" -eq 1 ]; then
        VPN_KILLSWITCH_ACTIVE=1
    fi
    sysctl -q -w net.ipv6.conf.all.forwarding=0 net.ipv6.conf.default.forwarding=0
    if [ "$VPN_KILLSWITCH_ACTIVE" -eq 1 ]; then
        sysctl -w net.ipv4.ip_forward=1 >/dev/null
        ip link set dev wg0 mtu 1280 2>/dev/null || true
    fi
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
                if (o[1] + 0 == 0 || o[1] + 0 >= 224) next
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
_cleanup_ru_tmp() {
    rm -f "${RU_TMP:-}" "${RU_CLEAN:-}" "${RU_STAGE:-}" "${RU_STATUS_TMP:-}"
}
trap '_cleanup_ru_tmp' EXIT
trap '_cleanup_ru_tmp; exit 130' INT
trap '_cleanup_ru_tmp; exit 143' TERM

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

log_vpn_route() {
    local msg="$1"
    echo "$msg" >&2
    if command -v logger >/dev/null 2>&1; then
        logger -t vpn-route "$msg" || true
    fi
}

flush_transit_conntrack() {
    if ! command -v conntrack >/dev/null 2>&1; then
        return 0
    fi
    local local_ips ct_plan ct_cmd="conntrack"
    if command -v timeout >/dev/null 2>&1; then
        ct_cmd="timeout 5 conntrack"
    fi
    local_ips=$(ip -4 -o addr show 2>/dev/null | awk '{sub(/\/.*/, "", $4); print $4}' | tr '\n' ' ')
    ct_plan=$($ct_cmd -L -f ipv4 2>/dev/null | awk -v lips="$local_ips" '
        function parse_mark(s,    n, i, ch, pos, val) {
            if (s ~ /^0[xX][0-9a-fA-F]+$/) {
                s = tolower(substr(s, 3))
                val = 0
                n = length(s)
                for (i = 1; i <= n; i++) {
                    ch = substr(s, i, 1)
                    pos = index("0123456789abcdef", ch) - 1
                    val = val * 16 + pos
                }
                return val
            }
            if (s ~ /^[0-9]+$/) return s + 0
            return 0
        }
        BEGIN {
            n = split(lips, a, " ")
            for (i = 1; i <= n; i++) if (a[i] != "") is_local[a[i]] = 1
        }
        {
            proto = $1; src = ""; dst = ""; sport = ""; dport = ""; m_val = 0
            for (i = 1; i <= NF; i++) {
                if (!src && $i ~ /^src=/) src = substr($i, 5)
                else if (!dst && $i ~ /^dst=/) dst = substr($i, 5)
                else if (!sport && $i ~ /^sport=/) sport = substr($i, 7)
                else if (!dport && $i ~ /^dport=/) dport = substr($i, 7)
                else if ($i ~ /^mark=/) m_val = parse_mark(substr($i, 6))
            }
            if (src == "" || dst == "") next
            # Никогда не рвём локальные входящие сессии к самой Pi (включая SSH по LAN/Tailscale)
            if (is_local[dst]) next
            # Не трогаем loopback и link-local
            if (dst ~ /^127\./ || dst ~ /^169\.254\./) next
            # Защищаем все собственные исходящие соединения шлюза (и их dst от массового conntrack -D -d)
            if (is_local[src]) {
                prot_dst[dst] = 1
                next
            }
            # Защищаем соединения с метками Xray (255/0xff) и Tailscale (0x80000 = 524288)
            if (m_val >= 0 && ((m_val % 256) == 255 || int(m_val / 524288) % 2 == 1)) {
                prot_dst[dst] = 1
                next
            }
            cnt++
            protos[cnt] = proto; srcs[cnt] = src; dsts[cnt] = dst
            sports[cnt] = sport; dports[cnt] = dport
            seen_dst[dst] = 1
        }
        END {
            for (d in seen_dst) {
                if (!prot_dst[d]) {
                    print "DST", d
                }
            }
            for (i = 1; i <= cnt; i++) {
                if (prot_dst[dsts[i]] && sports[i] != "" && dports[i] != "") {
                    print "TUP", protos[i], srcs[i], dsts[i], sports[i], dports[i]
                }
            }
        }
    ' || true)
    if [ -z "$ct_plan" ]; then
        return 0
    fi
    local now_s deadline
    now_s=$(date +%s)
    deadline=$(( now_s + 10 ))
    local max_ops=500
    local ops=0
    local dst_batch=""
    local del_cmd=(conntrack)
    if command -v timeout >/dev/null 2>&1; then
        del_cmd=(timeout 5 conntrack)
    fi
    while IFS=' ' read -r kind a1 a2 a3 a4 a5; do
        if [ "$ops" -ge "$max_ops" ] || [ "$(date +%s)" -ge "$deadline" ]; then
            log_vpn_route "WARN: flush_transit_conntrack stopped at limit (ops=${ops})"
            break
        fi
        case "$kind" in
            DST)
                if [ -n "$a1" ]; then
                    dst_batch="${dst_batch}${a1}"$'\n'
                    ops=$((ops + 1))
                fi
                ;;
            TUP)
                if [ -n "$a1" ] && [ -n "$a2" ] && [ -n "$a3" ] && [ -n "$a4" ] && [ -n "$a5" ]; then
                    "${del_cmd[@]}" -D -f ipv4 -p "$a1" -s "$a2" -d "$a3" --sport "$a4" --dport "$a5" >/dev/null 2>&1 || true
                    ops=$((ops + 1))
                fi
                ;;
        esac
    done <<< "$ct_plan"
    if [ -n "$dst_batch" ]; then
        if command -v timeout >/dev/null 2>&1; then
            printf '%s' "$dst_batch" | timeout 10 xargs -r -P 4 -n 1 timeout 5 conntrack -D -f ipv4 -d >/dev/null 2>&1 || true
        else
            printf '%s' "$dst_batch" | xargs -r -P 4 -n 1 conntrack -D -f ipv4 -d >/dev/null 2>&1 || true
        fi
    fi
    return 0
}

_try_download_ru_zone() {
    local label="$1"
    shift
    local cnt=0 ru_size=0 max_ru_bytes=5242880 dl_ok=1
    : > "$RU_TMP"
    : > "$RU_CLEAN"
    if ! curl -4fsSL --http1.1 --connect-timeout 8 -m20 --proto '=https' --proto-redir '=https' --max-filesize 5M "$@" "$U" | head -c $((max_ru_bytes + 1)) > "$RU_TMP"; then
        dl_ok=0
    fi
    if [ -f "$RU_TMP" ]; then
        ru_size=$(wc -c < "$RU_TMP" | tr -d '[:space:]')
    fi
    if [ "${ru_size:-0}" -gt "$max_ru_bytes" ]; then
        RU_UPDATE_ERR="${label}: response exceeds 5 MiB limit"
        log_ru_zone "WARN: ru.zone attempt via ${label} exceeded 5 MiB limit"
        return 1
    fi
    if [ "$dl_ok" -eq 0 ]; then
        RU_UPDATE_ERR="${label}: download failed"
        log_ru_zone "WARN: ru.zone attempt via ${label} failed"
        return 1
    fi
    if [ ! -s "$RU_TMP" ]; then
        RU_UPDATE_ERR="${label}: empty file"
        log_ru_zone "WARN: ru.zone attempt via ${label} returned empty file"
        return 1
    fi
    filter_valid_cidrs < "$RU_TMP" > "$RU_CLEAN" || true
    cnt=$(wc -l < "$RU_CLEAN" | tr -d '[:space:]')
    if [ "${cnt:-0}" -gt 5000 ]; then
        RU_READY=1
        RU_COUNT="$cnt"
        RU_UPDATE_ERR=""
        if [ "$label" != "direct" ]; then
            log_ru_zone "INFO: downloaded ru.zone via ${label} (${cnt} CIDRs)"
        fi
        return 0
    fi
    RU_UPDATE_ERR="${label}: invalid line count (${cnt:-0} <= 5000)"
    log_ru_zone "WARN: ru.zone validation failed via ${label}: ${cnt:-0} <= 5000"
    return 1
}

download_ru_zone() {
    if _try_download_ru_zone "direct" --noproxy '*'; then
        return 0
    fi
    if _try_download_ru_zone "xray-10808" --proxy socks5h://127.0.0.1:10808; then
        return 0
    fi
    if _try_download_ru_zone "xray-10810" --proxy socks5h://127.0.0.1:10810; then
        return 0
    fi
    if ip link show dev wg0 >/dev/null 2>&1; then
        if _try_download_ru_zone "wg0" --noproxy '*' --interface wg0; then
            return 0
        fi
    fi
    log_ru_zone "ERROR: failed to download ru.zone (${RU_UPDATE_ERR:-download failed})"
    return 1
}

# Загружаем и валидируем ru.zone ДО захвата /run/vpn-route.lock (под локом только mv / ipset swap / firewall)
if [ "$FLUSH_ONLY" -eq 0 ]; then
    if [ "${SKIP_RU_DOWNLOAD:-0}" = "1" ]; then
        if [ ! -s "$RU_ZONE_FILE" ]; then
            log_ru_zone "WARN: SKIP_RU_DOWNLOAD=1 and $RU_ZONE_FILE is missing/empty; skipping download"
        fi
    elif [ "${UPDATE_RU_ZONE:-0}" = "1" ] || [ ! -s "$RU_ZONE_FILE" ]; then
        RU_UPDATE_ATTEMPTED=1
        RU_TMP=$(mktemp /tmp/ru.XXXXXX)
        RU_CLEAN=$(mktemp /tmp/ru-clean.XXXXXX)
        download_ru_zone || true
    fi
fi

if [ "${VPN_ROUTE_LOCK_HELD:-0}" != "1" ]; then
    prev_umask=$(umask)
    umask 077
    exec 9>/run/vpn-route.lock
    umask "$prev_umask"
    chmod 600 /run/vpn-route.lock 2>/dev/null || true
    if ! flock -w 30 -x 9; then
        log_vpn_route "ERROR: failed to acquire /run/vpn-route.lock within 30s"
        exit 1
    fi
    export VPN_ROUTE_LOCK_HELD=1
fi

if [ "$FLUSH_ONLY" -eq 1 ]; then
    flush_transit_conntrack
    exit 0
fi

ipset list -t ai_ips >/dev/null 2>&1 || ipset create ai_ips hash:net maxelem 10000 -exist
ipset list -t ru_zone >/dev/null 2>&1 || ipset create ru_zone hash:net maxelem 100000 -exist
ipset list -t ru_ips >/dev/null 2>&1 || ipset create ru_ips hash:net maxelem 100000 -exist
ipset list -t vpn_ips >/dev/null 2>&1 || ipset create vpn_ips hash:net maxelem 10000 -exist
ipset list -t tg_ips >/dev/null 2>&1 || ipset create tg_ips hash:net maxelem 1024 -exist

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

# ru_zone хранит RFC1918/CGNAT + ru.zone и атомарно обновляется через swap;
# ru_ips не свайпается и не чистится, чтобы не терять динамические записи ag-ipset.txt и Valve из custom.sh.
ru_entries=$(ipset -t list ru_zone 2>/dev/null | awk -F': ' '/^Number of entries:/ {print $2+0; exit}' || true)
if [ ! -s "$RU_ZONE_FILE" ] && [ "${ru_entries:-0}" -gt 6 ]; then
    log_ru_zone "WARN: ru.zone is missing/empty; keeping current non-empty ipset ru_zone (${ru_entries} entries)"
else
    ipset destroy ru_zone_new 2>/dev/null || true
    ipset create ru_zone_new hash:net maxelem 100000
    {
        echo "add ru_zone_new 10.0.0.0/8 -exist"
        echo "add ru_zone_new 100.64.0.0/10 -exist"
        echo "add ru_zone_new 172.16.0.0/12 -exist"
        echo "add ru_zone_new 192.168.0.0/16 -exist"
        echo "add ru_zone_new 169.254.0.0/16 -exist"
        echo "add ru_zone_new 127.0.0.0/8 -exist"
        if [ -s /etc/wireguard/ru.zone ]; then
            filter_valid_cidrs < /etc/wireguard/ru.zone | sed 's/^/add ru_zone_new /; s/$/ -exist/'
        fi
    } | ipset restore
    ipset swap ru_zone_new ru_zone
    ipset destroy ru_zone_new
fi

ipset destroy tg_ips_new 2>/dev/null || true
ipset create tg_ips_new hash:net maxelem 1024
{
    for net in 91.108.4.0/22 91.108.8.0/22 91.108.12.0/22 91.108.16.0/22 91.108.20.0/22 91.108.56.0/22 149.154.160.0/20 91.105.192.0/23 185.76.151.0/24; do
        echo "add tg_ips_new $net -exist"
    done
} | ipset restore
ipset swap tg_ips_new tg_ips
ipset destroy tg_ips_new

BYPASS_MACS=""
if [ -s /etc/wireguard/bypass-macs.txt ]; then
    BYPASS_MACS=$(awk '{sub(/#.*/, ""); gsub(/[[:space:]]/, ""); m=tolower($0); if (m ~ /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/ && m != "00:00:00:00:00:00" && m != "ff:ff:ff:ff:ff:ff" && substr(m, 2, 1) ~ /[02468ace]/ && !seen[m]++) print m}' /etc/wireguard/bypass-macs.txt || true)
fi

AG_PAUSE_ACTIVE=0
if [ -f /run/ag-pause.ts ]; then
    ag_until=$(cat /run/ag-pause.ts 2>/dev/null || true)
    ag_until=${ag_until%%.*}
    now_ts=$(date +%s)
    if [[ "$ag_until" =~ ^[0-9]{1,12}$ ]] && [ "$ag_until" -gt "$now_ts" ] 2>/dev/null; then
        AG_PAUSE_ACTIVE=1
    else
        rm -f /run/ag-pause.ts 2>/dev/null || true
    fi
fi

IPT_RULES=$(
    {
        if [ "$VPN_KILLSWITCH_ACTIVE" -eq 1 ]; then
            echo "*mangle"
            echo ":PREROUTING ACCEPT [0:0]"
            echo ":OUTPUT ACCEPT [0:0]"
            echo ":POSTROUTING ACCEPT [0:0]"
            echo ":BYPASS_MAC - [0:0]"
            echo ":TG_DIRECT - [0:0]"
            echo ":AI_DIRECT - [0:0]"
            echo "-F PREROUTING"
            echo "-F OUTPUT"
            echo "-F POSTROUTING"
            echo "-F BYPASS_MAC"
            echo "-F TG_DIRECT"
            echo "-F AI_DIRECT"
            echo "-A PREROUTING -m mark --mark 255/0xff -j ACCEPT"
            echo "-A PREROUTING -i ${LAN_IF} -j BYPASS_MAC"
            if [ "$XRAY_ALL" -eq 0 ]; then
                if [ "$AG_PAUSE_ACTIVE" -eq 1 ]; then
                    # During AdGuard pause, LAN_IF DNS requests are DNAT-ed to 8.8.8.8:53 in nat PREROUTING
                    # (including requests to ru_zone/ru_ips DNS); mark all LAN_IF :53 right after BYPASS_MAC
                    # before ru_zone exclusion so they always traverse wg0.
                    echo "-A PREROUTING -i ${LAN_IF} -p udp --dport 53 -j MARK --set-xmark 0x64/0xff"
                    echo "-A PREROUTING -i ${LAN_IF} -p tcp --dport 53 -j MARK --set-xmark 0x64/0xff"
                    if [ -n "$LAN_IP" ]; then
                        echo "-A PREROUTING -i tailscale+ -d ${LAN_IP} -p udp --dport 53 -j MARK --set-xmark 0x64/0xff"
                        echo "-A PREROUTING -i tailscale+ -d ${LAN_IP} -p tcp --dport 53 -j MARK --set-xmark 0x64/0xff"
                    fi
                fi
                echo "-A PREROUTING -i ${LAN_IF} -j TG_DIRECT"
                echo "-A PREROUTING -i tailscale+ -j TG_DIRECT"
                echo "-A PREROUTING -i ${LAN_IF} -j AI_DIRECT"
                echo "-A PREROUTING -i tailscale+ -j AI_DIRECT"
                if [ ! -f /etc/wireguard/tg-via-wg ]; then
                    echo "-A TG_DIRECT -p tcp -m set --match-set tg_ips dst -j ACCEPT"
                fi
                echo "-A AI_DIRECT -p tcp -m set --match-set ai_ips dst -j ACCEPT"
                echo "-A PREROUTING -i ${LAN_IF} -m set ! --match-set ru_zone dst -m set ! --match-set ru_ips dst -j MARK --set-xmark 0x64/0xff"
                echo "-A PREROUTING -i tailscale+ -m set ! --match-set ru_zone dst -m set ! --match-set ru_ips dst -j MARK --set-xmark 0x64/0xff"
                echo "-A PREROUTING -i ${LAN_IF} -m set --match-set vpn_ips dst -j MARK --set-xmark 0x64/0xff"
                echo "-A PREROUTING -i tailscale+ -m set --match-set vpn_ips dst -j MARK --set-xmark 0x64/0xff"
                for ip in 1.1.1.1 1.0.0.1 8.8.8.8 8.8.4.4 9.9.9.9 149.112.112.112; do
                    echo "-A OUTPUT -m mark ! --mark 255/0xff -m mark --mark 0/0xff0000 -p tcp --dport 443 -d ${ip} -j MARK --set-xmark 0x64/0xff"
                done
            fi
            # В XRAY_ALL=1 метка 0x64 для DoH-резолверов (Cloudflare/Google/Quad9) намеренно снимается,
            # чтобы DNS самой Pi не попадал в blackhole table 100 при мёртвом wg0 (идёт напрямую через eth0).
            # Маска 0/0xff0000 защищает собственные пакеты Tailscale (не перенаправляет их в table 100).
            echo "-A OUTPUT -m mark ! --mark 255/0xff -m mark --mark 0/0xff0000 -m set --match-set tg_ips dst -j MARK --set-xmark 0x64/0xff"
            echo "-A POSTROUTING -o wg0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu"
            if [ -n "$BYPASS_MACS" ]; then
                while IFS= read -r mac; do
                    [ -n "$mac" ] && echo "-A BYPASS_MAC -m mac --mac-source ${mac} -j ACCEPT"
                done <<< "$BYPASS_MACS"
            fi
            echo "COMMIT"

            echo "*nat"
            echo ":PREROUTING ACCEPT [0:0]"
            echo ":BYPASS_MAC - [0:0]"
            echo ":BYPASS_MAC_DNS - [0:0]"
            echo ":VPN_POSTROUTING - [0:0]"
            echo "-F PREROUTING"
            echo "-F BYPASS_MAC"
            echo "-F BYPASS_MAC_DNS"
            echo "-F VPN_POSTROUTING"
            echo "-A PREROUTING -i ${LAN_IF} -j BYPASS_MAC_DNS"
            # Примечание: в XRAY_ALL=1 при AG_PAUSE_ACTIVE=1 этот DNAT на 8.8.8.8:53
            # будет заблокирован полным запретом не-РФ транзита в VPN_FORWARD (чтобы пауза AdGuard
            # не открывала утечку DNS наружу при мёртвом wg0).
            if [ "$AG_PAUSE_ACTIVE" -eq 1 ]; then
                echo "-A PREROUTING -i ${LAN_IF} -p udp --dport 53 -j DNAT --to-destination 8.8.8.8:53"
                echo "-A PREROUTING -i ${LAN_IF} -p tcp --dport 53 -j DNAT --to-destination 8.8.8.8:53"
            fi
            for i in "$LAN_IF" tailscale+; do
                echo "-A PREROUTING -i ${i} -p udp --dport 53 -j REDIRECT --to-ports 53"
                echo "-A PREROUTING -i ${i} -p tcp --dport 53 -j REDIRECT --to-ports 53"
            done
            echo "-A PREROUTING -i ${LAN_IF} -j BYPASS_MAC"
            if [ "$XRAY_ALL" -eq 1 ]; then
                echo "-A PREROUTING -m addrtype --dst-type LOCAL -j ACCEPT"
                echo "-A PREROUTING -d 224.0.0.0/4 -j ACCEPT"
                if [ -f /etc/wireguard/p2p-block.flag ]; then
                    echo "-A PREROUTING -p tcp -m multiport --dports 6881:6889,6969,51413,1337 -m set ! --match-set ru_zone dst -m set ! --match-set ru_ips dst -j RETURN"
                fi
                for i in "$LAN_IF" tailscale+; do
                    echo "-A PREROUTING -i ${i} -p tcp -m mark ! --mark 255/0xff -m set --match-set tg_ips dst -j REDIRECT --to-ports 12345"
                    echo "-A PREROUTING -i ${i} -p tcp -m mark ! --mark 255/0xff -m set --match-set ai_ips dst -j REDIRECT --to-ports 12345"
                    echo "-A PREROUTING -i ${i} -p tcp -m mark ! --mark 255/0xff -m set --match-set vpn_ips dst -j REDIRECT --to-ports 12345"
                    echo "-A PREROUTING -i ${i} -p tcp -m mark ! --mark 255/0xff -m set ! --match-set ru_zone dst -m set ! --match-set ru_ips dst -j REDIRECT --to-ports 12345"
                done
            else
                if [ ! -f /etc/wireguard/tg-via-wg ]; then
                    echo "-A PREROUTING -i ${LAN_IF} -p tcp -m mark ! --mark 255/0xff -m set --match-set tg_ips dst -j REDIRECT --to-ports 12345"
                    echo "-A PREROUTING -i tailscale+ -p tcp -m mark ! --mark 255/0xff -m set --match-set tg_ips dst -j REDIRECT --to-ports 12345"
                fi
                echo "-A PREROUTING -i ${LAN_IF} -p tcp -m mark ! --mark 255/0xff -m set --match-set ai_ips dst -j REDIRECT --to-ports 12345"
                echo "-A PREROUTING -i tailscale+ -p tcp -m mark ! --mark 255/0xff -m set --match-set ai_ips dst -j REDIRECT --to-ports 12345"
            fi
            if [ -n "$BYPASS_MACS" ]; then
                while IFS= read -r mac; do
                    if [ -n "$mac" ]; then
                        echo "-A BYPASS_MAC -m mac --mac-source ${mac} -j ACCEPT"
                        echo "-A BYPASS_MAC_DNS -p udp --dport 53 -m mac --mac-source ${mac} -j DNAT --to-destination ${GW_IP}:53"
                        echo "-A BYPASS_MAC_DNS -p tcp --dport 53 -m mac --mac-source ${mac} -j DNAT --to-destination ${GW_IP}:53"
                    fi
                done <<< "$BYPASS_MACS"
            fi
            echo "-A VPN_POSTROUTING -o wg0 -j MASQUERADE"
            echo "-A VPN_POSTROUTING -o ${LAN_IF} -j MASQUERADE"
            echo "COMMIT"
        else
            # Без wg0.conf, интерфейса wg0 и xray-all.flag не сбрасываем встроенные цепочки *mangle/*nat хоста;
            # адресная очистка правил и пользовательских цепочек vpnpi выполняется после iptables-restore.
            :
        fi

        echo "*filter"
        echo ":VPN_INPUT - [0:0]"
        echo ":TS_ISOLATE - [0:0]"
        echo ":VPN_FORWARD - [0:0]"
        echo ":BYPASS_MAC - [0:0]"
        echo "-F VPN_INPUT"
        echo "-F TS_ISOLATE"
        echo "-F VPN_FORWARD"
        echo "-F BYPASS_MAC"
        echo "-A VPN_INPUT -p tcp --dport 12345 -m conntrack ! --ctstate DNAT -j REJECT --reject-with tcp-reset"
        echo "-A VPN_INPUT -i wg0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT"
        echo "-A VPN_INPUT -i wg0 -j DROP"
        # QUIC (udp/443) блокируется одинаково в TS_ISOLATE и VPN_FORWARD (до ESTABLISHED,RELATED -> RETURN),
        # чтобы уже установленные QUIC-сессии с tailscale+ не обходили запрет.
        echo "-A TS_ISOLATE -i tailscale+ -p udp --dport 443 -j REJECT --reject-with icmp-port-unreachable"
        echo "-A TS_ISOLATE -i tailscale+ -p tcp --dport 853 -j REJECT --reject-with tcp-reset"
        echo "-A TS_ISOLATE -i tailscale+ -p udp --dport 853 -j REJECT --reject-with icmp-port-unreachable"
        if [ "$VPN_KILLSWITCH_ACTIVE" -eq 1 ] && [ "$XRAY_ALL" -eq 1 ]; then
            # В XRAY_ALL=1 весь легитимный зарубежный TCP перехватывается nat PREROUTING -> REDIRECT :12345 (INPUT),
            # поэтому в FORWARD до ESTABLISHED,RELATED -> RETURN рубится ВЕСЬ не-РФ транзит (включая старые/обходные TCP).
            echo "-A TS_ISOLATE -i tailscale+ -m set ! --match-set ru_zone dst -m set ! --match-set ru_ips dst ! -d 224.0.0.0/4 -j REJECT --reject-with icmp-port-unreachable"
        fi
        echo "-A TS_ISOLATE -i tailscale+ -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN"
        for net in 192.168.0.0/16 10.0.0.0/8 172.16.0.0/12 169.254.0.0/16; do
            echo "-A TS_ISOLATE -i tailscale+ -d ${net} -j REJECT --reject-with icmp-admin-prohibited"
        done
        if [ "$VPN_KILLSWITCH_ACTIVE" -eq 1 ]; then
            echo "-A VPN_FORWARD -i wg0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT"
            echo "-A VPN_FORWARD -i wg0 -j DROP"
            echo "-A VPN_FORWARD -i ${LAN_IF} -j BYPASS_MAC"
            if [ -f /etc/wireguard/p2p-block.flag ]; then
                echo "-A VPN_FORWARD -o wg0 -p tcp -m multiport --dports 6881:6889,6969,51413,1337 -j REJECT --reject-with tcp-reset"
                echo "-A VPN_FORWARD -o wg0 -p udp -m multiport --dports 6881:6889,6969,51413,1337 -j REJECT --reject-with icmp-port-unreachable"
                if [ "$XRAY_ALL" -eq 1 ]; then
                    echo "-A VPN_FORWARD -p tcp -m multiport --dports 6881:6889,6969,51413,1337 -m set ! --match-set ru_zone dst -m set ! --match-set ru_ips dst -j REJECT --reject-with tcp-reset"
                    echo "-A VPN_FORWARD -p udp -m multiport --dports 6881:6889,6969,51413,1337 -m set ! --match-set ru_zone dst -m set ! --match-set ru_ips dst -j REJECT --reject-with icmp-port-unreachable"
                fi
            fi
            echo "-A VPN_FORWARD -p udp --dport 443 -j REJECT --reject-with icmp-port-unreachable"
            echo "-A VPN_FORWARD -p tcp --dport 853 -j REJECT --reject-with tcp-reset"
            echo "-A VPN_FORWARD -p udp --dport 853 -j REJECT --reject-with icmp-port-unreachable"
            echo "-A VPN_FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu"
            if [ "$XRAY_ALL" -eq 1 ]; then
                echo "-A VPN_FORWARD -i ${LAN_IF} -m mark --mark 0x66/0xff -j ACCEPT"
                for i in "$LAN_IF" tailscale+; do
                    echo "-A VPN_FORWARD -i ${i} -m set ! --match-set ru_zone dst -m set ! --match-set ru_ips dst ! -d 224.0.0.0/4 -j REJECT --reject-with icmp-port-unreachable"
                done
            fi
            if [ -n "$BYPASS_MACS" ]; then
                while IFS= read -r mac; do
                    [ -n "$mac" ] && echo "-A BYPASS_MAC -m mac --mac-source ${mac} -j ACCEPT"
                done <<< "$BYPASS_MACS"
            fi
        fi
        echo "COMMIT"
    }
)

# Обязательная предпроверка перед атомарным применением (не трогает живые таблицы при ошибке)
iptables-restore -w 5 --test --noflush <<< "$IPT_RULES"
iptables-restore -w 5 --noflush <<< "$IPT_RULES"

_del_bounded() {
    local max_tries=16
    local i=0
    while [ "$i" -lt "$max_tries" ] && "$@" 2>/dev/null; do
        i=$((i + 1))
    done
}

_del_matching_rules() {
    local tbl="$1"
    local chain="$2"
    local pattern="$3"
    local line del_line
    local -a args
    local rules_out=""
    rules_out=$(iptables -w 5 -t "$tbl" -S "$chain" 2>/dev/null || true)
    [ -n "$rules_out" ] || return 0
    while IFS= read -r line; do
        if [[ "$line" == "-A ${chain} "* ]] && [[ "$line" =~ $pattern ]]; then
            del_line="-D ${line#-A }"
            read -r -a args <<< "$del_line"
            iptables -w 5 -t "$tbl" "${args[@]}" 2>/dev/null || true
        fi
    done <<< "$rules_out"
}

# Идемпотентные переходы в nat POSTROUTING и очистка *mangle/*nat при переходе 1 -> 0 (без сброса ts-postrouting/хоста)
if [ "$VPN_KILLSWITCH_ACTIVE" -eq 1 ]; then
    _del_bounded iptables -w 5 -t nat -D POSTROUTING -o wg0 -j MASQUERADE
    _del_bounded iptables -w 5 -t nat -D POSTROUTING -o "$LAN_IF" -j MASQUERADE
    if iptables -w 5 -t nat -L ts-postrouting -n >/dev/null 2>&1; then
        iptables -w 5 -t nat -C POSTROUTING -j ts-postrouting 2>/dev/null || iptables -w 5 -t nat -I POSTROUTING 1 -j ts-postrouting
    fi
    vp_cnt=$(iptables -w 5 -t nat -S POSTROUTING | grep -cE '^-A POSTROUTING -j VPN_POSTROUTING$' || true)
    if [ "$vp_cnt" -ne 1 ]; then
        _del_bounded iptables -w 5 -t nat -D POSTROUTING -j VPN_POSTROUTING
        iptables -w 5 -t nat -A POSTROUTING -j VPN_POSTROUTING
    fi
else
    _del_bounded iptables -w 5 -t nat -D POSTROUTING -j VPN_POSTROUTING
    _del_matching_rules nat PREROUTING '-j (BYPASS_MAC|BYPASS_MAC_DNS)$|--to-ports 12345$|-p (udp|tcp) --dport 53 -j REDIRECT --to-ports 53$|-p (udp|tcp) --dport 53 -j DNAT --to-destination 8\.8\.8\.8:53$'
    for c in BYPASS_MAC BYPASS_MAC_DNS VPN_POSTROUTING; do
        iptables -w 5 -t nat -F "$c" 2>/dev/null || true
        iptables -w 5 -t nat -X "$c" 2>/dev/null || true
    done
    _del_matching_rules mangle PREROUTING '-j (BYPASS_MAC|TG_DIRECT|AI_DIRECT|CUSTOM_MANGLE)$|--set-xmark 0x64/0xff|--set-mark 0x64|-m mark --mark (0xff|255)/0xff -j ACCEPT$'
    _del_matching_rules mangle OUTPUT '--set-xmark 0x64/0xff|--set-mark 0x64'
    _del_matching_rules mangle POSTROUTING '^-A POSTROUTING -o wg0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu$'
    for c in BYPASS_MAC TG_DIRECT AI_DIRECT; do
        iptables -w 5 -t mangle -F "$c" 2>/dev/null || true
        iptables -w 5 -t mangle -X "$c" 2>/dev/null || true
    done
fi

# Идемпотентный переход в filter INPUT (VPN_INPUT строго на позиции 1, без сброса ts-input)
_del_bounded iptables -w 5 -D INPUT -p tcp --dport 12345 -m conntrack ! --ctstate DNAT -j REJECT --reject-with tcp-reset
_del_bounded iptables -w 5 -D INPUT -i wg0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
_del_bounded iptables -w 5 -D INPUT -i wg0 -j DROP
in_ok=$(iptables -w 5 -S INPUT | awk '/^-A INPUT /{idx++; if ($0=="-A INPUT -j VPN_INPUT"){cnt++; pos=idx}} END{print (cnt==1 && pos==1) ? 1 : 0}' || true)
if [ "${in_ok:-0}" -ne 1 ]; then
    _del_bounded iptables -w 5 -D INPUT -j VPN_INPUT
    iptables -w 5 -I INPUT 1 -j VPN_INPUT
fi

# Очистка legacy прямых правил в filter FORWARD (без сброса ts-forward)
_del_bounded iptables -w 5 -D FORWARD -p udp --dport 443 -j REJECT --reject-with icmp-port-unreachable
_del_bounded iptables -w 5 -D FORWARD -p tcp --dport 853 -j REJECT --reject-with tcp-reset
_del_bounded iptables -w 5 -D FORWARD -p udp --dport 853 -j REJECT --reject-with icmp-port-unreachable
_del_bounded iptables -w 5 -D FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
_del_bounded iptables -w 5 -D FORWARD -i wg0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
_del_bounded iptables -w 5 -D FORWARD -i wg0 -j DROP
_del_bounded iptables -w 5 -D FORWARD -i "$LAN_IF" -j BYPASS_MAC
for i in "$LAN_IF" tailscale+; do
    _del_bounded iptables -w 5 -D FORWARD -i "$i" -p udp -m multiport ! --dports 53,123 -m set ! --match-set ru_ips dst ! -d 224.0.0.0/4 -j REJECT --reject-with icmp-port-unreachable
done

if [ "$VPN_KILLSWITCH_ACTIVE" -eq 1 ]; then
    if iptables -w 5 -L ts-forward -n >/dev/null 2>&1; then
        iptables -w 5 -C FORWARD -j ts-forward 2>/dev/null || iptables -w 5 -A FORWARD -j ts-forward
    fi
    fwd_ok=$(iptables -w 5 -S FORWARD | awk '/^-A FORWARD /{idx++; if ($0=="-A FORWARD -j TS_ISOLATE"){c1++; p1=idx} if ($0=="-A FORWARD -j VPN_FORWARD"){c2++; p2=idx} if ($0=="-A FORWARD -j ts-forward"){cts++; pts=idx} if ($0=="-A FORWARD -j ACCEPT"){ca++; pa=idx}} END{print (c1==1 && p1==1 && c2==1 && p2==2 && ca==1 && (!pts || (cts==1 && pts<pa))) ? 1 : 0}' || true)
    if [ "${fwd_ok:-0}" -ne 1 ]; then
        _del_bounded iptables -w 5 -D FORWARD -j TS_ISOLATE
        _del_bounded iptables -w 5 -D FORWARD -j VPN_FORWARD
        _del_bounded iptables -w 5 -D FORWARD -j ACCEPT
        if iptables -w 5 -L ts-forward -n >/dev/null 2>&1; then
            _del_bounded iptables -w 5 -D FORWARD -j ts-forward
            iptables -w 5 -A FORWARD -j ts-forward
        fi
        iptables -w 5 -A FORWARD -j ACCEPT
        iptables -w 5 -I FORWARD 1 -j VPN_FORWARD
        iptables -w 5 -I FORWARD 1 -j TS_ISOLATE
    fi
else
    fwd_ok=$(iptables -w 5 -S FORWARD | awk '/^-A FORWARD /{idx++; if ($0=="-A FORWARD -j TS_ISOLATE"){c1++; p1=idx} if ($0=="-A FORWARD -j VPN_FORWARD"){c2++; p2=idx}} END{print (c1==1 && p1==1 && c2==1 && p2==2) ? 1 : 0}' || true)
    if [ "${fwd_ok:-0}" -ne 1 ]; then
        _del_bounded iptables -w 5 -D FORWARD -j TS_ISOLATE
        _del_bounded iptables -w 5 -D FORWARD -j VPN_FORWARD
        iptables -w 5 -I FORWARD 1 -j VPN_FORWARD
        iptables -w 5 -I FORWARD 1 -j TS_ISOLATE
    fi
fi

rules=$(ip -4 rule show 2>/dev/null || true)
if [ "$VPN_KILLSWITCH_ACTIVE" -eq 1 ]; then
    if grep -E 'lookup 200([[:space:]]|$)' <<< "$rules" >/dev/null; then
        _del_bounded ip -4 rule del lookup 200
    fi
    # Удаляем старое правило без маски /0xff (чтобы пакеты Tailscale с битами 0xff0000 не обходили table 100)
    if grep -E 'fwmark 0x64 lookup 100([[:space:]]|$)' <<< "$rules" >/dev/null; then
        _del_bounded ip -4 rule del fwmark 100 table 100
    fi
    fw_total=$(grep -cE 'fwmark 0x64/0xff lookup 100([[:space:]]|$)' <<< "$rules" || true)
    fw_pref=$(grep -cE '^5102:[[:space:]].*fwmark 0x64/0xff lookup 100([[:space:]]|$)' <<< "$rules" || true)
    if [ "$fw_total" -ne 1 ] || [ "$fw_pref" -ne 1 ]; then
        _del_bounded ip -4 rule del fwmark 0x64/0xff table 100
        ip rule add fwmark 0x64/0xff table 100 pref 5102
    fi
    oif_total=$(grep -cE 'oif wg0 lookup 100([[:space:]]|$)' <<< "$rules" || true)
    oif_pref=$(grep -cE '^5101:[[:space:]].*oif wg0 lookup 100([[:space:]]|$)' <<< "$rules" || true)
    if [ "$oif_total" -ne 1 ] || [ "$oif_pref" -ne 1 ]; then
        _del_bounded ip -4 rule del oif wg0 table 100
        ip rule add oif wg0 table 100 pref 5101
    fi
    WG_IP=$(ip -4 addr show dev wg0 2>/dev/null | awk '/inet /{split($2,a,"/"); print a[1]; exit}' || true)
    while IFS= read -r stale_from; do
        stale_ip="${stale_from%/32}"
        if [ -n "$stale_from" ] && { [ -z "$WG_IP" ] || [ "$stale_ip" != "$WG_IP" ]; }; then
            _del_bounded ip -4 rule del from "$stale_from" table 100
        fi
    done < <(awk '/lookup 100([[:space:]]|$)/ && /from / {for (i = 1; i <= NF; i++) if ($i == "from" && $(i + 1) != "all") print $(i + 1)}' <<< "$rules" || true)
    if [ -n "$WG_IP" ]; then
        src_total=$(awk -v ip="$WG_IP" '($0 ~ /lookup 100([[:space:]]|$)/) {for (i = 1; i <= NF; i++) if ($i == "from" && ($(i + 1) == ip || $(i + 1) == ip "/32")) c++} END {print c + 0}' <<< "$rules")
        src_pref=$(awk -v ip="$WG_IP" '($1 == "5100:") && ($0 ~ /lookup 100([[:space:]]|$)/) {for (i = 1; i <= NF; i++) if ($i == "from" && ($(i + 1) == ip || $(i + 1) == ip "/32")) c++} END {print c + 0}' <<< "$rules")
        if [ "$src_total" -ne 1 ] || [ "$src_pref" -ne 1 ]; then
            _del_bounded ip -4 rule del from "${WG_IP}/32" table 100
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
else
    if grep -E 'fwmark 0x64/0xff lookup 100([[:space:]]|$)' <<< "$rules" >/dev/null; then
        _del_bounded ip -4 rule del fwmark 0x64/0xff table 100
    fi
    if grep -E 'fwmark 0x64 lookup 100([[:space:]]|$)' <<< "$rules" >/dev/null; then
        _del_bounded ip -4 rule del fwmark 100 table 100
    fi
    if grep -E 'oif wg0 lookup 100([[:space:]]|$)' <<< "$rules" >/dev/null; then
        _del_bounded ip -4 rule del oif wg0 table 100
    fi
    while IFS= read -r stale_from; do
        [ -n "$stale_from" ] && _del_bounded ip -4 rule del from "$stale_from" table 100
    done < <(awk '/lookup 100([[:space:]]|$)/ && /from / {for (i = 1; i <= NF; i++) if ($i == "from" && $(i + 1) != "all") print $(i + 1)}' <<< "$rules" || true)
    ip route flush table 100 2>/dev/null || {
        ip route del blackhole default table 100 2>/dev/null || true
        _del_bounded ip route del default dev wg0 table 100
    }
fi
ip route del 149.154.160.0/20 dev wg0 2>/dev/null || true
ip route del 91.108.4.0/22 dev wg0 2>/dev/null || true

# Применяем IPv6-правила строго ПОСЛЕ настройки IPv4 ip rule/table 100,
# чтобы отсутствие ip6table_filter/ip6t_REJECT в ядре не ломало IPv4 killswitch.
if command -v ip6tables-restore >/dev/null 2>&1 && command -v ip6tables >/dev/null 2>&1; then
    if [ ! -e /proc/net/if_inet6 ] || ! ip6tables -w 5 -S >/dev/null 2>&1; then
        log_vpn_route "WARN: IPv6 disabled in kernel or unavailable; skipping IPv6 rules"
    else
        # VPN_FORWARD6 полностью блокирует транзитный IPv6 с LAN_IF и tailscale+ (включая tailscale+ -> LAN_IF),
        # поэтому отдельный дубль TS_ISOLATE6 удалён.
        IP6T_RULES=$(
            cat <<EOF
*filter
:VPN_INPUT6 - [0:0]
:VPN_FORWARD6 - [0:0]
-F VPN_INPUT6
-F VPN_FORWARD6
-A VPN_INPUT6 -p tcp --dport 12345 -m conntrack ! --ctstate DNAT -j REJECT --reject-with tcp-reset
-A VPN_INPUT6 -i wg0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
-A VPN_INPUT6 -i wg0 -j DROP
-A VPN_FORWARD6 -i wg0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
-A VPN_FORWARD6 -i wg0 -j DROP
-A VPN_FORWARD6 -i ${LAN_IF} -j REJECT --reject-with icmp6-adm-prohibited
-A VPN_FORWARD6 -i tailscale+ -j REJECT --reject-with icmp6-adm-prohibited
COMMIT
EOF
        )
        ip6_err=""
        if ! ip6_err=$(ip6tables-restore -w 5 --test --noflush <<< "$IP6T_RULES" 2>&1); then
            log_vpn_route "WARN: ip6tables-restore --test failed (missing ip6table_filter/ip6t_REJECT?): ${ip6_err:-unknown}"
        elif ! ip6_err=$(ip6tables-restore -w 5 --noflush <<< "$IP6T_RULES" 2>&1); then
            log_vpn_route "WARN: ip6tables-restore failed (IPv6 rules NOT applied): ${ip6_err:-unknown}"
        else
            in6_ok=$(ip6tables -w 5 -S INPUT 2>/dev/null | awk '/^-A INPUT /{idx++; if ($0=="-A INPUT -j VPN_INPUT6"){cnt++; pos=idx}} END{print (cnt==1 && pos==1) ? 1 : 0}' || true)
            if [ "${in6_ok:-0}" -ne 1 ]; then
                _del_bounded ip6tables -w 5 -D INPUT -j VPN_INPUT6
                ip6tables -w 5 -I INPUT 1 -j VPN_INPUT6 || log_vpn_route "WARN: failed to hook VPN_INPUT6 into ip6tables INPUT"
            fi
            _del_bounded ip6tables -w 5 -D FORWARD -j TS_ISOLATE6
            ip6tables -w 5 -X TS_ISOLATE6 2>/dev/null || true
            fwd6_ok=$(ip6tables -w 5 -S FORWARD 2>/dev/null | awk '/^-A FORWARD /{idx++; if ($0=="-A FORWARD -j VPN_FORWARD6"){c1++; p1=idx}} END{print (c1==1 && p1==1) ? 1 : 0}' || true)
            if [ "${fwd6_ok:-0}" -ne 1 ]; then
                _del_bounded ip6tables -w 5 -D FORWARD -j VPN_FORWARD6
                ip6tables -w 5 -I FORWARD 1 -j VPN_FORWARD6 || log_vpn_route "WARN: failed to hook VPN_FORWARD6 into ip6tables FORWARD"
            fi
        fi
    fi
else
    log_vpn_route "ERROR: ip6tables or ip6tables-restore not found; IPv6 firewall rules NOT applied!"
fi
if [ -f /etc/sysctl.d/99-net-tune.conf ]; then
    sysctl -p /etc/sysctl.d/99-net-tune.conf >/dev/null 2>&1 || true
fi
tc qdisc replace dev "$LAN_IF" root fq_codel 2>/dev/null || true
if grep -q '/usb' <<< "$(readlink -f "/sys/class/net/${LAN_IF}/device" 2>/dev/null || true)"; then
    echo -1 > /sys/module/usbcore/parameters/autosuspend 2>/dev/null || true
fi
if [ "$VPN_KILLSWITCH_ACTIVE" -eq 1 ] && [ -f /etc/wireguard/custom.sh ]; then
    # shellcheck disable=SC1091
    . /etc/wireguard/custom.sh || log_vpn_route "WARN: custom.sh exited with status $?"
fi
if [ "$FLUSH_CONNTRACK" = "1" ]; then
    flush_transit_conntrack
fi
