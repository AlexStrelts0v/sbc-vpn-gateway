_wg0_has_domain_endpoint() {
    local conf="${1:-/etc/wireguard/wg0.conf}"
    [ -f "$conf" ] && [ ! -L "$conf" ] && [ -r "$conf" ] || return 1
    command -v python3 >/dev/null 2>&1 || return 1
    python3 - "$conf" <<'PY'
import ipaddress, re, sys
try:
    with open(sys.argv[1], "r", encoding="utf-8", errors="replace") as f:
        txt = f.read()
except OSError:
    raise SystemExit(1)
for line in txt.splitlines():
    s = line.split("#", 1)[0].strip()
    m = re.match(r"^Endpoint\s*=\s*(.+)$", s, re.I)
    if not m:
        continue
    val = m.group(1).strip()
    if val.startswith("["):
        end = val.find("]")
        if end == -1:
            raise SystemExit(0)
        host = val[1:end]
    elif val.count(":") == 1:
        host = val.rsplit(":", 1)[0]
    else:
        host = val
    host = host.strip()
    if not host:
        continue
    try:
        ipaddress.ip_address(host)
    except ValueError:
        raise SystemExit(0)
raise SystemExit(1)
PY
}

_resolv_conf_has_nameserver() {
    local rf="${1:-/etc/resolv.conf}"
    [ -f "$rf" ] && [ -r "$rf" ] || return 1
    grep -Eq '^[[:space:]]*nameserver[[:space:]]+[^[:space:]#]+' "$rf"
}

_check_resolv_for_wg0() {
    local resolv_conf="${1:-/etc/resolv.conf}"
    local wg0_conf="${2:-/etc/wireguard/wg0.conf}"
    local gw_hint="${3:-}"
    local managed_by_resolved=0
    if ! _wg0_has_domain_endpoint "$wg0_conf"; then
        return 0
    fi
    if _resolv_conf_has_nameserver "$resolv_conf"; then
        return 0
    fi
    if [ -L "$resolv_conf" ]; then
        case "$(readlink "$resolv_conf" 2>/dev/null || true)" in
            *systemd/resolve/*) managed_by_resolved=1 ;;
        esac
    fi
    if [ "$managed_by_resolved" -eq 0 ] && command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet systemd-resolved 2>/dev/null; then
        managed_by_resolved=1
    fi
    if [ -z "$gw_hint" ]; then
        gw_hint=$(_read_env_value /etc/vpnpi/install.env GW_IP 2>/dev/null || true)
    fi
    if [ -z "$gw_hint" ] && command -v ip >/dev/null 2>&1; then
        gw_hint=$(_detect_default_route_gw || true)
    fi
    [ -n "$gw_hint" ] || gw_hint="<GW_IP>"
    echo "[WARN] wg-quick@wg0 skipped: ${resolv_conf} is missing or has no working nameserver while ${wg0_conf} uses a domain Endpoint" >&2
    if [ "$managed_by_resolved" -eq 1 ]; then
        echo "[WARN] Safe step: ${resolv_conf} appears managed by systemd-resolved; restore DNS resolution first, then run: sudo systemctl enable --now wg-quick@wg0" >&2
    else
        echo "[WARN] Safe step: add working nameservers to ${resolv_conf} (e.g. 'nameserver 127.0.0.1' and 'nameserver ${gw_hint}'), then run: sudo systemctl enable --now wg-quick@wg0" >&2
    fi
    return 1
}
