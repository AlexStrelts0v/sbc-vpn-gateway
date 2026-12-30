#!/bin/bash
set -euo pipefail
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
umask 022

# ==============================================================================
# vpnpi: Универсальный идемпотентный установщик шлюза (ARM64 / AMD64).
# Поддерживаются Debian 12-13, Raspberry Pi OS, Armbian, Ubuntu 22.04-24.04.
# Использование:
#   ./install.sh [опции]
# ==============================================================================

FROM_DIR=""
DRY_RUN=0
ASSUME_YES=0
CLI_PROFILE=""
CLI_PROFILE_SET=0
CLI_LAN_IF=""
CLI_LAN_IF_SET=0
CLI_GW_IP=""
CLI_GW_IP_SET=0
CLI_LAN_IP=""
CLI_LAN_IP_SET=0
CLI_LAN_CIDR=""
CLI_LAN_CIDR_SET=0
SKIP_TAILSCALE=0
WITH_TAILSCALE=0
WITH_SSH_HARDENING=0

usage() {
    cat <<'EOF'
Usage: ./install.sh [options]

Options:
  --from-dir <dir>              Source files directory (default: directory of install.sh)
  --dry-run                     Show full installation plan without changes (root not required)
  --yes, -y, --non-interactive  Non-interactive mode (autodetect or passed flags)
  --profile <auto|low-mem|standard>
                                Memory profile (auto: MemTotal <= 1572864 KiB -> low-mem)
  --lan-if <iface>              Override LAN interface (e.g. eth0, end0, enp1s0)
  --gw-ip <ip>                  Override gateway/router IPv4 (e.g. 192.168.0.1)
  --lan-ip <ip>                 Override static host IPv4 (e.g. 192.168.0.2)
  --lan-cidr <cidr>             Override LAN subnet CIDR (e.g. 192.168.0.0/24)
  --skip-tailscale              Do not install Tailscale
  --with-tailscale              Allow Tailscale installation in non-interactive mode
  --with-ssh-hardening          Install 00-no-password.conf (only if authorized_keys is non-empty)
  -h, --help                    Show this help message
EOF
}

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

_is_valid_iface() {
    [[ "$1" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,14}$ ]]
}

# BEGIN GENERATED: cli_ui
_trim_reply() {
    local LC_ALL=C v="${1-}"
    v="${v//$'\r'/}"
    v="${v//[[:cntrl:]]/}"
    v="${v#"${v%%[![:space:]]*}"}"
    v="${v%"${v##*[![:space:]]}"}"
    printf '%s' "$v"
}
# END GENERATED: cli_ui

_require_opt_arg() {
    local flag="$1"
    local count="$2"
    local val="${3:-}"
    if [ "$count" -lt 2 ] || [ -z "$val" ]; then
        echo "[FAIL] Error: flag ${flag} requires a non-empty value" >&2
        exit 1
    fi
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --from-dir)
            _require_opt_arg "$1" "$#" "${2:-}"
            FROM_DIR="$2"
            shift 2
            ;;
        --from-dir=*)
            FROM_DIR="${1#--from-dir=}"
            [ -n "$FROM_DIR" ] || { echo "[FAIL] Error: --from-dir requires a directory path" >&2; exit 1; }
            shift
            ;;
        --dry-run)
            DRY_RUN=1
            shift
            ;;
        --yes|-y|--non-interactive)
            ASSUME_YES=1
            shift
            ;;
        --profile)
            _require_opt_arg "$1" "$#" "${2:-}"
            CLI_PROFILE="$2"
            CLI_PROFILE_SET=1
            shift 2
            ;;
        --profile=*)
            CLI_PROFILE="${1#--profile=}"
            CLI_PROFILE_SET=1
            shift
            ;;
        --lan-if)
            _require_opt_arg "$1" "$#" "${2:-}"
            CLI_LAN_IF="$2"
            CLI_LAN_IF_SET=1
            shift 2
            ;;
        --lan-if=*)
            CLI_LAN_IF="${1#--lan-if=}"
            CLI_LAN_IF_SET=1
            shift
            ;;
        --gw-ip)
            _require_opt_arg "$1" "$#" "${2:-}"
            CLI_GW_IP="$2"
            CLI_GW_IP_SET=1
            shift 2
            ;;
        --gw-ip=*)
            CLI_GW_IP="${1#--gw-ip=}"
            CLI_GW_IP_SET=1
            shift
            ;;
        --lan-ip)
            _require_opt_arg "$1" "$#" "${2:-}"
            CLI_LAN_IP="$2"
            CLI_LAN_IP_SET=1
            shift 2
            ;;
        --lan-ip=*)
            CLI_LAN_IP="${1#--lan-ip=}"
            CLI_LAN_IP_SET=1
            shift
            ;;
        --lan-cidr)
            _require_opt_arg "$1" "$#" "${2:-}"
            CLI_LAN_CIDR="$2"
            CLI_LAN_CIDR_SET=1
            shift 2
            ;;
        --lan-cidr=*)
            CLI_LAN_CIDR="${1#--lan-cidr=}"
            CLI_LAN_CIDR_SET=1
            shift
            ;;
        --skip-tailscale)
            SKIP_TAILSCALE=1
            shift
            ;;
        --with-tailscale)
            WITH_TAILSCALE=1
            shift
            ;;
        --with-ssh-hardening)
            WITH_SSH_HARDENING=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "[FAIL] Error: unknown flag: $1" >&2
            usage >&2
            exit 1
            ;;
    esac
done

# Валидация CLI-аргументов
if [ "$CLI_PROFILE_SET" -eq 1 ]; then
    case "$CLI_PROFILE" in
        auto|low-mem|standard) ;;
        *)
            echo "[FAIL] Error: invalid --profile: ${CLI_PROFILE} (expected auto|low-mem|standard)" >&2
            exit 1
            ;;
    esac
fi
if [ "$CLI_LAN_IF_SET" -eq 1 ] && ! _is_valid_iface "$CLI_LAN_IF"; then
    echo "[FAIL] Error: invalid interface name --lan-if: ${CLI_LAN_IF}" >&2
    exit 1
fi
if [ "$CLI_GW_IP_SET" -eq 1 ] && ! _is_valid_ipv4 "$CLI_GW_IP"; then
    echo "[FAIL] Error: invalid IPv4 --gw-ip: ${CLI_GW_IP}" >&2
    exit 1
fi
if [ "$CLI_LAN_IP_SET" -eq 1 ] && ! _is_valid_ipv4 "$CLI_LAN_IP"; then
    echo "[FAIL] Error: invalid IPv4 --lan-ip: ${CLI_LAN_IP}" >&2
    exit 1
fi
if [ "$CLI_LAN_CIDR_SET" -eq 1 ] && ! _is_valid_ipv4_cidr "$CLI_LAN_CIDR"; then
    echo "[FAIL] Error: invalid CIDR --lan-cidr: ${CLI_LAN_CIDR}" >&2
    exit 1
fi

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd) || exit 1
if [ -n "$FROM_DIR" ]; then
    if [ ! -d "$FROM_DIR" ]; then
        echo "[FAIL] Error: source directory not found: ${FROM_DIR}" >&2
        exit 1
    fi
    SRC_DIR=$(cd "$FROM_DIR" && pwd) || exit 1
else
    SRC_DIR="$SCRIPT_DIR"
fi

if [ "$DRY_RUN" -eq 0 ] && [ "$(id -u)" -ne 0 ]; then
    echo "[FAIL] Error: root privileges required (or use --dry-run)" >&2
    exit 1
fi

TMP_DIR=""
cleanup() {
    local rc=$?
    if [ -n "$TMP_DIR" ] && [ -d "$TMP_DIR" ]; then
        rm -rf -- "$TMP_DIR"
    fi
    exit "$rc"
}
trap 'cleanup' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Безопасный построчный парсер KEY=VALUE (без source/eval)
# BEGIN GENERATED: env_reader
_read_env_value() {
    local file="$1"
    local target_key="$2"
    local k="" v="" found=0 result=""
    [ -f "$file" ] && [ -r "$file" ] || return 1
    while IFS='=' read -r k v || [ -n "${k:-}" ]; do
        k="${k%$'\r'}"
        v="${v%$'\r'}"
        k="${k#"${k%%[![:space:]]*}"}"
        k="${k%"${k##*[![:space:]]}"}"
        [ -n "$k" ] || continue
        case "$k" in
            \#*) continue ;;
        esac
        if [ "$k" = "$target_key" ]; then
            v="${v#"${v%%[![:space:]]*}"}"
            v="${v%"${v##*[![:space:]]}"}"
            if [ "${#v}" -ge 2 ]; then
                if [ "${v:0:1}" = '"' ] && [ "${v: -1}" = '"' ]; then
                    v="${v:1:${#v}-2}"
                elif [ "${v:0:1}" = "'" ] && [ "${v: -1}" = "'" ]; then
                    v="${v:1:${#v}-2}"
                fi
            fi
            result="$v"
            found=1
        fi
    done < "$file"
    [ "$found" -eq 1 ] || return 1
    printf '%s' "$result"
}
# END GENERATED: env_reader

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

# BEGIN GENERATED: versions_bins
_validate_versions_env() {
    local file="$1"
    local line="" k="" v="" lineno=0
    local seen_keys=" "
    local required=(ADGUARD_VERSION ADGUARD_SHA256_ARM64 ADGUARD_SHA256_AMD64 XRAY_VERSION XRAY_SHA256_ARM64 XRAY_SHA256_AMD64)
    local ver_re='^v[0-9]+\.[0-9]+\.[0-9]+[A-Za-z0-9._-]*$'
    local sha_re='^[0-9a-f]{64}$'
    local req=""

    if [ ! -f "$file" ] || [ -L "$file" ]; then
        echo "[FAIL] Error: versions file missing (or symlink): ${file}" >&2
        exit 1
    fi
    if LC_ALL=C grep -q $'\r' "$file"; then
        echo "[FAIL] Error: CR byte detected in ${file} (expected LF)" >&2
        exit 1
    fi

    while IFS= read -r line || [ -n "$line" ]; do
        lineno=$((lineno + 1))
        line="${line#"${line%%[![:space:]]*}"}"
        line="${line%"${line##*[![:space:]]}"}"
        [ -n "$line" ] || continue
        case "$line" in
            \#*) continue ;;
        esac
        if [[ "$line" != *=* ]]; then
            echo "[FAIL] Error: malformed line ${lineno} in versions.env" >&2
            exit 1
        fi
        k="${line%%=*}"
        v="${line#*=}"
        if [[ ! "$k" =~ ^[A-Z0-9_]+$ ]]; then
            echo "[FAIL] Error: invalid key '${k}' (line ${lineno}) in versions.env" >&2
            exit 1
        fi
        case "$seen_keys" in
            *" ${k} "*)
                echo "[FAIL] Error: duplicate key '${k}' in versions.env" >&2
                exit 1
                ;;
        esac
        seen_keys="${seen_keys}${k} "
        if [[ "$v" == \"* || "$v" == \'* || "$v" == *'$('* || "$v" == *'`'* || "$v" == *';'* || "$v" =~ [[:space:]] ]]; then
            echo "[FAIL] Error: unsafe value for '${k}' in versions.env" >&2
            exit 1
        fi
        case "$k" in
            ADGUARD_VERSION|XRAY_VERSION)
                if [[ ! "$v" =~ $ver_re ]]; then
                    echo "[FAIL] Error: invalid version format for '${k}' in versions.env" >&2
                    exit 1
                fi
                ;;
            ADGUARD_SHA256_ARM64|ADGUARD_SHA256_AMD64|XRAY_SHA256_ARM64|XRAY_SHA256_AMD64)
                if [[ ! "$v" =~ $sha_re ]] || [ -z "${v//"${v:0:1}"/}" ]; then
                    echo "[FAIL] Error: invalid SHA-256 for '${k}' in versions.env" >&2
                    exit 1
                fi
                ;;
            *)
                echo "[FAIL] Error: unknown key '${k}' in versions.env" >&2
                exit 1
                ;;
        esac
    done < "$file"

    for req in "${required[@]}"; do
        case "$seen_keys" in
            *" ${req} "*) ;;
            *)
                echo "[FAIL] Error: missing required key '${req}' in versions.env" >&2
                exit 1
                ;;
        esac
    done
}

_resolve_bin_arch() {
    local raw_arch="$1"
    local agh_sha_arm64="$2"
    local agh_sha_amd64="$3"
    local xray_sha_arm64="$4"
    local xray_sha_amd64="$5"
    case "$raw_arch" in
        aarch64|arm64)
            ARCH="arm64"
            AGH_ASSET="AdGuardHome_linux_arm64.tar.gz"
            AGH_EXPECTED_SHA="$agh_sha_arm64"
            XRAY_ASSET="Xray-linux-arm64-v8a.zip"
            XRAY_EXPECTED_SHA="$xray_sha_arm64"
            ;;
        x86_64|amd64)
            ARCH="amd64"
            AGH_ASSET="AdGuardHome_linux_amd64.tar.gz"
            AGH_EXPECTED_SHA="$agh_sha_amd64"
            XRAY_ASSET="Xray-linux-64.zip"
            XRAY_EXPECTED_SHA="$xray_sha_amd64"
            ;;
        *)
            echo "[FAIL] Error: unsupported architecture: ${raw_arch} (expected aarch64/arm64 or x86_64/amd64)" >&2
            exit 1
            ;;
    esac
}

_extract_adguard_binary() {
    local tgz_path="$1"
    local out_path="$2"
    python3 - "$tgz_path" "$out_path" <<'PY'
import os, sys, tarfile

tgz_path, out_path = sys.argv[1], sys.argv[2]
with tarfile.open(tgz_path, "r:gz") as tf:
    target = None
    for member in tf.getmembers():
        norm = member.name.replace("\\", "/")
        while norm.startswith("./"):
            norm = norm[2:]
        if ".." in norm.split("/") or norm.startswith("/"):
            raise SystemExit(f"Unsafe path in AdGuardHome archive: {member.name}")
        if norm == "AdGuardHome/AdGuardHome":
            target = member
            break
    if target is None:
        raise SystemExit("AdGuardHome/AdGuardHome missing from archive")
    if not target.isfile():
        raise SystemExit("Invalid entry type for AdGuardHome/AdGuardHome (expected regular file)")
    src = tf.extractfile(target)
    if src is None:
        raise SystemExit("Failed to read AdGuardHome binary from archive")
    with src, open(out_path, "wb") as dst:
        while True:
            chunk = src.read(65536)
            if not chunk:
                break
            dst.write(chunk)
if os.path.getsize(out_path) == 0:
    raise SystemExit("Extracted AdGuardHome binary is empty")
PY
}

_extract_xray_binary() {
    local zip_path="$1"
    local out_path="$2"
    python3 - "$zip_path" "$out_path" <<'PY'
import os, stat, sys, zipfile

zip_path, out_path = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(zip_path, "r") as zf:
    member = None
    for info in zf.infolist():
        norm = info.filename.replace("\\", "/")
        while norm.startswith("./"):
            norm = norm[2:]
        parts = norm.split("/")
        if ".." in parts or norm.startswith("/") or (len(norm) >= 2 and norm[1] == ":"):
            raise SystemExit(f"Unsafe path in Xray-core archive: {info.filename}")
        if norm == "xray":
            member = info
            break
    if member is None:
        raise SystemExit("File xray missing from Xray-core archive")
    file_mode = member.external_attr >> 16
    if stat.S_ISLNK(file_mode) or (file_mode != 0 and not stat.S_ISREG(file_mode)):
        raise SystemExit("Forbidden entry type for xray in archive (symlink/special file)")
    with zf.open(member, "r") as src, open(out_path, "wb") as dst:
        while True:
            chunk = src.read(65536)
            if not chunk:
                break
            dst.write(chunk)
if os.path.getsize(out_path) == 0:
    raise SystemExit("Extracted xray binary is empty")
PY
}
# END GENERATED: versions_bins

# BEGIN GENERATED: file_ops
sha256_file() {
    sha256sum -- "$1" | awk '{print tolower($1)}'
}

atomic_install_file() {
    local src="$1"
    local dst="$2"
    local mode="$3"
    local dir tmp src_sha dst_sha
    dir=$(dirname "$dst")
    mkdir -p "$dir"
    tmp=$(mktemp "${dir}/.vpnpi-inst.XXXXXX")
    if ! { cp -- "$src" "$tmp" && chmod "$mode" "$tmp" && chown root:root "$tmp" && mv -f -- "$tmp" "$dst"; }; then
        rm -f -- "$tmp"
        return 1
    fi
    src_sha=$(sha256_file "$src")
    dst_sha=$(sha256_file "$dst")
    if [ "$src_sha" != "$dst_sha" ]; then
        echo "[FAIL] Error: SHA-256 mismatch after installing ${dst}" >&2
        return 1
    fi
}

require_cmd() {
    if ! command -v "$1" >/dev/null 2>&1; then
        echo "[FAIL] Error: required utility not found: $1" >&2
        exit 1
    fi
}

detect_profile() {
    local val="" mem_kb=""
    local env_file="${INSTALL_ENV_FILE:-/etc/vpnpi/install.env}"
    if [ "${CLI_PROFILE_SET:-0}" -eq 1 ] && [ "${CLI_PROFILE:-}" != "auto" ]; then
        printf '%s' "$CLI_PROFILE"
        return 0
    fi
    if [ "${CLI_PROFILE:-}" != "auto" ] && [ -f "$env_file" ] && [ -r "$env_file" ]; then
        val=$(_read_env_value "$env_file" "VPNPI_PROFILE" || true)
        case "$val" in
            low-mem|standard)
                printf '%s' "$val"
                return 0
                ;;
        esac
    fi
    if [ -r /proc/meminfo ]; then
        mem_kb=$(awk '/^MemTotal:/ {print $2; exit}' /proc/meminfo 2>/dev/null || true)
        if [[ "$mem_kb" =~ ^[0-9]+$ ]] && [ "$mem_kb" -le 1572864 ]; then
            printf 'low-mem'
            return 0
        fi
    fi
    printf 'standard'
}
# END GENERATED: file_ops

check_os_and_init() {
    local os_id="" os_like="" os_pretty="Linux" tok="" os_supported=0
    local has_apt=0 has_systemctl=0
    local os_tokens=()
    if [ -f /etc/os-release ] && [ -r /etc/os-release ]; then
        os_id=$(_read_env_value /etc/os-release "ID" || true)
        os_like=$(_read_env_value /etc/os-release "ID_LIKE" || true)
        os_pretty=$(_read_env_value /etc/os-release "PRETTY_NAME" || true)
        os_id=$(printf '%s' "$os_id" | tr '[:upper:]' '[:lower:]')
        os_like=$(printf '%s' "$os_like" | tr '[:upper:]' '[:lower:]')
        read -r -a os_tokens <<< "${os_id} ${os_like}"
        for tok in "${os_tokens[@]}"; do
            case "$tok" in
                debian|ubuntu|raspbian|armbian)
                    os_supported=1
                    break
                    ;;
            esac
        done
    fi
    OS_PRETTY="${os_pretty:-${os_id:-unknown}}"
    command -v apt-get >/dev/null 2>&1 && has_apt=1
    command -v systemctl >/dev/null 2>&1 && has_systemctl=1

    if [ "$has_apt" -eq 0 ] || [ "$has_systemctl" -eq 0 ]; then
        echo "[FAIL] Error: unsupported OS (${OS_PRETTY}) - apt-get and systemd are required" >&2
        exit 1
    fi
    if [ "$os_supported" -eq 0 ]; then
        echo "[WARN] OS '${OS_PRETTY}' is not in the tested list (Debian/Ubuntu/Raspbian/Armbian)" >&2
    fi
    if [ "$DRY_RUN" -eq 0 ] && [ ! -d /run/systemd/system ]; then
        echo "[FAIL] Error: systemd is not the active init system (/run/systemd/system missing)" >&2
        exit 1
    fi
}

detect_network() {
    local env_if="" env_gw="" env_ip="" env_cidr=""
    local route_line="" auto_if="" auto_gw="" addr_cidr="" auto_ip="" auto_net=""

    if [ -f "$INSTALL_ENV_FILE" ] && [ -r "$INSTALL_ENV_FILE" ]; then
        env_if=$(_read_env_value "$INSTALL_ENV_FILE" "LAN_IF" || true)
        env_gw=$(_read_env_value "$INSTALL_ENV_FILE" "GW_IP" || true)
        env_ip=$(_read_env_value "$INSTALL_ENV_FILE" "LAN_IP" || true)
        env_cidr=$(_read_env_value "$INSTALL_ENV_FILE" "LAN_CIDR" || true)
    fi

    if command -v ip >/dev/null 2>&1; then
        route_line=$(_detect_default_route_if_gw || true)
        auto_if="${route_line%% *}"
        if [ "$route_line" != "$auto_if" ]; then
            auto_gw="${route_line#* }"
        fi
    fi

    if [ "$CLI_LAN_IF_SET" -eq 1 ]; then
        LAN_IF="$CLI_LAN_IF"
    elif [ -n "$env_if" ] && _is_valid_iface "$env_if"; then
        LAN_IF="$env_if"
    elif [ -n "$auto_if" ] && _is_valid_iface "$auto_if"; then
        LAN_IF="$auto_if"
    else
        LAN_IF="eth0"
        echo "[WARN] Could not autodetect LAN_IF, falling back to eth0" >&2
    fi

    if [ "$CLI_GW_IP_SET" -eq 1 ]; then
        GW_IP="$CLI_GW_IP"
    elif [ -n "$env_gw" ] && _is_valid_ipv4 "$env_gw"; then
        GW_IP="$env_gw"
    elif [ -n "$auto_gw" ] && _is_valid_ipv4 "$auto_gw"; then
        GW_IP="$auto_gw"
    else
        GW_IP="192.168.0.1"
        echo "[WARN] Could not autodetect GW_IP, falling back to 192.168.0.1" >&2
    fi

    if command -v ip >/dev/null 2>&1; then
        addr_cidr=$(ip -4 -o addr show dev "$LAN_IF" scope global 2>/dev/null | awk 'NR==1 {print $4; exit}' || true)
        if [ -n "$addr_cidr" ] && _is_valid_ipv4_cidr "$addr_cidr"; then
            auto_ip="${addr_cidr%/*}"
            auto_net=$(python3 - "$addr_cidr" <<'PY' 2>/dev/null || true
import ipaddress, sys
print(str(ipaddress.IPv4Interface(sys.argv[1]).network))
PY
)
        fi
    fi

    if [ "$CLI_LAN_IP_SET" -eq 1 ]; then
        LAN_IP="$CLI_LAN_IP"
    elif [ -n "$env_ip" ] && _is_valid_ipv4 "$env_ip"; then
        LAN_IP="$env_ip"
    elif [ -n "$auto_ip" ] && _is_valid_ipv4 "$auto_ip"; then
        LAN_IP="$auto_ip"
    else
        LAN_IP=""
    fi

    if [ "$CLI_LAN_CIDR_SET" -eq 1 ]; then
        LAN_CIDR="$CLI_LAN_CIDR"
    elif [ -n "$env_cidr" ] && _is_valid_ipv4_cidr "$env_cidr"; then
        LAN_CIDR="$env_cidr"
    elif [ -n "$auto_net" ] && _is_valid_ipv4_cidr "$auto_net"; then
        LAN_CIDR="$auto_net"
    else
        LAN_CIDR="192.168.0.0/24"
    fi
}

resolve_template_src() {
    local primary="$1"
    local fallback="$2"
    if [ -f "${SRC_DIR}/${primary}" ] && [ ! -L "${SRC_DIR}/${primary}" ]; then
        printf '%s' "${SRC_DIR}/${primary}"
        return 0
    fi
    if [ -n "$fallback" ] && [ -f "${SRC_DIR}/${fallback}" ] && [ ! -L "${SRC_DIR}/${fallback}" ]; then
        printf '%s' "${SRC_DIR}/${fallback}"
        return 0
    fi
    return 1
}

_pkg_installed() {
    local pkg="$1"
    local status=""
    command -v dpkg-query >/dev/null 2>&1 || return 1
    status=$(dpkg-query -W -f='${Status}\n' "$pkg" 2>/dev/null || true)
    [ "$status" = "install ok installed" ]
}

_zram_active() {
    if [ -r /proc/swaps ] && grep -q '/dev/zram' /proc/swaps 2>/dev/null; then
        return 0
    fi
    if command -v swapon >/dev/null 2>&1 && swapon --show=NAME --noheadings 2>/dev/null | grep -q 'zram'; then
        return 0
    fi
    return 1
}

is_resolved_listening_53() {
    local out=""
    command -v ss >/dev/null 2>&1 || return 1
    if command -v systemctl >/dev/null 2>&1 && ! systemctl is-active --quiet systemd-resolved 2>/dev/null; then
        return 1
    fi
    out=$(ss -H -lntup 2>/dev/null || true)
    if printf '%s\n' "$out" | grep -Eq '((127\.0\.0\.5[34]):53([[:space:]]|$)|:53([[:space:]]|$).*systemd-resolve)'; then
        return 0
    fi
    return 1
}

detect_other_dns_53() {
    local out=""
    command -v ss >/dev/null 2>&1 || return 1
    out=$(ss -H -lntup 2>/dev/null | grep -E '[:.]53([[:space:]]|$)' | grep -Ev 'AdGuardHome|systemd-resolve|127\.0\.0\.5[34]:53' || true)
    if [ -n "$out" ]; then
        printf '%s' "$out"
        return 0
    fi
    return 1
}

root_crontab_has_pattern() {
    local pat="$1"
    local ct=""
    command -v crontab >/dev/null 2>&1 || return 1
    ct=$(crontab -l 2>/dev/null || true)
    [ -n "$ct" ] || return 1
    printf '%s\n' "$ct" | awk -v pat="$pat" '
        {
            line = $0
            sub(/^[[:space:]]+/, "", line)
            if (line != "" && substr(line, 1, 1) != "#" && index(line, pat) > 0) {
                found = 1
                exit
            }
        }
        END { exit(found ? 0 : 1) }
    '
}

root_crontab_has_vpn_route() {
    root_crontab_has_pattern "vpn-route.sh"
}

root_crontab_has_backup() {
    root_crontab_has_pattern "bot_ext.backup()"
}

# BEGIN GENERATED: ssh_keys
_has_authorized_key_file() {
    local keyfile="$1"
    [ -f "$keyfile" ] && [ ! -L "$keyfile" ] && [ -s "$keyfile" ] || return 1
    if command -v ssh-keygen >/dev/null 2>&1; then
        ssh-keygen -l -f "$keyfile" >/dev/null 2>&1 && return 0
        return 1
    fi
    awk '
        {
            sub(/\r$/, "")
            sub(/^[[:space:]]+/, "")
            if ($0 == "" || substr($0, 1, 1) == "#") next
            if ($0 ~ /(^|[[:space:]])(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)[[:space:]]+[A-Za-z0-9+\/=]{16,}/) {
                found = 1
                exit
            }
        }
        END { exit(found ? 0 : 1) }
    ' "$keyfile"
}

find_ssh_authorized_keys() {
    local sudo_user="${SUDO_USER:-}"
    local passwd_entry="" user_home=""
    if [ -n "$sudo_user" ] && [ "$sudo_user" != "root" ] && [[ "$sudo_user" =~ ^[A-Za-z_][A-Za-z0-9._-]*$ ]]; then
        passwd_entry=$(getent passwd "$sudo_user" 2>/dev/null || true)
        if [ -n "$passwd_entry" ]; then
            user_home=$(printf '%s' "$passwd_entry" | cut -d: -f6)
            if [ -n "$user_home" ] && [ -d "$user_home" ] && _has_authorized_key_file "${user_home}/.ssh/authorized_keys"; then
                printf '%s' "${user_home}/.ssh/authorized_keys"
                return 0
            fi
        fi
    fi
    if _has_authorized_key_file "/root/.ssh/authorized_keys"; then
        printf '%s' "/root/.ssh/authorized_keys"
        return 0
    fi
    return 1
}
# END GENERATED: ssh_keys

# BEGIN GENERATED: wg0_postup
wg0_is_configured() {
    local conf="/etc/wireguard/wg0.conf"
    [ -f "$conf" ] && [ ! -L "$conf" ] && [ -s "$conf" ] || return 1
    if grep -Eqi 'YOUR_PRIVATE_KEY|YOUR_PUBLIC_KEY|CHANGE_ME|<[^>]+>' "$conf"; then
        return 1
    fi
    grep -Eq '^[[:space:]]*\[Interface\][[:space:]]*$' "$conf" || return 1
    grep -Eq '^[[:space:]]*PrivateKey[[:space:]]*=[[:space:]]*[^[:space:]]+' "$conf" || return 1
    return 0
}

ensure_wg0_postup_skip_ru_download() {
    local conf="${VPNPI_WG0_CONF:-/etc/wireguard/wg0.conf}"
    [ -f "$conf" ] && [ ! -L "$conf" ] && [ -s "$conf" ] || return 0
    command -v python3 >/dev/null 2>&1 || return 0
    local rc=0
    python3 - "$conf" <<'PY' || rc=$?
import os, re, shutil, sys

path = sys.argv[1]
if os.path.islink(path) or not os.path.isfile(path):
    raise SystemExit(0)

postup_re = re.compile(r"^([ \t]*PostUp[ \t]*=[ \t]*)(.*)$", re.IGNORECASE)
script_re = re.compile(r"(?<![A-Za-z0-9_./-])/etc/wireguard/vpn-route\.sh(?![A-Za-z0-9_./-])")
skip_re = re.compile(r"(?<![A-Za-z0-9_])SKIP_RU_DOWNLOAD=1(?![A-Za-z0-9_])")

def _split_shell_segments(text):
    parts = []
    buf = []
    quote = ""
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if quote:
            buf.append(ch)
            if ch == "\\" and quote == '"' and i + 1 < n:
                i += 1
                buf.append(text[i])
            elif ch == quote:
                quote = ""
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            buf.append(ch)
            buf.append(text[i + 1])
            i += 2
            continue
        if ch in ("'", '"'):
            quote = ch
            buf.append(ch)
            i += 1
            continue
        if text.startswith("&&", i) or text.startswith("||", i):
            parts.append(("".join(buf), text[i:i + 2]))
            buf = []
            i += 2
            continue
        if ch == ";":
            parts.append(("".join(buf), ";"))
            buf = []
            i += 1
            continue
        buf.append(ch)
        i += 1
    parts.append(("".join(buf), ""))
    return parts

_SUDO_VALUE_OPTS = frozenset(
    ("-u", "-g", "-C", "-D", "-R", "-T", "-h", "-p", "-r", "-t", "-U",
     "--user", "--group", "--close-from", "--chdir", "--chroot",
     "--command-timeout", "--host", "--prompt", "--role", "--type", "--other-user")
)
_UNSUPPORTED_PREFIX_RE = re.compile(r"^(?:case|for|select|function|coproc)\b")
_KEYWORD_PREFIX_RE = re.compile(r"^(?:if|then|elif|else|do|while|until)\s+")
_TEST_PREFIX_RE = re.compile(r"^(?:test|\[\[|\[|echo|printf|logger)\s+")

def _advance_sudo_prefix(text):
    n = len(text)
    m = re.match(r"^sudo(?=\s)", text)
    if not m:
        return None
    i = m.end()
    while i < n:
        while i < n and text[i] in (" ", "\t"):
            i += 1
        if i >= n:
            return None
        if not text.startswith("-", i):
            return i
        j = i
        while j < n and text[j] not in (" ", "\t"):
            j += 1
        tok = text[i:j]
        i = j
        if tok == "--":
            while i < n and text[i] in (" ", "\t"):
                i += 1
            return i if i < n else None
        needs_arg = False
        if tok.startswith("--"):
            if "=" not in tok and tok in _SUDO_VALUE_OPTS:
                needs_arg = True
        elif tok in _SUDO_VALUE_OPTS:
            needs_arg = True
        elif len(tok) > 2:
            last_opt = "-" + tok[-1]
            has_attached = any(("-" + tok[k]) in _SUDO_VALUE_OPTS for k in range(1, len(tok) - 1))
            if not has_attached and last_opt in _SUDO_VALUE_OPTS:
                needs_arg = True
        if needs_arg:
            while i < n and text[i] in (" ", "\t"):
                i += 1
            if i >= n:
                return None
            q = ""
            while i < n:
                c = text[i]
                if q:
                    if c == "\\" and q == '"' and i + 1 < n:
                        i += 2
                        continue
                    if c == q:
                        q = ""
                elif c in ("'", '"'):
                    q = c
                elif c in (" ", "\t"):
                    break
                i += 1
    return None

def _has_unbalanced_quotes(text):
    q = ""
    i = 0
    n = len(text)
    while i < n:
        c = text[i]
        if q:
            if c == "\\" and q == '"' and i + 1 < n:
                i += 2
                continue
            if c == q:
                q = ""
        elif c == "\\" and i + 1 < n:
            i += 2
            continue
        elif c in ("'", '"'):
            q = c
        i += 1
    return bool(q)

def _patch_segment(seg):
    if not script_re.search(seg) or skip_re.search(seg):
        return seg, False
    ws_len = len(seg) - len(seg.lstrip(" \t"))
    prefix = seg[:ws_len]
    rest = seg[ws_len:]
    if not rest or rest.startswith("#") or _has_unbalanced_quotes(rest):
        return seg, False
    while True:
        if rest.startswith("("):
            prefix += rest[0]
            rest = rest[1:]
            wl = len(rest) - len(rest.lstrip(" \t"))
            prefix += rest[:wl]
            rest = rest[wl:]
            continue
        if re.match(r"^[!{](?:\s|$)", rest):
            prefix += rest[0]
            rest = rest[1:]
            wl = len(rest) - len(rest.lstrip(" \t"))
            prefix += rest[:wl]
            rest = rest[wl:]
            continue
        mkw = _KEYWORD_PREFIX_RE.match(rest)
        if mkw:
            prefix += mkw.group(0)
            rest = rest[mkw.end():]
            continue
        break
    if not rest or rest.startswith("#") or not script_re.search(rest):
        return seg, False
    if _UNSUPPORTED_PREFIX_RE.match(rest) or _TEST_PREFIX_RE.match(rest):
        return seg, False
    if rest.startswith("$(") or rest.startswith("`"):
        return seg, False
    if re.match(r"^sudo(?=\s)", rest):
        sudo_end = _advance_sudo_prefix(rest)
        if sudo_end is None:
            return seg, False
        after_sudo = rest[sudo_end:]
        if not script_re.search(after_sudo):
            return seg, False
        m_env = re.match(r"^env(?=\s)", after_sudo)
        if m_env:
            return prefix + rest[:sudo_end] + after_sudo[:m_env.end()] + " SKIP_RU_DOWNLOAD=1" + after_sudo[m_env.end():], True
        return prefix + rest[:sudo_end] + "env SKIP_RU_DOWNLOAD=1 " + after_sudo, True
    m_env = re.match(r"^env(?=\s)", rest)
    if m_env:
        after_env = rest[m_env.end():]
        if not script_re.search(after_env):
            return seg, False
        return prefix + rest[:m_env.end()] + " SKIP_RU_DOWNLOAD=1" + after_env, True
    return prefix + "SKIP_RU_DOWNLOAD=1 " + rest, True

def _patch_postup_rhs(rhs):
    out = []
    changed = False
    for seg, sep in _split_shell_segments(rhs):
        new_seg, seg_changed = _patch_segment(seg)
        if seg_changed:
            changed = True
        out.append(new_seg + sep)
    return "".join(out), changed

def _register_backup(src_path, bak_root, list_path):
    if not bak_root or not list_path:
        return
    rel = os.path.normpath(src_path).replace("\\", "/").lstrip("/")
    if not rel or rel.startswith(".."):
        return
    dst = os.path.join(bak_root, rel)
    os.makedirs(os.path.dirname(dst), mode=0o700, exist_ok=True)
    if not os.path.exists(dst):
        st = os.stat(src_path)
        dfd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with open(src_path, "rb") as rf, os.fdopen(dfd, "wb") as df:
            shutil.copyfileobj(rf, df)
        os.chmod(dst, st.st_mode & 0o777)
        if hasattr(os, "geteuid") and os.geteuid() == 0 and hasattr(os, "chown"):
            os.chown(dst, st.st_uid, st.st_gid)
        try:
            os.utime(dst, ns=(st.st_atime_ns, st.st_mtime_ns))
        except OSError:
            pass
    existing = set()
    if os.path.isfile(list_path):
        with open(list_path, "r", encoding="utf-8", errors="replace") as lf:
            existing = {ln.strip() for ln in lf}
    if rel not in existing:
        with open(list_path, "a", encoding="utf-8", newline="\n") as lf:
            lf.write(rel + "\n")

with open(path, "r", encoding="utf-8", errors="surrogateescape", newline="") as f:
    raw = f.read()

out_lines = []
changed = False
for line in raw.splitlines(keepends=True):
    nl = ""
    body = line
    if body.endswith("\r\n"):
        nl = "\r\n"
        body = body[:-2]
    elif body.endswith("\n"):
        nl = "\n"
        body = body[:-1]
    m = postup_re.match(body)
    if m:
        prefix, rhs = m.group(1), m.group(2)
        new_rhs, line_changed = _patch_postup_rhs(rhs)
        if line_changed:
            body = prefix + new_rhs
            changed = True
    out_lines.append(body + nl)

if not changed:
    raise SystemExit(0)

_register_backup(
    path,
    os.environ.get("VPNPI_UPDATE_BACKUP_DIR", ""),
    os.environ.get("VPNPI_UPDATE_BACKED_UP_LIST", ""),
)

parent = os.path.dirname(path) or "."
tmp_path = os.path.join(parent, f".wg0-postup.{os.getpid()}.tmp")
fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
try:
    with os.fdopen(fd, "w", encoding="utf-8", errors="surrogateescape", newline="") as wf:
        wf.write("".join(out_lines))
        wf.flush()
        os.fsync(wf.fileno())
    os.chmod(tmp_path, 0o600)
    if hasattr(os, "geteuid") and os.geteuid() == 0 and hasattr(os, "chown"):
        os.chown(tmp_path, 0, 0)
    os.replace(tmp_path, path)
except Exception:
    try:
        os.unlink(tmp_path)
    except OSError:
        pass
    raise
raise SystemExit(10)
PY
    if [ "$rc" -eq 10 ]; then
        echo "  [OK] ${conf}: added SKIP_RU_DOWNLOAD=1 to PostUp (0600 root:root)"
    elif [ "$rc" -ne 0 ]; then
        echo "[WARN] Failed to update PostUp in ${conf} (rc=$rc)" >&2
    fi
    return 0
}
# END GENERATED: wg0_postup

# BEGIN GENERATED: wg0_resolv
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
# END GENERATED: wg0_resolv

# BEGIN GENERATED: hw_rpi
_is_rpi_zero() {
    local model_file="${VPNPI_DT_MODEL_FILE:-/proc/device-tree/model}"
    local model=""
    [ -r "$model_file" ] || return 1
    model=$(tr -d '\0' < "$model_file" 2>/dev/null || true)
    case "$model" in
        *"Raspberry Pi Zero"*) return 0 ;;
        *) return 1 ;;
    esac
}

_is_rpi_host() {
    local model_file="${VPNPI_DT_MODEL_FILE:-/proc/device-tree/model}"
    local model=""
    [ -r "$model_file" ] || return 1
    model=$(tr -d '\0' < "$model_file" 2>/dev/null || true)
    case "$model" in
        *"Raspberry Pi"*) return 0 ;;
        *) return 1 ;;
    esac
}

ensure_rpi_zero_dwc2() {
    local model_file="${VPNPI_DT_MODEL_FILE:-/proc/device-tree/model}"
    local boot_cfg="${VPNPI_BOOT_CONFIG:-/boot/firmware/config.txt}"
    local boot_bak="${boot_cfg}.pre-dwc2"
    local sys_net="${VPNPI_SYS_CLASS_NET:-/sys/class/net}"
    local env_file="${VPNPI_INSTALL_ENV_FILE:-/etc/vpnpi/install.env}"
    local lan_if="${LAN_IF:-}"
    local model="" dev_path="" dev_drv="" is_usb=0 rc=0

    [ -r "$model_file" ] || return 0
    model=$(tr -d '\0' < "$model_file" 2>/dev/null || true)
    case "$model" in
        *"Raspberry Pi Zero"*) ;;
        *) return 0 ;;
    esac

    [ -f "$boot_cfg" ] && [ ! -L "$boot_cfg" ] || return 0

    if [ -z "$lan_if" ] && [ -f "$env_file" ] && [ -r "$env_file" ]; then
        lan_if=$(_read_env_value "$env_file" "LAN_IF" || true)
    fi
    if [ -z "$lan_if" ] || [[ ! "$lan_if" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,14}$ ]]; then
        lan_if="eth0"
    fi

    if [ -e "${sys_net}/${lan_if}/device" ]; then
        dev_path=$(readlink -f "${sys_net}/${lan_if}/device" 2>/dev/null || true)
        case "$dev_path" in
            */usb*|*/USB*) is_usb=1 ;;
        esac
        if [ "$is_usb" -eq 0 ] && [ -e "${sys_net}/${lan_if}/device/driver" ]; then
            dev_drv=$(basename "$(readlink -f "${sys_net}/${lan_if}/device/driver" 2>/dev/null || true)" 2>/dev/null || true)
            case "$dev_drv" in
                cdc_ether|usb*|r8152|asix|ax88179*) is_usb=1 ;;
            esac
        fi
    fi
    [ "$is_usb" -eq 1 ] || return 0

    command -v python3 >/dev/null 2>&1 || return 0
    python3 - "$boot_cfg" "$boot_bak" <<'PY' || rc=$?
import os, re, shutil, sys

cfg_path, bak_path = sys.argv[1], sys.argv[2]
if os.path.islink(cfg_path) or not os.path.isfile(cfg_path):
    raise SystemExit(0)

with open(cfg_path, "r", encoding="utf-8", errors="surrogateescape", newline="") as f:
    raw = f.read()

newline = "\r\n" if "\r\n" in raw else "\n"
lines = raw.splitlines(keepends=True)

section_re = re.compile(r"^[ \t]*\[([^\]]+)\][ \t]*(?:#.*)?$")
dwc2_re = re.compile(r"^[ \t]*dtoverlay[ \t]*=[ \t]*dwc2(?:[ \t]*,[^#]*)?[ \t]*(?:#.*)?$", re.IGNORECASE)

cur_sec = ""
all_start = None
all_end = None
has_dwc2_in_all = False

for idx, line in enumerate(lines):
    body = line.rstrip("\r\n")
    m = section_re.match(body)
    if m:
        sec_name = m.group(1).strip().lower()
        if cur_sec == "all" and all_end is None:
            all_end = idx
        cur_sec = sec_name
        if sec_name == "all" and all_start is None:
            all_start = idx
        continue
    if cur_sec in ("", "all") and dwc2_re.match(body):
        has_dwc2_in_all = True

if cur_sec == "all" and all_end is None:
    all_end = len(lines)

if has_dwc2_in_all:
    raise SystemExit(0)

bak_root = os.environ.get("VPNPI_UPDATE_BACKUP_DIR", "")
bak_list = os.environ.get("VPNPI_UPDATE_BACKED_UP_LIST", "")
new_list = os.environ.get("VPNPI_UPDATE_NEW_FILES_LIST", "")
if bak_root and bak_list:
    rel_cfg = os.path.normpath(cfg_path).replace("\\", "/").lstrip("/")
    if rel_cfg and not rel_cfg.startswith(".."):
        dst_cfg = os.path.join(bak_root, rel_cfg)
        os.makedirs(os.path.dirname(dst_cfg), mode=0o700, exist_ok=True)
        if not os.path.exists(dst_cfg):
            st_cfg = os.stat(cfg_path)
            dfd = os.open(dst_cfg, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with open(cfg_path, "rb") as rf, os.fdopen(dfd, "wb") as df:
                shutil.copyfileobj(rf, df)
            os.chmod(dst_cfg, st_cfg.st_mode & 0o777)
            if hasattr(os, "geteuid") and os.geteuid() == 0 and hasattr(os, "chown"):
                os.chown(dst_cfg, st_cfg.st_uid, st_cfg.st_gid)
            try:
                os.utime(dst_cfg, ns=(st_cfg.st_atime_ns, st_cfg.st_mtime_ns))
            except OSError:
                pass
        existing = set()
        if os.path.isfile(bak_list):
            with open(bak_list, "r", encoding="utf-8", errors="replace") as lf:
                existing = {ln.strip() for ln in lf}
        if rel_cfg not in existing:
            with open(bak_list, "a", encoding="utf-8", newline="\n") as lf:
                lf.write(rel_cfg + "\n")

if not os.path.exists(bak_path):
    try:
        shutil.copy2(cfg_path, bak_path)
    except OSError:
        shutil.copyfile(cfg_path, bak_path)
    if new_list:
        rel_bak = os.path.normpath(bak_path).replace("\\", "/").lstrip("/")
        if rel_bak and not rel_bak.startswith(".."):
            existing_new = set()
            if os.path.isfile(new_list):
                with open(new_list, "r", encoding="utf-8", errors="replace") as nf:
                    existing_new = {ln.strip() for ln in nf}
            if rel_bak not in existing_new:
                with open(new_list, "a", encoding="utf-8", newline="\n") as nf:
                    nf.write(rel_bak + "\n")

entry = f"dtoverlay=dwc2,dr_mode=host{newline}"
if all_start is not None:
    insert_at = all_end if all_end is not None else len(lines)
    if insert_at > 0 and not lines[insert_at - 1].endswith(("\n", "\r")):
        lines[insert_at - 1] += newline
    while insert_at > all_start + 1 and lines[insert_at - 1].strip() == "":
        insert_at -= 1
    lines.insert(insert_at, entry)
else:
    if lines and not lines[-1].endswith(("\n", "\r")):
        lines[-1] += newline
    if lines and lines[-1].strip() != "":
        lines.append(newline)
    lines.append(f"[all]{newline}")
    lines.append(entry)

parent = os.path.dirname(cfg_path) or "."
tmp_path = os.path.join(parent, f".config-dwc2.{os.getpid()}.tmp")
try:
    with open(tmp_path, "w", encoding="utf-8", errors="surrogateescape", newline="") as wf:
        wf.write("".join(lines))
        wf.flush()
        os.fsync(wf.fileno())
    try:
        st = os.stat(cfg_path)
        os.chmod(tmp_path, st.st_mode & 0o777)
    except OSError:
        pass
    os.replace(tmp_path, cfg_path)
except Exception:
    try:
        os.unlink(tmp_path)
    except OSError:
        pass
    raise
raise SystemExit(10)
PY
    if [ "$rc" -eq 10 ]; then
        echo "  [OK] ${boot_cfg}: added dtoverlay=dwc2,dr_mode=host under [all] (backup: ${boot_bak})"
    elif [ "$rc" -ne 0 ]; then
        echo "[WARN] Failed to update ${boot_cfg} with dtoverlay=dwc2,dr_mode=host (rc=${rc})" >&2
    fi
    return 0
}
# END GENERATED: hw_rpi

# BEGIN GENERATED: backup_meta
prune_old_backups() {
    local backups_root="${VPNPI_BACKUPS_ROOT:-/var/backups}"
    local keep_count="${VPNPI_BACKUP_KEEP:-3}"
    [ -d "$backups_root" ] && [ ! -L "$backups_root" ] || return 0
    command -v python3 >/dev/null 2>&1 || return 0
    python3 - "$backups_root" "$keep_count" "${BACKUP_DIR:-}" <<'PY' || true
import os, re, shutil, sys

root = os.path.realpath(sys.argv[1])
try:
    keep = max(1, int(sys.argv[2]))
except ValueError:
    keep = 3
current = os.path.realpath(sys.argv[3]) if len(sys.argv) > 3 and sys.argv[3] else ""

if not os.path.isdir(root):
    raise SystemExit(0)

for prefix in ("vpnpi-update-", "vpnpi-install-"):
    pat = re.compile(rf"^{re.escape(prefix)}\d{{8}}-\d{{6}}(?:-\d+)?$")
    items = []
    try:
        names = os.listdir(root)
    except OSError:
        continue
    for name in names:
        if not pat.match(name):
            continue
        full = os.path.join(root, name)
        if os.path.islink(full) or not os.path.isdir(full):
            continue
        if os.path.dirname(os.path.realpath(full)) != root:
            continue
        items.append((name, full))
    items.sort(key=lambda x: x[0])
    if len(items) <= keep:
        continue
    to_remove = items[:-keep]
    kept = set(p for _, p in items[-keep:])
    if current and os.path.realpath(current) not in kept:
        kept.add(os.path.realpath(current))
    for _, full in to_remove:
        if os.path.realpath(full) in kept:
            continue
        try:
            shutil.rmtree(full)
        except OSError as exc:
            print(f"[WARN] Failed to prune old backup {full}: {exc}", file=sys.stderr)
PY
}

_sanitize_env_val() {
    printf '%s' "$1" | tr -d '\r\n"'\''\\$`' | sed 's/[^A-Za-z0-9._:\/+-]//g'
}

write_installed_env() {
    local short_sha="${VPNPI_META_SHORT_SHA:-0}"
    local warn_empty_sha="${VPNPI_META_WARN_EMPTY_SHA:-1}"
    local use_version_file="${VPNPI_META_USE_VERSION_FILE:-1}"
    local validate_sha="${VPNPI_META_VALIDATE_SHA:-1}"
    local ver sha ref ts tmp
    ver=$(_sanitize_env_val "${VPNPI_INSTALL_VERSION:-}")
    sha=$(_sanitize_env_val "${CLI_SHA:-${VPNPI_INSTALL_SHA:-}}")
    ref=$(_sanitize_env_val "${VPNPI_INSTALL_REF:-}")
    if [ -z "$ver" ] && [ -f "${SRC_DIR}/VERSION" ] && [ ! -L "${SRC_DIR}/VERSION" ]; then
        ver=$(_sanitize_env_val "$(head -n 1 "${SRC_DIR}/VERSION" 2>/dev/null || true)")
    fi
    if [ -z "$sha" ] && command -v git >/dev/null 2>&1 && [ -d "${SRC_DIR}/.git" ]; then
        if [ "$short_sha" -eq 1 ]; then
            sha=$(_sanitize_env_val "$(git -C "$SRC_DIR" rev-parse --short=12 HEAD 2>/dev/null || true)")
        else
            sha=$(_sanitize_env_val "$(git -C "$SRC_DIR" rev-parse HEAD 2>/dev/null || true)")
        fi
    fi
    if [ -z "$sha" ] && [ "$use_version_file" -eq 1 ] && [ -f "${SRC_DIR}/.vpnpi-version" ] && [ ! -L "${SRC_DIR}/.vpnpi-version" ]; then
        sha=$(_sanitize_env_val "$(head -n 1 "${SRC_DIR}/.vpnpi-version" 2>/dev/null || true)")
    fi
    if [ -n "$sha" ] && [ "$validate_sha" -eq 1 ] && [[ ! "$sha" =~ ^[0-9a-fA-F]{7,40}$ ]]; then
        echo "[WARN] Ignoring invalid install SHA format" >&2
        sha=""
    fi
    if [ -z "$sha" ] && [ "$warn_empty_sha" != "0" ]; then
        echo "[WARN] VPNPI_INSTALLED_SHA is empty (no .git in source dir; pass --sha <commit>, set VPNPI_INSTALL_SHA, or add .vpnpi-version)" >&2
    fi
    if [ -z "$ref" ] && command -v git >/dev/null 2>&1 && [ -d "${SRC_DIR}/.git" ]; then
        ref=$(_sanitize_env_val "$(git -C "$SRC_DIR" symbolic-ref --quiet --short HEAD 2>/dev/null || true)")
    fi
    if [ -z "$ver" ] && [ -z "$sha" ] && [ -z "$ref" ]; then
        return 0
    fi
    ts=$(date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date +%s)
    tmp="${TMP_DIR}/vpnpi-installed.env"
    {
        echo "VPNPI_INSTALLED_VERSION=${ver}"
        echo "VPNPI_INSTALLED_SHA=${sha}"
        echo "VPNPI_INSTALLED_REF=${ref}"
        echo "VPNPI_UPDATED_AT=${ts}"
    } > "$tmp"
    atomic_install_file "$tmp" "/etc/vpnpi-installed.env" "644"
}
# END GENERATED: backup_meta

# BEGIN GENERATED: svc_configured
tg_bot_is_configured() {
    local envf="/etc/default/tg-bot"
    local tok="" adm=""
    [ -f "$envf" ] && [ ! -L "$envf" ] || return 1
    tok=$(_read_env_value "$envf" "TG_BOT_TOKEN" || true)
    adm=$(_read_env_value "$envf" "TG_ADMIN_ID" || true)
    [ -n "$tok" ] && [ -n "$adm" ] || return 1
    case "$tok" in
        your_bot_token_here|*CHANGE_ME*|*'<'*|*'>'*) return 1 ;;
    esac
    case "$adm" in
        your_telegram_numeric_id_here|*CHANGE_ME*|*'<'*|*'>'*) return 1 ;;
    esac
    [[ "$adm" =~ ^-?[0-9]+$ ]] || return 1
    return 0
}

xray_cfg_has_placeholders() {
    local cfg="/etc/xray/config.json"
    [ -f "$cfg" ] && [ ! -L "$cfg" ] && [ -s "$cfg" ] || return 0
    if grep -Eqi 'YOUR_[A-Z0-9_]+|CHANGE_ME|00000000-0000-0000-0000-000000000000|<[^>]+>' "$cfg"; then
        return 0
    fi
    python3 - "$cfg" <<'PY' >/dev/null 2>&1 || return 0
import json, sys
PLACEHOLDER_DOMAINS = ("example.com", "example.org", "example.net")
def is_bad_addr(addr):
    s = str(addr or "").strip().lower().strip("[]").rstrip(".")
    return (not s) or s in PLACEHOLDER_DOMAINS or any(s.endswith("." + d) for d in PLACEHOLDER_DOMAINS)
with open(sys.argv[1], "r", encoding="utf-8") as f:
    data = json.load(f)
if not isinstance(data, dict) or not data.get("inbounds") or not isinstance(data.get("outbounds"), list) or not data.get("outbounds"):
    raise SystemExit(1)
vless_obs = [ob for ob in data["outbounds"] if isinstance(ob, dict) and str(ob.get("protocol") or "").strip().lower() == "vless"]
if vless_obs:
    has_real = False
    for ob in vless_obs:
        st = ob.get("settings")
        if not isinstance(st, dict):
            continue
        if "vnext" in st:
            vn = st.get("vnext")
            if isinstance(vn, list) and vn and isinstance(vn[0], dict):
                users = vn[0].get("users")
                u0 = users[0] if isinstance(users, list) and users and isinstance(users[0], dict) else {}
                if not is_bad_addr(vn[0].get("address")) and str(u0.get("id") or "").strip():
                    has_real = True
                    break
        elif not is_bad_addr(st.get("address")) and str(st.get("id") or "").strip():
            has_real = True
            break
    if not has_real:
        raise SystemExit(1)
PY
    return 1
}

xray_is_configured() {
    local cfg="/etc/xray/config.json"
    if xray_cfg_has_placeholders; then
        return 1
    fi
    if [ -x "$XRAY_BIN" ]; then
        GOMEMLIMIT="${XRAY_TEMP_GOMEMLIMIT:-64MiB}" "$XRAY_BIN" run -test -c "$cfg" >/dev/null 2>&1 || return 1
    fi
    return 0
}
# END GENERATED: svc_configured

# ==============================================================================
# Pre-flight и обнаружение среды
# ==============================================================================

INSTALL_ENV_FILE="/etc/vpnpi/install.env"
AGH_BIN="/opt/AdGuardHome/AdGuardHome"
XRAY_BIN="/usr/local/bin/xray"
VERSIONS_FILE="${SRC_DIR}/versions.env"
CRON_FILE="/etc/cron.d/vpnpi"
RESOLVED_DROPIN="/etc/systemd/resolved.conf.d/10-vpnpi-no-stub.conf"
LAN_IPV6_SYSCTL="/etc/sysctl.d/99-vpnpi-lan-ipv6.conf"
SSH_HARDENING_DST="/etc/ssh/sshd_config.d/00-no-password.conf"

require_cmd sha256sum
require_cmd python3
require_cmd bash

if [ "$DRY_RUN" -eq 0 ]; then
    require_cmd flock
    prev_umask=$(umask)
    umask 077
    exec 9>/run/vpnpi-install.lock
    umask "$prev_umask"
    if ! flock -n 9; then
        echo "[FAIL] Error: another instance of install.sh is already running" >&2
        exit 1
    fi
fi

check_os_and_init
_validate_versions_env "$VERSIONS_FILE"

ADGUARD_VERSION=$(_read_env_value "$VERSIONS_FILE" "ADGUARD_VERSION")
AGH_SHA_ARM64=$(_read_env_value "$VERSIONS_FILE" "ADGUARD_SHA256_ARM64")
AGH_SHA_AMD64=$(_read_env_value "$VERSIONS_FILE" "ADGUARD_SHA256_AMD64")
XRAY_VERSION=$(_read_env_value "$VERSIONS_FILE" "XRAY_VERSION")
XRAY_SHA_ARM64=$(_read_env_value "$VERSIONS_FILE" "XRAY_SHA256_ARM64")
XRAY_SHA_AMD64=$(_read_env_value "$VERSIONS_FILE" "XRAY_SHA256_AMD64")

ARCH=""
AGH_ASSET=""
AGH_EXPECTED_SHA=""
XRAY_ASSET=""
XRAY_EXPECTED_SHA=""
_resolve_bin_arch "$(uname -m)" "$AGH_SHA_ARM64" "$AGH_SHA_AMD64" "$XRAY_SHA_ARM64" "$XRAY_SHA_AMD64"

VPNPI_PROFILE=$(detect_profile)
if [ "$VPNPI_PROFILE" = "low-mem" ]; then
    XRAY_TEMP_GOMEMLIMIT="24MiB"
else
    XRAY_TEMP_GOMEMLIMIT="64MiB"
fi

LAN_IF=""
GW_IP=""
LAN_IP=""
LAN_CIDR=""
detect_network

# Изолированный временный каталог (для py_compile-кеша и загрузки бинарников)
prev_umask=$(umask)
umask 077
TMP_DIR=$(mktemp -d /tmp/vpnpi-install-XXXXXX)
umask "$prev_umask"

# Жёсткий манифест [CODE/SYSTEM] (синхронно с update.sh)
# BEGIN GENERATED: manifest
MANIFEST=(
    "opt/vpnpi_core/__init__.py:644"
    "opt/vpnpi_core/common.py:644"
    "opt/vpnpi_core/telemetry.py:644"
    "opt/vpnpi_core/wg.py:644"
    "opt/vpnpi_core/routing.py:644"
    "opt/vpnpi_core/devices.py:644"
    "opt/vpnpi_core/alerts_backup.py:644"
    "opt/vpnpi_core/xray_core.py:644"
    "opt/vpnpi_core/xray_probe.py:644"
    "opt/vpnpi_core/diag_rollback.py:644"
    "opt/vpnpi_core/ai_subs.py:644"
    "opt/vpnpi_core/ai_scan.py:644"
    "opt/vpnpi_core/updates.py:644"
    "opt/bot_ext.py:644"
    "opt/pi_dash_static/index.html:644"
    "opt/pi_dash_static/theme.js:644"
    "opt/pi_dash_static/style.css:644"
    "opt/pi_dash_static/app.js:644"
    "opt/pi_dash_static/sw.js:644"
    "opt/pi_dash_static/manifest.webmanifest:644"
    "opt/pi_dash_static/icon-192.png:644"
    "opt/pi_dash_static/icon-512.png:644"
    "opt/pi-dash.py:644"
    "opt/tg-bot.py:644"
    "etc/wireguard/vpn-route.sh:755"
    "usr/local/bin/ai-node.sh:755"
    "usr/local/bin/usb-eth-recover.sh:755"
    "etc/modules-load.d/nf_conntrack.conf:644"
    "etc/sysctl.d/99-net-tune.conf:644"
    "etc/systemd/system.conf.d/10-watchdog.conf:644"
    "etc/systemd/system/AdGuardHome.service:644"
    "etc/systemd/system/pi-dash.service:644"
    "etc/systemd/system/tg-bot.service:644"
    "etc/systemd/system/usb-eth-recover.service:644"
    "etc/systemd/system/xray-ai.service:644"
    "etc/systemd/system/AdGuardHome.service.d/respawn.conf:644"
    "etc/systemd/system/pi-dash.service.d/respawn.conf:644"
    "etc/systemd/system/tg-bot.service.d/respawn.conf:644"
    "etc/systemd/system/xray-ai.service.d/respawn.conf:644"
    "etc/systemd/system/tailscaled.service.d/vpn-route.conf:644"
    "etc/systemd/system/wg-quick@wg0.service.d/restart.conf:644"
)
if [ "$VPNPI_PROFILE" = "low-mem" ]; then
    MANIFEST+=("etc/sysctl.d/98-low-mem.conf:644")
    MANIFEST+=("etc/systemd/journald.conf.d/00-volatile.conf:644")
fi
# END GENERATED: manifest

# Resolve template files (example or local config)
AGH_TMPL_SRC=$(resolve_template_src "opt/AdGuardHome/AdGuardHome.example.yaml" "opt/AdGuardHome/AdGuardHome.yaml") || {
    echo "[FAIL] pre-flight error: AdGuardHome template not found (example.yaml or .yaml) in ${SRC_DIR}" >&2
    exit 1
}
CUSTOM_TMPL_SRC=$(resolve_template_src "etc/wireguard/custom.example.sh" "etc/wireguard/custom.sh") || {
    echo "[FAIL] pre-flight error: custom.sh template not found (custom.example.sh or custom.sh) in ${SRC_DIR}" >&2
    exit 1
}
AG_IPSET_TMPL_SRC=$(resolve_template_src "etc/wireguard/ag-ipset.example.txt" "etc/wireguard/ag-ipset.txt") || {
    echo "[FAIL] pre-flight error: ag-ipset.txt template not found in ${SRC_DIR}" >&2
    exit 1
}
BOT_LINKS_TMPL_SRC=$(resolve_template_src "etc/bot-links.example.txt" "etc/bot-links.txt") || {
    echo "[FAIL] pre-flight error: bot-links.txt template not found in ${SRC_DIR}" >&2
    exit 1
}

XRAY_TMPL_SRC="${SRC_DIR}/etc/xray/config.example.json"
TG_BOT_TMPL_SRC="${SRC_DIR}/etc/default/tg-bot.example"
PI_DASH_TMPL_SRC="${SRC_DIR}/etc/default/pi-dash.example"
AI_SUB_TMPL_SRC="${SRC_DIR}/etc/default/ai-sub.example"
BYPASS_MACS_SRC="${SRC_DIR}/etc/wireguard/bypass-macs.txt"
BOT_GUIDE_SRC="${SRC_DIR}/etc/bot-guide.txt"
BOT_FEATURES_SRC="${SRC_DIR}/etc/bot-features.txt"
SSH_HARDEN_SRC="${SRC_DIR}/etc/ssh/sshd_config.d/00-no-password.conf"

# Pre-flight проверка наличия файлов манифеста, шаблонов и синтаксиса
PY_FILES=()
SH_FILES=("$CUSTOM_TMPL_SRC")
for entry in "${MANIFEST[@]}"; do
    rel="${entry%%:*}"
    src="${SRC_DIR}/${rel}"
    if [ ! -f "$src" ] || [ -L "$src" ]; then
        echo "[FAIL] pre-flight error: missing manifest file (or symlink): ${src}" >&2
        exit 1
    fi
    case "$rel" in
        *.py) PY_FILES+=("$src") ;;
        *.sh) SH_FILES+=("$src") ;;
    esac
done

for req_file in \
    "$XRAY_TMPL_SRC" \
    "$TG_BOT_TMPL_SRC" \
    "$PI_DASH_TMPL_SRC" \
    "$AI_SUB_TMPL_SRC" \
    "$BYPASS_MACS_SRC" \
    "$BOT_GUIDE_SRC" \
    "$BOT_FEATURES_SRC"; do
    if [ ! -f "$req_file" ] || [ -L "$req_file" ]; then
        echo "[FAIL] pre-flight error: missing required template (or symlink): ${req_file}" >&2
        exit 1
    fi
done
if [ "$WITH_SSH_HARDENING" -eq 1 ] && { [ ! -f "$SSH_HARDEN_SRC" ] || [ -L "$SSH_HARDEN_SRC" ]; }; then
    echo "[FAIL] pre-flight error: missing ${SSH_HARDEN_SRC}" >&2
    exit 1
fi

mkdir -p "${TMP_DIR}/pyc"
python3 -B - "${TMP_DIR}/pyc" "${PY_FILES[@]}" <<'PY'
import os, py_compile, sys

pyc_dir = sys.argv[1]
for idx, src in enumerate(sys.argv[2:]):
    cfile = os.path.join(pyc_dir, f"{idx}.pyc")
    py_compile.compile(src, cfile=cfile, doraise=True)
PY

for shf in "${SH_FILES[@]}"; do
    bash -n "$shf"
done

python3 - "$XRAY_TMPL_SRC" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as f:
    data = json.load(f)
if not isinstance(data, dict) or "inbounds" not in data or "outbounds" not in data:
    raise SystemExit("Invalid JSON structure in Xray template")
PY

# План пакетов и бинарников
BASE_PACKAGES=(
    wireguard-tools
    iptables
    ipset
    conntrack
    curl
    ca-certificates
    python3
    python3-bcrypt
    unzip
    tar
    cron
    openssl
    iproute2
    procps
)
MISSING_PACKAGES=()
for pkg in "${BASE_PACKAGES[@]}"; do
    if ! _pkg_installed "$pkg"; then
        MISSING_PACKAGES+=("$pkg")
    fi
done

NEED_ZRAM_TOOLS=0
if [ "$VPNPI_PROFILE" = "low-mem" ] && ! _zram_active; then
    if ! _pkg_installed "zram-tools"; then
        NEED_ZRAM_TOOLS=1
    fi
fi

AGH_CURR_VER=""
XRAY_CURR_VER=""
NEED_AGH_INSTALL=1
NEED_XRAY_INSTALL=1
if [ -x "$AGH_BIN" ]; then
    agh_out=$("$AGH_BIN" --version 2>/dev/null || true)
    AGH_CURR_VER=$(grep -oE 'v[0-9]+\.[0-9]+\.[0-9]+[A-Za-z0-9._-]*' <<< "$agh_out" | awk 'NR==1{print; exit}' || true)
    if [ "$AGH_CURR_VER" = "$ADGUARD_VERSION" ]; then
        NEED_AGH_INSTALL=0
    fi
fi
if [ -x "$XRAY_BIN" ]; then
    xray_out=$("$XRAY_BIN" version 2>/dev/null || true)
    raw_xver=$(grep -oE '[0-9]+\.[0-9]+\.[0-9]+[A-Za-z0-9._-]*' <<< "$xray_out" | awk 'NR==1{print; exit}' || true)
    if [ -n "$raw_xver" ]; then
        XRAY_CURR_VER="v${raw_xver}"
    fi
    if [ "$XRAY_CURR_VER" = "$XRAY_VERSION" ]; then
        NEED_XRAY_INSTALL=0
    fi
fi

TS_ALREADY_INSTALLED=0
if command -v tailscale >/dev/null 2>&1; then
    TS_ALREADY_INSTALLED=1
fi

RESOLVED_53=0
if is_resolved_listening_53; then
    RESOLVED_53=1
fi
OTHER_DNS_53=""
OTHER_DNS_53=$(detect_other_dns_53 || true)

CLI_NETWORK_OR_PROFILE_SET=0
if [ "$CLI_PROFILE_SET" -eq 1 ] || [ "$CLI_LAN_IF_SET" -eq 1 ] || [ "$CLI_GW_IP_SET" -eq 1 ] || [ "$CLI_LAN_IP_SET" -eq 1 ] || [ "$CLI_LAN_CIDR_SET" -eq 1 ]; then
    CLI_NETWORK_OR_PROFILE_SET=1
fi

# ==============================================================================
# Вывод плана (--dry-run или подтверждение)
# ==============================================================================

print_plan() {
    local entry rel mode dst action found_ak=""
    echo "================================================================"
    echo "vpnpi installer - installation plan"
    echo "================================================================"
    echo "Source:       ${SRC_DIR}"
    echo "OS:           ${OS_PRETTY}"
    echo "Architecture: ${ARCH}"
    echo "RAM profile:  ${VPNPI_PROFILE} (XRAY_TEMP_GOMEMLIMIT=${XRAY_TEMP_GOMEMLIMIT})"
    echo "Network:      LAN_IF=${LAN_IF}, LAN_IP=${LAN_IP:-auto}, GW_IP=${GW_IP}, LAN_CIDR=${LAN_CIDR}"
    echo ""
    echo "Packages (apt):"
    if [ "${#MISSING_PACKAGES[@]}" -gt 0 ]; then
        echo "  [INSTALL] ${MISSING_PACKAGES[*]}"
    else
        echo "  [OK] all base packages already installed"
    fi
    if [ "$VPNPI_PROFILE" = "low-mem" ]; then
        if _zram_active; then
            echo "  [OK] zram already active"
        elif [ "$NEED_ZRAM_TOOLS" -eq 1 ]; then
            echo "  [INSTALL] zram-tools (if available in apt) + zram setup"
        else
            echo "  [TRY] activate zramswap"
        fi
    fi
    echo ""
    echo "Binaries (versions.env):"
    if [ "$NEED_AGH_INSTALL" -eq 1 ]; then
        echo "  [DOWNLOAD] AdGuardHome ${ADGUARD_VERSION} (${AGH_ASSET}, sha256=${AGH_EXPECTED_SHA:0:12}...) [current: ${AGH_CURR_VER:-none}]"
    else
        echo "  [SKIP] AdGuardHome ${ADGUARD_VERSION} already installed"
    fi
    if [ "$NEED_XRAY_INSTALL" -eq 1 ]; then
        echo "  [DOWNLOAD] Xray-core ${XRAY_VERSION} (${XRAY_ASSET}, sha256=${XRAY_EXPECTED_SHA:0:12}...) [current: ${XRAY_CURR_VER:-none}]"
    else
        echo "  [SKIP] Xray-core ${XRAY_VERSION} already installed"
    fi
    if [ "$TS_ALREADY_INSTALLED" -eq 1 ]; then
        echo "  [SKIP] Tailscale already installed"
    elif [ "$SKIP_TAILSCALE" -eq 1 ]; then
        echo "  [SKIP] Tailscale (--skip-tailscale)"
    elif [ "$WITH_TAILSCALE" -eq 1 ]; then
        echo "  [INSTALL] Tailscale (--with-tailscale, official HTTPS installer)"
    elif [ "$ASSUME_YES" -eq 1 ]; then
        echo "  [SKIP] Tailscale (non-interactive mode without --with-tailscale)"
    else
        echo "  [ASK] Tailscale (interactive prompt before install)"
    fi
    echo ""
    echo "Port :53:"
    if [ "$RESOLVED_53" -eq 1 ]; then
        echo "  [FIX] systemd-resolved listens on :53 -> ${RESOLVED_DROPIN} (DNSStubListener=no) after downloads"
    else
        echo "  [OK] no systemd-resolved conflict on :53"
    fi
    if [ -n "$OTHER_DNS_53" ]; then
        echo "  [WARN] port :53 is used by another process (check manually before starting AdGuardHome):"
        printf '    %s\n' "$OTHER_DNS_53"
    fi
    echo ""
    echo "System files [CODE/SYSTEM]:"
    for entry in "${MANIFEST[@]}"; do
        rel="${entry%%:*}"
        mode="${entry##*:}"
        dst="/${rel}"
        if [ -f "$dst" ] && [ ! -L "$dst" ] && [ -r "$dst" ]; then
            if [ "$(sha256_file "${SRC_DIR}/${rel}")" = "$(sha256_file "$dst")" ]; then
                action="[OK]"
            else
                action="[UPDATE]"
            fi
        else
            action="[CREATE]"
        fi
        echo "  ${action} ${dst} (root:root ${mode})"
    done
    local std_dst sysctl_lan_if lan_ipv6_content
    _plan_generated_file() {
        local p_dst="$1"
        local p_content="$2"
        local p_suffix="${3:-}"
        local p_act p_ssha p_dsha
        if [ -f "$p_dst" ] && [ ! -L "$p_dst" ] && [ -r "$p_dst" ]; then
            p_ssha=$(printf '%s' "$p_content" | sha256sum | awk '{print $1}')
            p_dsha=$(sha256_file "$p_dst")
            if [ "$p_ssha" = "$p_dsha" ]; then
                p_act="[OK]"
            else
                p_act="[UPDATE]"
            fi
        elif [ -e "$p_dst" ] || [ -L "$p_dst" ]; then
            p_act="[UPDATE]"
        else
            p_act="[CREATE]"
        fi
        echo "  ${p_act} ${p_dst}${p_suffix}"
    }
    if [ "$VPNPI_PROFILE" = "standard" ]; then
        _plan_generated_file "/etc/systemd/system/tg-bot.service.d/90-standard-mem.conf" $'[Service]\nMemoryHigh=256M\nMemoryMax=384M\n' " (root:root 644)"
        _plan_generated_file "/etc/systemd/system/AdGuardHome.service.d/90-standard-mem.conf" $'[Service]\nEnvironment="GOMEMLIMIT=256MiB"\nMemoryHigh=320M\nMemoryMax=512M\n' " (root:root 644)"
        _plan_generated_file "/etc/systemd/system/xray-ai.service.d/90-standard-mem.conf" $'[Service]\nEnvironment="GOMEMLIMIT=192MiB"\nMemoryHigh=256M\nMemoryMax=384M\n' " (root:root 644)"
        _plan_generated_file "/etc/systemd/system/pi-dash.service.d/90-standard-mem.conf" $'[Service]\nMemoryHigh=160M\nMemoryMax=256M\n' " (root:root 644)"
        _plan_generated_file "/etc/systemd/journald.conf.d/10-standard-journal.conf" $'[Journal]\nStorage=persistent\nSystemMaxUse=100M\nSystemKeepFree=500M\nMaxRetentionSec=14day\n' " (root:root 644)"
    elif [ "$VPNPI_PROFILE" = "low-mem" ]; then
        for std_dst in \
            "/etc/systemd/system/tg-bot.service.d/90-standard-mem.conf" \
            "/etc/systemd/system/AdGuardHome.service.d/90-standard-mem.conf" \
            "/etc/systemd/system/xray-ai.service.d/90-standard-mem.conf" \
            "/etc/systemd/system/pi-dash.service.d/90-standard-mem.conf" \
            "/etc/systemd/journald.conf.d/10-standard-journal.conf"; do
            if [ -e "$std_dst" ] || [ -L "$std_dst" ]; then
                echo "  [REMOVE] ${std_dst} (not used in low-mem profile)"
            fi
        done
        if [ -e /etc/sysctl.d/98-rpi.conf ] || [ -L /etc/sysctl.d/98-rpi.conf ]; then
            echo "  [REMOVE] /etc/sysctl.d/98-rpi.conf (replaced by 98-low-mem.conf)"
        fi
    fi
    local std_wd_dst="/etc/systemd/system.conf.d/20-standard-watchdog.conf"
    if [ "$VPNPI_PROFILE" = "standard" ] || ! _is_rpi_host; then
        _plan_generated_file "$std_wd_dst" $'[Manager]\nRuntimeWatchdogSec=60s\n' " (root:root 644, RuntimeWatchdogSec=60s)"
    elif [ -e "$std_wd_dst" ] || [ -L "$std_wd_dst" ]; then
        echo "  [REMOVE] ${std_wd_dst} (not used on RPi low-mem profile)"
    fi
    sysctl_lan_if="${LAN_IF//./\/}"
    lan_ipv6_content="# Disable IPv6 Router Advertisements on LAN interface (managed by vpnpi)"$'\n'"net.ipv6.conf.${sysctl_lan_if}.accept_ra = 0"$'\n'
    _plan_generated_file "$LAN_IPV6_SYSCTL" "$lan_ipv6_content" " (root:root 644, net.ipv6.conf.${sysctl_lan_if}.accept_ra=0)"
    echo ""
    echo "Configs and secrets (not overwritten on re-run):"
    if [ ! -e "$INSTALL_ENV_FILE" ]; then
        echo "  [CREATE] ${INSTALL_ENV_FILE} (root:root 644)"
    elif [ "$CLI_NETWORK_OR_PROFILE_SET" -eq 1 ]; then
        echo "  [UPDATE] ${INSTALL_ENV_FILE} (backing up previous file)"
    else
        echo "  [SKIP] ${INSTALL_ENV_FILE} exists"
    fi
    if [ -f "${SRC_DIR}/VERSION" ] || [ -n "${VPNPI_INSTALL_VERSION:-}" ] || [ -n "${VPNPI_INSTALL_SHA:-}" ] || [ -n "${VPNPI_INSTALL_REF:-}" ] || [ -d "${SRC_DIR}/.git" ]; then
        if [ -e /etc/vpnpi-installed.env ]; then
            echo "  [UPDATE] /etc/vpnpi-installed.env (root:root 644)"
        else
            echo "  [CREATE] /etc/vpnpi-installed.env (root:root 644)"
        fi
    fi
    for pair in \
        "/opt/AdGuardHome/AdGuardHome.yaml:600" \
        "/etc/xray/config.json:600" \
        "/etc/wireguard/custom.sh:755" \
        "/etc/wireguard/ag-ipset.txt:644" \
        "/etc/wireguard/bypass-macs.txt:644" \
        "/etc/devices.json:644" \
        "/etc/bot-guide.txt:644" \
        "/etc/bot-features.txt:644" \
        "/etc/bot-links.txt:644" \
        "/etc/default/ai-sub:600" \
        "/etc/default/tg-bot:600" \
        "/etc/default/pi-dash:600"; do
        dst="${pair%%:*}"
        mode="${pair##*:}"
        if [ -e "$dst" ] || [ -L "$dst" ]; then
            echo "  [SKIP] ${dst} exists"
        else
            echo "  [CREATE] ${dst} (root:root ${mode})"
        fi
    done
    if root_crontab_has_vpn_route && root_crontab_has_backup; then
        echo "  [WARN] root crontab already has vpn-route.sh and bot_ext.backup(); skipping /etc/cron.d/vpnpi to avoid duplicates"
    elif root_crontab_has_vpn_route; then
        echo "  [WARN] root crontab already has vpn-route.sh; omitting it from /etc/cron.d/vpnpi to avoid duplicates"
    elif root_crontab_has_backup; then
        echo "  [WARN] root crontab already has bot_ext.backup(); omitting it from /etc/cron.d/vpnpi to avoid duplicates"
    elif [ -e "$CRON_FILE" ] || [ -L "$CRON_FILE" ]; then
        echo "  [CHECK] ${CRON_FILE} (idempotent update if changed)"
    else
        echo "  [CREATE] ${CRON_FILE} (root:root 644)"
    fi
    if [ "$WITH_SSH_HARDENING" -eq 1 ]; then
        found_ak=$(find_ssh_authorized_keys || true)
        if [ -n "$found_ak" ]; then
            echo "  [INSTALL] ${SSH_HARDENING_DST} (authorized_keys found: ${found_ak}, validated with sshd -t and reload sshd)"
        else
            echo "  [REFUSE] ${SSH_HARDENING_DST} (no non-empty authorized_keys found for SUDO_USER/root)"
        fi
    else
        echo "  [SKIP] SSH hardening not requested (SSH config untouched by default)"
    fi
    echo "================================================================"
}

print_plan

if [ "$DRY_RUN" -eq 1 ]; then
    echo "[OK] --dry-run mode: no system changes were made."
    exit 0
fi

if [ "$ASSUME_YES" -eq 0 ]; then
    if [ -t 0 ]; then
        read -r -p "Proceed with installation? [y/N]: " ans
        ans=$(_trim_reply "${ans:-}")
        case "${ans:-}" in
            [yY]|[yY][eE][sS]) ;;
            *)
                echo "[SKIP] Installation cancelled."
                exit 0
                ;;
        esac
    else
        echo "[FAIL] Error: non-interactive mode; pass --yes to confirm" >&2
        exit 1
    fi
fi

# ==============================================================================
# Шаг 1: Пакеты и бинарники (ДО любых изменений DNS / :53)
# ==============================================================================

if [ "${#MISSING_PACKAGES[@]}" -gt 0 ]; then
    echo "[INSTALL] Updating apt indices and installing packages: ${MISSING_PACKAGES[*]}"
    DEBIAN_FRONTEND=noninteractive apt-get update
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${MISSING_PACKAGES[@]}"
else
    echo "[OK] All base packages already installed."
fi

if [ "$VPNPI_PROFILE" = "low-mem" ] && ! _zram_active; then
    if [ "$NEED_ZRAM_TOOLS" -eq 1 ]; then
        if [ "${#MISSING_PACKAGES[@]}" -eq 0 ]; then
            echo "[INSTALL] Updating apt indices for zram-tools..."
            DEBIAN_FRONTEND=noninteractive apt-get update
        fi
        if apt-cache show zram-tools >/dev/null 2>&1; then
            echo "[INSTALL] Installing zram-tools for low-mem profile..."
            DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends zram-tools || echo "[WARN] Failed to install zram-tools" >&2
        else
            echo "[WARN] zram-tools package not available in apt; skipping zram" >&2
        fi
    fi
    if [ -f /etc/default/zramswap ] || command -v zramswap >/dev/null 2>&1; then
        cat > "${TMP_DIR}/zramswap" <<'EOF'
ALGO=zstd
PERCENT=50
EOF
        atomic_install_file "${TMP_DIR}/zramswap" "/etc/default/zramswap" "644" || true
        systemctl enable --now zramswap.service >/dev/null 2>&1 || echo "[WARN] Could not activate zramswap (zram kernel module may be unavailable)" >&2
    fi
fi

if ! command -v conntrack >/dev/null 2>&1; then
    echo "[WARN] conntrack utility not found in PATH" >&2
fi

require_cmd curl
require_cmd tar

# Обновляем автоопределение сети, если iproute2 был доустановлен
detect_network

if [ "$NEED_AGH_INSTALL" -eq 1 ]; then
    agh_url="https://github.com/AdguardTeam/AdGuardHome/releases/download/${ADGUARD_VERSION}/${AGH_ASSET}"
    agh_tgz="${TMP_DIR}/${AGH_ASSET}"
    echo "[INSTALL] Downloading AdGuardHome ${ADGUARD_VERSION} (${ARCH})..."
    curl -fsSL --proto '=https' --proto-redir '=https' --connect-timeout 15 --max-time 300 -o "$agh_tgz" "$agh_url"
    agh_got_sha=$(sha256_file "$agh_tgz")
    if [ "$agh_got_sha" != "$AGH_EXPECTED_SHA" ]; then
        echo "[FAIL] Error: AdGuardHome SHA-256 mismatch (expected ${AGH_EXPECTED_SHA}, got ${agh_got_sha})" >&2
        exit 1
    fi
    mkdir -p "${TMP_DIR}/agh"
    NEW_AGH_BIN="${TMP_DIR}/agh/AdGuardHome"
    _extract_adguard_binary "$agh_tgz" "$NEW_AGH_BIN"
    chmod 755 "$NEW_AGH_BIN"
    if ! "$NEW_AGH_BIN" --version >/dev/null 2>&1; then
        echo "[FAIL] Error: downloaded AdGuardHome binary failed --version check" >&2
        exit 1
    fi
    mkdir -p /opt/AdGuardHome
    atomic_install_file "$NEW_AGH_BIN" "$AGH_BIN" "755"
    echo "  [OK] AdGuardHome ${ADGUARD_VERSION} installed."
else
    echo "  [SKIP] AdGuardHome ${ADGUARD_VERSION} already installed."
fi

if [ "$NEED_XRAY_INSTALL" -eq 1 ]; then
    xray_url="https://github.com/XTLS/Xray-core/releases/download/${XRAY_VERSION}/${XRAY_ASSET}"
    xray_zip="${TMP_DIR}/${XRAY_ASSET}"
    echo "[INSTALL] Downloading Xray-core ${XRAY_VERSION} (${ARCH})..."
    curl -fsSL --proto '=https' --proto-redir '=https' --connect-timeout 15 --max-time 300 -o "$xray_zip" "$xray_url"
    xray_got_sha=$(sha256_file "$xray_zip")
    if [ "$xray_got_sha" != "$XRAY_EXPECTED_SHA" ]; then
        echo "[FAIL] Error: Xray-core SHA-256 mismatch (expected ${XRAY_EXPECTED_SHA}, got ${xray_got_sha})" >&2
        exit 1
    fi
    mkdir -p "${TMP_DIR}/xray"
    NEW_XRAY_BIN="${TMP_DIR}/xray/xray"
    _extract_xray_binary "$xray_zip" "$NEW_XRAY_BIN"
    chmod 755 "$NEW_XRAY_BIN"
    if ! "$NEW_XRAY_BIN" version >/dev/null 2>&1; then
        echo "[FAIL] Error: downloaded xray binary failed version check" >&2
        exit 1
    fi
    mkdir -p /usr/local/bin
    atomic_install_file "$NEW_XRAY_BIN" "$XRAY_BIN" "755"
    echo "  [OK] Xray-core ${XRAY_VERSION} installed."
else
    echo "  [SKIP] Xray-core ${XRAY_VERSION} already installed."
fi

# Опциональная установка Tailscale (никогда не тянет curl|sh без явного согласия)
INSTALL_TS_NOW=0
if [ "$TS_ALREADY_INSTALLED" -eq 0 ] && [ "$SKIP_TAILSCALE" -eq 0 ]; then
    if [ "$WITH_TAILSCALE" -eq 1 ]; then
        INSTALL_TS_NOW=1
    elif [ "$ASSUME_YES" -eq 0 ] && [ -t 0 ]; then
        read -r -p "Install Tailscale (official script https://tailscale.com/install.sh)? [y/N]: " ts_ans
        ts_ans=$(_trim_reply "${ts_ans:-}")
        case "${ts_ans:-}" in
            [yY]|[yY][eE][sS]) INSTALL_TS_NOW=1 ;;
            *) echo "  [SKIP] Tailscale installation skipped." ;;
        esac
    else
        echo "  [SKIP] Tailscale not installed (pass --with-tailscale or install manually)."
    fi
fi
if [ "$INSTALL_TS_NOW" -eq 1 ]; then
    ts_script="${TMP_DIR}/tailscale-install.sh"
    echo "[INSTALL] Downloading official Tailscale installer over HTTPS..."
    curl -fsSL --proto '=https' --proto-redir '=https' --connect-timeout 15 --max-time 120 -o "$ts_script" "https://tailscale.com/install.sh"
    sh "$ts_script"
    TS_ALREADY_INSTALLED=1
fi

# ==============================================================================
# Шаг 2: Установка /etc/vpnpi/install.env и [CODE/SYSTEM] файлов
# ==============================================================================

INSTALL_ENV_TMP="${TMP_DIR}/install.env"
ts=$(date +%Y%m%d-%H%M%S)
BACKUP_DIR=""

_write_install_env_file() {
    local base_file="$1"
    local out_file="$2"
    python3 - "$base_file" "$out_file" \
        "$CLI_LAN_IF_SET" "$LAN_IF" \
        "$CLI_GW_IP_SET" "$GW_IP" \
        "$CLI_LAN_IP_SET" "$LAN_IP" \
        "$CLI_LAN_CIDR_SET" "$LAN_CIDR" \
        "$CLI_PROFILE_SET" "$VPNPI_PROFILE" \
        "$XRAY_TEMP_GOMEMLIMIT" <<'PY'
import sys

base_path, out_path = sys.argv[1], sys.argv[2]
updates = {}
if sys.argv[3] == "1":
    updates["LAN_IF"] = sys.argv[4]
if sys.argv[5] == "1":
    updates["GW_IP"] = sys.argv[6]
if sys.argv[7] == "1":
    updates["LAN_IP"] = sys.argv[8]
if sys.argv[9] == "1":
    updates["LAN_CIDR"] = sys.argv[10]
if sys.argv[11] == "1":
    updates["VPNPI_PROFILE"] = sys.argv[12]
    updates["XRAY_TEMP_GOMEMLIMIT"] = sys.argv[13]

all_defaults = {
    "LAN_IF": sys.argv[4],
    "GW_IP": sys.argv[6],
    "LAN_IP": sys.argv[8],
    "LAN_CIDR": sys.argv[10],
    "VPNPI_PROFILE": sys.argv[12],
    "XRAY_TEMP_GOMEMLIMIT": sys.argv[13],
}

create_mode = base_path == ""
if create_mode:
    lines = [
        "# vpnpi environment configuration (created by install.sh)",
        f"LAN_IF={all_defaults['LAN_IF']}",
        f"GW_IP={all_defaults['GW_IP']}",
        f"LAN_IP={all_defaults['LAN_IP']}",
        f"LAN_CIDR={all_defaults['LAN_CIDR']}",
        f"VPNPI_PROFILE={all_defaults['VPNPI_PROFILE']}",
        f"XRAY_TEMP_GOMEMLIMIT={all_defaults['XRAY_TEMP_GOMEMLIMIT']}",
        "DEVICE_MODEL=",
    ]
    out_text = "\n".join(lines) + "\n"
else:
    with open(base_path, "r", encoding="utf-8", newline="") as f:
        raw = f.read().replace("\r\n", "\n").replace("\r", "\n")
    seen = set()
    new_lines = []
    for line in raw.split("\n"):
        stripped = line.strip()
        if stripped and not stripped.startswith("#") and "=" in stripped:
            key = stripped.split("=", 1)[0].strip()
            if key in updates:
                new_lines.append(f"{key}={updates[key]}")
                seen.add(key)
                continue
        new_lines.append(line)
    while new_lines and new_lines[-1] == "":
        new_lines.pop()
    for key, val in updates.items():
        if key not in seen:
            new_lines.append(f"{key}={val}")
    out_text = "\n".join(new_lines) + "\n"

with open(out_path, "w", encoding="utf-8", newline="\n") as f:
    f.write(out_text)
PY
}

mkdir -p /etc/vpnpi
chmod 755 /etc/vpnpi
if [ ! -e "$INSTALL_ENV_FILE" ]; then
    _write_install_env_file "" "$INSTALL_ENV_TMP"
    atomic_install_file "$INSTALL_ENV_TMP" "$INSTALL_ENV_FILE" "644"
    echo "  [CREATE] ${INSTALL_ENV_FILE}"
elif [ "$CLI_NETWORK_OR_PROFILE_SET" -eq 1 ]; then
    BACKUP_DIR="/var/backups/vpnpi-install-${ts}-$$"
    prev_umask=$(umask)
    umask 077
    mkdir -p "$BACKUP_DIR"
    chmod 700 "$BACKUP_DIR"
    chown root:root "$BACKUP_DIR"
    cp -a -- "$INSTALL_ENV_FILE" "${BACKUP_DIR}/install.env"
    umask "$prev_umask"
    _write_install_env_file "$INSTALL_ENV_FILE" "$INSTALL_ENV_TMP"
    atomic_install_file "$INSTALL_ENV_TMP" "$INSTALL_ENV_FILE" "644"
    echo "  [UPDATE] ${INSTALL_ENV_FILE} (backup: ${BACKUP_DIR}/install.env)"
else
    echo "  [SKIP] ${INSTALL_ENV_FILE} exists"
fi

# Безопасные каталоги
mkdir -p /etc/wireguard /etc/wireguard/profiles /etc/xray /opt/AdGuardHome /opt/AdGuardHome/data
chmod 700 /etc/wireguard /etc/wireguard/profiles /etc/xray /opt/AdGuardHome/data
chmod 755 /opt/AdGuardHome
chown root:root /etc/wireguard /etc/wireguard/profiles /etc/xray /opt/AdGuardHome /opt/AdGuardHome/data
mkdir -p /opt/vpnpi_core && chmod 755 /opt/vpnpi_core && chown root:root /opt/vpnpi_core
mkdir -p /opt/pi_dash_static && chmod 755 /opt/pi_dash_static && chown root:root /opt/pi_dash_static

# [CODE/SYSTEM] манифест (идентично update.sh)
for entry in "${MANIFEST[@]}"; do
    rel="${entry%%:*}"
    mode="${entry##*:}"
    src="${SRC_DIR}/${rel}"
    dst="/${rel}"
    if [ -f "$dst" ] && [ ! -L "$dst" ] && [ "$(sha256_file "$src")" = "$(sha256_file "$dst")" ]; then
        chmod "$mode" "$dst"
        chown root:root "$dst"
        echo "  [OK] ${dst}"
    else
        atomic_install_file "$src" "$dst" "$mode"
        echo "  [INSTALL] ${dst} (root:root ${mode})"
    fi
done

_install_profile_dropin() {
    local dst="$1"
    local content="$2"
    local tmp
    tmp="${TMP_DIR}/dropin-$(basename "$(dirname "$dst")")-$(basename "$dst")"
    printf '%s' "$content" > "$tmp"
    if [ -f "$dst" ] && [ ! -L "$dst" ] && [ "$(sha256_file "$tmp")" = "$(sha256_file "$dst")" ]; then
        chmod 644 "$dst"
        chown root:root "$dst"
        echo "  [OK] ${dst}"
    else
        atomic_install_file "$tmp" "$dst" "644"
        echo "  [INSTALL] ${dst} (root:root 644)"
    fi
}

if [ "$VPNPI_PROFILE" = "standard" ]; then
    _install_profile_dropin "/etc/systemd/system/tg-bot.service.d/90-standard-mem.conf" $'[Service]\nMemoryHigh=256M\nMemoryMax=384M\n'
    _install_profile_dropin "/etc/systemd/system/AdGuardHome.service.d/90-standard-mem.conf" $'[Service]\nEnvironment="GOMEMLIMIT=256MiB"\nMemoryHigh=320M\nMemoryMax=512M\n'
    _install_profile_dropin "/etc/systemd/system/xray-ai.service.d/90-standard-mem.conf" $'[Service]\nEnvironment="GOMEMLIMIT=192MiB"\nMemoryHigh=256M\nMemoryMax=384M\n'
    _install_profile_dropin "/etc/systemd/system/pi-dash.service.d/90-standard-mem.conf" $'[Service]\nMemoryHigh=160M\nMemoryMax=256M\n'
    _install_profile_dropin "/etc/systemd/journald.conf.d/10-standard-journal.conf" $'[Journal]\nStorage=persistent\nSystemMaxUse=100M\nSystemKeepFree=500M\nMaxRetentionSec=14day\n'
elif [ "$VPNPI_PROFILE" = "low-mem" ]; then
    for std_rm_dst in \
        "/etc/systemd/system/tg-bot.service.d/90-standard-mem.conf" \
        "/etc/systemd/system/AdGuardHome.service.d/90-standard-mem.conf" \
        "/etc/systemd/system/xray-ai.service.d/90-standard-mem.conf" \
        "/etc/systemd/system/pi-dash.service.d/90-standard-mem.conf" \
        "/etc/systemd/journald.conf.d/10-standard-journal.conf" \
        "/etc/sysctl.d/98-rpi.conf"; do
        if [ -e "$std_rm_dst" ] || [ -L "$std_rm_dst" ]; then
            rm -f -- "$std_rm_dst"
            echo "  [REMOVE] ${std_rm_dst}"
        fi
    done
fi
STD_WD_DROPIN_DST="/etc/systemd/system.conf.d/20-standard-watchdog.conf"
if [ "$VPNPI_PROFILE" = "standard" ] || ! _is_rpi_host; then
    _install_profile_dropin "$STD_WD_DROPIN_DST" $'[Manager]\nRuntimeWatchdogSec=60s\n'
elif [ -e "$STD_WD_DROPIN_DST" ] || [ -L "$STD_WD_DROPIN_DST" ]; then
    rm -f -- "$STD_WD_DROPIN_DST"
    echo "  [REMOVE] ${STD_WD_DROPIN_DST}"
fi

# Disable IPv6 Router Advertisements on LAN interface (accept_ra=0)
sysctl_lan_if="${LAN_IF//./\/}"
lan_ipv6_tmp="${TMP_DIR}/99-vpnpi-lan-ipv6.conf"
{
    echo "# Disable IPv6 Router Advertisements on LAN interface (managed by vpnpi)"
    echo "net.ipv6.conf.${sysctl_lan_if}.accept_ra = 0"
} > "$lan_ipv6_tmp"
if [ -f "$LAN_IPV6_SYSCTL" ] && [ ! -L "$LAN_IPV6_SYSCTL" ] && [ "$(sha256_file "$lan_ipv6_tmp")" = "$(sha256_file "$LAN_IPV6_SYSCTL")" ]; then
    chmod 644 "$LAN_IPV6_SYSCTL"
    chown root:root "$LAN_IPV6_SYSCTL"
    echo "  [OK] ${LAN_IPV6_SYSCTL}"
else
    atomic_install_file "$lan_ipv6_tmp" "$LAN_IPV6_SYSCTL" "644"
    echo "  [INSTALL] ${LAN_IPV6_SYSCTL} (root:root 644, net.ipv6.conf.${sysctl_lan_if}.accept_ra=0)"
fi

# ==============================================================================
# Шаг 3: Идемпотентное создание пользовательских конфигов и секретов
# ==============================================================================

install_if_missing() {
    local src="$1"
    local dst="$2"
    local mode="$3"
    if [ -e "$dst" ] || [ -L "$dst" ]; then
        echo "  [SKIP] ${dst} exists"
        return 0
    fi
    atomic_install_file "$src" "$dst" "$mode"
    echo "  [CREATE] ${dst} (root:root ${mode})"
}

# AdGuardHome.yaml: dhcp.enabled=false, RFC1918 + 100.64.0.0/10 + 127.0.0.0/8, случайный bcrypt-пароль
GENERATED_AGH_USER="admin"
GENERATED_AGH_PASS=""
AGH_BCRYPT_MISSING=0
if [ ! -e /opt/AdGuardHome/AdGuardHome.yaml ] && [ ! -L /opt/AdGuardHome/AdGuardHome.yaml ]; then
    agh_yaml_tmp="${TMP_DIR}/AdGuardHome.yaml"
    agh_pw_tmp="${TMP_DIR}/agh-admin-pw"
    agh_user_tmp="${TMP_DIR}/agh-admin-user"
    rm -f -- "$agh_pw_tmp" "$agh_user_tmp"
    agh_gen_rc=0
    python3 - "$AGH_TMPL_SRC" "$agh_yaml_tmp" "$LAN_IF" "$LAN_IP" "$GW_IP" "$LAN_CIDR" "$agh_pw_tmp" "$agh_user_tmp" <<'PY' || agh_gen_rc=$?
import ipaddress, os, secrets, sys

src_path, dst_path, lan_if, lan_ip, gw_ip, lan_cidr, pw_path, user_path = sys.argv[1:9]
required_allowed = [
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
]
dhcp_range_start = None
dhcp_range_end = None
dhcp_subnet_mask = None
if lan_cidr:
    try:
        net = ipaddress.IPv4Network(lan_cidr, strict=False)
        if not any(net.subnet_of(ipaddress.IPv4Network(r)) for r in required_allowed):
            required_allowed.append(str(net))
        dhcp_subnet_mask = str(net.netmask)
        num = net.num_addresses
        if num >= 16:
            net_int = int(net.network_address)
            bcast_int = int(net.broadcast_address)
            if num >= 256:
                s_int = net_int + 50
                e_int = net_int + 200
            else:
                first_h = net_int + 1
                last_h = bcast_int - 1
                span = last_h - first_h + 1
                s_int = first_h + max(1, span // 4)
                e_int = last_h - max(1, span // 6)
            s_int = max(net_int + 2, min(s_int, bcast_int - 2))
            e_int = max(s_int, min(e_int, bcast_int - 1))
            excluded = set()
            for x in (gw_ip, lan_ip):
                if x:
                    try:
                        excluded.add(int(ipaddress.IPv4Address(x)))
                    except ValueError:
                        pass
            while s_int in excluded and s_int < e_int:
                s_int += 1
            while e_int in excluded and e_int > s_int:
                e_int -= 1
            dhcp_range_start = str(ipaddress.IPv4Address(s_int))
            dhcp_range_end = str(ipaddress.IPv4Address(e_int))
        else:
            dhcp_range_start = ""
            dhcp_range_end = ""
    except ValueError:
        pass

with open(src_path, "r", encoding="utf-8", newline="") as f:
    raw = f.read().replace("\r\n", "\n").replace("\r", "\n")

lines = raw.split("\n")
out = []
top = ""
sub = ""
in_allowed = False
allowed_seen = set()
allowed_indent = "    "
allowed_block_present = False
in_bootstrap = False
dhcp_seen = False
dhcp_enabled_seen = False
admin_user = "admin"
bcrypt_missing = False
generated_pw = None
bcrypt_hash = None

if "CHANGE_ME_BCRYPT_HASH" in raw:
    try:
        import bcrypt
    except ImportError:
        bcrypt_missing = True
    else:
        generated_pw = secrets.token_urlsafe(12)
        bcrypt_hash = bcrypt.hashpw(generated_pw.encode("utf-8"), bcrypt.gensalt(rounds=10)).decode("ascii")

def _flush_allowed():
    for entry in required_allowed:
        if entry not in allowed_seen:
            out.append(f"{allowed_indent}- {entry}")
            allowed_seen.add(entry)

for line in lines:
    stripped = line.strip()
    indent = len(line) - len(line.lstrip(" "))
    is_content = bool(stripped) and not stripped.startswith("#")

    if is_content and indent == 0:
        if in_allowed:
            _flush_allowed()
            in_allowed = False
        if top == "dhcp" and dhcp_seen and not dhcp_enabled_seen:
            out.append("  enabled: false")
            dhcp_enabled_seen = True
        in_bootstrap = False
        if ":" in stripped:
            top = stripped.split(":", 1)[0].strip()
            sub = ""
            if top == "dhcp":
                dhcp_seen = True

    elif is_content and in_allowed and indent >= 2 and stripped.startswith("- "):
        allowed_indent = line[:indent]
        val = stripped[2:].split("#", 1)[0].strip().strip("'\"")
        allowed_seen.add(val)

    elif is_content and in_bootstrap and indent >= 2 and stripped.startswith("- ") and gw_ip:
        val = stripped[2:].split("#", 1)[0].strip().strip("'\"")
        if val == "192.168.0.1" and gw_ip != "192.168.0.1":
            out.append(f"{line[:indent]}- {gw_ip}")
            continue

    elif is_content and indent == 2:
        if in_allowed:
            _flush_allowed()
            in_allowed = False
        in_bootstrap = False
        if top == "users" and stripped.startswith("- name:"):
            candidate = stripped.split(":", 1)[1].split("#", 1)[0].strip().strip("'\"")
            if candidate:
                admin_user = candidate
        elif ":" in stripped and not stripped.startswith("- "):
            sub_k, sub_v = stripped.split(":", 1)
            sub = sub_k.strip()
            sub_v_clean = sub_v.split("#", 1)[0].strip()
            if top == "dns" and sub == "allowed_clients":
                allowed_block_present = True
                if sub_v_clean.endswith("[]"):
                    out.append("  allowed_clients:")
                    in_allowed = True
                    continue
                in_allowed = True
            elif top == "dns" and sub == "bootstrap_dns":
                in_bootstrap = True
            elif top == "dhcp" and sub == "enabled":
                dhcp_enabled_seen = True
                out.append("  enabled: false")
                continue
            elif top == "dhcp" and sub == "interface_name" and lan_if:
                out.append(f"  interface_name: {lan_if}")
                continue

    elif is_content and top == "users" and indent >= 4 and "CHANGE_ME_BCRYPT_HASH" in line and bcrypt_hash is not None:
        out.append(line.replace("CHANGE_ME_BCRYPT_HASH", bcrypt_hash))
        continue

    elif is_content and top == "dhcp" and sub == "dhcpv4" and indent == 4 and stripped.startswith("gateway_ip:") and lan_ip:
        out.append(f"    gateway_ip: {lan_ip}")
        continue

    elif is_content and top == "dhcp" and sub == "dhcpv4" and indent == 4 and stripped.startswith("range_start:") and dhcp_range_start is not None:
        out.append(f'    range_start: "{dhcp_range_start}"' if dhcp_range_start == "" else f"    range_start: {dhcp_range_start}")
        continue

    elif is_content and top == "dhcp" and sub == "dhcpv4" and indent == 4 and stripped.startswith("range_end:") and dhcp_range_end is not None:
        out.append(f'    range_end: "{dhcp_range_end}"' if dhcp_range_end == "" else f"    range_end: {dhcp_range_end}")
        continue

    elif is_content and top == "dhcp" and sub == "dhcpv4" and indent == 4 and stripped.startswith("subnet_mask:") and dhcp_subnet_mask is not None:
        out.append(f"    subnet_mask: {dhcp_subnet_mask}")
        continue

    out.append(line)

if in_allowed:
    _flush_allowed()
if top == "dhcp" and dhcp_seen and not dhcp_enabled_seen:
    out.append("  enabled: false")

if not allowed_block_present:
    final_lines = []
    inserted = False
    for line in out:
        final_lines.append(line)
        if not inserted and line.strip() == "dns:":
            final_lines.append("  allowed_clients:")
            for entry in required_allowed:
                final_lines.append(f"    - {entry}")
            inserted = True
    out = final_lines

result = "\n".join(out)
if not dhcp_seen:
    result = result.rstrip("\n") + "\ndhcp:\n  enabled: false\n"
if not result.endswith("\n"):
    result += "\n"
with open(dst_path, "w", encoding="utf-8", newline="\n") as f:
    f.write(result)
if generated_pw is not None:
    fd = os.open(pw_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
        f.write(generated_pw)
    ufd = os.open(user_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(ufd, "w", encoding="utf-8", newline="\n") as f:
        f.write(admin_user)
if bcrypt_missing:
    raise SystemExit(42)
PY
    if [ "$agh_gen_rc" -ne 0 ] && [ "$agh_gen_rc" -ne 42 ]; then
        echo "[FAIL] Error: failed to prepare /opt/AdGuardHome/AdGuardHome.yaml" >&2
        exit 1
    fi
    if [ "$agh_gen_rc" -eq 42 ]; then
        AGH_BCRYPT_MISSING=1
        echo "[WARN] python3-bcrypt not available - CHANGE_ME_BCRYPT_HASH was left intact. Replace it in /opt/AdGuardHome/AdGuardHome.yaml with:" >&2
        echo "  sudo sed -i \"s|CHANGE_ME_BCRYPT_HASH|\$(htpasswd -nbBC 10 \"\" 'YOUR_PASSWORD' | cut -d: -f2)|\" /opt/AdGuardHome/AdGuardHome.yaml && sudo systemctl restart AdGuardHome" >&2
    fi
    if [ -s "$agh_pw_tmp" ]; then
        GENERATED_AGH_PASS=$(cat "$agh_pw_tmp")
        rm -f -- "$agh_pw_tmp"
    fi
    if [ -s "$agh_user_tmp" ]; then
        GENERATED_AGH_USER=$(cat "$agh_user_tmp")
        rm -f -- "$agh_user_tmp"
    fi
    atomic_install_file "$agh_yaml_tmp" "/opt/AdGuardHome/AdGuardHome.yaml" "600"
    if [ -n "$GENERATED_AGH_PASS" ]; then
        echo "  [CREATE] /opt/AdGuardHome/AdGuardHome.yaml (root:root 600, dhcp.enabled=false, password generated)"
        echo "  Generated AdGuard Home login (save it now!): user=${GENERATED_AGH_USER}  password=${GENERATED_AGH_PASS}"
    else
        echo "  [CREATE] /opt/AdGuardHome/AdGuardHome.yaml (root:root 600, dhcp.enabled=false)"
    fi
else
    echo "  [SKIP] /opt/AdGuardHome/AdGuardHome.yaml exists"
fi

install_if_missing "$XRAY_TMPL_SRC" "/etc/xray/config.json" "600"
XRAY_CFG_TEST_OK=1
if [ -x "$XRAY_BIN" ] && [ -f /etc/xray/config.json ] && [ ! -L /etc/xray/config.json ]; then
    if xray_cfg_has_placeholders; then
        echo "  [SKIP] /etc/xray/config.json is a template (xray run -test skipped until VLESS node is configured)"
    else
        xray_cfg_err=""
        if xray_cfg_err=$(GOMEMLIMIT="${XRAY_TEMP_GOMEMLIMIT:-64MiB}" "$XRAY_BIN" run -test -c /etc/xray/config.json 2>&1); then
            echo "  [OK] /etc/xray/config.json validated (xray run -test)"
        else
            XRAY_CFG_TEST_OK=0
            echo "[WARN] xray run -test failed for /etc/xray/config.json" >&2
            if [ -n "$xray_cfg_err" ]; then
                printf '%s\n' "$xray_cfg_err" >&2
            fi
        fi
    fi
fi
install_if_missing "$CUSTOM_TMPL_SRC" "/etc/wireguard/custom.sh" "755"
install_if_missing "$AG_IPSET_TMPL_SRC" "/etc/wireguard/ag-ipset.txt" "644"
install_if_missing "$BYPASS_MACS_SRC" "/etc/wireguard/bypass-macs.txt" "644"
install_if_missing "$BOT_GUIDE_SRC" "/etc/bot-guide.txt" "644"
install_if_missing "$BOT_FEATURES_SRC" "/etc/bot-features.txt" "644"
install_if_missing "$BOT_LINKS_TMPL_SRC" "/etc/bot-links.txt" "644"
install_if_missing "$AI_SUB_TMPL_SRC" "/etc/default/ai-sub" "600"

if [ ! -e /etc/devices.json ] && [ ! -L /etc/devices.json ]; then
    printf '{}\n' > "${TMP_DIR}/devices.json"
    atomic_install_file "${TMP_DIR}/devices.json" "/etc/devices.json" "644"
    echo "  [CREATE] /etc/devices.json (root:root 644)"
else
    echo "  [SKIP] /etc/devices.json exists"
fi

if [ ! -e /etc/default/tg-bot ] && [ ! -L /etc/default/tg-bot ]; then
    tg_env_tmp="${TMP_DIR}/tg-bot"
    python3 - "$TG_BOT_TMPL_SRC" "$tg_env_tmp" <<'PY'
import sys

src_path, dst_path = sys.argv[1], sys.argv[2]
with open(src_path, "r", encoding="utf-8", newline="") as f:
    raw = f.read().replace("\r\n", "\n").replace("\r", "\n")
seen_tok = False
seen_adm = False
out = []
for line in raw.split("\n"):
    s = line.strip()
    if s and not s.startswith("#") and "=" in s:
        k = s.split("=", 1)[0].strip()
        if k == "TG_BOT_TOKEN":
            out.append("TG_BOT_TOKEN=")
            seen_tok = True
            continue
        if k == "TG_ADMIN_ID":
            out.append("TG_ADMIN_ID=")
            seen_adm = True
            continue
    out.append(line)
while out and out[-1] == "":
    out.pop()
if not seen_tok:
    out.append("TG_BOT_TOKEN=")
if not seen_adm:
    out.append("TG_ADMIN_ID=")
with open(dst_path, "w", encoding="utf-8", newline="\n") as f:
    f.write("\n".join(out) + "\n")
PY
    atomic_install_file "$tg_env_tmp" "/etc/default/tg-bot" "600"
    echo "  [CREATE] /etc/default/tg-bot (root:root 600, TG_BOT_TOKEN/TG_ADMIN_ID left empty)"
else
    echo "  [SKIP] /etc/default/tg-bot exists"
fi

GENERATED_DASH_PIN=""
if [ ! -e /etc/default/pi-dash ] && [ ! -L /etc/default/pi-dash ]; then
    dash_pin_tmp="${TMP_DIR}/dash-pin"
    prev_umask=$(umask)
    umask 077
    python3 -c 'import secrets; print(secrets.token_hex(8), end="")' > "$dash_pin_tmp"
    chmod 600 "$dash_pin_tmp"
    umask "$prev_umask"
    dash_env_tmp="${TMP_DIR}/pi-dash"
    python3 - "$PI_DASH_TMPL_SRC" "$dash_env_tmp" "$dash_pin_tmp" <<'PY'
import sys

src_path, dst_path, pin_path = sys.argv[1:4]
with open(pin_path, "r", encoding="utf-8") as pf:
    pin = pf.read().strip()
if not pin:
    raise SystemExit("Generated DASH_PIN is empty")
with open(src_path, "r", encoding="utf-8", newline="") as f:
    raw = f.read().replace("\r\n", "\n").replace("\r", "\n")
overrides = {
    "DASH_PIN": pin,
    "DASH_REQUIRE_AUTH_GET": "1",
    "DASH_HTTP_DEMO": "0",
}
seen = set()
out = []
for line in raw.split("\n"):
    s = line.strip()
    if s and not s.startswith("#") and "=" in s:
        k = s.split("=", 1)[0].strip()
        if k in overrides:
            out.append(f"{k}={overrides[k]}")
            seen.add(k)
            continue
    out.append(line)
while out and out[-1] == "":
    out.pop()
for k, v in overrides.items():
    if k not in seen:
        out.append(f"{k}={v}")
with open(dst_path, "w", encoding="utf-8", newline="\n") as f:
    f.write("\n".join(out) + "\n")
PY
    GENERATED_DASH_PIN=$(cat "$dash_pin_tmp")
    rm -f -- "$dash_pin_tmp"
    atomic_install_file "$dash_env_tmp" "/etc/default/pi-dash" "600"
    echo "  [CREATE] /etc/default/pi-dash (root:root 600, DASH_PIN generated)"
else
    echo "  [SKIP] /etc/default/pi-dash exists"
fi

# Idempotent cron (/etc/cron.d/vpnpi) built line-by-line to avoid duplicates with root crontab
has_ct_vr=0
has_ct_bk=0
root_crontab_has_vpn_route && has_ct_vr=1
root_crontab_has_backup && has_ct_bk=1
if [ "$has_ct_vr" -eq 1 ] && [ "$has_ct_bk" -eq 1 ]; then
    echo "  [WARN] root crontab already has vpn-route.sh and bot_ext.backup(); skipping /etc/cron.d/vpnpi to avoid duplicates" >&2
else
    cron_tmp="${TMP_DIR}/vpnpi.cron"
    {
        echo "SHELL=/bin/bash"
        echo "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
        if [ "$has_ct_vr" -eq 1 ]; then
            echo "  [WARN] root crontab already has vpn-route.sh; omitting it from /etc/cron.d/vpnpi to avoid duplicates" >&2
        else
            echo "0 4 * * * root UPDATE_RU_ZONE=1 /etc/wireguard/vpn-route.sh 2>&1 | /usr/bin/logger -t ru-zone"
        fi
        if [ "$has_ct_bk" -eq 1 ]; then
            echo "  [WARN] root crontab already has bot_ext.backup(); omitting it from /etc/cron.d/vpnpi to avoid duplicates" >&2
        else
            echo '0 12 * * 0 root /usr/bin/python3 -c "import sys; sys.path.append('\''/opt'\''); import bot_ext; bot_ext.backup()"'
        fi
    } > "$cron_tmp"
    if [ -f "$CRON_FILE" ] && [ ! -L "$CRON_FILE" ] && [ "$(sha256_file "$cron_tmp")" = "$(sha256_file "$CRON_FILE")" ]; then
        chmod 644 "$CRON_FILE"
        chown root:root "$CRON_FILE"
        echo "  [OK] ${CRON_FILE}"
    else
        atomic_install_file "$cron_tmp" "$CRON_FILE" "644"
        echo "  [INSTALL] ${CRON_FILE} (root:root 644)"
    fi
fi

# Opt-in SSH hardening (только при наличии непустого authorized_keys и успешном sshd -t)
if [ "$WITH_SSH_HARDENING" -eq 1 ]; then
    ak_path=""
    ak_path=$(find_ssh_authorized_keys || true)
    if [ -z "$ak_path" ]; then
        echo "[WARN] --with-ssh-hardening skipped - no non-empty .ssh/authorized_keys found for SUDO_USER/root" >&2
    elif ! command -v sshd >/dev/null 2>&1; then
        echo "[WARN] --with-ssh-hardening skipped - sshd binary not found" >&2
    else
        ssh_bak=""
        if [ -e "$SSH_HARDENING_DST" ] || [ -L "$SSH_HARDENING_DST" ]; then
            ssh_bak="${TMP_DIR}/00-no-password.conf.bak"
            cp -a -- "$SSH_HARDENING_DST" "$ssh_bak"
        fi
        atomic_install_file "$SSH_HARDEN_SRC" "$SSH_HARDENING_DST" "644"
        if sshd -t; then
            systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true
            echo "  [OK] ${SSH_HARDENING_DST} installed and validated (sshd -t)"
        else
            if [ -n "$ssh_bak" ]; then
                cp -a -- "$ssh_bak" "$SSH_HARDENING_DST" || rm -f -- "$SSH_HARDENING_DST"
            else
                rm -f -- "$SSH_HARDENING_DST"
            fi
            echo "[WARN] sshd -t failed - ${SSH_HARDENING_DST} rolled back" >&2
        fi
    fi
fi

# ==============================================================================
# Шаг 4: Освобождение порта :53 (systemd-resolved) — строго ПОСЛЕ загрузок
# ==============================================================================

if is_resolved_listening_53; then
    echo "Freeing port :53 from systemd-resolved (DNSStubListener=no)..."
    resolved_tmp="${TMP_DIR}/10-vpnpi-no-stub.conf"
    cat > "$resolved_tmp" <<'EOF'
[Resolve]
DNSStubListener=no
EOF
    atomic_install_file "$resolved_tmp" "$RESOLVED_DROPIN" "644"
    systemctl restart systemd-resolved
    if [ -L /etc/resolv.conf ] && [ ! -e /etc/resolv.conf ]; then
        if [ -s /run/systemd/resolve/resolv.conf ]; then
            ln -sf /run/systemd/resolve/resolv.conf /etc/resolv.conf
            echo "  [OK] Fixed broken symlink /etc/resolv.conf -> /run/systemd/resolve/resolv.conf"
        else
            echo "[WARN] /etc/resolv.conf is a broken symlink; check DNS manually" >&2
        fi
    elif [ -L /etc/resolv.conf ]; then
        resolv_tgt=$(readlink /etc/resolv.conf 2>/dev/null || true)
        case "$resolv_tgt" in
            *stub-resolv.conf)
                if [ -s /run/systemd/resolve/resolv.conf ]; then
                    python3 - <<'PY'
import os, tempfile
target = "/run/systemd/resolve/resolv.conf"
link_path = "/etc/resolv.conf"
fd, tmp_name = tempfile.mkstemp(prefix=".resolv-link-", dir="/etc")
os.close(fd)
os.unlink(tmp_name)
try:
    os.symlink(target, tmp_name)
    os.replace(tmp_name, link_path)
except Exception:
    try:
        if os.path.lexists(tmp_name):
            os.unlink(tmp_name)
    except OSError:
        pass
    raise
PY
                    echo "  [OK] Switched /etc/resolv.conf from stub-resolv.conf -> /run/systemd/resolve/resolv.conf"
                else
                    echo "[WARN] /etc/resolv.conf points to stub-resolv.conf; check DNS manually" >&2
                fi
                ;;
        esac
    elif [ -f /etc/resolv.conf ] && [ ! -L /etc/resolv.conf ]; then
        if grep -Eq '^[[:space:]]*nameserver[[:space:]]+127\.0\.0\.5[34]([[:space:]]|$)' /etc/resolv.conf; then
            if [ -s /run/systemd/resolve/resolv.conf ]; then
                resolv_rc=0
                python3 - <<'PY' || resolv_rc=$?
import os, shutil, tempfile
target = "/run/systemd/resolve/resolv.conf"
link_path = "/etc/resolv.conf"
bak_path = "/etc/resolv.conf.vpnpi-bak"
with open(link_path, "r", encoding="utf-8", errors="replace") as f:
    ns_lines = [ln.strip().split() for ln in f if ln.strip().startswith("nameserver ")]
non_stub = [parts[1] for parts in ns_lines if len(parts) >= 2 and parts[1] not in ("127.0.0.53", "127.0.0.54")]
if non_stub:
    raise SystemExit(2)
if not os.path.exists(bak_path):
    shutil.copy2(link_path, bak_path)
fd, tmp_name = tempfile.mkstemp(prefix=".resolv-link-", dir="/etc")
os.close(fd)
os.unlink(tmp_name)
try:
    os.symlink(target, tmp_name)
    os.replace(tmp_name, link_path)
except Exception:
    try:
        if os.path.lexists(tmp_name):
            os.unlink(tmp_name)
    except OSError:
        pass
    raise
PY
                if [ "$resolv_rc" -eq 0 ]; then
                    echo "  [OK] Replaced regular file /etc/resolv.conf (127.0.0.53) with symlink -> /run/systemd/resolve/resolv.conf (backup: /etc/resolv.conf.vpnpi-bak)"
                elif [ "$resolv_rc" -eq 2 ]; then
                    echo "[WARN] Regular file /etc/resolv.conf contains 127.0.0.53 and additional nameservers; leaving untouched - check DNS manually" >&2
                else
                    echo "[WARN] Failed to switch regular file /etc/resolv.conf to /run/systemd/resolve/resolv.conf; check DNS manually" >&2
                fi
            else
                echo "[WARN] Regular file /etc/resolv.conf points to 127.0.0.53 but /run/systemd/resolve/resolv.conf is missing; check DNS manually" >&2
            fi
        fi
    fi
fi

OTHER_DNS_53=$(detect_other_dns_53 || true)
if [ -n "$OTHER_DNS_53" ]; then
    echo "[WARN] port :53 is still in use by another process - AdGuardHome may fail to start:" >&2
    printf '  %s\n' "$OTHER_DNS_53" >&2
fi

# ==============================================================================
# Шаг 5: Аккуратный запуск служб
# ==============================================================================

systemctl daemon-reload
if [ -f /etc/systemd/system/usb-eth-recover.service ]; then
    if _is_rpi_zero; then
        systemctl enable usb-eth-recover.service >/dev/null 2>&1 || echo "[WARN] Failed to enable usb-eth-recover.service" >&2
    else
        echo "  [SKIP] usb-eth-recover.service not enabled (non-Raspberry Pi Zero host)"
    fi
fi
ensure_rpi_zero_dwc2
modprobe nf_conntrack 2>/dev/null || true
modprobe tcp_bbr 2>/dev/null || true
sysctl --system >/dev/null || echo "[WARN] sysctl --system finished with warnings" >&2
if [ -e "/proc/sys/net/ipv6/conf/${LAN_IF}/accept_ra" ]; then
    sysctl -q -w "net.ipv6.conf.${sysctl_lan_if}.accept_ra=0" 2>/dev/null || true
fi

SVC_STATUS_AGH="inactive"
SVC_STATUS_DASH="inactive"
SVC_STATUS_WG="waiting for config"
SVC_STATUS_BOT="waiting for config"
SVC_STATUS_XRAY="waiting for config"
SVC_STATUS_TS="not installed"

agh_cfg_err=""
if agh_cfg_err=$("$AGH_BIN" --check-config -c /opt/AdGuardHome/AdGuardHome.yaml -w /opt/AdGuardHome 2>&1); then
    if systemctl enable --now AdGuardHome >/dev/null 2>&1 && systemctl is-active --quiet AdGuardHome; then
        SVC_STATUS_AGH="active"
    else
        SVC_STATUS_AGH="failed to start (check journalctl -u AdGuardHome)"
    fi
else
    echo "[WARN] AdGuardHome --check-config failed; service not started" >&2
    if [ -n "$agh_cfg_err" ]; then
        printf '%s\n' "$agh_cfg_err" >&2
    fi
    SVC_STATUS_AGH="waiting for valid config"
fi

if systemctl enable --now pi-dash >/dev/null 2>&1 && systemctl is-active --quiet pi-dash; then
    SVC_STATUS_DASH="active"
else
    SVC_STATUS_DASH="failed to start (check journalctl -u pi-dash)"
fi

if wg0_is_configured; then
    ensure_wg0_postup_skip_ru_download
    if ! _check_resolv_for_wg0 /etc/resolv.conf /etc/wireguard/wg0.conf "$GW_IP"; then
        SVC_STATUS_WG="skipped (no nameserver in /etc/resolv.conf for domain Endpoint)"
    elif systemctl enable --now wg-quick@wg0 >/dev/null 2>&1 && systemctl is-active --quiet wg-quick@wg0; then
        SVC_STATUS_WG="active"
    else
        SVC_STATUS_WG="failed to start (check journalctl -u wg-quick@wg0)"
    fi
else
    echo "  [WAIT] wg-quick@wg0: waiting for config (/etc/wireguard/wg0.conf)"
fi

if tg_bot_is_configured; then
    if systemctl enable --now tg-bot >/dev/null 2>&1 && systemctl is-active --quiet tg-bot; then
        SVC_STATUS_BOT="active"
    else
        SVC_STATUS_BOT="failed to start (check journalctl -u tg-bot)"
    fi
else
    echo "  [WAIT] tg-bot: waiting for config (/etc/default/tg-bot)"
fi

if [ "$XRAY_CFG_TEST_OK" -eq 0 ]; then
    SVC_STATUS_XRAY="waiting for valid config"
elif xray_is_configured; then
    if systemctl enable --now xray-ai >/dev/null 2>&1 && systemctl is-active --quiet xray-ai; then
        SVC_STATUS_XRAY="active"
    else
        SVC_STATUS_XRAY="failed to start (check journalctl -u xray-ai)"
    fi
else
    echo "  [WAIT] xray-ai: waiting for config (/etc/xray/config.json)"
fi

if [ "$TS_ALREADY_INSTALLED" -eq 1 ]; then
    if systemctl is-active --quiet tailscaled 2>/dev/null; then
        SVC_STATUS_TS="active"
    else
        SVC_STATUS_TS="installed (inactive)"
    fi
fi

VPNPI_META_SHORT_SHA=1 VPNPI_META_WARN_EMPTY_SHA=0 VPNPI_META_USE_VERSION_FILE=0 VPNPI_META_VALIDATE_SHA=0 write_installed_env
prune_old_backups

# ==============================================================================
# Финальная сводка и чек-лист следующих шагов
# ==============================================================================

echo ""
echo "================================================================"
echo "vpnpi installation completed"
echo "================================================================"
echo "Profile:       ${VPNPI_PROFILE}"
echo "Architecture:  ${ARCH}"
echo "OS:            ${OS_PRETTY}"
echo "Network:       LAN_IF=${LAN_IF}  LAN_IP=${LAN_IP:-auto}  GW_IP=${GW_IP}  LAN_CIDR=${LAN_CIDR}"
echo ""
echo "Service status:"
echo "  AdGuardHome:   ${SVC_STATUS_AGH}"
echo "  pi-dash:       ${SVC_STATUS_DASH}"
echo "  wg-quick@wg0:  ${SVC_STATUS_WG}"
echo "  tg-bot:        ${SVC_STATUS_BOT}"
echo "  xray-ai:       ${SVC_STATUS_XRAY}"
echo "  tailscaled:    ${SVC_STATUS_TS}"
echo ""
echo "Dashboard:     http://${LAN_IP:-<LAN_IP>}:8888"
if [ -n "$GENERATED_DASH_PIN" ]; then
    echo "Generated DASH_PIN (saved in /etc/default/pi-dash, save it now!): ${GENERATED_DASH_PIN}"
fi
echo "AdGuard Home:  http://${LAN_IP:-<LAN_IP>}"
if [ -n "$GENERATED_AGH_PASS" ]; then
    echo "Generated AdGuard Home login (save it now!): user=${GENERATED_AGH_USER}  password=${GENERATED_AGH_PASS}"
elif [ "$AGH_BCRYPT_MISSING" -eq 1 ]; then
    echo "[WARN] AdGuard Home password not set - python3-bcrypt was missing, replace CHANGE_ME_BCRYPT_HASH manually."
fi
echo ""
echo "Next steps:"
echo "  1. Place /etc/wireguard/wg0.conf (chmod 600, Table = off, MTU = 1280,"
echo "     PostUp = SKIP_RU_DOWNLOAD=1 /etc/wireguard/vpn-route.sh) and run:"
echo "       sudo systemctl enable --now wg-quick@wg0"
echo "  2. Set TG_BOT_TOKEN and TG_ADMIN_ID in /etc/default/tg-bot (chmod 600) and run:"
echo "       sudo systemctl enable --now tg-bot"
echo "  3. Fill VLESS nodes in /etc/xray/config.json (or set AI_SUB_URL"
echo "     in /etc/default/ai-sub and scan nodes via the bot) and run:"
echo "       sudo systemctl enable --now xray-ai"
echo "  4. Open the AdGuard Home web UI (http://${LAN_IP:-<LAN_IP>}) with the generated password;"
echo "     optionally enable DHCP in the UI after disabling DHCP on your router."
echo "  5. Optionally enable Tailscale Exit Node:"
echo "       sudo tailscale up --advertise-exit-node --accept-dns=false"
echo "     and issue HTTPS certs into /etc/ssl/vpnpi/ (tailscale cert)."
echo "  6. After verifying SSH key login in a new session, optionally run:"
echo "       sudo ./install.sh --with-ssh-hardening"
echo "================================================================"
