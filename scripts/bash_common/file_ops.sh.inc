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
