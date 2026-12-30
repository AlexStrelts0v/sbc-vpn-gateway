#!/bin/bash
set -euo pipefail
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

# Recover missing USB-Ethernet interface (e.g. cdc_ether -110 on Pi Zero 2 W).
# Always exits 0 so non-USB/x86 hosts are unaffected and boot never stalls.

ENV_FILE="${USB_ETH_RECOVER_ENV:-/etc/vpnpi/install.env}"
MODEL_FILE="${USB_ETH_RECOVER_MODEL_FILE:-/proc/device-tree/model}"
SYS_NET="${USB_ETH_RECOVER_SYS_NET:-/sys/class/net}"
SYS_USB="${USB_ETH_RECOVER_SYS_USB:-/sys/bus/usb/devices}"
WAIT_INIT="${USB_ETH_RECOVER_WAIT_INIT:-5}"
WAIT_AFTER="${USB_ETH_RECOVER_WAIT_AFTER:-8}"
RESET_SLEEP="${USB_ETH_RECOVER_RESET_SLEEP:-2}"
MAX_ATTEMPTS="${USB_ETH_RECOVER_MAX_ATTEMPTS:-3}"

_log() {
    if [ -n "${USB_ETH_RECOVER_LOGGER:-}" ]; then
        "$USB_ETH_RECOVER_LOGGER" -t usb-eth-recover -- "$1" 2>/dev/null || true
    elif command -v logger >/dev/null 2>&1; then
        logger -t usb-eth-recover -- "$1" 2>/dev/null || true
    fi
}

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

_wait_iface() {
    local iface="$1"
    local max_sec="$2"
    local i=0
    while [ "$i" -lt "$max_sec" ]; do
        if [ -e "${SYS_NET}/${iface}" ]; then
            return 0
        fi
        sleep 1 2>/dev/null || true
        i=$((i + 1))
    done
    [ -e "${SYS_NET}/${iface}" ]
}

_to_uint() {
    local val="$1"
    local fallback="$2"
    if [[ "$val" =~ ^[0-9]+$ ]]; then
        printf '%s' "$val"
    else
        printf '%s' "$fallback"
    fi
}

main() {
    local model="" lan_if="" attempt=1 auth="" found_bus=0
    local wait_init wait_after reset_sleep max_attempts

    if [ ! -r "$MODEL_FILE" ]; then
        return 0
    fi
    model=$(tr -d '\0' < "$MODEL_FILE" 2>/dev/null || true)
    case "$model" in
        *"Raspberry Pi Zero"*) ;;
        *) return 0 ;;
    esac

    wait_init=$(_to_uint "$WAIT_INIT" 5)
    wait_after=$(_to_uint "$WAIT_AFTER" 8)
    reset_sleep=$(_to_uint "$RESET_SLEEP" 2)
    max_attempts=$(_to_uint "$MAX_ATTEMPTS" 3)

    if [ -f "$ENV_FILE" ] && [ -r "$ENV_FILE" ]; then
        lan_if=$(_read_env_value "$ENV_FILE" "LAN_IF" || true)
    fi
    if [ -z "$lan_if" ] || [[ ! "$lan_if" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,14}$ ]]; then
        lan_if="eth0"
    fi

    if _wait_iface "$lan_if" "$wait_init"; then
        _log "interface ${lan_if} present"
        return 0
    fi

    for auth in "${SYS_USB}"/usb*/authorized; do
        if [ -f "$auth" ] && [ -w "$auth" ]; then
            found_bus=1
            break
        fi
    done
    if [ "$found_bus" -eq 0 ]; then
        _log "interface ${lan_if} missing, no writable USB buses found"
        return 0
    fi

    while [ "$attempt" -le "$max_attempts" ]; do
        _log "interface ${lan_if} missing; resetting USB buses (attempt ${attempt}/${max_attempts})"
        for auth in "${SYS_USB}"/usb*/authorized; do
            if [ -f "$auth" ] && [ -w "$auth" ]; then
                printf '0\n' > "$auth" 2>/dev/null || true
            fi
        done
        sleep "$reset_sleep" 2>/dev/null || true
        for auth in "${SYS_USB}"/usb*/authorized; do
            if [ -f "$auth" ] && [ -w "$auth" ]; then
                printf '1\n' > "$auth" 2>/dev/null || true
            fi
        done
        if _wait_iface "$lan_if" "$wait_after"; then
            _log "interface ${lan_if} recovered on attempt ${attempt}/${max_attempts}"
            return 0
        fi
        attempt=$((attempt + 1))
    done

    _log "interface ${lan_if} still missing after ${max_attempts} USB reset attempt(s)"
    return 0
}

main "$@" || true
exit 0
