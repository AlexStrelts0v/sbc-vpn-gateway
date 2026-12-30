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
