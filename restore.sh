#!/bin/bash
set -euo pipefail
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

# ==============================================================================
# vpnpi: Скрипт аварийного восстановления из бэкапа
# Использование: sudo ./restore.sh [--keep-network] [--overwrite-network] [--with-tailscale-state] [путь_к_архиву.tar.gz]
# ==============================================================================

if [ "$(id -u)" -ne 0 ]; then
    echo "[FAIL] Error: this script must be run as root (sudo ./restore.sh)" >&2
    exit 1
fi

KEEP_NETWORK=0
OVERWRITE_NETWORK=0
WITH_TAILSCALE_STATE=0
ARCHIVE=""
for arg in "$@"; do
    case "$arg" in
        --keep-network)
            KEEP_NETWORK=1
            ;;
        --overwrite-network)
            OVERWRITE_NETWORK=1
            ;;
        --with-tailscale-state)
            WITH_TAILSCALE_STATE=1
            ;;
        -h|--help)
            echo "Usage: sudo ./restore.sh [--keep-network] [--overwrite-network] [--with-tailscale-state] [path_to_archive.tar.gz]"
            exit 0
            ;;
        -*)
            echo "[FAIL] Unknown flag: $arg" >&2
            exit 1
            ;;
        *)
            if [ -n "$ARCHIVE" ]; then
                echo "[FAIL] Specify only one archive path" >&2
                exit 1
            fi
            ARCHIVE="$arg"
            ;;
    esac
done

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)" || exit 1
if [ -z "$ARCHIVE" ]; then
    for candidate in \
        "$SCRIPT_DIR/vpnpi-backup.tar.gz" \
        "./vpnpi-backup.tar.gz" \
        "${HOME:-}/vpnpi-backup.tar.gz" \
        "/tmp/vpnpi-backup.tar.gz"
    do
        if [ -n "$candidate" ] && [ -f "$candidate" ]; then
            ARCHIVE="$candidate"
            break
        fi
    done
fi

if [ "$KEEP_NETWORK" -eq 1 ] && [ "$OVERWRITE_NETWORK" -eq 1 ]; then
    echo "[FAIL] Error: cannot combine --keep-network and --overwrite-network" >&2
    exit 1
fi

if [ -z "$ARCHIVE" ] || [ ! -f "$ARCHIVE" ]; then
    echo "[FAIL] Backup archive not found" >&2
    echo "Specify archive path: sudo ./restore.sh [--keep-network] [--overwrite-network] [--with-tailscale-state] /path/to/vpnpi-backup.tar.gz" >&2
    exit 1
fi

STAGE_DIR=""
WORK_ARCHIVE=""
ROLLBACK_DIR=""
ROLLBACK_NEW_LIST=""
ROLLBACK_READY=0
ROLLBACK_DONE=0
SERVICES_STOPPED=0
CRONTAB_MODIFIED=0
HOST_CRONTAB_HAD=0
HOST_CRONTAB_BAK=""
RESTORE_OK=0
XRAY_BIN="/usr/local/bin/xray"
AGH_BIN="/opt/AdGuardHome/AdGuardHome"
AGH_ADAPTED=0
AGH_ADAPTED_FILE=""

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

unit_load_state() {
    local unit="$1" ls=""
    ls=$(systemctl show -p LoadState --value "$unit" 2>/dev/null || true)
    ls="${ls%$'\r'}"
    ls="${ls#"${ls%%[![:space:]]*}"}"
    ls="${ls%"${ls##*[![:space:]]}"}"
    if [ -z "$ls" ]; then
        printf 'not-found'
    else
        printf '%s' "$ls"
    fi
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

_write_dropin_file() {
    local dst="$1"
    local content="$2"
    local dir tmp
    dir=$(dirname "$dst")
    mkdir -p "$dir"
    chmod 755 "$dir"
    chown root:root "$dir"
    tmp=$(mktemp "${dir}/.vpnpi-dropin.XXXXXX")
    if ! {
        printf '%s' "$content" > "$tmp" && chmod 644 "$tmp" && chown root:root "$tmp" && mv -f -- "$tmp" "$dst"
    }; then
        rm -f -- "$tmp"
        echo "[FAIL] Failed to write ${dst}" >&2
        return 1
    fi
}

ensure_standard_mem_dropin() {
    local root_prefix="${VPNPI_TARGET_ROOT:-}"
    local dst="${VPNPI_STD_MEM_DROPIN_DST:-${root_prefix}/etc/systemd/system/tg-bot.service.d/90-standard-mem.conf}"
    if [ "${HOST_IS_STANDARD:-0}" -eq 1 ]; then
        _write_dropin_file "$dst" $'[Service]\nMemoryHigh=256M\nMemoryMax=384M\n' || return 1
        echo "  [OK] ${dst} (root:root 644, MemoryHigh=256M/MemoryMax=384M)"
        if [ -z "${VPNPI_STD_MEM_DROPIN_DST:-}" ]; then
            _write_dropin_file "${root_prefix}/etc/systemd/system/AdGuardHome.service.d/90-standard-mem.conf" $'[Service]\nEnvironment="GOMEMLIMIT=256MiB"\nMemoryHigh=320M\nMemoryMax=512M\n' || return 1
            echo "  [OK] ${root_prefix}/etc/systemd/system/AdGuardHome.service.d/90-standard-mem.conf (root:root 644)"
            _write_dropin_file "${root_prefix}/etc/systemd/system/xray-ai.service.d/90-standard-mem.conf" $'[Service]\nEnvironment="GOMEMLIMIT=192MiB"\nMemoryHigh=256M\nMemoryMax=384M\n' || return 1
            echo "  [OK] ${root_prefix}/etc/systemd/system/xray-ai.service.d/90-standard-mem.conf (root:root 644)"
            _write_dropin_file "${root_prefix}/etc/systemd/system/pi-dash.service.d/90-standard-mem.conf" $'[Service]\nMemoryHigh=160M\nMemoryMax=256M\n' || return 1
            echo "  [OK] ${root_prefix}/etc/systemd/system/pi-dash.service.d/90-standard-mem.conf (root:root 644)"
            _write_dropin_file "${root_prefix}/etc/systemd/journald.conf.d/10-standard-journal.conf" $'[Journal]\nStorage=persistent\nSystemMaxUse=100M\nSystemKeepFree=500M\nMaxRetentionSec=14day\n' || return 1
            echo "  [OK] ${root_prefix}/etc/systemd/journald.conf.d/10-standard-journal.conf (root:root 644)"
            for _low_rm in \
                "${root_prefix}/etc/sysctl.d/98-low-mem.conf" \
                "${root_prefix}/etc/sysctl.d/98-rpi.conf" \
                "${root_prefix}/etc/systemd/journald.conf.d/00-volatile.conf"; do
                if [ -e "$_low_rm" ] || [ -L "$_low_rm" ]; then
                    rm -f -- "$_low_rm"
                    echo "  [REMOVE] ${_low_rm} (not used on standard host)"
                fi
            done
        fi
    elif [ -z "${VPNPI_STD_MEM_DROPIN_DST:-}" ]; then
        rm -f -- \
            "${root_prefix}/etc/systemd/system/tg-bot.service.d/90-standard-mem.conf" \
            "${root_prefix}/etc/systemd/system/AdGuardHome.service.d/90-standard-mem.conf" \
            "${root_prefix}/etc/systemd/system/xray-ai.service.d/90-standard-mem.conf" \
            "${root_prefix}/etc/systemd/system/pi-dash.service.d/90-standard-mem.conf" \
            "${root_prefix}/etc/systemd/journald.conf.d/10-standard-journal.conf"
    fi
    if [ -z "${VPNPI_STD_MEM_DROPIN_DST:-}" ]; then
        local wd_dst="${root_prefix}/etc/systemd/system.conf.d/20-standard-watchdog.conf"
        if [ "${HOST_IS_STANDARD:-0}" -eq 1 ] || ! _is_rpi_host; then
            _write_dropin_file "$wd_dst" $'[Manager]\nRuntimeWatchdogSec=60s\n' || return 1
            echo "  [OK] ${wd_dst} (root:root 644, RuntimeWatchdogSec=60s)"
        else
            rm -f -- "$wd_dst"
        fi
    fi
}

ensure_lan_ipv6_sysctl() {
    local root_prefix="${VPNPI_TARGET_ROOT:-}"
    local env_file="${VPNPI_INSTALL_ENV_FILE:-${root_prefix}/etc/vpnpi/install.env}"
    local dst="${VPNPI_LAN_IPV6_SYSCTL:-${root_prefix}/etc/sysctl.d/99-vpnpi-lan-ipv6.conf}"
    local lan_if="${LAN_IF:-${HOST_LAN_IF:-}}"
    if [ -z "$lan_if" ] && [ -f "$env_file" ] && [ -r "$env_file" ]; then
        lan_if=$(_read_env_value "$env_file" "LAN_IF" || true)
    fi
    if [ -z "$lan_if" ] && command -v ip >/dev/null 2>&1; then
        lan_if=$(_detect_default_route_if || true)
    fi
    if [ -z "$lan_if" ] || [[ ! "$lan_if" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,14}$ ]]; then
        lan_if="eth0"
    fi
    local sysctl_lan_if="${lan_if//./\/}"
    _write_dropin_file "$dst" "# Disable IPv6 Router Advertisements on LAN interface (managed by vpnpi)"$'\n'"net.ipv6.conf.${sysctl_lan_if}.accept_ra = 0"$'\n' || return 1
    echo "  [OK] ${dst} (root:root 644, net.ipv6.conf.${sysctl_lan_if}.accept_ra=0)"
    if [ -z "$root_prefix" ] && [ -e "/proc/sys/net/ipv6/conf/${lan_if}/accept_ra" ]; then
        sysctl -q -w "net.ipv6.conf.${sysctl_lan_if}.accept_ra=0" 2>/dev/null || true
    fi
}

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

# BEGIN GENERATED: xray_migrate
_xray_migrate_vnext_to_flat() {
    local src_path="$1"
    local dst_path="$2"
    python3 - "$src_path" "$dst_path" <<'PY'
import json, os, re, sys

src_path, dst_path = sys.argv[1], sys.argv[2]
PLACEHOLDER_RE = re.compile(r"(?:YOUR_[A-Z0-9_]+|CHANGE_ME|00000000-0000-0000-0000-000000000000|<[^>]+>)", re.I)
PLACEHOLDER_DOMAINS = ("example.com", "example.org", "example.net")

def is_bad_addr(addr):
    s = str(addr or "").strip().lower().strip("[]").rstrip(".")
    return (not s) or s in PLACEHOLDER_DOMAINS or any(s.endswith("." + d) for d in PLACEHOLDER_DOMAINS)

def migrate_vnext_to_flat(cfg):
    if not isinstance(cfg, dict):
        return False
    outbounds = cfg.get("outbounds")
    if not isinstance(outbounds, list):
        return False
    changed = False
    for ob in outbounds:
        if not isinstance(ob, dict):
            continue
        if str(ob.get("protocol") or "").strip().lower() != "vless":
            continue
        settings = ob.get("settings")
        if not isinstance(settings, dict) or "vnext" not in settings:
            continue
        vnext = settings.get("vnext")
        if not isinstance(vnext, list):
            continue
        new_s = {}
        for k, v in settings.items():
            if k == "vnext" or v is None:
                continue
            if k == "level" and isinstance(v, bool):
                continue
            if k == "flow" and (not isinstance(v, str) or not v):
                continue
            new_s[k] = v
        if vnext and isinstance(vnext[0], dict):
            vn0 = vnext[0]
            if "address" not in new_s and "address" in vn0 and vn0.get("address") is not None:
                new_s["address"] = vn0["address"]
            if "port" not in new_s and "port" in vn0 and vn0.get("port") is not None:
                new_s["port"] = vn0["port"]
            users = vn0.get("users")
            if isinstance(users, list) and users and isinstance(users[0], dict):
                u0 = users[0]
                if "id" not in new_s and "id" in u0 and u0.get("id") is not None:
                    new_s["id"] = u0["id"]
                if new_s.get("encryption") in (None, ""):
                    enc = u0.get("encryption")
                    new_s["encryption"] = str(enc) if enc not in (None, "") else "none"
                if "flow" not in new_s:
                    flow = u0.get("flow")
                    if isinstance(flow, str) and flow:
                        new_s["flow"] = flow
                if "level" not in new_s and "level" in u0 and u0["level"] is not None and not isinstance(u0["level"], bool):
                    new_s["level"] = u0["level"]
            elif new_s.get("encryption") in (None, ""):
                new_s["encryption"] = "none"
            ob["settings"] = new_s
            changed = True
        elif not vnext:
            ob["settings"] = new_s
            changed = True
    return changed

def is_configured(raw_txt, cfg):
    if not raw_txt.strip() or PLACEHOLDER_RE.search(raw_txt):
        return False
    if not isinstance(cfg, dict) or not cfg.get("inbounds") or not isinstance(cfg.get("outbounds"), list) or not cfg.get("outbounds"):
        return False
    vless_obs = [ob for ob in cfg["outbounds"] if isinstance(ob, dict) and str(ob.get("protocol") or "").strip().lower() == "vless"]
    if not vless_obs:
        return True
    for ob in vless_obs:
        st = ob.get("settings")
        if not isinstance(st, dict):
            continue
        if not is_bad_addr(st.get("address")) and str(st.get("id") or "").strip():
            return True
    return False

with open(src_path, "r", encoding="utf-8") as f:
    raw = f.read()
data = json.loads(raw)
if migrate_vnext_to_flat(data):
    out_txt = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
    fd = os.open(dst_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as out:
        out.write(out_txt)
    print("configured" if is_configured(out_txt, data) else "template")
    raise SystemExit(10)
print("configured" if is_configured(raw, data) else "template")
PY
}
# END GENERATED: xray_migrate

cleanup_tmp() {
    local rc=$?
    local load_state="" svc="" rb_sysctl=0 rb_journald=0 rel="" f=""
    if [ "${RESTORE_OK:-0}" -ne 1 ] && [ "${ROLLBACK_READY:-0}" -eq 1 ] && [ "${ROLLBACK_DONE:-0}" -eq 0 ]; then
        ROLLBACK_DONE=1
        echo "[WARN] Restore failed (code $rc) - rolling back files..." >&2
        if [ -d "${ROLLBACK_DIR:-}" ]; then
            while IFS= read -r -d '' f; do
                rel="${f#./}"
                mkdir -p "$(dirname "/$rel")"
                cp -a -- "$ROLLBACK_DIR/$rel" "/$rel" 2>/dev/null || true
                case "$rel" in
                    etc/sysctl.d/*) rb_sysctl=1 ;;
                    etc/systemd/journald.conf.d/*) rb_journald=1 ;;
                esac
            done < <(cd "$ROLLBACK_DIR" && find . -mindepth 1 \( -type f -o -type l \) -print0)
        fi
        if [ -f "${ROLLBACK_NEW_LIST:-}" ]; then
            while IFS= read -r rel; do
                if [ -n "$rel" ]; then
                    rm -f -- "/$rel" 2>/dev/null || true
                    case "$rel" in
                        etc/sysctl.d/*) rb_sysctl=1 ;;
                        etc/systemd/journald.conf.d/*) rb_journald=1 ;;
                    esac
                fi
            done < "$ROLLBACK_NEW_LIST"
        fi
        if [ "$rb_sysctl" -eq 1 ] && command -v sysctl >/dev/null 2>&1; then
            sysctl --system >/dev/null 2>&1 || true
        fi
        if [ "${CRONTAB_MODIFIED:-0}" -eq 1 ] && command -v crontab >/dev/null 2>&1; then
            if [ "${HOST_CRONTAB_HAD:-0}" -eq 1 ] && [ -n "${HOST_CRONTAB_BAK:-}" ] && [ -f "$HOST_CRONTAB_BAK" ]; then
                crontab "$HOST_CRONTAB_BAK" 2>/dev/null || true
            else
                crontab -r 2>/dev/null || true
            fi
        fi
        if [ "${SERVICES_STOPPED:-0}" -eq 1 ]; then
            systemctl daemon-reload 2>/dev/null || true
            if [ "$rb_journald" -eq 1 ]; then
                systemctl restart systemd-journald 2>/dev/null || true
            fi
            for svc in tailscaled wg-quick@wg0 AdGuardHome xray-ai tg-bot pi-dash; do
                load_state=$(unit_load_state "$svc")
                if [ "$load_state" = "not-found" ]; then
                    continue
                fi
                case "$svc" in
                    wg-quick@wg0)
                        wg0_is_configured || continue
                        _check_resolv_for_wg0 || continue
                        ;;
                    tg-bot) tg_bot_is_configured || continue ;;
                    xray-ai) xray_is_configured || continue ;;
                esac
                systemctl restart "$svc" 2>/dev/null || true
            done
            if [ -x /etc/wireguard/vpn-route.sh ] && systemctl is-active --quiet wg-quick@wg0 2>/dev/null; then
                SKIP_RU_DOWNLOAD=1 /etc/wireguard/vpn-route.sh >/dev/null 2>&1 || true
            fi
        fi
    fi
    if [ "${SERVICES_STOPPED:-0}" -eq 1 ]; then
        rm -f /etc/vpnpi-root.crontab
    fi
    [ -n "${STAGE_DIR:-}" ] && rm -rf "$STAGE_DIR"
    return "$rc"
}
trap 'cleanup_tmp' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Закрываем TOCTOU: копируем входной архив в изолированный root-каталог (0700) ДО любых проверок
STAGE_DIR=$(mktemp -d /tmp/vpnpi-restore-XXXXXX)
chmod 700 "$STAGE_DIR"
WORK_ARCHIVE="$STAGE_DIR/archive.tar.gz"
ROLLBACK_DIR="$STAGE_DIR/rollback"
ROLLBACK_NEW_LIST="$STAGE_DIR/rollback-new.list"
(umask 077 && cp -- "$ARCHIVE" "$WORK_ARCHIVE")
chmod 600 "$WORK_ARCHIVE"

echo "[INFO] Restoring from archive: $ARCHIVE"

echo "[INFO] Checking archive integrity and safety..."
if ! tar_list=$(tar -tzf "$WORK_ARCHIVE" 2>/dev/null); then
    echo "[FAIL] Error: backup archive is corrupt or unreadable" >&2
    exit 1
fi
if [ -z "$tar_list" ]; then
    echo "[FAIL] Error: backup archive is empty" >&2
    exit 1
fi
if grep -qE '^/|(^|/)\.\.(/|$)' <<< "$tar_list"; then
    echo "[FAIL] Error: unsafe paths detected in archive (absolute path or ..)" >&2
    exit 1
fi
if ! tar_verbose=$(tar -tvzf "$WORK_ARCHIVE" 2>/dev/null); then
    echo "[FAIL] Error: failed to inspect archive entry types" >&2
    exit 1
fi
if printf '%s\n' "$tar_verbose" | awk '!/^[-d]/ { bad=1 } END { exit bad ? 0 : 1 }'; then
    echo "[FAIL] Error: forbidden entry types in archive (symlink/hardlink/device/fifo)" >&2
    exit 1
fi

# Строгий allowlist всех допустимых путей проекта (с нормализацией ведущего ./)
if ! python3 - "$tar_list" "$tar_verbose" <<'PY'
import re, sys

raw_list = sys.argv[1].splitlines()
raw_verbose = sys.argv[2].splitlines()

EXACT_FILES = {
    "etc/cron.d/vpnpi",
    "etc/ssh/sshd_config.d/00-no-password.conf",
    "etc/devices.json",
    "etc/tg-bot.env",
    "etc/vpnpi-root.crontab",
    "etc/vpnpi-installed.env",
    "etc/vpnpi/install.env",
    "etc/network/interfaces",
    "etc/sysctl.d/98-low-mem.conf",
    "etc/sysctl.d/98-rpi.conf",
    "etc/systemd/system.conf",
    "etc/systemd/system.conf.d/10-watchdog.conf",
    "etc/systemd/system.conf.d/20-standard-watchdog.conf",
    "etc/systemd/journald.conf.d/00-volatile.conf",
    "etc/systemd/journald.conf.d/10-standard-journal.conf",
    "etc/systemd/resolved.conf.d/10-vpnpi-no-stub.conf",
    "opt/bot_ext.py",
    "opt/pi-dash.py",
    "opt/tg-bot.py",
    "opt/AdGuardHome/AdGuardHome.yaml",
    "opt/AdGuardHome/data/leases.json",
    "usr/local/bin/ai-node.sh",
    "var/lib/tailscale/tailscaled.state",
}

ALLOWED_PREFIXES = (
    "etc/wireguard/",
    "etc/xray/",
    "etc/default/",
    "etc/ssl/vpnpi/",
    "etc/systemd/system/",
    "etc/systemd/system.conf.d/",
    "etc/systemd/journald.conf.d/",
    "etc/systemd/resolved.conf.d/",
    "etc/systemd/network/",
    "etc/sysctl.d/",
    "etc/modules-load.d/",
    "etc/vpnpi/",
    "opt/vpnpi_core/",
    "opt/pi_dash_static/",
)

ALLOWED_PATTERNS = (
    re.compile(r"^etc/NetworkManager/system-connections/[A-Za-z0-9._ -]+\.nmconnection$"),
    re.compile(r"^etc/netplan/[A-Za-z0-9._-]+\.ya?ml$"),
    re.compile(r"^etc/systemd/network/[A-Za-z0-9._-]+\.network$"),
    re.compile(r"^etc/network/interfaces\.d/[A-Za-z0-9._-]+$"),
    re.compile(r"^etc/bot-[A-Za-z0-9._-]+\.txt$"),
)

ALLOWED_DIRS = {
    "",
    "etc",
    "etc/wireguard",
    "etc/xray",
    "etc/default",
    "etc/ssl",
    "etc/ssl/vpnpi",
    "etc/systemd",
    "etc/systemd/system",
    "etc/systemd/system.conf.d",
    "etc/systemd/network",
    "etc/systemd/journald.conf.d",
    "etc/systemd/resolved.conf.d",
    "etc/sysctl.d",
    "etc/modules-load.d",
    "etc/ssh",
    "etc/ssh/sshd_config.d",
    "etc/cron.d",
    "etc/NetworkManager",
    "etc/NetworkManager/system-connections",
    "etc/netplan",
    "etc/network",
    "etc/network/interfaces.d",
    "etc/vpnpi",
    "opt",
    "opt/vpnpi_core",
    "opt/pi_dash_static",
    "opt/AdGuardHome",
    "opt/AdGuardHome/data",
    "usr",
    "usr/local",
    "usr/local/bin",
    "var",
    "var/lib",
    "var/lib/tailscale",
}

def norm_path(p):
    if "\x00" in p or "\r" in p or "\\" in p:
        return None
    if p.startswith("/"):
        return None
    while p.startswith("./"):
        p = p[2:]
    if p == ".":
        return ""
    p = p.rstrip("/")
    parts = p.split("/") if p else []
    if any(seg in ("", ".", "..") for seg in parts):
        return None
    return "/".join(parts)

def is_allowed_file(np):
    if not np:
        return False
    if np in EXACT_FILES:
        return True
    if any(rx.match(np) for rx in ALLOWED_PATTERNS):
        return True
    if np.startswith("etc/systemd/network/"):
        return False
    if any(np.startswith(pref) for pref in ALLOWED_PREFIXES):
        return True
    return False

def is_allowed_dir(np):
    if np in ALLOWED_DIRS:
        return True
    if np.startswith("etc/systemd/network/"):
        return False
    if any(np.startswith(pref) for pref in ALLOWED_PREFIXES):
        return True
    return False

if len(raw_list) != len(raw_verbose):
    print("Mismatch between tar -tzf and tar -tvzf listings", file=sys.stderr)
    sys.exit(1)

for entry, vline in zip(raw_list, raw_verbose):
    is_dir = vline.startswith("d")
    np = norm_path(entry)
    if np is None:
        print(f"Invalid path in archive: {entry!r}", file=sys.stderr)
        sys.exit(1)
    if is_dir:
        if not is_allowed_dir(np):
            print(f"Directory outside allowlist: {entry!r}", file=sys.stderr)
            sys.exit(1)
    else:
        if not is_allowed_file(np):
            print(f"File outside allowlist: {entry!r}", file=sys.stderr)
            sys.exit(1)
PY
then
    echo "[FAIL] Error: archive contains paths outside allowlist" >&2
    exit 1
fi

echo "[INFO] Pre-checking critical configs before stopping services..."
extract_staged() {
    local target="$1"
    local raw_member
    raw_member=$(printf '%s\n' "$tar_list" | awk -v t="$target" '{
        n = $0
        sub(/^(\.\/)+/, "", n)
        if (n == t) { print $0; exit }
    }')
    if [ -n "$raw_member" ]; then
        (umask 077 && tar --no-same-owner --no-same-permissions -xzf "$WORK_ARCHIVE" -C "$STAGE_DIR" -- "$raw_member")
        if [ "$raw_member" != "$target" ] && [ -e "$STAGE_DIR/$raw_member" ] && [ ! -e "$STAGE_DIR/$target" ]; then
            mkdir -p "$(dirname "$STAGE_DIR/$target")"
            mv -f "$STAGE_DIR/$raw_member" "$STAGE_DIR/$target"
        fi
        return 0
    fi
    return 1
}

if extract_staged "etc/wireguard/wg0.conf"; then
    if ! python3 - "$STAGE_DIR/etc/wireguard/wg0.conf" <<'PY'
import re, sys
with open(sys.argv[1], encoding="utf-8") as f:
    txt = f.read()
need = [
    ("[Interface]", r"^\s*\[interface\]\s*(?:#.*)?$"),
    ("PrivateKey", r"^\s*PrivateKey\s*=\s*\S+"),
    ("[Peer]", r"^\s*\[peer\]\s*(?:#.*)?$"),
    ("PublicKey", r"^\s*PublicKey\s*=\s*\S+"),
    ("Endpoint", r"^\s*Endpoint\s*=\s*\S+"),
]
missing = [k for k, p in need if not re.search(p, txt, re.I | re.M)]
if missing:
    print("missing: " + ", ".join(missing), file=sys.stderr)
    sys.exit(1)
PY
    then
        echo "[FAIL] Error: etc/wireguard/wg0.conf in archive is corrupt or incomplete" >&2
        exit 1
    fi
fi

if extract_staged "etc/xray/config.json"; then
    if ! python3 - "$STAGE_DIR/etc/xray/config.json" <<'PY'
import json, sys
with open(sys.argv[1], encoding="utf-8") as f:
    cfg = json.load(f)
if not isinstance(cfg, dict) or not isinstance(cfg.get("outbounds"), list) or not cfg.get("outbounds"):
    sys.exit(1)
PY
    then
        echo "[FAIL] Error: etc/xray/config.json in archive is not a valid Xray config" >&2
        exit 1
    fi
fi

if extract_staged "opt/AdGuardHome/AdGuardHome.yaml"; then
    if ! python3 - "$STAGE_DIR/opt/AdGuardHome/AdGuardHome.yaml" <<'PY'
import sys
with open(sys.argv[1], encoding="utf-8") as f:
    txt = f.read()
if not txt.strip() or "\t" in txt or "\ndns:" not in ("\n" + txt):
    sys.exit(1)
PY
    then
        echo "[FAIL] Error: opt/AdGuardHome/AdGuardHome.yaml in archive is corrupt" >&2
        exit 1
    fi
    if [ -x "$AGH_BIN" ]; then
        agh_chk_err=""
        agh_w_args=()
        if [ -d /opt/AdGuardHome ] && [ ! -L /opt/AdGuardHome ]; then
            agh_w_args=(-w /opt/AdGuardHome)
        fi
        if ! agh_chk_err=$("$AGH_BIN" --check-config -c "$STAGE_DIR/opt/AdGuardHome/AdGuardHome.yaml" "${agh_w_args[@]}" 2>&1); then
            echo "[FAIL] Error: AdGuardHome --check-config failed for opt/AdGuardHome/AdGuardHome.yaml in archive" >&2
            if [ -n "$agh_chk_err" ]; then
                printf '%s\n' "$agh_chk_err" >&2
            fi
            exit 1
        fi
    fi
fi

# Защита сетевого профиля при переносе на другое железо
HOST_IS_STANDARD=0
if [ -r /proc/meminfo ]; then
    host_mem_kb=$(awk '/^MemTotal:/ {print $2; exit}' /proc/meminfo 2>/dev/null || true)
    if [[ "$host_mem_kb" =~ ^[0-9]+$ ]] && [ "$host_mem_kb" -gt 1572864 ]; then
        HOST_IS_STANDARD=1
    fi
fi

nm_entries=$(printf '%s\n' "$tar_list" | awk '{
    n = $0; sub(/^(\.\/)+/, "", n)
    if (n ~ /^etc\/NetworkManager\/system-connections\/.*\.nmconnection$/) print n
}' || true)
other_net_entries=$(printf '%s\n' "$tar_list" | awk '{
    n = $0; sub(/^(\.\/)+/, "", n)
    if (n ~ /^etc\/netplan\/.*\.ya?ml$/ || n ~ /^etc\/systemd\/network\/.*\.network$/ || n == "etc/network/interfaces" || n ~ /^etc\/network\/interfaces\.d\/.+/) print n
}' || true)
if [ "$KEEP_NETWORK" -eq 0 ] && [ "$OVERWRITE_NETWORK" -eq 0 ] && { [ -n "$nm_entries" ] || [ -n "$other_net_entries" ]; }; then
    mismatch=0
    def_route_line=""
    def_if=""
    def_ip=""
    if command -v ip >/dev/null 2>&1; then
        def_route_line=$(_detect_default_route_if || true)
        def_if="${def_route_line%% *}"
        if [ -n "$def_if" ]; then
            def_ip=$(ip -4 -o addr show dev "$def_if" scope global 2>/dev/null | awk 'NR==1 {sub(/\/.*/, "", $4); print $4; exit}' || true)
        fi
    fi
    host_nm_files=()
    if [ -d /etc/NetworkManager/system-connections ]; then
        while IFS= read -r hnm; do
            [ -n "$hnm" ] && host_nm_files+=("$hnm")
        done < <(find /etc/NetworkManager/system-connections -maxdepth 1 -type f -name '*.nmconnection' 2>/dev/null | sort || true)
    fi
    if [ -n "$nm_entries" ]; then
        while IFS= read -r nm_rel; do
            [ -z "$nm_rel" ] && continue
            if ! extract_staged "$nm_rel"; then
                continue
            fi
            arch_if=$(awk -F= '/^interface-name=/{sub(/\r$/, "", $2); print $2; exit}' "$STAGE_DIR/$nm_rel" 2>/dev/null || true)
            arch_addr=$(awk -F= '/^address1=/{sub(/\r$/, "", $2); print $2; exit}' "$STAGE_DIR/$nm_rel" 2>/dev/null || true)
            arch_ip_only="${arch_addr%%/*}"
            arch_ip_only="${arch_ip_only%%,*}"
            if [ -f "/$nm_rel" ]; then
                curr_if=$(awk -F= '/^interface-name=/{sub(/\r$/, "", $2); print $2; exit}' "/$nm_rel" 2>/dev/null || true)
                curr_addr=$(awk -F= '/^address1=/{sub(/\r$/, "", $2); print $2; exit}' "/$nm_rel" 2>/dev/null || true)
                if [ "$arch_if" != "$curr_if" ] || [ "$arch_addr" != "$curr_addr" ]; then
                    echo "[WARN] Network profile $nm_rel differs: current (${curr_if:-?}, ${curr_addr:-?}) vs archive (${arch_if:-?}, ${arch_addr:-?})"
                    mismatch=1
                fi
            elif [ "${#host_nm_files[@]}" -gt 0 ]; then
                matched_host=0
                for hnm in "${host_nm_files[@]}"; do
                    h_if=$(awk -F= '/^interface-name=/{sub(/\r$/, "", $2); print $2; exit}' "$hnm" 2>/dev/null || true)
                    h_addr=$(awk -F= '/^address1=/{sub(/\r$/, "", $2); print $2; exit}' "$hnm" 2>/dev/null || true)
                    if [ "$h_if" = "$arch_if" ] && [ "$h_addr" = "$arch_addr" ]; then
                        matched_host=1
                        break
                    fi
                done
                if [ "$matched_host" -eq 0 ]; then
                    echo "[WARN] Archive NetworkManager profile $nm_rel (${arch_if:-?}, ${arch_addr:-?}) does not match existing host profiles"
                    mismatch=1
                fi
            fi
            if [ -n "$def_if" ] && [ -n "$arch_if" ] && [ "$arch_if" != "$def_if" ]; then
                echo "[WARN] Archive profile $nm_rel interface (${arch_if}) differs from default route interface (${def_if})"
                mismatch=1
            fi
            if [ -n "$def_ip" ] && [ -n "$arch_ip_only" ] && [ "$arch_ip_only" != "$def_ip" ]; then
                echo "[WARN] Archive profile $nm_rel IP (${arch_ip_only}) differs from default route IP (${def_ip})"
                mismatch=1
            fi
        done <<< "$nm_entries"
    fi
    if [ -n "$other_net_entries" ]; then
        echo "[WARN] Archive contains non-NetworkManager network configs (netplan/systemd-networkd/interfaces):"
        while IFS= read -r one; do
            [ -n "$one" ] && echo "  - $one"
        done <<< "$other_net_entries"
        mismatch=1
    fi
    if [ "$mismatch" -eq 1 ]; then
        if [ -t 0 ]; then
            read -r -p "Overwrite network configs from archive? [y/N]: " ans
            ans=$(_trim_reply "${ans:-}")
            case "${ans:-}" in
                [yY]|[yY][eE][sS]) ;;
                *) KEEP_NETWORK=1; echo "[INFO] Keeping current network configs (--keep-network)." ;;
            esac
        else
            KEEP_NETWORK=1
            echo "[WARN] Non-interactive mode and network mismatch detected; enabling --keep-network (pass --overwrite-network to force)."
        fi
    fi
fi

# При --keep-network адаптируем staged AdGuardHome.yaml ДО остановки служб
if [ "$KEEP_NETWORK" -eq 1 ] && [ -f "$STAGE_DIR/opt/AdGuardHome/AdGuardHome.yaml" ]; then
    HOST_LAN_IF=""
    HOST_LAN_IP=""
    HOST_LAN_CIDR=""
    if [ -f /etc/vpnpi/install.env ] && [ -r /etc/vpnpi/install.env ]; then
        env_if=$(_read_env_value /etc/vpnpi/install.env "LAN_IF" || true)
        env_ip=$(_read_env_value /etc/vpnpi/install.env "LAN_IP" || true)
        env_cidr=$(_read_env_value /etc/vpnpi/install.env "LAN_CIDR" || true)
        if [ -n "$env_if" ] && [[ "$env_if" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,14}$ ]]; then
            HOST_LAN_IF="$env_if"
        fi
        HOST_LAN_IP="$env_ip"
        HOST_LAN_CIDR="$env_cidr"
    fi
    if command -v ip >/dev/null 2>&1; then
        if [ -z "$HOST_LAN_IF" ]; then
            HOST_LAN_IF=$(_detect_default_route_if || true)
        fi
        if [ -n "$HOST_LAN_IF" ]; then
            host_addr_cidr=$(ip -4 -o addr show dev "$HOST_LAN_IF" scope global 2>/dev/null | awk 'NR==1 {print $4; exit}' || true)
            if [ -n "$host_addr_cidr" ]; then
                HOST_LAN_IP="${host_addr_cidr%/*}"
                HOST_LAN_CIDR="$host_addr_cidr"
            fi
        fi
    fi
    BACKUP_LAN_IP=""
    if extract_staged "etc/vpnpi/install.env"; then
        BACKUP_LAN_IP=$(_read_env_value "$STAGE_DIR/etc/vpnpi/install.env" "LAN_IP" || true)
    fi
    AGH_ADAPTED_FILE="$STAGE_DIR/opt/AdGuardHome/AdGuardHome.adapted.yaml"
    agh_adapt_rc=0
    python3 - "$STAGE_DIR/opt/AdGuardHome/AdGuardHome.yaml" "$AGH_ADAPTED_FILE" "$HOST_LAN_IF" "$HOST_LAN_IP" "$HOST_LAN_CIDR" "$BACKUP_LAN_IP" <<'PY' || agh_adapt_rc=$?
import ipaddress, os, sys

src_path, dst_path, host_if, host_ip, host_cidr = sys.argv[1:6]
backup_lan_ip = sys.argv[6].strip() if len(sys.argv) > 6 else ""

host_net = None
if host_cidr:
    try:
        host_net = ipaddress.IPv4Network(host_cidr, strict=False)
    except ValueError:
        host_net = None

def _strip_val(raw_v):
    return raw_v.split("#", 1)[0].strip().strip("'\"")

with open(src_path, "r", encoding="utf-8", newline="") as f:
    raw = f.read().replace("\r\n", "\n").replace("\r", "\n")

lines = raw.split("\n")
top = ""
sub = ""
cfg_if = ""
cfg_enabled = False
cfg_gw = ""
cfg_start = ""
cfg_end = ""
cfg_mask = ""
dhcp_if_idx = None
dhcp_en_idx = None

for idx, line in enumerate(lines):
    s = line.strip()
    if not s or s.startswith("#"):
        continue
    ind = len(line) - len(line.lstrip(" "))
    if ind == 0 and ":" in s:
        top = s.split(":", 1)[0].strip()
        sub = ""
    elif ind == 2 and top == "dhcp" and ":" in s and not s.startswith("- "):
        k, v = s.split(":", 1)
        sub = k.strip()
        val = _strip_val(v)
        if sub == "interface_name":
            cfg_if = val
            dhcp_if_idx = idx
        elif sub == "enabled":
            cfg_enabled = val.lower() == "true"
            dhcp_en_idx = idx
    elif ind == 4 and top == "dhcp" and sub == "dhcpv4" and ":" in s and not s.startswith("- "):
        k, v = s.split(":", 1)
        dk = k.strip()
        val = _strip_val(v)
        if dk == "gateway_ip":
            cfg_gw = val
        elif dk == "range_start":
            cfg_start = val
        elif dk == "range_end":
            cfg_end = val
        elif dk == "subnet_mask":
            cfg_mask = val

subnet_mismatch = False
if host_net is not None:
    if cfg_mask and cfg_mask != str(host_net.netmask):
        subnet_mismatch = True
    for ip_s in (cfg_gw, cfg_start, cfg_end):
        if ip_s:
            try:
                if ipaddress.IPv4Address(ip_s) not in host_net:
                    subnet_mismatch = True
            except ValueError:
                subnet_mismatch = True
elif host_ip and cfg_gw:
    if host_ip.rsplit(".", 1)[0] != cfg_gw.rsplit(".", 1)[0]:
        subnet_mismatch = True

changed = False
if host_if and cfg_if and cfg_if != host_if and dhcp_if_idx is not None:
    lines[dhcp_if_idx] = f"  interface_name: {host_if}"
    print(f"[WARN] AdGuardHome.yaml dhcp.interface_name updated: {cfg_if} -> {host_if}", file=sys.stderr)
    changed = True

ip_mismatch = False
ip_unknown = False
expected_gw = backup_lan_ip or cfg_gw
if cfg_enabled:
    if not host_ip or not expected_gw:
        ip_unknown = True
    elif (backup_lan_ip and host_ip != backup_lan_ip) or (not backup_lan_ip and cfg_gw and host_ip != cfg_gw):
        ip_mismatch = True

if subnet_mismatch:
    if cfg_enabled and dhcp_en_idx is not None:
        lines[dhcp_en_idx] = "  enabled: false"
        print("[WARN] AdGuardHome.yaml DHCP subnet mismatches current host; disabled dhcp.enabled=false", file=sys.stderr)
        changed = True
    else:
        print("[WARN] AdGuardHome.yaml DHCPv4 subnet mismatches current host (dhcp remains disabled)", file=sys.stderr)
elif cfg_enabled and ip_unknown:
    if dhcp_en_idx is not None:
        lines[dhcp_en_idx] = "  enabled: false"
        print("[WARN] AdGuardHome.yaml DHCP enabled in archive but host or backup gateway IP could not be determined; disabled dhcp.enabled=false", file=sys.stderr)
        changed = True
elif cfg_enabled and ip_mismatch:
    if dhcp_en_idx is not None:
        lines[dhcp_en_idx] = "  enabled: false"
        print(f"[WARN] AdGuardHome.yaml DHCP host IP ({host_ip}) != backup gateway/LAN_IP ({expected_gw}); disabled dhcp.enabled=false to avoid duplicate DHCP server", file=sys.stderr)
        changed = True
elif cfg_enabled and not host_if and cfg_if:
    if dhcp_en_idx is not None:
        lines[dhcp_en_idx] = "  enabled: false"
        print("[WARN] AdGuardHome.yaml DHCP enabled in archive but host LAN interface could not be detected; disabled dhcp.enabled=false", file=sys.stderr)
        changed = True

if changed:
    out_txt = "\n".join(lines)
    if not out_txt.endswith("\n"):
        out_txt += "\n"
    fd = os.open(dst_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as out:
        out.write(out_txt)
    raise SystemExit(10)
PY
    if [ "$agh_adapt_rc" -eq 10 ]; then
        if [ -x "$AGH_BIN" ]; then
            agh_chk_err=""
            agh_w_args=()
            if [ -d /opt/AdGuardHome ] && [ ! -L /opt/AdGuardHome ]; then
                agh_w_args=(-w /opt/AdGuardHome)
            fi
            if ! agh_chk_err=$("$AGH_BIN" --check-config -c "$AGH_ADAPTED_FILE" "${agh_w_args[@]}" 2>&1); then
                echo "[FAIL] Error: AdGuardHome --check-config failed for adapted AdGuardHome.yaml" >&2
                if [ -n "$agh_chk_err" ]; then
                    printf '%s\n' "$agh_chk_err" >&2
                fi
                exit 1
            fi
        fi
        AGH_ADAPTED=1
    elif [ "$agh_adapt_rc" -ne 0 ]; then
        echo "[FAIL] Error: failed to adapt AdGuardHome.yaml for --keep-network" >&2
        exit 1
    fi
fi

# Извлекаем etc/ssh/sshd_config.d/00-no-password.conf только в staging (запись после проверки authorized_keys и sshd -t)
SSH_HARDEN_STAGED=0
if extract_staged "etc/ssh/sshd_config.d/00-no-password.conf"; then
    SSH_HARDEN_STAGED=1
fi

# Сохраняем текущие версии перезаписываемых файлов для автоматического отката при сбое
mkdir -p "$ROLLBACK_DIR"
chmod 700 "$ROLLBACK_DIR"
: > "$ROLLBACK_NEW_LIST"
while IFS= read -r raw_entry; do
    rel="$raw_entry"
    while [[ "$rel" == ./* ]]; do rel="${rel#./}"; done
    rel="${rel%/}"
    [ -z "$rel" ] && continue
    [ "$rel" = "." ] && continue
    if [ "$KEEP_NETWORK" -eq 1 ]; then
        case "$rel" in
            etc/NetworkManager/system-connections/*|etc/netplan/*|etc/systemd/network/*|etc/network/interfaces|etc/network/interfaces.d/*|etc/vpnpi/install.env|etc/vpnpi-installed.env)
                continue
                ;;
        esac
        if [ "$WITH_TAILSCALE_STATE" -eq 0 ] && [ "$rel" = "var/lib/tailscale/tailscaled.state" ]; then
            continue
        fi
    fi
    if [ "$HOST_IS_STANDARD" -eq 1 ]; then
        case "$rel" in
            etc/sysctl.d/98-low-mem.conf|etc/sysctl.d/98-rpi.conf|etc/systemd/journald.conf.d/00-volatile.conf)
                continue
                ;;
        esac
    fi
    if { [ -e "/$rel" ] || [ -L "/$rel" ]; } && [ ! -d "/$rel" ]; then
        mkdir -p "$(dirname "$ROLLBACK_DIR/$rel")"
        cp -a -- "/$rel" "$ROLLBACK_DIR/$rel"
    elif [ ! -e "/$rel" ] && [ ! -L "/$rel" ]; then
        # Mark files only (not directories)
        case "$raw_entry" in
            */) ;;
            *) printf '%s\n' "$rel" >> "$ROLLBACK_NEW_LIST" ;;
        esac
    fi
done <<< "$tar_list"
if [ -e /etc/ssh/sshd_config.d/99-no-password.conf ] || [ -L /etc/ssh/sshd_config.d/99-no-password.conf ]; then
    mkdir -p "$ROLLBACK_DIR/etc/ssh/sshd_config.d"
    cp -a -- /etc/ssh/sshd_config.d/99-no-password.conf "$ROLLBACK_DIR/etc/ssh/sshd_config.d/99-no-password.conf"
fi
_register_rollback_path() {
    local rel="$1"
    if [ -e "/$rel" ] || [ -L "/$rel" ]; then
        if [ ! -e "$ROLLBACK_DIR/$rel" ] && [ ! -L "$ROLLBACK_DIR/$rel" ]; then
            mkdir -p "$(dirname "$ROLLBACK_DIR/$rel")"
            cp -a -- "/$rel" "$ROLLBACK_DIR/$rel"
        fi
    elif ! grep -Fxq "$rel" "$ROLLBACK_NEW_LIST" 2>/dev/null; then
        printf '%s\n' "$rel" >> "$ROLLBACK_NEW_LIST"
    fi
}
std_mem_rel="etc/systemd/system/tg-bot.service.d/90-standard-mem.conf"
for _rb_rel in \
    "$std_mem_rel" \
    "etc/systemd/system/AdGuardHome.service.d/90-standard-mem.conf" \
    "etc/systemd/system/xray-ai.service.d/90-standard-mem.conf" \
    "etc/systemd/system/pi-dash.service.d/90-standard-mem.conf" \
    "etc/systemd/journald.conf.d/10-standard-journal.conf" \
    "etc/systemd/system.conf.d/20-standard-watchdog.conf" \
    "etc/sysctl.d/99-vpnpi-lan-ipv6.conf"; do
    _register_rollback_path "$_rb_rel"
done
if [ "$HOST_IS_STANDARD" -eq 1 ]; then
    for _rb_low in \
        "etc/sysctl.d/98-low-mem.conf" \
        "etc/sysctl.d/98-rpi.conf" \
        "etc/systemd/journald.conf.d/00-volatile.conf"; do
        if [ -e "/$_rb_low" ] || [ -L "/$_rb_low" ]; then
            _register_rollback_path "$_rb_low"
        fi
    done
fi
ROLLBACK_READY=1

echo "[INFO] Stopping services before extraction..."
echo "[WARN] Stopping services includes tailscaled and wg-quick@wg0; Tailscale SSH sessions will disconnect."
SERVICES_STOPPED=1
systemctl stop tg-bot pi-dash xray-ai AdGuardHome wg-quick@wg0 tailscaled 2>/dev/null || true

# Формируем список извлекаемых элементов с полной нормализацией ведущих ./ (закрывает обход ././)
if [ "$KEEP_NETWORK" -eq 1 ]; then
    echo "[SKIP] --keep-network: skipping network configs (NM, netplan, systemd-networkd, ifupdown) and host env files"
    if [ ! -f /etc/vpnpi/install.env ]; then
        echo "[WARN] --keep-network: /etc/vpnpi/install.env not found on host; configure it manually or run install.sh" >&2
    fi
    if [ "$WITH_TAILSCALE_STATE" -eq 0 ]; then
        echo "[SKIP] --keep-network: skipping var/lib/tailscale/tailscaled.state (pass --with-tailscale-state to restore)"
    fi
fi
if [ "$HOST_IS_STANDARD" -eq 1 ]; then
    echo "[SKIP] Standard host (MemTotal > 1572864 KiB): skipping low-mem sysctl/journald files"
fi
EXTRACT_LIST="$STAGE_DIR/extract.list"
extract_count=$(python3 - "$tar_list" "$tar_verbose" "$EXTRACT_LIST" "$KEEP_NETWORK" "$WITH_TAILSCALE_STATE" "$HOST_IS_STANDARD" "$AGH_ADAPTED" <<'PY'
import sys

raw_list = sys.argv[1].splitlines()
raw_verbose = sys.argv[2].splitlines()
out_path = sys.argv[3]
keep_net = sys.argv[4] == "1"
with_ts_state = sys.argv[5] == "1"
is_std = sys.argv[6] == "1"
agh_adapted = sys.argv[7] == "1"

NET_PREFIXES = (
    "etc/NetworkManager/system-connections/",
    "etc/netplan/",
    "etc/systemd/network/",
    "etc/network/interfaces.d/",
)
NET_EXACT = {
    "etc/network/interfaces",
    "etc/vpnpi/install.env",
    "etc/vpnpi-installed.env",
}
LOW_MEM_EXACT = {
    "etc/sysctl.d/98-low-mem.conf",
    "etc/sysctl.d/98-rpi.conf",
    "etc/systemd/journald.conf.d/00-volatile.conf",
}

def norm_path(p):
    while p.startswith("./"):
        p = p[2:]
    if p == ".":
        return ""
    return p.rstrip("/")

def is_excluded(np):
    if not np:
        return True
    if np == "etc/ssh/sshd_config.d/00-no-password.conf":
        return True
    if agh_adapted and np == "opt/AdGuardHome/AdGuardHome.yaml":
        return True
    if keep_net:
        if np in NET_EXACT or any(np.startswith(pref) for pref in NET_PREFIXES):
            return True
        if not with_ts_state and np == "var/lib/tailscale/tailscaled.state":
            return True
    if is_std and np in LOW_MEM_EXACT:
        return True
    return False

selected = []
for raw, vline in zip(raw_list, raw_verbose):
    if vline.startswith("d"):
        continue
    np = norm_path(raw)
    if is_excluded(np):
        continue
    selected.append(raw)

with open(out_path, "wb") as f:
    for item in selected:
        f.write(item.encode("utf-8") + b"\x00")
print(len(selected))
PY
)
if [ "${extract_count:-0}" -gt 0 ]; then
    (umask 077 && tar --no-same-owner --no-same-permissions --no-wildcards --no-recursion -C / --null -T "$EXTRACT_LIST" -xzf "$WORK_ARCHIVE")
fi
if [ "$AGH_ADAPTED" -eq 1 ] && [ -f "$AGH_ADAPTED_FILE" ]; then
    mkdir -p /opt/AdGuardHome
    agh_dst_tmp=$(mktemp /opt/AdGuardHome/.vpnpi-agh.XXXXXX)
    if cp -- "$AGH_ADAPTED_FILE" "$agh_dst_tmp" && chmod 600 "$agh_dst_tmp" && chown root:root "$agh_dst_tmp" && mv -f -- "$agh_dst_tmp" /opt/AdGuardHome/AdGuardHome.yaml; then
        echo "[INFO] Installed adapted /opt/AdGuardHome/AdGuardHome.yaml"
    else
        rm -f -- "$agh_dst_tmp"
        echo "[FAIL] Failed to install adapted /opt/AdGuardHome/AdGuardHome.yaml" >&2
        exit 1
    fi
fi

echo "[INFO] Setting permissions on files and secrets..."
# Non-secret system parent directories extracted under umask 077
for sysdir in \
    etc/systemd \
    etc/systemd/network \
    etc/systemd/system \
    etc/systemd/system.conf.d \
    etc/systemd/journald.conf.d \
    etc/systemd/resolved.conf.d \
    etc/sysctl.d \
    etc/modules-load.d \
    etc/ssh \
    etc/ssh/sshd_config.d \
    etc/default \
    etc/NetworkManager \
    etc/NetworkManager/system-connections \
    etc/network \
    etc/network/interfaces.d \
    etc/netplan \
    etc/ssl \
    etc/cron.d \
    etc/vpnpi \
    opt \
    usr/local \
    usr/local/bin \
    var \
    var/lib; do
    if [ -d "/${sysdir}" ] && [ ! -L "/${sysdir}" ]; then
        chmod 755 "/${sysdir}" && chown root:root "/${sysdir}"
    fi
done
# Секреты и ключи
[ -d /etc/wireguard ] && chmod 700 /etc/wireguard && chown root:root /etc/wireguard
[ -f /etc/wireguard/wg0.conf ] && chmod 600 /etc/wireguard/wg0.conf && chown root:root /etc/wireguard/wg0.conf
ensure_wg0_postup_skip_ru_download
[ -f /etc/wireguard/wg0.conf.bak ] && chmod 600 /etc/wireguard/wg0.conf.bak && chown root:root /etc/wireguard/wg0.conf.bak
if [ -d /etc/wireguard/profiles ]; then
    chmod 700 /etc/wireguard/profiles && chown root:root /etc/wireguard/profiles
    find /etc/wireguard/profiles -maxdepth 1 -type f -name '*.conf' -exec chmod 600 {} + -exec chown root:root {} +
fi
[ -f /etc/wireguard/wg-profile.name ] && chmod 600 /etc/wireguard/wg-profile.name && chown root:root /etc/wireguard/wg-profile.name
[ -f /etc/wireguard/p2p-block.flag ] && chmod 600 /etc/wireguard/p2p-block.flag && chown root:root /etc/wireguard/p2p-block.flag
[ -f /etc/wireguard/vpn-route.sh ] && chmod 755 /etc/wireguard/vpn-route.sh && chown root:root /etc/wireguard/vpn-route.sh
[ -f /etc/wireguard/custom.sh ] && chmod 755 /etc/wireguard/custom.sh && chown root:root /etc/wireguard/custom.sh
[ -f /usr/local/bin/ai-node.sh ] && chmod 755 /usr/local/bin/ai-node.sh && chown root:root /usr/local/bin/ai-node.sh
[ -f /usr/local/bin/usb-eth-recover.sh ] && chmod 755 /usr/local/bin/usb-eth-recover.sh && chown root:root /usr/local/bin/usb-eth-recover.sh
[ -d /etc/xray ] && chmod 700 /etc/xray && chown root:root /etc/xray
[ -f /etc/xray/config.json ] && chmod 600 /etc/xray/config.json && chown root:root /etc/xray/config.json
[ -f /etc/xray/config.json.bak ] && chmod 600 /etc/xray/config.json.bak && chown root:root /etc/xray/config.json.bak
if [ -f /etc/xray/config.json ] && [ ! -L /etc/xray/config.json ]; then
    xray_mig_tmp="$STAGE_DIR/xray-config-migrated.json"
    xray_mig_rc=0
    xray_mig_state=$(_xray_migrate_vnext_to_flat /etc/xray/config.json "$xray_mig_tmp") || xray_mig_rc=$?
    xray_gomem="64MiB"
    if [ -r /proc/meminfo ]; then
        mem_kb=$(awk '/^MemTotal:/ {print $2; exit}' /proc/meminfo 2>/dev/null || true)
        if [[ "$mem_kb" =~ ^[0-9]+$ ]] && [ "$mem_kb" -le 1572864 ]; then
            xray_gomem="24MiB"
        fi
    fi
    if [ "$xray_mig_rc" -eq 10 ]; then
        if [ -x "$XRAY_BIN" ] && [ "$xray_mig_state" = "configured" ]; then
            xray_test_err=""
            if ! xray_test_err=$(GOMEMLIMIT="$xray_gomem" "$XRAY_BIN" run -test -c "$xray_mig_tmp" 2>&1); then
                echo "[FAIL] xray run -test failed for migrated /etc/xray/config.json" >&2
                if [ -n "$xray_test_err" ]; then
                    printf '%s\n' "$xray_test_err" >&2
                fi
                exit 1
            fi
        fi
        xray_dst_tmp=$(mktemp /etc/xray/.vpnpi-mig.XXXXXX)
        if cp -- "$xray_mig_tmp" "$xray_dst_tmp" && chmod 600 "$xray_dst_tmp" && chown root:root "$xray_dst_tmp" && mv -f -- "$xray_dst_tmp" /etc/xray/config.json; then
            echo "[MIGRATE] /etc/xray/config.json: VLESS settings.vnext -> flat settings"
        else
            rm -f -- "$xray_dst_tmp"
            echo "[FAIL] Failed to write migrated /etc/xray/config.json" >&2
            exit 1
        fi
    elif [ "$xray_mig_rc" -eq 0 ]; then
        if [ -x "$XRAY_BIN" ] && [ "$xray_mig_state" = "configured" ]; then
            xray_test_err=""
            if ! xray_test_err=$(GOMEMLIMIT="$xray_gomem" "$XRAY_BIN" run -test -c /etc/xray/config.json 2>&1); then
                echo "[FAIL] xray run -test failed for /etc/xray/config.json" >&2
                if [ -n "$xray_test_err" ]; then
                    printf '%s\n' "$xray_test_err" >&2
                fi
                exit 1
            fi
        fi
    else
        echo "[FAIL] Failed to inspect/migrate /etc/xray/config.json" >&2
        exit 1
    fi
fi
[ -d /etc/wireguard ] && [ ! -f /etc/wireguard/ag-ipset.txt ] && touch /etc/wireguard/ag-ipset.txt
[ -f /etc/wireguard/ag-ipset.txt ] && chmod 644 /etc/wireguard/ag-ipset.txt && chown root:root /etc/wireguard/ag-ipset.txt
if [ -d /etc/wireguard ] && [ ! -f /etc/wireguard/bypass-macs.txt ]; then
    printf '# MAC addresses (one per line, lowercase) bypassing VPN and Xray\n' > /etc/wireguard/bypass-macs.txt
fi
[ -f /etc/wireguard/bypass-macs.txt ] && chmod 644 /etc/wireguard/bypass-macs.txt && chown root:root /etc/wireguard/bypass-macs.txt
[ -f /etc/wireguard/tg-via-wg ] && chmod 644 /etc/wireguard/tg-via-wg && chown root:root /etc/wireguard/tg-via-wg
[ -f /etc/wireguard/xray-all.flag ] && chmod 644 /etc/wireguard/xray-all.flag && chown root:root /etc/wireguard/xray-all.flag
[ -f /etc/wireguard/xray-all-auto.flag ] && chmod 644 /etc/wireguard/xray-all-auto.flag && chown root:root /etc/wireguard/xray-all-auto.flag
[ -f /etc/wireguard/ai-best-meta.json ] && chmod 644 /etc/wireguard/ai-best-meta.json && chown root:root /etc/wireguard/ai-best-meta.json
[ -f /etc/wireguard/ai-fast-meta.json ] && chmod 644 /etc/wireguard/ai-fast-meta.json && chown root:root /etc/wireguard/ai-fast-meta.json
[ -f /etc/wireguard/ai-tg-meta.json ] && chmod 644 /etc/wireguard/ai-tg-meta.json && chown root:root /etc/wireguard/ai-tg-meta.json
[ -f /etc/wireguard/ai-sub-fp.json ] && chmod 644 /etc/wireguard/ai-sub-fp.json && chown root:root /etc/wireguard/ai-sub-fp.json
[ -f /etc/wireguard/mute-new-devices ] && chmod 644 /etc/wireguard/mute-new-devices && chown root:root /etc/wireguard/mute-new-devices
[ -f /etc/wireguard/ru.zone ] && chmod 644 /etc/wireguard/ru.zone && chown root:root /etc/wireguard/ru.zone
[ -f /etc/default/tg-bot ] && chmod 600 /etc/default/tg-bot && chown root:root /etc/default/tg-bot
[ -f /etc/tg-bot.env ] && [ ! -L /etc/tg-bot.env ] && chmod 600 /etc/tg-bot.env && chown root:root /etc/tg-bot.env
[ -f /etc/default/pi-dash ] && chmod 600 /etc/default/pi-dash && chown root:root /etc/default/pi-dash
[ -f /etc/default/ai-sub ] && chmod 600 /etc/default/ai-sub && chown root:root /etc/default/ai-sub
[ -d /etc/vpnpi ] && chmod 755 /etc/vpnpi && chown root:root /etc/vpnpi
[ -f /etc/vpnpi/install.env ] && chmod 644 /etc/vpnpi/install.env && chown root:root /etc/vpnpi/install.env
[ -f /etc/vpnpi-installed.env ] && chmod 644 /etc/vpnpi-installed.env && chown root:root /etc/vpnpi-installed.env
if [ -d /etc/ssl/vpnpi ]; then
    chmod 700 /etc/ssl/vpnpi && chown root:root /etc/ssl/vpnpi
    [ -f /etc/ssl/vpnpi/cert.pem ] && chmod 644 /etc/ssl/vpnpi/cert.pem && chown root:root /etc/ssl/vpnpi/cert.pem
    [ -f /etc/ssl/vpnpi/key.pem ] && chmod 600 /etc/ssl/vpnpi/key.pem && chown root:root /etc/ssl/vpnpi/key.pem
fi
if [ "$KEEP_NETWORK" -eq 0 ]; then
    if [ -d /etc/NetworkManager/system-connections ]; then
        find /etc/NetworkManager/system-connections -maxdepth 1 -type f -name '*.nmconnection' -exec chmod 600 {} + -exec chown root:root {} +
    fi
    if [ -d /etc/netplan ]; then
        find /etc/netplan -maxdepth 1 -type f \( -name '*.yaml' -o -name '*.yml' \) -exec chmod 600 {} + -exec chown root:root {} +
    fi
    if [ -d /etc/systemd/network ]; then
        find /etc/systemd/network -maxdepth 1 -type f -name '*.network' -exec chmod 644 {} + -exec chown root:root {} +
    fi
    [ -f /etc/network/interfaces ] && chmod 644 /etc/network/interfaces && chown root:root /etc/network/interfaces
    if [ -d /etc/network/interfaces.d ]; then
        find /etc/network/interfaces.d -maxdepth 1 -type f -exec chmod 644 {} + -exec chown root:root {} +
    fi
    command -v nmcli >/dev/null 2>&1 && nmcli connection reload 2>/dev/null || true
    if [ -d /etc/netplan ] && command -v netplan >/dev/null 2>&1; then
        if ! systemctl is-active --quiet NetworkManager 2>/dev/null && [ -n "$(find /etc/netplan -maxdepth 1 -type f \( -name '*.yaml' -o -name '*.yml' \) -print -quit)" ]; then
            netplan generate 2>/dev/null && netplan apply 2>/dev/null || true
        fi
    fi
    command -v networkctl >/dev/null 2>&1 && networkctl reload 2>/dev/null || true
fi
if [ "$SSH_HARDEN_STAGED" -eq 1 ] && [ -f "$STAGE_DIR/etc/ssh/sshd_config.d/00-no-password.conf" ]; then
    ak_path=""
    ak_path=$(find_ssh_authorized_keys || true)
    if [ -z "$ak_path" ]; then
        echo "[WARN] Skipping etc/ssh/sshd_config.d/00-no-password.conf: no non-empty authorized_keys found for SUDO_USER/root" >&2
    elif ! command -v sshd >/dev/null 2>&1; then
        echo "[WARN] Skipping etc/ssh/sshd_config.d/00-no-password.conf: sshd binary not found" >&2
    else
        ssh_bak=""
        ssh_old_bak=""
        if [ -e /etc/ssh/sshd_config.d/00-no-password.conf ] || [ -L /etc/ssh/sshd_config.d/00-no-password.conf ]; then
            ssh_bak="$STAGE_DIR/00-no-password.conf.bak"
            cp -a -- /etc/ssh/sshd_config.d/00-no-password.conf "$ssh_bak"
        fi
        if [ -e /etc/ssh/sshd_config.d/99-no-password.conf ] || [ -L /etc/ssh/sshd_config.d/99-no-password.conf ]; then
            ssh_old_bak="$STAGE_DIR/99-no-password.conf.bak"
            cp -a -- /etc/ssh/sshd_config.d/99-no-password.conf "$ssh_old_bak"
        fi
        mkdir -p /etc/ssh/sshd_config.d
        ssh_dst_tmp=$(mktemp /etc/ssh/sshd_config.d/.vpnpi-ssh.XXXXXX)
        if cp -- "$STAGE_DIR/etc/ssh/sshd_config.d/00-no-password.conf" "$ssh_dst_tmp" && chmod 644 "$ssh_dst_tmp" && chown root:root "$ssh_dst_tmp" && mv -f -- "$ssh_dst_tmp" /etc/ssh/sshd_config.d/00-no-password.conf; then
            rm -f /etc/ssh/sshd_config.d/99-no-password.conf
            if sshd -t 2>/dev/null; then
                systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true
                echo "[INFO] Installed /etc/ssh/sshd_config.d/00-no-password.conf (validated with sshd -t)"
            else
                if [ -n "$ssh_bak" ]; then
                    cp -a -- "$ssh_bak" /etc/ssh/sshd_config.d/00-no-password.conf 2>/dev/null || rm -f -- /etc/ssh/sshd_config.d/00-no-password.conf
                else
                    rm -f -- /etc/ssh/sshd_config.d/00-no-password.conf
                fi
                if [ -n "$ssh_old_bak" ]; then
                    cp -a -- "$ssh_old_bak" /etc/ssh/sshd_config.d/99-no-password.conf 2>/dev/null || true
                fi
                echo "[WARN] sshd -t failed; rolled back /etc/ssh/sshd_config.d/00-no-password.conf" >&2
            fi
        else
            rm -f -- "$ssh_dst_tmp"
            echo "[WARN] Failed to write /etc/ssh/sshd_config.d/00-no-password.conf" >&2
        fi
    fi
fi
[ -d /var/lib/tailscale ] && chmod 700 /var/lib/tailscale && chown root:root /var/lib/tailscale
[ -f /var/lib/tailscale/tailscaled.state ] && chmod 600 /var/lib/tailscale/tailscaled.state && chown root:root /var/lib/tailscale/tailscaled.state
[ -f /etc/devices.json ] && chmod 644 /etc/devices.json && chown root:root /etc/devices.json
[ -f /opt/AdGuardHome/AdGuardHome.yaml ] && chmod 600 /opt/AdGuardHome/AdGuardHome.yaml && chown root:root /opt/AdGuardHome/AdGuardHome.yaml
[ -d /opt/AdGuardHome/data ] && chmod 700 /opt/AdGuardHome/data && chown root:root /opt/AdGuardHome/data
[ -f /opt/AdGuardHome/data/leases.json ] && chmod 600 /opt/AdGuardHome/data/leases.json && chown root:root /opt/AdGuardHome/data/leases.json

# Скрипты, модули и службы
for pyf in /opt/bot_ext.py /opt/pi-dash.py /opt/tg-bot.py; do
    if [ -f "$pyf" ]; then
        chmod 644 "$pyf"
        chown root:root "$pyf"
    fi
done
if [ -d /opt/vpnpi_core ] && [ ! -L /opt/vpnpi_core ]; then
    chmod 755 /opt/vpnpi_core
    chown root:root /opt/vpnpi_core
    for pyf in /opt/vpnpi_core/*.py; do
        if [ -f "$pyf" ] && [ ! -L "$pyf" ]; then
            chmod 644 "$pyf"
            chown root:root "$pyf"
        fi
    done
fi
if [ -d /opt/pi_dash_static ] && [ ! -L /opt/pi_dash_static ]; then
    chmod 755 /opt/pi_dash_static
    chown root:root /opt/pi_dash_static
    for sf in /opt/pi_dash_static/*; do
        if [ -f "$sf" ] && [ ! -L "$sf" ]; then
            chmod 644 "$sf"
            chown root:root "$sf"
        fi
    done
fi
chmod 644 /etc/bot-*.txt 2>/dev/null || true
chown root:root /etc/bot-*.txt 2>/dev/null || true
[ -f /etc/modules-load.d/nf_conntrack.conf ] && chmod 644 /etc/modules-load.d/nf_conntrack.conf && chown root:root /etc/modules-load.d/nf_conntrack.conf
[ -f /etc/sysctl.d/98-low-mem.conf ] && chmod 644 /etc/sysctl.d/98-low-mem.conf && chown root:root /etc/sysctl.d/98-low-mem.conf
[ -f /etc/sysctl.d/98-rpi.conf ] && chmod 644 /etc/sysctl.d/98-rpi.conf && chown root:root /etc/sysctl.d/98-rpi.conf
[ -f /etc/sysctl.d/99-net-tune.conf ] && chmod 644 /etc/sysctl.d/99-net-tune.conf && chown root:root /etc/sysctl.d/99-net-tune.conf
[ -f /etc/systemd/journald.conf.d/00-volatile.conf ] && chmod 644 /etc/systemd/journald.conf.d/00-volatile.conf && chown root:root /etc/systemd/journald.conf.d/00-volatile.conf
[ -f /etc/systemd/journald.conf.d/10-standard-journal.conf ] && chmod 644 /etc/systemd/journald.conf.d/10-standard-journal.conf && chown root:root /etc/systemd/journald.conf.d/10-standard-journal.conf
[ -f /etc/systemd/resolved.conf.d/10-vpnpi-no-stub.conf ] && chmod 644 /etc/systemd/resolved.conf.d/10-vpnpi-no-stub.conf && chown root:root /etc/systemd/resolved.conf.d/10-vpnpi-no-stub.conf
[ -f /etc/cron.d/vpnpi ] && chmod 644 /etc/cron.d/vpnpi && chown root:root /etc/cron.d/vpnpi
[ -d /etc/systemd/system.conf.d ] && chmod 755 /etc/systemd/system.conf.d && chown root:root /etc/systemd/system.conf.d
[ -f /etc/systemd/system.conf.d/10-watchdog.conf ] && chmod 644 /etc/systemd/system.conf.d/10-watchdog.conf && chown root:root /etc/systemd/system.conf.d/10-watchdog.conf
[ -f /etc/systemd/system.conf.d/20-standard-watchdog.conf ] && chmod 644 /etc/systemd/system.conf.d/20-standard-watchdog.conf && chown root:root /etc/systemd/system.conf.d/20-standard-watchdog.conf
[ -f /etc/systemd/system.conf ] && chmod 644 /etc/systemd/system.conf && chown root:root /etc/systemd/system.conf
chmod 644 /etc/systemd/system/*.service 2>/dev/null || true
chown root:root /etc/systemd/system/*.service 2>/dev/null || true
chmod 755 /etc/systemd/system/*.service.d 2>/dev/null || true
chown root:root /etc/systemd/system/*.service.d 2>/dev/null || true
chmod 644 /etc/systemd/system/*.service.d/*.conf 2>/dev/null || true
chown root:root /etc/systemd/system/*.service.d/*.conf 2>/dev/null || true
[ -f /etc/systemd/system/tailscaled.service.d/vpn-route.conf ] && chmod 644 /etc/systemd/system/tailscaled.service.d/vpn-route.conf && chown root:root /etc/systemd/system/tailscaled.service.d/vpn-route.conf
[ -f /etc/systemd/system/wg-quick@wg0.service.d/restart.conf ] && chmod 644 /etc/systemd/system/wg-quick@wg0.service.d/restart.conf && chown root:root /etc/systemd/system/wg-quick@wg0.service.d/restart.conf
[ -d /opt/AdGuardHome ] && [ ! -L /opt/AdGuardHome ] && chmod 755 /opt/AdGuardHome && chown root:root /opt/AdGuardHome

if [ -s /etc/vpnpi-root.crontab ]; then
    chmod 600 /etc/vpnpi-root.crontab && chown root:root /etc/vpnpi-root.crontab
    if python3 - /etc/vpnpi-root.crontab <<'PY'
import re, sys

ENV_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*$")
SPECIAL_RE = re.compile(r"^@(reboot|yearly|annually|monthly|weekly|daily|midnight|hourly)\s+\S")
CRON_RE = re.compile(r"^(\S+\s+){5}\S")
BAD_RE = re.compile(r"(\b(curl|wget)\b.*\|\s*(sh|bash)\b|/dev/tcp/|\bnc\s+-|\bbase64\s+-d\b)", re.I)

with open(sys.argv[1], "rb") as f:
    raw = f.read()
if b"\x00" in raw or b"\r" in raw:
    print("crontab contains forbidden bytes (NUL/CR)", file=sys.stderr)
    sys.exit(1)
for idx, line in enumerate(raw.decode("utf-8").splitlines(), 1):
    s = line.strip()
    if not s or s.startswith("#"):
        continue
    if BAD_RE.search(s):
        print(f"crontab line {idx}: suspicious command", file=sys.stderr)
        sys.exit(1)
    if ENV_RE.match(s) or SPECIAL_RE.match(s) or CRON_RE.match(s):
        continue
    print(f"crontab line {idx}: invalid syntax: {s}", file=sys.stderr)
    sys.exit(1)
PY
    then
        filtered_cron="$STAGE_DIR/filtered.crontab"
        host_cron="$STAGE_DIR/host.crontab"
        cron_err="$STAGE_DIR/host-cron.err"
        cron_can_edit=1
        (umask 077 && : > "$host_cron" && : > "$cron_err")
        if command -v crontab >/dev/null 2>&1; then
            host_ct_rc=0
            LC_ALL=C crontab -l > "$host_cron" 2>"$cron_err" || host_ct_rc=$?
            if [ "$host_ct_rc" -eq 0 ]; then
                HOST_CRONTAB_HAD=1
                HOST_CRONTAB_BAK="$host_cron"
            elif grep -qi 'no crontab' "$cron_err" 2>/dev/null; then
                HOST_CRONTAB_HAD=0
                : > "$host_cron"
            else
                echo "[WARN] Failed to read existing root crontab (rc=${host_ct_rc}); skipping etc/vpnpi-root.crontab merge" >&2
                cron_can_edit=0
            fi
        else
            echo "[WARN] crontab command not found; skipping etc/vpnpi-root.crontab merge" >&2
            cron_can_edit=0
        fi
        if [ "$cron_can_edit" -eq 1 ]; then
            cron_rc=0
            python3 - /etc/vpnpi-root.crontab /etc/cron.d/vpnpi "$filtered_cron" "$host_cron" <<'PY' || cron_rc=$?
import os, re, sys

ct_path, crond_path, out_path = sys.argv[1:4]
host_ct_path = sys.argv[4] if len(sys.argv) > 4 else ""
ENV_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*$")

def _norm_line(s):
    return " ".join(s.strip().split())

def _is_vr_line(s):
    return "vpn-route.sh" in s or "UPDATE_RU_ZONE=1" in s

has_vr = False
has_bk = False
if os.path.isfile(crond_path) and not os.path.islink(crond_path):
    with open(crond_path, "r", encoding="utf-8", errors="replace") as cf:
        for raw in cf:
            s = raw.strip()
            if not s or s.startswith("#"):
                continue
            if _is_vr_line(s):
                has_vr = True
            if "bot_ext.backup()" in s:
                has_bk = True

host_lines = []
host_active_norm = set()
if host_ct_path and os.path.isfile(host_ct_path) and not os.path.islink(host_ct_path):
    with open(host_ct_path, "r", encoding="utf-8", errors="replace") as hf:
        host_lines = hf.read().splitlines()
    for raw in host_lines:
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        host_active_norm.add(_norm_line(s))
        if _is_vr_line(s):
            has_vr = True
        if "bot_ext.backup()" in s:
            has_bk = True

has_host_content = any(ln.strip() and not ln.strip().startswith("#") for ln in host_lines)
kept = []
active_kept = 0
with open(ct_path, "r", encoding="utf-8") as f:
    for line in f.read().splitlines():
        s = line.strip()
        if s and not s.startswith("#"):
            norm = _norm_line(s)
            if norm in host_active_norm:
                continue
            if has_vr and _is_vr_line(s):
                print("[WARN] Skipping duplicate vpn-route.sh entry from etc/vpnpi-root.crontab (already present)", file=sys.stderr)
                continue
            if has_bk and "bot_ext.backup()" in s:
                print("[WARN] Skipping duplicate bot_ext.backup() entry from etc/vpnpi-root.crontab (already present)", file=sys.stderr)
                continue
            if ENV_RE.match(s):
                if not has_host_content:
                    kept.append(line)
                continue
            host_active_norm.add(norm)
            active_kept += 1
            kept.append(line)
        elif not has_host_content:
            kept.append(line)

if active_kept == 0:
    print("[WARN] Skipped etc/vpnpi-root.crontab: no new cron jobs to merge", file=sys.stderr)
    raise SystemExit(10)

if has_host_content:
    merged = list(host_lines)
    while merged and merged[-1] == "":
        merged.pop()
    merged.append("# vpnpi restored jobs")
    merged.extend(kept)
else:
    merged = kept

fd = os.open(out_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as out:
    out.write("\n".join(merged).rstrip("\n") + "\n")
PY
            if [ "$cron_rc" -eq 0 ]; then
                if crontab "$filtered_cron"; then
                    CRONTAB_MODIFIED=1
                else
                    echo "[WARN] Failed to install crontab" >&2
                fi
            elif [ "$cron_rc" -ne 10 ]; then
                echo "[WARN] Failed to filter etc/vpnpi-root.crontab against /etc/cron.d/vpnpi" >&2
            fi
        fi
    else
        echo "[WARN] Skipped etc/vpnpi-root.crontab: failed safety/syntax validation" >&2
    fi
fi
rm -f /etc/vpnpi-root.crontab

echo "[INFO] Applying kernel parameters (sysctl)..."
ensure_lan_ipv6_sysctl
ensure_standard_mem_dropin
modprobe nf_conntrack 2>/dev/null || true
sysctl --system >/dev/null 2>&1 || true
ensure_rpi_zero_dwc2

echo "[INFO] Restarting services..."
systemctl daemon-reload
systemctl restart systemd-journald 2>/dev/null || true
if [ "$(unit_load_state "usb-eth-recover.service")" != "not-found" ]; then
    if _is_rpi_zero; then
        systemctl enable usb-eth-recover.service 2>/dev/null || true
    else
        usb_rec_state=$(systemctl is-enabled usb-eth-recover.service 2>/dev/null || true)
        usb_rec_state="${usb_rec_state%$'\r'}"
        if [ "$usb_rec_state" = "enabled" ] || [ "$usb_rec_state" = "enabled-runtime" ]; then
            systemctl disable usb-eth-recover.service 2>/dev/null || true
        fi
    fi
fi

SKIPPED_SVCS=" "
SKIP_WG_DNS=0
RESTART_FAILED_SVCS=" "
for svc in tailscaled wg-quick@wg0 AdGuardHome xray-ai tg-bot pi-dash; do
    load_state=$(unit_load_state "$svc")
    if [ "$load_state" = "not-found" ]; then
        echo "   [SKIP] $svc: not-found"
        SKIPPED_SVCS="${SKIPPED_SVCS}${svc} "
        continue
    fi
    case "$svc" in
        wg-quick@wg0)
            if ! wg0_is_configured; then
                echo "   [SKIP] $svc: missing or template /etc/wireguard/wg0.conf"
                SKIPPED_SVCS="${SKIPPED_SVCS}${svc} "
                continue
            fi
            if ! _check_resolv_for_wg0; then
                echo "   [SKIP] $svc: no nameserver in /etc/resolv.conf for domain Endpoint"
                SKIP_WG_DNS=1
                SKIPPED_SVCS="${SKIPPED_SVCS}${svc} "
                continue
            fi
            ;;
        tg-bot)
            if ! tg_bot_is_configured; then
                echo "   [SKIP] $svc: missing TG_BOT_TOKEN or TG_ADMIN_ID in /etc/default/tg-bot"
                SKIPPED_SVCS="${SKIPPED_SVCS}${svc} "
                continue
            fi
            ;;
        xray-ai)
            if ! xray_is_configured; then
                echo "   [SKIP] $svc: template or invalid /etc/xray/config.json"
                SKIPPED_SVCS="${SKIPPED_SVCS}${svc} "
                continue
            fi
            ;;
    esac
    systemctl enable "$svc" 2>/dev/null || true
    if ! systemctl restart "$svc"; then
        echo "   [FAIL] $svc: systemctl restart failed" >&2
        RESTART_FAILED_SVCS="${RESTART_FAILED_SVCS}${svc} "
    fi
done

FAIL_COUNT=0
echo "[INFO] Checking service status:"
for svc in wg-quick@wg0 AdGuardHome xray-ai tg-bot pi-dash tailscaled; do
    load_state=$(unit_load_state "$svc")
    if [ "$load_state" = "not-found" ]; then
        echo "   [SKIP] $svc: not-found"
        continue
    fi
    status=$(systemctl is-active "$svc" 2>/dev/null || true)
    status="${status%$'\r'}"
    [ -n "$status" ] || status="unknown"
    case "$SKIPPED_SVCS" in
        *" ${svc} "*)
            if [ "$svc" = "wg-quick@wg0" ] && [ "$SKIP_WG_DNS" -eq 1 ]; then
                echo "   [SKIP] $svc: $status (no nameserver in /etc/resolv.conf)"
            else
                echo "   [SKIP] $svc: $status (not configured)"
            fi
            continue
            ;;
    esac
    restart_bad=0
    case "$RESTART_FAILED_SVCS" in
        *" ${svc} "*) restart_bad=1 ;;
    esac
    if [ "$status" = "active" ] && [ "$restart_bad" -eq 0 ]; then
        echo "   [OK] $svc: $status"
    else
        echo "   [FAIL] $svc: $status"
        FAIL_COUNT=$((FAIL_COUNT + 1))
    fi
done

echo ""
if [ "$FAIL_COUNT" -gt 0 ]; then
    echo "[WARN] Restore finished with ${FAIL_COUNT} failing service(s); check journalctl -u <service>." >&2
    exit 1
fi
RESTORE_OK=1
echo "[OK] vpnpi restore completed successfully!"
