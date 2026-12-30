#!/bin/bash
set -euo pipefail
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
umask 022

# ==============================================================================
# vpnpi: Атомарное обновление [CODE/SYSTEM] файлов и опционально бинарников.
# Использование:
#   ./update.sh [--from-dir <dir>] [--sha <commit>] [--dry-run] [--upgrade-bins] [--no-restart] [--yes]
# ==============================================================================

FROM_DIR=""
CLI_SHA=""
DRY_RUN=0
UPGRADE_BINS=0
NO_RESTART=0
ASSUME_YES=0

usage() {
    cat <<'EOF'
Usage: ./update.sh [options]

Options:
  --from-dir <dir>   Source directory (default: directory of update.sh)
  --sha <commit>     Commit SHA (7-40 hex) to record in /etc/vpnpi-installed.env
  --dry-run          Show planned changes without modifying the system (root not required)
  --upgrade-bins     Upgrade AdGuardHome and xray binaries to versions from versions.env
  --no-restart       Install files and run daemon-reload without restarting services
  --yes, -y          Non-interactive mode (skip confirmation prompt)
  -h, --help         Show this help message
EOF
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

while [ "$#" -gt 0 ]; do
    case "$1" in
        --from-dir)
            if [ "$#" -lt 2 ] || [ -z "$2" ]; then
                echo "[FAIL] Error: --from-dir requires a directory path" >&2
                exit 1
            fi
            FROM_DIR="$2"
            shift 2
            ;;
        --from-dir=*)
            FROM_DIR="${1#--from-dir=}"
            if [ -z "$FROM_DIR" ]; then
                echo "[FAIL] Error: --from-dir requires a directory path" >&2
                exit 1
            fi
            shift
            ;;
        --sha)
            if [ "$#" -lt 2 ] || [ -z "$2" ]; then
                echo "[FAIL] Error: --sha requires a commit SHA (7-40 hex chars)" >&2
                exit 1
            fi
            CLI_SHA="$2"
            if [[ ! "$CLI_SHA" =~ ^[0-9a-fA-F]{7,40}$ ]]; then
                echo "[FAIL] Error: invalid --sha format (expected 7-40 hex chars)" >&2
                exit 1
            fi
            shift 2
            ;;
        --sha=*)
            CLI_SHA="${1#--sha=}"
            if [ -z "$CLI_SHA" ] || [[ ! "$CLI_SHA" =~ ^[0-9a-fA-F]{7,40}$ ]]; then
                echo "[FAIL] Error: invalid --sha format (expected 7-40 hex chars)" >&2
                exit 1
            fi
            shift
            ;;
        --dry-run)
            DRY_RUN=1
            shift
            ;;
        --upgrade-bins)
            UPGRADE_BINS=1
            shift
            ;;
        --no-restart)
            NO_RESTART=1
            shift
            ;;
        --yes|-y)
            ASSUME_YES=1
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

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd) || exit 1
if [ -n "$FROM_DIR" ]; then
    if [ ! -d "$FROM_DIR" ]; then
        echo "[FAIL] Error: source directory not found: $FROM_DIR" >&2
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
BACKUP_DIR=""
BACKED_UP_LIST=""
NEW_FILES_LIST=""
NEW_DIRS_LIST=""
APPLY_STARTED=0
UPDATE_OK=0
ROLLBACK_DONE=0
AGH_DIR_PREV_META=""
USB_ETH_RECOVER_TOUCHED=0
USB_ETH_RECOVER_WAS_ENABLED=0
RESTART_SVCS=()

atomic_copy_meta() {
    local src="$1"
    local dst="$2"
    local dir tmp
    dir=$(dirname "$dst")
    mkdir -p "$dir"
    tmp=$(mktemp "${dir}/.vpnpi-rb.XXXXXX")
    if ! { cp -a -- "$src" "$tmp" && mv -f -- "$tmp" "$dst"; }; then
        rm -f -- "$tmp"
        return 1
    fi
}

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

manage_usb_eth_recover_service() {
    command -v systemctl >/dev/null 2>&1 || return 0
    local unit_file="${VPNPI_USB_ETH_RECOVER_UNIT:-/etc/systemd/system/usb-eth-recover.service}"
    local usb_rec_state=""
    usb_rec_state=$(systemctl is-enabled usb-eth-recover.service 2>/dev/null || true)
    usb_rec_state="${usb_rec_state%$'\r'}"
    if _is_rpi_zero; then
        if [ -f "$unit_file" ] && [ "$usb_rec_state" != "enabled" ]; then
            if systemctl enable usb-eth-recover.service >/dev/null 2>&1; then
                USB_ETH_RECOVER_TOUCHED=1
                USB_ETH_RECOVER_WAS_ENABLED=0
            else
                echo "[WARN] Failed to enable usb-eth-recover.service" >&2
            fi
        fi
    else
        if [ "$usb_rec_state" = "enabled" ] || [ "$usb_rec_state" = "enabled-runtime" ]; then
            if systemctl disable usb-eth-recover.service >/dev/null 2>&1; then
                USB_ETH_RECOVER_TOUCHED=1
                USB_ETH_RECOVER_WAS_ENABLED=1
                echo "  [OK] usb-eth-recover.service disabled (non-Raspberry Pi Zero host)"
            else
                echo "[WARN] Failed to disable usb-eth-recover.service" >&2
            fi
        fi
    fi
}

should_run_vpn_route() {
    [ -x /etc/wireguard/vpn-route.sh ] || return 1
    if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet wg-quick@wg0 2>/dev/null; then
        return 0
    fi
    if [ -f /etc/wireguard/xray-all.flag ]; then
        return 0
    fi
    if wg0_is_configured; then
        return 0
    fi
    return 1
}

rollback_changes() {
    ROLLBACK_DONE=1
    set +e
    echo "[FAIL] Update failed - rolling back changes..." >&2
    if [ -n "$BACKED_UP_LIST" ] && [ -f "$BACKED_UP_LIST" ]; then
        while IFS= read -r rel; do
            [ -n "$rel" ] || continue
            if [ -e "${BACKUP_DIR}/${rel}" ] || [ -L "${BACKUP_DIR}/${rel}" ]; then
                atomic_copy_meta "${BACKUP_DIR}/${rel}" "/${rel}" || echo "[WARN] Failed to roll back /${rel}" >&2
            fi
        done < "$BACKED_UP_LIST"
    fi
    if [ -n "$NEW_FILES_LIST" ] && [ -f "$NEW_FILES_LIST" ]; then
        while IFS= read -r rel; do
            [ -n "$rel" ] || continue
            rm -f -- "/${rel}" 2>/dev/null || true
        done < "$NEW_FILES_LIST"
    fi
    if [ -n "${NEW_DIRS_LIST:-}" ] && [ -f "$NEW_DIRS_LIST" ]; then
        while IFS= read -r rel_dir; do
            [ -n "$rel_dir" ] || continue
            if [ -d "/${rel_dir}" ] && [ ! -L "/${rel_dir}" ]; then
                if [ -d "/${rel_dir}/__pycache__" ] && [ ! -L "/${rel_dir}/__pycache__" ]; then
                    rm -rf -- "/${rel_dir}/__pycache__" 2>/dev/null || true
                fi
                rmdir "/${rel_dir}" 2>/dev/null || true
            fi
        done < <(awk '{ print length($0) " " $0 }' "$NEW_DIRS_LIST" | sort -rn | cut -d' ' -f2-)
    fi
    if [ -n "${AGH_DIR_PREV_META:-}" ] && [ -d /opt/AdGuardHome ] && [ ! -L /opt/AdGuardHome ]; then
        local agh_prev_mode agh_prev_uid agh_prev_gid
        IFS=: read -r agh_prev_mode agh_prev_uid agh_prev_gid <<< "$AGH_DIR_PREV_META"
        if [[ "$agh_prev_mode" =~ ^[0-7]{3,4}$ ]] && [[ "$agh_prev_uid" =~ ^[0-9]+$ ]] && [[ "$agh_prev_gid" =~ ^[0-9]+$ ]]; then
            chmod "$agh_prev_mode" /opt/AdGuardHome 2>/dev/null || true
            chown "${agh_prev_uid}:${agh_prev_gid}" /opt/AdGuardHome 2>/dev/null || true
        fi
    fi
    systemctl daemon-reload 2>/dev/null || true
    if [ "${USB_ETH_RECOVER_TOUCHED:-0}" -eq 1 ]; then
        if [ "${USB_ETH_RECOVER_WAS_ENABLED:-0}" -eq 1 ]; then
            systemctl enable usb-eth-recover.service >/dev/null 2>&1 || true
        else
            systemctl disable usb-eth-recover.service >/dev/null 2>&1 || true
        fi
    fi
    sysctl --system >/dev/null 2>&1 || true
    if { [ -n "$BACKED_UP_LIST" ] && [ -f "$BACKED_UP_LIST" ] && grep -qE '00-volatile\.conf|10-standard-journal\.conf' "$BACKED_UP_LIST" 2>/dev/null; } || { [ -n "$NEW_FILES_LIST" ] && [ -f "$NEW_FILES_LIST" ] && grep -qE '00-volatile\.conf|10-standard-journal\.conf' "$NEW_FILES_LIST" 2>/dev/null; }; then
        systemctl restart systemd-journald 2>/dev/null || true
    fi
    if should_run_vpn_route; then
        SKIP_RU_DOWNLOAD=1 /etc/wireguard/vpn-route.sh >/dev/null 2>&1 || true
    fi
    if [ "$NO_RESTART" -eq 0 ] && [ "${#RESTART_SVCS[@]}" -gt 0 ]; then
        local svc
        for svc in "${RESTART_SVCS[@]}"; do
            systemctl restart "$svc" 2>/dev/null || true
        done
    fi
    echo "[WARN] Rollback finished. Backup saved at: ${BACKUP_DIR:-n/a}" >&2
}

on_exit() {
    local rc=$?
    if [ "$APPLY_STARTED" -eq 1 ] && [ "$UPDATE_OK" -eq 0 ] && [ "$ROLLBACK_DONE" -eq 0 ]; then
        rollback_changes
    fi
    if [ -n "$TMP_DIR" ] && [ -d "$TMP_DIR" ]; then
        rm -rf -- "$TMP_DIR"
    fi
    exit "$rc"
}
trap 'on_exit' EXIT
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

_record_new_dirs_for_path() {
    local dst="$1"
    local dir rel_dir
    dir=$(dirname "$dst")
    while [ -n "$dir" ] && [ "$dir" != "/" ] && [ "$dir" != "." ]; do
        if [ -e "$dir" ] || [ -L "$dir" ]; then
            break
        fi
        rel_dir="${dir#/}"
        if [ -n "${NEW_DIRS_LIST:-}" ] && ! grep -Fxq "$rel_dir" "$NEW_DIRS_LIST" 2>/dev/null; then
            printf '%s\n' "$rel_dir" >> "$NEW_DIRS_LIST"
        fi
        dir=$(dirname "$dir")
    done
}

backup_target_if_present() {
    local rel="$1"
    local dst="/${rel}"
    if [ -e "$dst" ] || [ -L "$dst" ]; then
        mkdir -p "$(dirname "${BACKUP_DIR}/${rel}")"
        cp -a -- "$dst" "${BACKUP_DIR}/${rel}"
        printf '%s\n' "$rel" >> "$BACKED_UP_LIST"
    else
        printf '%s\n' "$rel" >> "$NEW_FILES_LIST"
        _record_new_dirs_for_path "$dst"
    fi
}

check_conntrack_warn() {
    if ! command -v conntrack >/dev/null 2>&1; then
        echo "[WARN] conntrack utility not found (install with: apt-get install -y conntrack)" >&2
    fi
}

require_cmd sha256sum
require_cmd python3
require_cmd bash
if [ "$DRY_RUN" -eq 0 ]; then
    require_cmd systemctl
    require_cmd flock
    prev_umask=$(umask)
    umask 077
    exec 9>/run/vpnpi-update.lock
    umask "$prev_umask"
    if ! flock -n 9; then
        echo "[FAIL] Error: another instance of update.sh is already running" >&2
        exit 1
    fi
fi

VPNPI_PROFILE=$(detect_profile)

# Жёсткий манифест исключительно [CODE/SYSTEM] файлов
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

# Изолированный временный каталог (для py_compile-кеша и загрузки бинарников)
prev_umask=$(umask)
umask 077
TMP_DIR=$(mktemp -d /tmp/vpnpi-update-XXXXXX)
umask "$prev_umask"

# Pre-flight: наличие всех файлов манифеста, py_compile (в tmp-кеше) и bash -n
PY_FILES=()
SH_FILES=()
for entry in "${MANIFEST[@]}"; do
    rel="${entry%%:*}"
    src="${SRC_DIR}/${rel}"
    if [ ! -f "$src" ] || [ -L "$src" ]; then
        echo "[FAIL] pre-flight error: missing manifest file (or symlink): $src" >&2
        exit 1
    fi
    case "$rel" in
        *.py) PY_FILES+=("$src") ;;
        *.sh) SH_FILES+=("$src") ;;
    esac
done

if [ "${#PY_FILES[@]}" -gt 0 ]; then
    mkdir -p "${TMP_DIR}/pyc"
    python3 -B - "${TMP_DIR}/pyc" "${PY_FILES[@]}" <<'PY'
import os, py_compile, sys

pyc_dir = sys.argv[1]
for idx, src in enumerate(sys.argv[2:]):
    cfile = os.path.join(pyc_dir, f"{idx}.pyc")
    py_compile.compile(src, cfile=cfile, doraise=True)
PY
fi
for shf in "${SH_FILES[@]}"; do
    bash -n "$shf"
done

# Проверка versions.env и планов обновления бинарников
VERSIONS_FILE="${SRC_DIR}/versions.env"
ARCH=""
ADGUARD_VERSION=""
AGH_EXPECTED_SHA=""
AGH_ASSET=""
XRAY_VERSION=""
XRAY_EXPECTED_SHA=""
XRAY_ASSET=""
AGH_BIN="/opt/AdGuardHome/AdGuardHome"
XRAY_BIN="/usr/local/bin/xray"
AGH_CURR_VER=""
XRAY_CURR_VER=""
NEED_AGH_UPGRADE=0
NEED_XRAY_UPGRADE=0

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

if [ "$UPGRADE_BINS" -eq 1 ]; then
    _validate_versions_env "$VERSIONS_FILE"
    ADGUARD_VERSION=$(_read_env_value "$VERSIONS_FILE" "ADGUARD_VERSION" || true)
    agh_sha_arm64=$(_read_env_value "$VERSIONS_FILE" "ADGUARD_SHA256_ARM64" || true)
    agh_sha_amd64=$(_read_env_value "$VERSIONS_FILE" "ADGUARD_SHA256_AMD64" || true)
    XRAY_VERSION=$(_read_env_value "$VERSIONS_FILE" "XRAY_VERSION" || true)
    xray_sha_arm64=$(_read_env_value "$VERSIONS_FILE" "XRAY_SHA256_ARM64" || true)
    xray_sha_amd64=$(_read_env_value "$VERSIONS_FILE" "XRAY_SHA256_AMD64" || true)

    raw_arch=$(uname -m)
    _resolve_bin_arch "$raw_arch" "$agh_sha_arm64" "$agh_sha_amd64" "$xray_sha_arm64" "$xray_sha_amd64"

    if [ -x "$AGH_BIN" ]; then
        agh_out=$("$AGH_BIN" --version 2>/dev/null || true)
        AGH_CURR_VER=$(grep -oE 'v[0-9]+\.[0-9]+\.[0-9]+[A-Za-z0-9._-]*' <<< "$agh_out" | awk 'NR==1{print; exit}' || true)
        if [ "$AGH_CURR_VER" != "$ADGUARD_VERSION" ]; then
            NEED_AGH_UPGRADE=1
        fi
    else
        echo "[WARN] $AGH_BIN not found or not executable; skipping AdGuardHome upgrade" >&2
    fi

    if [ -x "$XRAY_BIN" ]; then
        xray_out=$("$XRAY_BIN" version 2>/dev/null || true)
        raw_xver=$(grep -oE '[0-9]+\.[0-9]+\.[0-9]+[A-Za-z0-9._-]*' <<< "$xray_out" | awk 'NR==1{print; exit}' || true)
        if [ -n "$raw_xver" ]; then
            XRAY_CURR_VER="v${raw_xver}"
        fi
        if [ "$XRAY_CURR_VER" != "$XRAY_VERSION" ]; then
            NEED_XRAY_UPGRADE=1
        fi
    else
        echo "[WARN] $XRAY_BIN not found or not executable; skipping xray upgrade" >&2
    fi

    if [ "$DRY_RUN" -eq 0 ] && { [ "$NEED_AGH_UPGRADE" -eq 1 ] || [ "$NEED_XRAY_UPGRADE" -eq 1 ]; }; then
        require_cmd curl
        if [ "$NEED_AGH_UPGRADE" -eq 1 ]; then
            require_cmd tar
        fi
    fi
fi

# Сравнение SHA-256 и прав/владельца файлов манифеста
CHANGED_ENTRIES=()
AGH_UNIT_CHANGED=0
XRAY_UNIT_CHANGED=0
TG_BOT_CHANGED=0
PI_DASH_CHANGED=0
REMOVE_LEGACY_98_RPI=0
REMOVE_LEGACY_98_LOW_MEM=0
REMOVE_LEGACY_00_VOLATILE=0
STD_DROPIN_INSTALL_RELS=()
STD_DROPIN_INSTALL_SRCS=()
STD_DROPIN_REMOVE_RELS=()
JOURNALD_RESTART_NEEDED=0

_check_std_dropin_install() {
    local rel="$1"
    local content="$2"
    local dst="/${rel}"
    local src
    src="${TMP_DIR}/std-$(printf '%s' "$rel" | tr '/' '_')"
    printf '%s' "$content" > "$src"
    local src_sha dst_sha="" dst_meta=""
    src_sha=$(sha256_file "$src")
    if [ -f "$dst" ] && [ ! -L "$dst" ]; then
        dst_sha=$(sha256_file "$dst")
        dst_meta=$(stat -c '%a:%u:%g' "$dst" 2>/dev/null || true)
    fi
    if [ "$src_sha" != "$dst_sha" ] || [ "$dst_meta" != "644:0:0" ]; then
        STD_DROPIN_INSTALL_RELS+=("$rel")
        STD_DROPIN_INSTALL_SRCS+=("$src")
        case "$rel" in
            etc/systemd/system/AdGuardHome.service.d/*) AGH_UNIT_CHANGED=1 ;;
            etc/systemd/system/xray-ai.service.d/*) XRAY_UNIT_CHANGED=1 ;;
            etc/systemd/system/tg-bot.service.d/*) TG_BOT_CHANGED=1 ;;
            etc/systemd/system/pi-dash.service.d/*) PI_DASH_CHANGED=1 ;;
            etc/systemd/journald.conf.d/*) JOURNALD_RESTART_NEEDED=1 ;;
        esac
    fi
}

_check_std_dropin_remove() {
    local rel="$1"
    local dst="/${rel}"
    if [ -e "$dst" ] || [ -L "$dst" ]; then
        STD_DROPIN_REMOVE_RELS+=("$rel")
        case "$rel" in
            etc/systemd/system/AdGuardHome.service.d/*) AGH_UNIT_CHANGED=1 ;;
            etc/systemd/system/xray-ai.service.d/*) XRAY_UNIT_CHANGED=1 ;;
            etc/systemd/system/tg-bot.service.d/*) TG_BOT_CHANGED=1 ;;
            etc/systemd/system/pi-dash.service.d/*) PI_DASH_CHANGED=1 ;;
            etc/systemd/journald.conf.d/*) JOURNALD_RESTART_NEEDED=1 ;;
        esac
    fi
}

for entry in "${MANIFEST[@]}"; do
    rel="${entry%%:*}"
    mode="${entry##*:}"
    src="${SRC_DIR}/${rel}"
    dst="/${rel}"
    src_sha=$(sha256_file "$src")
    dst_sha=""
    dst_meta=""
    if [ -f "$dst" ] && [ ! -L "$dst" ]; then
        dst_sha=$(sha256_file "$dst")
        dst_meta=$(stat -c '%a:%u:%g' "$dst" 2>/dev/null || true)
    fi
    if [ "$src_sha" != "$dst_sha" ] || [ "$dst_meta" != "${mode}:0:0" ]; then
        CHANGED_ENTRIES+=("$entry")
        case "$rel" in
            opt/bot_ext.py|opt/vpnpi_core/*.py)
                TG_BOT_CHANGED=1
                PI_DASH_CHANGED=1
                ;;
            opt/tg-bot.py|etc/systemd/system/tg-bot.service|etc/systemd/system/tg-bot.service.d/*)
                TG_BOT_CHANGED=1
                ;;
            opt/pi-dash.py|opt/pi_dash_static/*|etc/systemd/system/pi-dash.service|etc/systemd/system/pi-dash.service.d/*)
                PI_DASH_CHANGED=1
                ;;
            etc/systemd/system/AdGuardHome.service|etc/systemd/system/AdGuardHome.service.d/*)
                AGH_UNIT_CHANGED=1
                ;;
            etc/systemd/system/xray-ai.service|etc/systemd/system/xray-ai.service.d/*)
                XRAY_UNIT_CHANGED=1
                ;;
        esac
    fi
done

if [ "$VPNPI_PROFILE" = "standard" ]; then
    _check_std_dropin_install "etc/systemd/system/tg-bot.service.d/90-standard-mem.conf" $'[Service]\nMemoryHigh=256M\nMemoryMax=384M\n'
    _check_std_dropin_install "etc/systemd/system/AdGuardHome.service.d/90-standard-mem.conf" $'[Service]\nEnvironment="GOMEMLIMIT=256MiB"\nMemoryHigh=320M\nMemoryMax=512M\n'
    _check_std_dropin_install "etc/systemd/system/xray-ai.service.d/90-standard-mem.conf" $'[Service]\nEnvironment="GOMEMLIMIT=192MiB"\nMemoryHigh=256M\nMemoryMax=384M\n'
    _check_std_dropin_install "etc/systemd/system/pi-dash.service.d/90-standard-mem.conf" $'[Service]\nMemoryHigh=160M\nMemoryMax=256M\n'
    _check_std_dropin_install "etc/systemd/journald.conf.d/10-standard-journal.conf" $'[Journal]\nStorage=persistent\nSystemMaxUse=100M\nSystemKeepFree=500M\nMaxRetentionSec=14day\n'
    if [ -e /etc/sysctl.d/98-low-mem.conf ] || [ -L /etc/sysctl.d/98-low-mem.conf ]; then
        REMOVE_LEGACY_98_LOW_MEM=1
    fi
    if [ -e /etc/sysctl.d/98-rpi.conf ] || [ -L /etc/sysctl.d/98-rpi.conf ]; then
        REMOVE_LEGACY_98_RPI=1
    fi
    if [ -e /etc/systemd/journald.conf.d/00-volatile.conf ] || [ -L /etc/systemd/journald.conf.d/00-volatile.conf ]; then
        REMOVE_LEGACY_00_VOLATILE=1
        JOURNALD_RESTART_NEEDED=1
    fi
elif [ "$VPNPI_PROFILE" = "low-mem" ]; then
    if [ -e /etc/sysctl.d/98-rpi.conf ] || [ -L /etc/sysctl.d/98-rpi.conf ]; then
        REMOVE_LEGACY_98_RPI=1
    fi
    _check_std_dropin_remove "etc/systemd/system/tg-bot.service.d/90-standard-mem.conf"
    _check_std_dropin_remove "etc/systemd/system/AdGuardHome.service.d/90-standard-mem.conf"
    _check_std_dropin_remove "etc/systemd/system/xray-ai.service.d/90-standard-mem.conf"
    _check_std_dropin_remove "etc/systemd/system/pi-dash.service.d/90-standard-mem.conf"
    _check_std_dropin_remove "etc/systemd/journald.conf.d/10-standard-journal.conf"
fi

if [ "$VPNPI_PROFILE" = "standard" ] || ! _is_rpi_host; then
    _check_std_dropin_install "etc/systemd/system.conf.d/20-standard-watchdog.conf" $'[Manager]\nRuntimeWatchdogSec=60s\n'
else
    _check_std_dropin_remove "etc/systemd/system.conf.d/20-standard-watchdog.conf"
fi

# Ensure /etc/sysctl.d/99-vpnpi-lan-ipv6.conf matches current LAN_IF
UPDATE_LAN_IF=""
if [ -f /etc/vpnpi/install.env ] && [ -r /etc/vpnpi/install.env ]; then
    env_lan_if=$(_read_env_value /etc/vpnpi/install.env "LAN_IF" || true)
    if [ -n "$env_lan_if" ] && [[ "$env_lan_if" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,14}$ ]]; then
        UPDATE_LAN_IF="$env_lan_if"
    fi
fi
if [ -z "$UPDATE_LAN_IF" ] && command -v ip >/dev/null 2>&1; then
    UPDATE_LAN_IF=$(_detect_default_route_if || true)
fi
if [ -z "$UPDATE_LAN_IF" ] || [[ ! "$UPDATE_LAN_IF" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,14}$ ]]; then
    UPDATE_LAN_IF="eth0"
fi
UPDATE_SYSCTL_LAN_IF="${UPDATE_LAN_IF//./\/}"
LAN_IPV6_REL="etc/sysctl.d/99-vpnpi-lan-ipv6.conf"
LAN_IPV6_DST="/${LAN_IPV6_REL}"
LAN_IPV6_SRC="${TMP_DIR}/99-vpnpi-lan-ipv6.conf"
UPDATE_LAN_IPV6_SYSCTL=0
{
    echo "# Disable IPv6 Router Advertisements on LAN interface (managed by vpnpi)"
    echo "net.ipv6.conf.${UPDATE_SYSCTL_LAN_IF}.accept_ra = 0"
} > "$LAN_IPV6_SRC"
lan6_src_sha=$(sha256_file "$LAN_IPV6_SRC")
lan6_dst_sha=""
lan6_dst_meta=""
if [ -f "$LAN_IPV6_DST" ] && [ ! -L "$LAN_IPV6_DST" ]; then
    lan6_dst_sha=$(sha256_file "$LAN_IPV6_DST")
    lan6_dst_meta=$(stat -c '%a:%u:%g' "$LAN_IPV6_DST" 2>/dev/null || true)
fi
if [ "$lan6_src_sha" != "$lan6_dst_sha" ] || [ "$lan6_dst_meta" != "644:0:0" ]; then
    UPDATE_LAN_IPV6_SYSCTL=1
fi

TOTAL_CHANGES=$(( ${#CHANGED_ENTRIES[@]} + REMOVE_LEGACY_98_RPI + REMOVE_LEGACY_98_LOW_MEM + REMOVE_LEGACY_00_VOLATILE + ${#STD_DROPIN_INSTALL_RELS[@]} + ${#STD_DROPIN_REMOVE_RELS[@]} + UPDATE_LAN_IPV6_SYSCTL + NEED_AGH_UPGRADE + NEED_XRAY_UPGRADE ))

SKIPPED_SVCS=()
_maybe_add_restart_svc() {
    local svc="$1"
    if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet "$svc" 2>/dev/null; then
        RESTART_SVCS+=("$svc")
    else
        SKIPPED_SVCS+=("$svc")
    fi
}

if [ "$NO_RESTART" -eq 0 ] && [ "$TOTAL_CHANGES" -gt 0 ]; then
    if [ "$AGH_UNIT_CHANGED" -eq 1 ] || [ "$NEED_AGH_UPGRADE" -eq 1 ]; then
        _maybe_add_restart_svc "AdGuardHome"
    fi
    if [ "$XRAY_UNIT_CHANGED" -eq 1 ] || [ "$NEED_XRAY_UPGRADE" -eq 1 ]; then
        _maybe_add_restart_svc "xray-ai"
    fi
    if [ "$TG_BOT_CHANGED" -eq 1 ]; then
        _maybe_add_restart_svc "tg-bot"
    fi
    if [ "$PI_DASH_CHANGED" -eq 1 ]; then
        _maybe_add_restart_svc "pi-dash"
    fi
fi

has_installed_meta() {
    if [ -f "${SRC_DIR}/VERSION" ] && [ ! -L "${SRC_DIR}/VERSION" ]; then
        return 0
    fi
    if [ -d "${SRC_DIR}/.git" ]; then
        return 0
    fi
    if [ -f "${SRC_DIR}/.vpnpi-version" ] && [ ! -L "${SRC_DIR}/.vpnpi-version" ] && [ -s "${SRC_DIR}/.vpnpi-version" ]; then
        return 0
    fi
    if [ -n "${CLI_SHA:-}" ] || [ -n "${VPNPI_INSTALL_VERSION:-}" ] || [ -n "${VPNPI_INSTALL_SHA:-}" ] || [ -n "${VPNPI_INSTALL_REF:-}" ]; then
        return 0
    fi
    return 1
}

echo "Source:   $SRC_DIR"
echo "Profile:  $VPNPI_PROFILE"
if [ "$TOTAL_CHANGES" -eq 0 ]; then
    if [ "$DRY_RUN" -eq 0 ]; then
        ensure_wg0_postup_skip_ru_download
        manage_usb_eth_recover_service
        ensure_rpi_zero_dwc2
        if [ "${USB_ETH_RECOVER_TOUCHED:-0}" -eq 1 ]; then
            systemctl daemon-reload
        fi
        if [ -n "${CLI_SHA:-}" ] || [ -n "${VPNPI_INSTALL_SHA:-}" ] || [ -n "${VPNPI_INSTALL_VERSION:-}" ] || [ -n "${VPNPI_INSTALL_REF:-}" ] || [ -d "${SRC_DIR}/.git" ] || { [ -f "${SRC_DIR}/.vpnpi-version" ] && [ ! -L "${SRC_DIR}/.vpnpi-version" ] && [ -s "${SRC_DIR}/.vpnpi-version" ]; }; then
            write_installed_env
        fi
    fi
    echo "[OK] No changes needed - system is already up to date."
    check_conntrack_warn
    exit 0
fi

echo "Planned changes:"
for entry in "${CHANGED_ENTRIES[@]}"; do
    rel="${entry%%:*}"
    mode="${entry##*:}"
    if [ -e "/${rel}" ] || [ -L "/${rel}" ]; then
        echo "  [UPDATE] /${rel} (root:root ${mode})"
    else
        echo "  [CREATE] /${rel} (root:root ${mode})"
    fi
done
for rel in "${STD_DROPIN_INSTALL_RELS[@]}"; do
    if [ -e "/${rel}" ] || [ -L "/${rel}" ]; then
        echo "  [UPDATE] /${rel} (root:root 644)"
    else
        echo "  [CREATE] /${rel} (root:root 644)"
    fi
done
for rel in "${STD_DROPIN_REMOVE_RELS[@]}"; do
    echo "  [REMOVE] /${rel} (not used in current profile)"
done
if [ "$UPDATE_LAN_IPV6_SYSCTL" -eq 1 ]; then
    if [ -e "$LAN_IPV6_DST" ] || [ -L "$LAN_IPV6_DST" ]; then
        echo "  [UPDATE] ${LAN_IPV6_DST} (root:root 644, net.ipv6.conf.${UPDATE_SYSCTL_LAN_IF}.accept_ra=0)"
    else
        echo "  [CREATE] ${LAN_IPV6_DST} (root:root 644, net.ipv6.conf.${UPDATE_SYSCTL_LAN_IF}.accept_ra=0)"
    fi
fi
if [ "$REMOVE_LEGACY_98_LOW_MEM" -eq 1 ]; then
    echo "  [REMOVE] /etc/sysctl.d/98-low-mem.conf (not used in standard profile)"
fi
if [ "$REMOVE_LEGACY_98_RPI" -eq 1 ]; then
    echo "  [REMOVE] /etc/sysctl.d/98-rpi.conf (replaced/unused in current profile)"
fi
if [ "$REMOVE_LEGACY_00_VOLATILE" -eq 1 ]; then
    echo "  [REMOVE] /etc/systemd/journald.conf.d/00-volatile.conf (not used in standard profile; will restart systemd-journald)"
fi
if [ "$NEED_AGH_UPGRADE" -eq 1 ]; then
    echo "  [BINARY] AdGuardHome (${ARCH}): ${AGH_CURR_VER:-unknown} -> ${ADGUARD_VERSION}"
fi
if [ "$NEED_XRAY_UPGRADE" -eq 1 ]; then
    echo "  [BINARY] xray (${ARCH}): ${XRAY_CURR_VER:-unknown} -> ${XRAY_VERSION}"
fi
if [ "$NO_RESTART" -eq 1 ]; then
    echo "Service restart: disabled (--no-restart)"
else
    if [ "${#SKIPPED_SVCS[@]}" -gt 0 ]; then
        for svc in "${SKIPPED_SVCS[@]}"; do
            echo "  [SKIP] ${svc}: inactive or not configured"
        done
    fi
    if [ "${#RESTART_SVCS[@]}" -gt 0 ]; then
        echo "Service restart: ${RESTART_SVCS[*]}"
    else
        echo "Service restart: none (no active affected services)"
    fi
fi

if [ "$DRY_RUN" -eq 1 ]; then
    echo "[OK] --dry-run mode: no changes applied."
    check_conntrack_warn
    exit 0
fi

if [ "$ASSUME_YES" -eq 0 ]; then
    if [ -t 0 ]; then
        read -r -p "Apply update? [y/N]: " ans
        ans=$(_trim_reply "${ans:-}")
        case "${ans:-}" in
            [yY]|[yY][eE][sS]) ;;
            *)
                echo "[SKIP] Update cancelled."
                exit 0
                ;;
        esac
    else
        echo "[FAIL] Error: non-interactive mode; pass --yes to confirm" >&2
        exit 1
    fi
fi

# Скачивание и проверка бинарников ДО любых изменений в системе
NEW_AGH_BIN=""
NEW_XRAY_BIN=""
if [ "$NEED_AGH_UPGRADE" -eq 1 ]; then
    agh_url="https://github.com/AdguardTeam/AdGuardHome/releases/download/${ADGUARD_VERSION}/${AGH_ASSET}"
    agh_tgz="${TMP_DIR}/${AGH_ASSET}"
    echo "[INSTALL] Downloading AdGuardHome ${ADGUARD_VERSION} (${ARCH})..."
    curl -fsSL --proto '=https' --proto-redir '=https' --connect-timeout 15 --max-time 300 -o "$agh_tgz" "$agh_url"
    agh_got_sha=$(sha256_file "$agh_tgz")
    if [ "$agh_got_sha" != "$AGH_EXPECTED_SHA" ]; then
        echo "[FAIL] Error: AdGuardHome SHA-256 mismatch (expected $AGH_EXPECTED_SHA, got $agh_got_sha)" >&2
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
    if [ -f /opt/AdGuardHome/AdGuardHome.yaml ] && [ ! -L /opt/AdGuardHome/AdGuardHome.yaml ]; then
        agh_chk_err=""
        if ! agh_chk_err=$("$NEW_AGH_BIN" --check-config -c /opt/AdGuardHome/AdGuardHome.yaml -w /opt/AdGuardHome 2>&1); then
            echo "[FAIL] Error: new AdGuardHome failed --check-config for /opt/AdGuardHome/AdGuardHome.yaml" >&2
            if [ -n "$agh_chk_err" ]; then
                printf '%s\n' "$agh_chk_err" >&2
            fi
            exit 1
        fi
    fi
fi

if [ "$NEED_XRAY_UPGRADE" -eq 1 ]; then
    xray_url="https://github.com/XTLS/Xray-core/releases/download/${XRAY_VERSION}/${XRAY_ASSET}"
    xray_zip="${TMP_DIR}/${XRAY_ASSET}"
    echo "[INSTALL] Downloading Xray-core ${XRAY_VERSION} (${ARCH})..."
    curl -fsSL --proto '=https' --proto-redir '=https' --connect-timeout 15 --max-time 300 -o "$xray_zip" "$xray_url"
    xray_got_sha=$(sha256_file "$xray_zip")
    if [ "$xray_got_sha" != "$XRAY_EXPECTED_SHA" ]; then
        echo "[FAIL] Error: Xray-core SHA-256 mismatch (expected $XRAY_EXPECTED_SHA, got $xray_got_sha)" >&2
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
fi

# Создание резервной копии (chmod 700)
XRAY_CFG="/etc/xray/config.json"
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
MIGRATED_XRAY_CFG=""
NEED_XRAY_CFG_MIGRATE=0
if [ "$NEED_XRAY_UPGRADE" -eq 1 ] && [ -f "$XRAY_CFG" ] && [ ! -L "$XRAY_CFG" ]; then
    xray_gomem="64MiB"
    if [ "$VPNPI_PROFILE" = "low-mem" ]; then
        xray_gomem="24MiB"
    fi
    migrated_tmp="${TMP_DIR}/xray-config-migrated.json"
    mig_rc=0
    mig_state=$(_xray_migrate_vnext_to_flat "$XRAY_CFG" "$migrated_tmp") || mig_rc=$?
    if [ "$mig_rc" -eq 10 ]; then
        if [ "$mig_state" = "configured" ]; then
            xray_test_err=""
            if ! xray_test_err=$(GOMEMLIMIT="$xray_gomem" "$NEW_XRAY_BIN" run -test -c "$migrated_tmp" 2>&1); then
                echo "[FAIL] Error: new xray failed config test after VLESS settings.vnext -> flat migration" >&2
                if [ -n "$xray_test_err" ]; then
                    printf '%s\n' "$xray_test_err" >&2
                fi
                exit 1
            fi
        fi
        NEED_XRAY_CFG_MIGRATE=1
        MIGRATED_XRAY_CFG="$migrated_tmp"
    elif [ "$mig_rc" -eq 0 ]; then
        if [ "$mig_state" = "configured" ]; then
            xray_test_err=""
            if ! xray_test_err=$(GOMEMLIMIT="$xray_gomem" "$NEW_XRAY_BIN" run -test -c "$XRAY_CFG" 2>&1); then
                echo "[FAIL] Error: new xray failed config test for ${XRAY_CFG}" >&2
                if [ -n "$xray_test_err" ]; then
                    printf '%s\n' "$xray_test_err" >&2
                fi
                exit 1
            fi
        fi
    else
        echo "[FAIL] Error: failed to inspect/migrate ${XRAY_CFG} before xray upgrade" >&2
        exit 1
    fi
fi

ts=$(date +%Y%m%d-%H%M%S)
BACKUP_DIR="/var/backups/vpnpi-update-${ts}"
if [ -e "$BACKUP_DIR" ]; then
    BACKUP_DIR="${BACKUP_DIR}-$$"
fi
prev_umask=$(umask)
umask 077
mkdir -p "$BACKUP_DIR"
chmod 700 "$BACKUP_DIR"
chown root:root "$BACKUP_DIR"
BACKED_UP_LIST="${BACKUP_DIR}/.backed-up"
NEW_FILES_LIST="${BACKUP_DIR}/.new-files"
NEW_DIRS_LIST="${BACKUP_DIR}/.new-dirs"
: > "$BACKED_UP_LIST"
: > "$NEW_FILES_LIST"
: > "$NEW_DIRS_LIST"
umask "$prev_umask"

echo "Backup directory: $BACKUP_DIR"
for entry in "${CHANGED_ENTRIES[@]}"; do
    rel="${entry%%:*}"
    backup_target_if_present "$rel"
done
for rel in "${STD_DROPIN_INSTALL_RELS[@]}"; do
    backup_target_if_present "$rel"
done
for rel in "${STD_DROPIN_REMOVE_RELS[@]}"; do
    backup_target_if_present "$rel"
done
if [ "$UPDATE_LAN_IPV6_SYSCTL" -eq 1 ]; then
    backup_target_if_present "$LAN_IPV6_REL"
fi
if [ "$REMOVE_LEGACY_98_LOW_MEM" -eq 1 ]; then
    backup_target_if_present "etc/sysctl.d/98-low-mem.conf"
fi
if [ "$REMOVE_LEGACY_98_RPI" -eq 1 ]; then
    backup_target_if_present "etc/sysctl.d/98-rpi.conf"
fi
if [ "$REMOVE_LEGACY_00_VOLATILE" -eq 1 ]; then
    backup_target_if_present "etc/systemd/journald.conf.d/00-volatile.conf"
fi
if [ "$NEED_AGH_UPGRADE" -eq 1 ]; then
    backup_target_if_present "opt/AdGuardHome/AdGuardHome"
fi
if [ "$NEED_XRAY_UPGRADE" -eq 1 ]; then
    backup_target_if_present "usr/local/bin/xray"
fi
if [ "$NEED_XRAY_CFG_MIGRATE" -eq 1 ]; then
    backup_target_if_present "etc/xray/config.json"
fi
if has_installed_meta; then
    backup_target_if_present "etc/vpnpi-installed.env"
fi

# Начинаем атомарное применение (с этого момента любая ошибка запускает автооткат)
APPLY_STARTED=1

for entry in "${CHANGED_ENTRIES[@]}"; do
    rel="${entry%%:*}"
    mode="${entry##*:}"
    atomic_install_file "${SRC_DIR}/${rel}" "/${rel}" "$mode"
done
if [ -d /opt/vpnpi_core ] && [ ! -L /opt/vpnpi_core ]; then
    chmod 755 /opt/vpnpi_core
    chown root:root /opt/vpnpi_core
fi
if [ -d /opt/pi_dash_static ] && [ ! -L /opt/pi_dash_static ]; then
    chmod 755 /opt/pi_dash_static
    chown root:root /opt/pi_dash_static
fi

for _idx in "${!STD_DROPIN_INSTALL_RELS[@]}"; do
    atomic_install_file "${STD_DROPIN_INSTALL_SRCS[$_idx]}" "/${STD_DROPIN_INSTALL_RELS[$_idx]}" "644"
done
for rel in "${STD_DROPIN_REMOVE_RELS[@]}"; do
    rm -f -- "/${rel}"
done
if [ "$UPDATE_LAN_IPV6_SYSCTL" -eq 1 ]; then
    atomic_install_file "$LAN_IPV6_SRC" "$LAN_IPV6_DST" "644"
fi
if [ "$REMOVE_LEGACY_98_LOW_MEM" -eq 1 ]; then
    rm -f -- /etc/sysctl.d/98-low-mem.conf
fi
if [ "$REMOVE_LEGACY_98_RPI" -eq 1 ]; then
    rm -f -- /etc/sysctl.d/98-rpi.conf
fi
if [ "$REMOVE_LEGACY_00_VOLATILE" -eq 1 ]; then
    rm -f -- /etc/systemd/journald.conf.d/00-volatile.conf
fi

if [ "$NEED_AGH_UPGRADE" -eq 1 ]; then
    atomic_install_file "$NEW_AGH_BIN" "$AGH_BIN" "755"
fi
if [ "$NEED_XRAY_CFG_MIGRATE" -eq 1 ]; then
    atomic_install_file "$MIGRATED_XRAY_CFG" "$XRAY_CFG" "600"
    echo "[MIGRATE] /etc/xray/config.json: VLESS settings.vnext -> flat settings"
fi
if [ "$NEED_XRAY_UPGRADE" -eq 1 ]; then
    atomic_install_file "$NEW_XRAY_BIN" "$XRAY_BIN" "755"
fi

if [ -d /opt/AdGuardHome ] && [ ! -L /opt/AdGuardHome ]; then
    AGH_DIR_PREV_META=$(stat -c '%a:%u:%g' /opt/AdGuardHome 2>/dev/null || true)
    chmod 755 /opt/AdGuardHome
    chown root:root /opt/AdGuardHome
fi
VPNPI_UPDATE_BACKUP_DIR="$BACKUP_DIR" VPNPI_UPDATE_BACKED_UP_LIST="$BACKED_UP_LIST" VPNPI_UPDATE_NEW_FILES_LIST="$NEW_FILES_LIST" ensure_wg0_postup_skip_ru_download

systemctl daemon-reload
manage_usb_eth_recover_service
VPNPI_UPDATE_BACKUP_DIR="$BACKUP_DIR" VPNPI_UPDATE_BACKED_UP_LIST="$BACKED_UP_LIST" VPNPI_UPDATE_NEW_FILES_LIST="$NEW_FILES_LIST" ensure_rpi_zero_dwc2
if [ "$JOURNALD_RESTART_NEEDED" -eq 1 ]; then
    systemctl restart systemd-journald 2>/dev/null || echo "[WARN] Failed to restart systemd-journald" >&2
fi
modprobe nf_conntrack 2>/dev/null || true
modprobe tcp_bbr 2>/dev/null || true
sysctl --system >/dev/null || echo "[WARN] sysctl --system finished with warnings" >&2
if [ -e "/proc/sys/net/ipv6/conf/${UPDATE_LAN_IF}/accept_ra" ]; then
    sysctl -q -w "net.ipv6.conf.${UPDATE_SYSCTL_LAN_IF}.accept_ra=0" 2>/dev/null || true
fi
if should_run_vpn_route; then
    SKIP_RU_DOWNLOAD=1 /etc/wireguard/vpn-route.sh
else
    echo "[SKIP] vpn-route.sh skipped (wg0 not configured/active and xray-all inactive)"
fi

if [ "$NO_RESTART" -eq 0 ] && [ "${#RESTART_SVCS[@]}" -gt 0 ]; then
    for svc in "${RESTART_SVCS[@]}"; do
        echo "Restarting ${svc}..."
        systemctl restart "$svc"
    done
    sleep 2
    for svc in "${RESTART_SVCS[@]}"; do
        active=0
        for _attempt in 1 2 3 4 5 6 7 8 9 10; do
            if systemctl is-active --quiet "$svc"; then
                active=1
                break
            fi
            sleep 1
        done
        if [ "$active" -ne 1 ]; then
            echo "[FAIL] Error: service $svc did not become active after restart" >&2
            systemctl status --no-pager -n 10 "$svc" >&2 || true
            exit 1
        fi
        echo "  [OK] ${svc}: active"
    done
fi

if has_installed_meta; then
    write_installed_env
fi

UPDATE_OK=1
prune_old_backups
echo "[OK] Update completed successfully. Backup: $BACKUP_DIR"
check_conntrack_warn
