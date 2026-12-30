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
