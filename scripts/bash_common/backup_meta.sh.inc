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
