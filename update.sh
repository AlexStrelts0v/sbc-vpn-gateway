#!/bin/bash
set -euo pipefail
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
umask 022

# ==============================================================================
# vpnpi: Атомарное обновление [CODE/SYSTEM] файлов и опционально бинарников.
# Использование:
#   ./update.sh [--from-dir <dir>] [--dry-run] [--upgrade-bins] [--no-restart] [--yes]
# ==============================================================================

FROM_DIR=""
DRY_RUN=0
UPGRADE_BINS=0
NO_RESTART=0
ASSUME_YES=0

usage() {
    cat <<'EOF'
Использование: ./update.sh [опции]

Опции:
  --from-dir <dir>   Каталог с исходными файлами (по умолчанию: каталог update.sh)
  --dry-run          Показать план изменений без изменения системы (можно без root)
  --upgrade-bins     Обновить бинарники AdGuardHome и xray до версий из versions.env
  --no-restart       Разложить файлы и выполнить daemon-reload, но не рестартить службы
  --yes, -y          Неинтерактивный режим (без запроса подтверждения)
  -h, --help         Показать эту справку
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --from-dir)
            if [ "$#" -lt 2 ] || [ -z "$2" ]; then
                echo "Ошибка: флаг --from-dir требует путь к каталогу" >&2
                exit 1
            fi
            FROM_DIR="$2"
            shift 2
            ;;
        --from-dir=*)
            FROM_DIR="${1#--from-dir=}"
            if [ -z "$FROM_DIR" ]; then
                echo "Ошибка: флаг --from-dir требует путь к каталогу" >&2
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
            echo "Ошибка: неизвестный флаг: $1" >&2
            usage >&2
            exit 1
            ;;
    esac
done

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd) || exit 1
if [ -n "$FROM_DIR" ]; then
    if [ ! -d "$FROM_DIR" ]; then
        echo "Ошибка: каталог источника не найден: $FROM_DIR" >&2
        exit 1
    fi
    SRC_DIR=$(cd "$FROM_DIR" && pwd) || exit 1
else
    SRC_DIR="$SCRIPT_DIR"
fi

if [ "$DRY_RUN" -eq 0 ] && [ "$(id -u)" -ne 0 ]; then
    echo "Ошибка: требуются права root (или используйте --dry-run)" >&2
    exit 1
fi

TMP_DIR=""
BACKUP_DIR=""
BACKED_UP_LIST=""
NEW_FILES_LIST=""
APPLY_STARTED=0
UPDATE_OK=0
ROLLBACK_DONE=0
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

rollback_changes() {
    ROLLBACK_DONE=1
    set +e
    echo "ОШИБКА: сбой обновления — выполняется автоматический откат..." >&2
    if [ -n "$BACKED_UP_LIST" ] && [ -f "$BACKED_UP_LIST" ]; then
        while IFS= read -r rel; do
            [ -n "$rel" ] || continue
            if [ -e "${BACKUP_DIR}/${rel}" ] || [ -L "${BACKUP_DIR}/${rel}" ]; then
                atomic_copy_meta "${BACKUP_DIR}/${rel}" "/${rel}" || echo "WARN: не удалось откатить /${rel}" >&2
            fi
        done < "$BACKED_UP_LIST"
    fi
    if [ -n "$NEW_FILES_LIST" ] && [ -f "$NEW_FILES_LIST" ]; then
        while IFS= read -r rel; do
            [ -n "$rel" ] || continue
            rm -f -- "/${rel}" 2>/dev/null || true
        done < "$NEW_FILES_LIST"
    fi
    systemctl daemon-reload 2>/dev/null || true
    sysctl --system >/dev/null 2>&1 || true
    if [ -x /etc/wireguard/vpn-route.sh ]; then
        SKIP_RU_DOWNLOAD=1 /etc/wireguard/vpn-route.sh >/dev/null 2>&1 || true
    fi
    if [ "$NO_RESTART" -eq 0 ] && [ "${#RESTART_SVCS[@]}" -gt 0 ]; then
        local svc
        for svc in "${RESTART_SVCS[@]}"; do
            systemctl restart "$svc" 2>/dev/null || true
        done
    fi
    echo "Откат завершён. Резервная копия сохранена в: ${BACKUP_DIR:-н/д}" >&2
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
_read_env_value() {
    local file="$1"
    local target_key="$2"
    local k="" v="" found=0 result=""
    [ -f "$file" ] || return 1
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

detect_profile() {
    local val="" mem_kb=""
    if [ -f /etc/vpnpi/install.env ] && [ -r /etc/vpnpi/install.env ]; then
        val=$(_read_env_value /etc/vpnpi/install.env "VPNPI_PROFILE" || true)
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
    tmp=$(mktemp "${dir}/.vpnpi-upd.XXXXXX")
    if ! { cp -- "$src" "$tmp" && chmod "$mode" "$tmp" && chown root:root "$tmp" && mv -f -- "$tmp" "$dst"; }; then
        rm -f -- "$tmp"
        return 1
    fi
    src_sha=$(sha256_file "$src")
    dst_sha=$(sha256_file "$dst")
    if [ "$src_sha" != "$dst_sha" ]; then
        echo "Ошибка: не совпал SHA-256 после установки $dst" >&2
        return 1
    fi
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
    fi
}

require_cmd() {
    if ! command -v "$1" >/dev/null 2>&1; then
        echo "Ошибка: не найдена необходимая утилита: $1" >&2
        exit 1
    fi
}

check_conntrack_warn() {
    if ! command -v conntrack >/dev/null 2>&1; then
        echo "WARN: утилита conntrack не найдена (установите: apt-get install -y conntrack)" >&2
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
        echo "Ошибка: уже выполняется другой экземпляр update.sh" >&2
        exit 1
    fi
fi

VPNPI_PROFILE=$(detect_profile)

# Жёсткий манифест исключительно [CODE/SYSTEM] файлов
MANIFEST=(
    "opt/bot_ext.py:644"
    "opt/pi-dash.py:644"
    "opt/tg-bot.py:644"
    "etc/wireguard/vpn-route.sh:755"
    "usr/local/bin/ai-node.sh:755"
    "etc/modules-load.d/nf_conntrack.conf:644"
    "etc/sysctl.d/99-net-tune.conf:644"
    "etc/systemd/system.conf.d/10-watchdog.conf:644"
    "etc/systemd/system/AdGuardHome.service:644"
    "etc/systemd/system/pi-dash.service:644"
    "etc/systemd/system/tg-bot.service:644"
    "etc/systemd/system/xray-ai.service:644"
    "etc/systemd/system/AdGuardHome.service.d/respawn.conf:644"
    "etc/systemd/system/pi-dash.service.d/respawn.conf:644"
    "etc/systemd/system/tg-bot.service.d/respawn.conf:644"
    "etc/systemd/system/xray-ai.service.d/respawn.conf:644"
    "etc/systemd/system/tailscaled.service.d/vpn-route.conf:644"
)
if [ "$VPNPI_PROFILE" = "low-mem" ]; then
    MANIFEST+=("etc/sysctl.d/98-low-mem.conf:644")
fi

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
        echo "Ошибка pre-flight: отсутствует файл манифеста (или это симлинк): $src" >&2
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

if [ "$UPGRADE_BINS" -eq 1 ]; then
    if [ ! -f "$VERSIONS_FILE" ] || [ -L "$VERSIONS_FILE" ]; then
        echo "Ошибка: не найден файл версий: $VERSIONS_FILE" >&2
        exit 1
    fi
    ADGUARD_VERSION=$(_read_env_value "$VERSIONS_FILE" "ADGUARD_VERSION" || true)
    agh_sha_arm64=$(_read_env_value "$VERSIONS_FILE" "ADGUARD_SHA256_ARM64" || true)
    agh_sha_amd64=$(_read_env_value "$VERSIONS_FILE" "ADGUARD_SHA256_AMD64" || true)
    XRAY_VERSION=$(_read_env_value "$VERSIONS_FILE" "XRAY_VERSION" || true)
    xray_sha_arm64=$(_read_env_value "$VERSIONS_FILE" "XRAY_SHA256_ARM64" || true)
    xray_sha_amd64=$(_read_env_value "$VERSIONS_FILE" "XRAY_SHA256_AMD64" || true)

    ver_re='^v[0-9]+\.[0-9]+\.[0-9]+[A-Za-z0-9._-]*$'
    sha_re='^[0-9a-f]{64}$'
    if [[ ! "$ADGUARD_VERSION" =~ $ver_re ]] || [[ ! "$XRAY_VERSION" =~ $ver_re ]]; then
        echo "Ошибка: некорректный формат версий в versions.env" >&2
        exit 1
    fi
    for s in "$agh_sha_arm64" "$agh_sha_amd64" "$xray_sha_arm64" "$xray_sha_amd64"; do
        if [[ ! "$s" =~ $sha_re ]]; then
            echo "Ошибка: некорректный SHA-256 в versions.env" >&2
            exit 1
        fi
    done

    raw_arch=$(uname -m)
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
            echo "Ошибка: неподдерживаемая архитектура: $raw_arch (ожидалось aarch64/arm64 или x86_64/amd64)" >&2
            exit 1
            ;;
    esac

    if [ -x "$AGH_BIN" ]; then
        agh_out=$("$AGH_BIN" --version 2>/dev/null || true)
        AGH_CURR_VER=$(grep -oE 'v[0-9]+\.[0-9]+\.[0-9]+[A-Za-z0-9._-]*' <<< "$agh_out" | awk 'NR==1{print; exit}' || true)
        if [ "$AGH_CURR_VER" != "$ADGUARD_VERSION" ]; then
            NEED_AGH_UPGRADE=1
        fi
    else
        echo "WARN: $AGH_BIN не найден или не исполняем; пропуск обновления AdGuardHome" >&2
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
        echo "WARN: $XRAY_BIN не найден или не исполняем; пропуск обновления xray" >&2
    fi

    if [ "$DRY_RUN" -eq 0 ] && { [ "$NEED_AGH_UPGRADE" -eq 1 ] || [ "$NEED_XRAY_UPGRADE" -eq 1 ]; }; then
        require_cmd curl
        if [ "$NEED_AGH_UPGRADE" -eq 1 ]; then
            require_cmd tar
        fi
    fi
fi

# Сравнение SHA-256 файлов манифеста
CHANGED_ENTRIES=()
AGH_UNIT_CHANGED=0
XRAY_UNIT_CHANGED=0
REMOVE_LEGACY_98_RPI=0

for entry in "${MANIFEST[@]}"; do
    rel="${entry%%:*}"
    src="${SRC_DIR}/${rel}"
    dst="/${rel}"
    src_sha=$(sha256_file "$src")
    dst_sha=""
    if [ -f "$dst" ] && [ ! -L "$dst" ]; then
        dst_sha=$(sha256_file "$dst")
    fi
    if [ "$src_sha" != "$dst_sha" ]; then
        CHANGED_ENTRIES+=("$entry")
        case "$rel" in
            etc/systemd/system/AdGuardHome.service|etc/systemd/system/AdGuardHome.service.d/respawn.conf)
                AGH_UNIT_CHANGED=1
                ;;
            etc/systemd/system/xray-ai.service|etc/systemd/system/xray-ai.service.d/respawn.conf)
                XRAY_UNIT_CHANGED=1
                ;;
        esac
    fi
done

if [ "$VPNPI_PROFILE" = "low-mem" ]; then
    if [ -e /etc/sysctl.d/98-rpi.conf ] || [ -L /etc/sysctl.d/98-rpi.conf ]; then
        REMOVE_LEGACY_98_RPI=1
    fi
fi

TOTAL_CHANGES=$(( ${#CHANGED_ENTRIES[@]} + REMOVE_LEGACY_98_RPI + NEED_AGH_UPGRADE + NEED_XRAY_UPGRADE ))

if [ "$NO_RESTART" -eq 0 ] && [ "$TOTAL_CHANGES" -gt 0 ]; then
    RESTART_SVCS=("tg-bot" "pi-dash")
    if [ "$AGH_UNIT_CHANGED" -eq 1 ] || [ "$NEED_AGH_UPGRADE" -eq 1 ]; then
        RESTART_SVCS+=("AdGuardHome")
    fi
    if [ "$XRAY_UNIT_CHANGED" -eq 1 ] || [ "$NEED_XRAY_UPGRADE" -eq 1 ]; then
        RESTART_SVCS+=("xray-ai")
    fi
fi

echo "Источник: $SRC_DIR"
echo "Профиль:  $VPNPI_PROFILE"
if [ "$TOTAL_CHANGES" -eq 0 ]; then
    echo "Изменений нет — система уже соответствует целевому состоянию."
    check_conntrack_warn
    exit 0
fi

echo "План изменений:"
for entry in "${CHANGED_ENTRIES[@]}"; do
    rel="${entry%%:*}"
    mode="${entry##*:}"
    if [ -e "/${rel}" ] || [ -L "/${rel}" ]; then
        echo "  [UPDATE] /${rel} (root:root ${mode})"
    else
        echo "  [CREATE] /${rel} (root:root ${mode})"
    fi
done
if [ "$REMOVE_LEGACY_98_RPI" -eq 1 ]; then
    echo "  [REMOVE] /etc/sysctl.d/98-rpi.conf (заменён на 98-low-mem.conf)"
fi
if [ "$NEED_AGH_UPGRADE" -eq 1 ]; then
    echo "  [BINARY] AdGuardHome (${ARCH}): ${AGH_CURR_VER:-неизвестно} -> ${ADGUARD_VERSION}"
fi
if [ "$NEED_XRAY_UPGRADE" -eq 1 ]; then
    echo "  [BINARY] xray (${ARCH}): ${XRAY_CURR_VER:-неизвестно} -> ${XRAY_VERSION}"
fi
if [ "$NO_RESTART" -eq 1 ]; then
    echo "Рестарт служб: отключён (--no-restart)"
else
    echo "Рестарт служб: ${RESTART_SVCS[*]}"
fi

if [ "$DRY_RUN" -eq 1 ]; then
    echo "Режим --dry-run: изменения не применены."
    check_conntrack_warn
    exit 0
fi

if [ "$ASSUME_YES" -eq 0 ]; then
    if [ -t 0 ]; then
        read -r -p "Применить обновление? [y/N]: " ans
        case "${ans:-}" in
            [yY]|[yY][eE][sS]) ;;
            *)
                echo "Обновление отменено."
                exit 0
                ;;
        esac
    else
        echo "Ошибка: неинтерактивный режим; передайте --yes для подтверждения" >&2
        exit 1
    fi
fi

# Скачивание и проверка бинарников ДО любых изменений в системе
NEW_AGH_BIN=""
NEW_XRAY_BIN=""
if [ "$NEED_AGH_UPGRADE" -eq 1 ]; then
    agh_url="https://github.com/AdguardTeam/AdGuardHome/releases/download/${ADGUARD_VERSION}/${AGH_ASSET}"
    agh_tgz="${TMP_DIR}/${AGH_ASSET}"
    echo "Загрузка AdGuardHome ${ADGUARD_VERSION} (${ARCH})..."
    curl -fsSL --proto '=https' --proto-redir '=https' --connect-timeout 15 --max-time 300 -o "$agh_tgz" "$agh_url"
    agh_got_sha=$(sha256_file "$agh_tgz")
    if [ "$agh_got_sha" != "$AGH_EXPECTED_SHA" ]; then
        echo "Ошибка: SHA-256 архива AdGuardHome не совпал (ожидался $AGH_EXPECTED_SHA, получен $agh_got_sha)" >&2
        exit 1
    fi
    mkdir -p "${TMP_DIR}/agh"
    if ! tar -xzf "$agh_tgz" -C "${TMP_DIR}/agh" -- ./AdGuardHome/AdGuardHome 2>/dev/null; then
        tar -xzf "$agh_tgz" -C "${TMP_DIR}/agh" -- AdGuardHome/AdGuardHome
    fi
    NEW_AGH_BIN="${TMP_DIR}/agh/AdGuardHome/AdGuardHome"
    if [ ! -f "$NEW_AGH_BIN" ] || [ -L "$NEW_AGH_BIN" ]; then
        echo "Ошибка: в архиве AdGuardHome не найден корректный бинарник" >&2
        exit 1
    fi
    chmod 755 "$NEW_AGH_BIN"
    if ! "$NEW_AGH_BIN" --version >/dev/null 2>&1; then
        echo "Ошибка: скачанный бинарник AdGuardHome не прошёл самопроверку --version" >&2
        exit 1
    fi
fi

if [ "$NEED_XRAY_UPGRADE" -eq 1 ]; then
    xray_url="https://github.com/XTLS/Xray-core/releases/download/${XRAY_VERSION}/${XRAY_ASSET}"
    xray_zip="${TMP_DIR}/${XRAY_ASSET}"
    echo "Загрузка Xray-core ${XRAY_VERSION} (${ARCH})..."
    curl -fsSL --proto '=https' --proto-redir '=https' --connect-timeout 15 --max-time 300 -o "$xray_zip" "$xray_url"
    xray_got_sha=$(sha256_file "$xray_zip")
    if [ "$xray_got_sha" != "$XRAY_EXPECTED_SHA" ]; then
        echo "Ошибка: SHA-256 архива Xray-core не совпал (ожидался $XRAY_EXPECTED_SHA, получен $xray_got_sha)" >&2
        exit 1
    fi
    mkdir -p "${TMP_DIR}/xray"
    NEW_XRAY_BIN="${TMP_DIR}/xray/xray"
    python3 - "$xray_zip" "$NEW_XRAY_BIN" <<'PY'
import os, stat, sys, zipfile

zip_path, out_path = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(zip_path, "r") as zf:
    member = None
    for info in zf.infolist():
        norm = info.filename
        while norm.startswith("./"):
            norm = norm[2:]
        if norm == "xray":
            member = info
            break
    if member is None:
        raise SystemExit("В архиве Xray-core отсутствует файл xray")
    file_mode = member.external_attr >> 16
    if stat.S_ISLNK(file_mode):
        raise SystemExit("Запрещённая символическая ссылка xray в архиве")
    with zf.open(member, "r") as src, open(out_path, "wb") as dst:
        while True:
            chunk = src.read(65536)
            if not chunk:
                break
            dst.write(chunk)
if os.path.getsize(out_path) == 0:
    raise SystemExit("Извлечённый файл xray пуст")
PY
    chmod 755 "$NEW_XRAY_BIN"
    if ! "$NEW_XRAY_BIN" version >/dev/null 2>&1; then
        echo "Ошибка: скачанный бинарник xray не прошёл самопроверку version" >&2
        exit 1
    fi
fi

# Создание резервной копии (chmod 700)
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
: > "$BACKED_UP_LIST"
: > "$NEW_FILES_LIST"
umask "$prev_umask"

echo "Резервная копия: $BACKUP_DIR"
for entry in "${CHANGED_ENTRIES[@]}"; do
    rel="${entry%%:*}"
    backup_target_if_present "$rel"
done
if [ "$REMOVE_LEGACY_98_RPI" -eq 1 ]; then
    backup_target_if_present "etc/sysctl.d/98-rpi.conf"
fi
if [ "$NEED_AGH_UPGRADE" -eq 1 ]; then
    backup_target_if_present "opt/AdGuardHome/AdGuardHome"
fi
if [ "$NEED_XRAY_UPGRADE" -eq 1 ]; then
    backup_target_if_present "usr/local/bin/xray"
fi

# Начинаем атомарное применение (с этого момента любая ошибка запускает автооткат)
APPLY_STARTED=1

for entry in "${CHANGED_ENTRIES[@]}"; do
    rel="${entry%%:*}"
    mode="${entry##*:}"
    atomic_install_file "${SRC_DIR}/${rel}" "/${rel}" "$mode"
done

if [ "$REMOVE_LEGACY_98_RPI" -eq 1 ]; then
    rm -f -- /etc/sysctl.d/98-rpi.conf
fi

if [ "$NEED_AGH_UPGRADE" -eq 1 ]; then
    atomic_install_file "$NEW_AGH_BIN" "$AGH_BIN" "755"
fi
if [ "$NEED_XRAY_UPGRADE" -eq 1 ]; then
    atomic_install_file "$NEW_XRAY_BIN" "$XRAY_BIN" "755"
fi

systemctl daemon-reload
modprobe tcp_bbr 2>/dev/null || true
sysctl --system >/dev/null
SKIP_RU_DOWNLOAD=1 /etc/wireguard/vpn-route.sh

if [ "$NO_RESTART" -eq 0 ] && [ "${#RESTART_SVCS[@]}" -gt 0 ]; then
    for svc in "${RESTART_SVCS[@]}"; do
        echo "Перезапуск ${svc}..."
        systemctl restart "$svc"
    done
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
            echo "Ошибка: служба $svc не перешла в состояние active после перезапуска" >&2
            systemctl status --no-pager -n 10 "$svc" >&2 || true
            exit 1
        fi
        echo "  [OK] ${svc}: active"
    done
fi

UPDATE_OK=1
echo "Обновление успешно завершено. Резервная копия: $BACKUP_DIR"
check_conntrack_warn
