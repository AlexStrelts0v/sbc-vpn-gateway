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
