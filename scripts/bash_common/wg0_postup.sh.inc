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
