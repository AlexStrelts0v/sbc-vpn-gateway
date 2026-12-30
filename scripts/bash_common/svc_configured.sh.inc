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
