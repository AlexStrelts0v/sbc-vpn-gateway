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
