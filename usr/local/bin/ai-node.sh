#!/bin/bash
set -euo pipefail
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

CFG="/etc/xray/config.json"
SVC="xray-ai.service"

usage() {
    echo "Использование: $0 {best|status [--raw]}" >&2
    exit 1
}

get_mode() {
    python3 - "$CFG" <<'PY'
import json, sys
try:
    with open(sys.argv[1], encoding="utf-8") as f:
        cfg = json.load(f)
except (OSError, json.JSONDecodeError, ValueError) as e:
    print(f"Ошибка чтения конфига {sys.argv[1]}: {e}", file=sys.stderr)
    sys.exit(1)
if not isinstance(cfg, dict):
    print(f"Ошибка формата конфига {sys.argv[1]}: ожидался JSON-объект", file=sys.stderr)
    sys.exit(1)
socks_target = ""
for rule in (cfg.get("routing") or {}).get("rules", []):
    if not isinstance(rule, dict):
        continue
    if rule.get("outboundTag") == "block" or rule.get("domain") or rule.get("ip"):
        continue
    inb = rule.get("inboundTag") or []
    out_tag = rule.get("outboundTag")
    if not out_tag:
        continue
    if "redir-in" in inb and "socks-in" in inb:
        print(out_tag)
        sys.exit(0)
    if inb == ["socks-in"] and not rule.get("domain") and not rule.get("ip") and not socks_target:
        socks_target = out_tag
print(socks_target or "unknown")
PY
}

get_redir_mode() {
    python3 - "$CFG" <<'PY'
import json, sys
try:
    with open(sys.argv[1], encoding="utf-8") as f:
        cfg = json.load(f)
except (OSError, json.JSONDecodeError, ValueError) as e:
    print(f"Ошибка чтения конфига {sys.argv[1]}: {e}", file=sys.stderr)
    sys.exit(1)
if not isinstance(cfg, dict):
    print(f"Ошибка формата конфига {sys.argv[1]}: ожидался JSON-объект", file=sys.stderr)
    sys.exit(1)
for rule in (cfg.get("routing") or {}).get("rules", []):
    if not isinstance(rule, dict):
        continue
    if rule.get("outboundTag") == "block" or rule.get("domain") or rule.get("ip"):
        continue
    inb = rule.get("inboundTag") or []
    out_tag = rule.get("outboundTag")
    if out_tag and inb == ["redir-in"] and not rule.get("domain") and not rule.get("ip"):
        print(out_tag)
        sys.exit(0)
print("")
PY
}

mode_label() {
    case "$1" in
        best) echo "Найденный (best)" ;;
        fast) echo "Быстрый (fast)" ;;
        *)    echo "Неизвестно ($1)" ;;
    esac
}

cmd="${1:-}"
[ -n "$cmd" ] || usage

case "$cmd" in
    status)
        if [ ! -r "$CFG" ]; then
            echo "Ошибка: нет прав на чтение $CFG (запустите через sudo)" >&2
            exit 1
        fi
        if [ "${2:-}" = "--raw" ]; then
            get_mode
            exit 0
        fi
        m=$(get_mode)
        rm=$(get_redir_mode)
        st=$(systemctl is-active "$SVC" 2>/dev/null) || st="inactive"
        if [ -n "$rm" ] && [ "$rm" != "$m" ]; then
            echo "Режим: $m — $(mode_label "$m") (redir-in: $rm)"
        else
            echo "Режим: $m — $(mode_label "$m")"
        fi
        echo "Служба $SVC: $st"
        ;;
    best)
        if [ "$(id -u)" -ne 0 ]; then
            echo "Ошибка: требуются права root" >&2
            exit 1
        fi
        exec python3 - "$cmd" <<'PY'
import sys
sys.path.insert(0, "/opt")
import bot_ext

mode = sys.argv[1]
ok, info = bot_ext.ai_set_mode(mode)
print(("OK: " if ok else "Ошибка: ") + str(info), file=sys.stdout if ok else sys.stderr)
sys.exit(0 if ok else 1)
PY
        ;;
    *)
        usage
        ;;
esac
