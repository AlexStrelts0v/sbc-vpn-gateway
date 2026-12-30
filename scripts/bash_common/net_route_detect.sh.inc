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
