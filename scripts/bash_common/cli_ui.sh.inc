_trim_reply() {
    local LC_ALL=C v="${1-}"
    v="${v//$'\r'/}"
    v="${v//[[:cntrl:]]/}"
    v="${v#"${v%%[![:space:]]*}"}"
    v="${v%"${v##*[![:space:]]}"}"
    printf '%s' "$v"
}
