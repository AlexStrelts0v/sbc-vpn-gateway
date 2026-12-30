_is_valid_ipv4() {
    local ip="$1" o1 o2 o3 o4 o
    [[ "$ip" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] || return 1
    o1="${BASH_REMATCH[1]}"
    o2="${BASH_REMATCH[2]}"
    o3="${BASH_REMATCH[3]}"
    o4="${BASH_REMATCH[4]}"
    for o in "$o1" "$o2" "$o3" "$o4"; do
        if [[ "$o" =~ ^0[0-9] ]] || [ "$o" -gt 255 ]; then
            return 1
        fi
    done
    [ "$ip" != "0.0.0.0" ] && [ "$ip" != "255.255.255.255" ]
}

_is_valid_ipv4_cidr() {
    local cidr="$1" ip prefix
    [[ "$cidr" == */* ]] || return 1
    ip="${cidr%/*}"
    prefix="${cidr#*/}"
    [[ "$prefix" =~ ^([89]|[12][0-9]|3[0-2])$ ]] || return 1
    _is_valid_ipv4 "$ip"
}
