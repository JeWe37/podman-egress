#!/bin/bash
# Podman supplies an OCI spec at precreate and crun supplies state at createContainer.
set -euo pipefail
export LC_ALL=C
PATH=${PATH:-/usr/bin:/bin}:/usr/sbin:/sbin

die() {
    echo "Podman egress firewall: $*" >&2
    exit 1
}

precreate() {
    local path
    path=$(jq -er '
        [.linux.namespaces[] | select(.type == "network")] |
        if length == 1 then .[0].path // ""
        else error("host networking is disabled for this account") end
    ' <<< "$input")
    if [[ -n $path ]]; then
        [[ -e $path ]] || die "network namespace path does not exist"
        [[ ! $path -ef /proc/self/ns/net ]] || die "host networking is disabled for this account"
    fi

    jq -e '
        [.process.capabilities[]?[]? |
            select(IN("CAP_NET_ADMIN", "CAP_NET_RAW", "CAP_SYS_ADMIN", "CAP_SYS_MODULE", "CAP_BPF"))
        ] as $bad |
        if ($bad | length) > 0 then error("forbidden container capabilities: " + ($bad | unique | join(", ")))
        else .process.noNewPrivileges = true end
    ' <<< "$input"
}

# Produce a family-tagged bit prefix for subnet checks, including IPv6 prefixes
# that end between hex digits. Only validated numeric addresses reach nft.
network() {
    local addr=${1%/*} len=${1#*/} family width part number i bits='' left right
    local -a words tail
    [[ $1 =~ ^[0-9A-Fa-f:.]+(/[0-9]{1,3})?$ ]] || die "invalid address: $1"
    if [[ $addr == *.* ]]; then
        IFS=. read -ra tail <<< "${addr##*:}"
        [[ ${#tail[@]} == 4 && $addr != *. ]] || die "invalid IPv4 address: $1"
        for part in "${tail[@]}"; do
            [[ $part =~ ^(0|[1-9][0-9]{0,2})$ && $part -le 255 ]] || die "invalid octet: $1"
        done
        if [[ $addr == *:* ]]; then
            printf -v addr '%s:%x:%x' "${addr%:*}" "$((tail[0]*256+tail[1]))" "$((tail[2]*256+tail[3]))"
        fi
    fi

    if [[ $addr == *:* ]]; then
        family=ip6
        width=16
        if [[ $addr == *::* ]]; then
            left=${addr%%::*}
            right=${addr#*::}
            [[ $left != :* && $right != *: && $right != *::* && $right != :* ]] || die "invalid IPv6 address: $1"
            IFS=: read -ra words <<< "$left"
            IFS=: read -ra tail <<< "$right"
            (( ${#words[@]} + ${#tail[@]} < 8 )) || die "invalid IPv6 address: $1"
            while (( ${#words[@]} + ${#tail[@]} < 8 )); do words+=(0); done
            words+=("${tail[@]}")
        else
            IFS=: read -ra words <<< "$addr"
            [[ ${#words[@]} == 8 && $addr != *: ]] || die "invalid IPv6 address: $1"
        fi
    else
        family=ip
        width=8
        [[ $addr == *.* ]] || die "invalid IPv4 address: $1"
        words=("${tail[@]}")
    fi
    for part in "${words[@]}"; do
        if [[ $family == ip6 ]]; then
            [[ $part =~ ^[0-9A-Fa-f]{1,4}$ ]] || die "invalid IPv6 address: $1"
            number=$((16#$part))
        else
            number=$part
        fi
        for ((i=width-1; i>=0; i--)); do bits+=$((number >> i & 1)); done
    done
    [[ $1 == */* ]] || len=${#bits}
    len=$((10#$len))
    (( len <= ${#bits} )) || die "invalid prefix length: $1"
    [[ ${bits:len} != *1* ]] || die "host bits set: $1"
    prefix="$family:${bits:0:len}"
    match="$family daddr $addr/$len"
}

create_container() {
    local config=${BASH_SOURCE[0]%/*}/config/networks.json
    local cidrs allows cidr proto dest port extra prefix match
    local -a protected=() deny=() rules=()
    local chain='inet podman_egress output'
    rules+=("create table inet podman_egress"
            "add chain $chain { type filter hook output priority filter; policy accept; }"
            "add rule $chain ct state established,related accept")

    cidrs=$(jq -ers '
        if length != 1 then error("expected one network config") else .[0].protected_cidrs end |
        if type == "array" and length > 0 then .[]
        else error("protected_cidrs must be a nonempty list") end |
        if type == "string" and test("^[0-9A-Fa-f:./]+\\z") then .
        else error("invalid protected network") end
    ' "$config")
    while read -r cidr; do
        network "$cidr"
        protected+=("$prefix")
        deny+=("add rule $chain $match counter drop")
    done <<< "$cidrs"

    allows=$(jq -r '
        .annotations // {} | to_entries[] | select(.key | startswith("firewall.allow.")) |
        if .key == "firewall.allow." or (.value | type != "string" or test("^[ -~]+\\z") == false)
        then error("invalid firewall annotation: " + .key) else .value end
    ' <<< "$input")
    if [[ -n $allows ]]; then
        while read -r proto dest port extra; do
            proto=${proto,,}
            [[ -z $extra && $proto =~ ^(tcp|udp)$ && $port =~ ^[0-9]{1,5}$ ]] || die "expected PROTOCOL DESTINATION PORT"
            port=$((10#$port))
            (( port >= 1 && port <= 65535 )) || die "invalid port"
            network "$dest"
            local allowed=false
            for cidr in "${protected[@]}"; do
                if [[ $prefix == "$cidr"* ]]; then allowed=true; break; fi
            done
            [[ $allowed == true ]] || die "destination outside protected networks"
            rules+=("add rule $chain $match $proto dport $port counter accept")
        done <<< "$allows"
    fi
    printf '%s\n' "${rules[@]}" "${deny[@]}" | nft -f -
}

input=$(jq -ecs 'if length == 1 then .[0] else error("expected one OCI object") end')
if jq -e '.linux and .process' <<< "$input" >/dev/null; then
    precreate
elif jq -e '.status and .id' <<< "$input" >/dev/null; then
    create_container
else
    die "unexpected OCI hook input"
fi
