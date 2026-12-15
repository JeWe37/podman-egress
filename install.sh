#!/usr/bin/env bash
set -euo pipefail
umask 077
PATH=$PATH:/usr/sbin:/sbin

if (( EUID == 0 || $# == 0 )); then
    echo "Run as the rootless Podman user with one or more protected CIDRs." >&2
    exit 1
fi

for tool in jq curl cmp nft; do
    command -v "$tool" >/dev/null || { echo "Missing required command: $tool" >&2; exit 1; }
done

base=${XDG_CONFIG_HOME:-$HOME/.config}/containers
hooks=$base/oci/hooks.d/egress
dropins=$base/containers.conf.d
mkdir -p "$hooks/config" "$dropins"
tmp=$(mktemp -d "$base/.egress.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT

ref=${PODMAN_EGRESS_REF:-main}
curl -fsSL "https://raw.githubusercontent.com/JeWe37/podman-egress/$ref/podman-egress.sh" -o "$tmp/firewall.sh"
chmod 700 "$tmp/firewall.sh"

jq -n --args '{protected_cidrs: $ARGS.positional}' -- "$@" > "$tmp/networks.json"
jq -n --arg path "$hooks/firewall.sh" '{
    version: "1.0.0",
    hook: {path: $path, timeout: 15},
    when: {always: true},
    stages: ["precreate", "createContainer"]
}' > "$tmp/50-egress.json"

dirs=$(jq -cn --arg dir "$hooks" '["/usr/share/containers/oci/hooks.d", "/etc/containers/oci/hooks.d", $dir]')
printf '[engine]\nruntime = "crun"\nhooks_dir = %s\n' "$dirs" > "$tmp/90-egress.conf"

update() {
    if ! cmp -s "$tmp/$1" "$2/$1" || [[ $1 == firewall.sh && ! -x $2/$1 ]]; then
        mv -f "$tmp/$1" "$2/$1"
        echo "Installed $2/$1"
    fi
}

update firewall.sh "$hooks"
update networks.json "$hooks/config"
update 50-egress.json "$hooks"
update 90-egress.conf "$dropins"

# Retire the previous hook only after switching the registration.
rm -f -- "$hooks/firewall.py"
