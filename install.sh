#!/usr/bin/env bash
set -euo pipefail
umask 077

if (( EUID == 0 || $# == 0 )); then
    echo "Run as the rootless Podman user with one or more protected CIDRs." >&2
    exit 1
fi

base=${XDG_CONFIG_HOME:-$HOME/.config}/containers
hooks=$base/oci/hooks.d/egress
dropins=$base/containers.conf.d
mkdir -p "$hooks/config" "$dropins"
tmp=$(mktemp -d "$base/.egress.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT

ref=${PODMAN_EGRESS_REF:-main}
curl -fsSL "https://raw.githubusercontent.com/JeWe37/podman-egress/$ref/podman-egress.py" -o "$tmp/firewall.py"
chmod 700 "$tmp/firewall.py"

# Quote paths and CIDRs for JSON and the TOML array.
python3 - "$tmp" "$hooks" "$@" <<'PY'
import json
from pathlib import Path
import sys

tmp, hooks = map(Path, sys.argv[1:3])
(tmp / 'networks.json').write_text(json.dumps({'protected_cidrs': sys.argv[3:]}) + '\n')
(tmp / '50-egress.json').write_text(json.dumps({
    'version': '1.0.0',
    'hook': {'path': str(hooks / 'firewall.py'), 'timeout': 15},
    'when': {'always': True},
    'stages': ['precreate', 'createContainer'],
}, indent=2) + '\n')
dirs = ['/usr/share/containers/oci/hooks.d', '/etc/containers/oci/hooks.d', str(hooks)]
(tmp / '90-egress.conf').write_text(f'[engine]\nruntime = "crun"\nhooks_dir = {json.dumps(dirs)}\n')
PY

update() {
    if ! cmp -s "$tmp/$1" "$2/$1"; then
        mv -f "$tmp/$1" "$2/$1"
        echo "Installed $2/$1"
    fi
}

update firewall.py "$hooks"
update networks.json "$hooks/config"
update 50-egress.json "$hooks"
update 90-egress.conf "$dropins"
