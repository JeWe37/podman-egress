#!/usr/bin/python3
"""Apply the container's outbound nftables policy before its entrypoint runs."""

import ipaddress
import json
from pathlib import Path
import re
import subprocess
import sys


CONFIG = Path(__file__).with_name('config') / 'networks.json'
NETNS = Path('/proc/self/ns/net')
ALLOW = 'firewall.allow.'
TABLE = 'podman_egress'
FORBIDDEN_CAPABILITIES = {
    'CAP_NET_ADMIN', 'CAP_NET_RAW', 'CAP_SYS_ADMIN', 'CAP_SYS_MODULE', 'CAP_BPF',
}


def network(value):
    if not isinstance(value, str) or '%' in value:
        raise ValueError(f'expected an unscoped IP address or CIDR, got {value!r}')
    return ipaddress.ip_network(value)


def protected_networks(path):
    config = json.loads(path.read_text())
    cidrs = config['protected_cidrs']
    if not isinstance(cidrs, list) or not cidrs:
        raise ValueError('protected_cidrs must be a nonempty list')
    return [network(cidr) for cidr in cidrs]


def destination_match(cidr):
    family = 'ip' if cidr.version == 4 else 'ip6'
    return f'{family} daddr {cidr}'


def ruleset(annotations, protected):
    chain = f'inet {TABLE} output'
    rules = [
        f'create table inet {TABLE}',
        f'add chain {chain} {{ type filter hook output priority filter; policy accept; }}',
        f'add rule {chain} ct state established,related accept',
    ]
    for key, value in annotations.items():
        if not key.startswith(ALLOW):
            continue
        parts = value.split()
        if not key[len(ALLOW):] or len(parts) != 3:
            raise ValueError(f'{key}: expected PROTOCOL DESTINATION PORT and a rule name')
        protocol, destination, port = parts
        protocol = protocol.lower()
        if protocol not in ('tcp', 'udp') or not re.fullmatch(r'[0-9]{1,5}', port) or not 1 <= int(port) <= 65535:
            raise ValueError(f'{key}: expected tcp or udp and a port from 1 to 65535')
        cidr = network(destination)
        if not any(cidr.version == allowed.version and cidr.subnet_of(allowed) for allowed in protected):
            raise ValueError(f'{key}: destination outside protected networks')
        rules.append(f'add rule {chain} {destination_match(cidr)} '
                     f'{protocol} dport {int(port)} counter accept')
    rules.extend(f'add rule {chain} {destination_match(cidr)} counter drop' for cidr in protected)
    return '\n'.join(rules) + '\n'


def precreate(spec):
    namespace = next((entry for entry in spec['linux'].get('namespaces', [])
                      if entry['type'] == 'network'), None)
    if namespace is None or (namespace.get('path') and NETNS.samefile(namespace['path'])):
        raise ValueError('host networking is disabled for this account')

    process = spec['process']
    capabilities = {cap for caps in process.get('capabilities', {}).values() for cap in caps}
    forbidden = capabilities & FORBIDDEN_CAPABILITIES
    if forbidden:
        raise ValueError(f'forbidden container capabilities: {", ".join(sorted(forbidden))}')
    process['noNewPrivileges'] = True
    json.dump(spec, sys.stdout)


def create_container(state):
    annotations = state.get('annotations', {})
    rules = ruleset(annotations, protected_networks(CONFIG))
    subprocess.run(['/usr/sbin/nft', '-f', '-'], input=rules, text=True, check=True)


def main():
    # Podman passes the proposed OCI spec. crun passes the container state.
    data = json.load(sys.stdin)
    if 'linux' in data and 'process' in data:
        precreate(data)
    elif 'status' in data and 'id' in data:
        create_container(data)
    else:
        raise ValueError('unexpected OCI hook input')


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.CalledProcessError) as error:
        sys.exit(f'Podman egress firewall: {error}')
