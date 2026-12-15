# podman-egress

> [!WARNING]
> This project is entirely AI-written. Review the installer and hook before running them. Test your policy before relying on it.

A minimal outbound firewall for rootless Podman. One Bash hook blocks new connections to the IP ranges you choose. Replies and traffic to other destinations pass through. No daemon or sidecar.

## Install

On Linux with Podman, crun, Bash 4.4+, jq 1.6+, nftables, curl and `cmp`, run as the **rootless Podman user**. Replace the example ranges with the networks you want to protect.

```sh
curl -fsSL https://raw.githubusercontent.com/JeWe37/podman-egress/main/install.sh | bash -s -- 10.0.0.0/8 fd00::/8
```

The same command upgrades the old Python hook. This selects crun and enables the hook for **all new containers of this user** via `~/.config/containers/containers.conf.d/90-egress.conf`. Rerun with the full list to change ranges. Restart any active Podman API service using the systemd manager that runs it, then recreate affected containers.

## Allow an exception

Add a named rule under `[Container]` in a Quadlet, or pass the same key and value to `podman run --annotation`. Use TCP or UDP, an IP or subnet inside a protected range, and one port.

```ini
Annotation="firewall.allow.db=tcp 10.0.0.5 5432"
```

Podman’s `precreate` stage rejects host networking and unsafe capabilities and sets `noNewPrivileges`. In `createContainer`, the hook applies nftables rules inside the container’s network namespace before the app starts. Invalid rules stop startup. Use one network namespace per container. Anyone controlling the Podman account or socket can bypass the policy.

The idea comes from Jean Rabault’s [Firewall a podman container](https://jerabaul29.github.io/jekyll/update/2025/10/17/Firewall-a-podman-container.html). In [Podman discussion #27099](https://github.com/podman-container-tools/podman/discussions/27099), a maintainer explains why custom firewall rules are outside Podman’s scope and suggests OCI hooks.
