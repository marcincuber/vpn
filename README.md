# WireGuard Client Manager for Ubuntu 26.04

[`wg-add-client.sh`](./wg-add-client.sh) is a Bash script for managing IPv4 clients on an existing WireGuard server. It generates keys, assigns an available VPN address, and updates both `wg0.conf` and the running `wg0` interface. You can add or revoke a peer without restarting WireGuard.

If you're setting up a new server, start with [Set Up Your Own WireGuard VPN Server on Ubuntu 26.04](https://medium.com/@marcincuber/set-up-your-own-wireguard-vpn-server-on-ubuntu-26-04-c2234c3e2087) by Marcin Cuber. You can skip the manual client creation steps. Complete the server setup, IP forwarding, NAT and firewall configuration before connecting a client.

[Quick start](#quick-start) · [Requirements](#server-requirements) · [Commands](#command-reference) · [Network detection](#network-and-endpoint-detection) · [Client files](#client-files-and-settings) · [List](#list-clients) · [Remove](#remove-a-client) · [Recovery](#backups-and-recovery) · [Troubleshooting](#troubleshooting)

## Quick start

Run these commands on the VPN server from the directory containing `wg-add-client.sh`.

```bash
sudo apt update
sudo apt install -y wireguard-tools iproute2 curl qrencode
sudo install -m 0755 wg-add-client.sh /usr/local/bin/wg-add-client
```

Inspect the network and preview the first client.

```bash
wg-add-client --help
sudo wg-add-client info
sudo wg-add-client add client1 --dry-run
```

Check the proposed endpoint and VPN address. If they look right, create the client and scan the QR code in the WireGuard app.

```bash
sudo wg-add-client add client1 --qr
sudo wg-add-client list
```

Omit `--qr` to create the files without displaying a QR code. If you already created `client1` while following the article, choose a new name such as `client2`.

> [!WARNING]
> The QR code and client profile contain the client's private key. Display them only in a trusted terminal. Keep keys, profiles, server configurations, backups and QR screenshots out of Git.

## Server requirements

The script uses Bash, standard Ubuntu utilities including `flock`, and WireGuard's `wg` command. Network detection uses `ip` and may use `curl`. QR output requires `qrencode`.

| Requirement | Expected configuration |
| --- | --- |
| Interface | `wg0`, managed by `wg-quick` |
| Server configuration | `/etc/wireguard/wg0.conf` with one `PrivateKey`, one `ListenPort` and one IPv4 interface address with a subnet, such as `10.0.0.1/24` |
| Server public key | `/etc/wireguard/server.pub` must match the private key in `wg0.conf` |
| Permissions | Root owns the directory and input files. Group and other users must have no write access. Use regular files and avoid symlinks. |
| Network | Clients must be able to reach the public WireGuard UDP port. Internet access through the VPN also requires forwarding and suitable firewall and NAT rules. |

Check the server without printing its private key.

```bash
sudo ls -ld /etc/wireguard
sudo ls -l /etc/wireguard/wg0.conf /etc/wireguard/server.pub
sudo wg show interfaces
sudo systemctl status wg-quick@wg0
```

If `wg0` is offline, the script can still update the saved configuration. Start the service when ready. To start it now and enable it at boot, run the following command.

```bash
sudo systemctl enable --now wg-quick@wg0
```

## Command reference

| Task | Command |
| --- | --- |
| Show usage | `wg-add-client --help` |
| Detect the outbound interface and IPv4 addresses | `sudo wg-add-client info` |
| Preview a new client | `sudo wg-add-client add laptop --dry-run` |
| Add a client | `sudo wg-add-client add laptop` |
| Add a client using the original shorthand | `sudo wg-add-client laptop` |
| Create a mobile profile and display its QR code | `sudo wg-add-client add phone --qr` |
| Specify a DNS name and external UDP port | `sudo wg-add-client add tablet --endpoint vpn.example.com:443` |
| Force fresh endpoint detection | `sudo wg-add-client add tablet --endpoint auto` |
| List saved and live peers | `sudo wg-add-client list` |
| Preview removal | `sudo wg-add-client remove laptop --dry-run` |
| Revoke a client and delete its files | `sudo wg-add-client remove laptop` |

Choose a unique name of 1–64 characters. Start with a letter or digit and use only letters, digits, underscores and hyphens. The names `server` and `wg0` are reserved. Use the explicit `add` command for names that match a command, such as `sudo wg-add-client add list`.

The examples show alternatives. Running both forms of `add` with the same name triggers the duplicate check. Use `--qr` and `--dry-run` separately.

## Network and endpoint detection

```bash
sudo wg-add-client info
```

Example output for a server behind NAT follows. The public address is an illustrative placeholder.

```text
Primary interface: eth0
Source IPv4:       192.168.1.100
Public IPv4:       203.0.113.10
```

The script asks Linux which route it would use to reach `1.1.1.1`. The route identifies the outbound interface and source IPv4 address. On a server with multiple uplinks, this is the route to that destination.

If the source address appears public, the script uses it directly. Otherwise, it can query [ipify](https://www.ipify.org/) over HTTPS through the detected interface. The service sees the outbound public IP address. The request contains no WireGuard keys or profiles.

When you add a client, the script chooses its endpoint in this order.

1. Use an explicit `--endpoint HOST[:PORT]`. Omit the port to use the server's `ListenPort`. Use `--endpoint auto` to force detection instead.
2. With no override, reuse the single distinct endpoint found in trusted `.config` profiles for this server.
3. If no endpoint is known, try network detection. If detection fails or existing profiles disagree, the script prompts in an interactive terminal. For unattended runs, specify the endpoint explicitly.

An explicit hostname or IPv4 address skips the external lookup for that client. An add preview can still perform network detection. Existing client profiles stay unchanged.

> [!IMPORTANT]
> The public address used for outbound traffic may differ from the address clients must reach. If a router forwards public UDP port `443` to the server's UDP port `51820`, use `--endpoint vpn.example.com:443` with your real DNS name. The script leaves firewall rules, port forwarding and `PostUp`/`PostDown` hooks unchanged.

## Client files and settings

For `client1`, the script creates three root-only files under `/etc/wireguard` with mode `0600`.

| File | Contents |
| --- | --- |
| `client1.key` | Client private key |
| `client1.pub` | Client public key used to identify the peer |
| `client1.config` | Complete client profile, including its private key |

The script allocates the first available host address in the server subnet. It skips the network and broadcast addresses, the server address, saved and live peer routes, and IPv4 addresses in matching client profiles. For a server at `10.0.0.1/24` with no existing clients, the first allocation is `10.0.0.2/32`.

### Example client profile

The example uses placeholders. The script fills in the actual keys and endpoint.

```ini
[Interface]
Address = 10.0.0.2/32
PrivateKey = <client-private-key>
DNS = 1.1.1.1

[Peer]
PublicKey = <server-public-key>
Endpoint = vpn.example.com:51820
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25
```

The default route covers all IPv4 traffic. IPv6 traffic may continue outside the tunnel. To customise future profiles, edit `dns`, `routes` or `keepalive` near the top of the script and repeat the installation command.

### Matching server entry

The script appends a labelled peer to `/etc/wireguard/wg0.conf`.

```ini
# Client: client1
[Peer]
PublicKey = <client-public-key>
AllowedIPs = 10.0.0.2/32
```

### Import and verify

On a phone, use the WireGuard app's QR scanner. To display the QR code for an existing client again, run this command in a private terminal.

```bash
sudo qrencode -t ansiutf8 -r /etc/wireguard/client1.config
```

For a desktop client, transfer only the client profile over a secure channel. If the application requires a `.conf` extension, rename the copy on the client to `client1.conf`. Keep the server-side filename unchanged.

Activate the tunnel and generate traffic from the client. Check the latest handshake and traffic counters on the server.

```bash
sudo wg show wg0
sudo wg show wg0 latest-handshakes
sudo wg show wg0 transfer
```

## List clients

```bash
sudo wg-add-client list
```

Example output with abbreviated public keys follows. The actual command prints the full public keys.

```text
wg0 (running)
CLIENT     SAVED  LIVE   ALLOWED_IPS    FILES           PUBLIC_KEY
client1    yes    yes    10.0.0.2/32    key,pub,config  xK7a...
client2    yes    no     10.0.0.3/32    key,pub,config  bN9d...
-          no     yes    10.0.0.4/32    -               mP2f...
```

| Column | Meaning |
| --- | --- |
| `CLIENT` | Name matched from a peer comment or local client files. A dash means unnamed. `(conflict)` means the mappings disagree. |
| `SAVED` | The public key appears in `wg0.conf`. |
| `LIVE` | The running interface has this peer. Check the latest handshake separately to assess recent connectivity. |
| `ALLOWED_IPS` | Saved routes when available, otherwise live routes. |
| `FILES` | Which of the named client's `.key`, `.pub` and `.config` files exist. |
| `PUBLIC_KEY` | Full peer public key, usable for removal even when the client is unnamed. |

A client with both `SAVED` and `LIVE` set to `no` can still have a local profile associated with the server.

## Remove a client

> [!WARNING]
> Removal takes effect immediately without a confirmation prompt. Preview the target first. Removing the client you are using to administer the server can disconnect your session.

```bash
sudo wg-add-client remove client1 --dry-run
```

Check the public key and file paths in the preview. When they match the intended client, revoke access and verify the result.

```bash
sudo wg-add-client remove client1
sudo wg-add-client list
```

For an unnamed peer, copy its **full public key** from `list` and replace the placeholder below. After checking the preview, repeat the command without `--dry-run`.

```bash
sudo wg-add-client remove 'FULL_CLIENT_PUBLIC_KEY' --dry-run
```

The script removes the matching peer from `wg0.conf` and the running interface wherever it exists. It deletes the matching local `.key`, `.pub` and `.config` files when it can identify their owner. It refuses conflicting identities or mismatched keys. An address becomes available again when no remaining peer or profile reserves it.

Copies on phones, laptops and external backups remain on those devices. Remove those copies separately if needed.

## Backups and recovery

The script serialises changes with a file lock. When it changes `wg0.conf`, it keeps the previous server configuration in `/etc/wireguard/wg0.conf.wg-add-client.bak`. The next successful configuration change replaces that backup.

The backup contains the server's private key and may include a revoked peer. Restoring it can reauthorise that peer. It does **not** recover deleted client private keys or profiles.

If a live update fails, the script attempts to restore the previous configuration and client files. If it reports that manual recovery is required, inspect the paths printed in the error before retrying. Avoid editing `wg0.conf` or restarting the service during a client update.

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| Client already exists | Run `sudo wg-add-client list` and check the existing files. Choose a unique device name. |
| No unique endpoint or detection failed | Run `ip -4 route get 1.1.1.1` and check outbound HTTPS access. Supply `--endpoint` explicitly if needed. |
| Key or port mismatch | Compare `sudo wg show wg0 public-key` with `sudo cat /etc/wireguard/server.pub`. Check `sudo wg show wg0 listen-port` against the configured port. |
| No free IPv4 addresses | Check for stale profiles and broad peer routes that cover the client subnet. |
| QR code unavailable | Install `qrencode` and use an interactive terminal. A saved profile can be displayed again without creating a new client. |
| No recent handshake | Check that the client is active, the endpoint resolves correctly, and the UDP port is reachable through the router and firewalls. |
| Handshake succeeds but internet access fails | Check `sysctl net.ipv4.ip_forward`, forwarding rules, DNS and the NAT interface against `wg-add-client info`. |
| Client name or key conflict | Compare the peer comments and client public keys before retrying removal. Keep private keys out of logs and issue reports. |

For service diagnostics, run the following commands on the server.

```bash
sudo systemctl status wg-quick@wg0
sudo journalctl -u wg-quick@wg0 -n 50 --no-pager
ip addr show wg0
ip -4 route
```

## References

- [Ubuntu 26.04 WireGuard server setup by Marcin Cuber](https://medium.com/@marcincuber/set-up-your-own-wireguard-vpn-server-on-ubuntu-26-04-c2234c3e2087)
- [WireGuard Quick Start](https://www.wireguard.com/quickstart/)
- [WireGuard command reference](https://man7.org/linux/man-pages/man8/wg.8.html)
- [wg-quick configuration reference](https://man7.org/linux/man-pages/man8/wg-quick.8.html)
