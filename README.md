# docker-public-firewall

Closes Docker-published ports (the E2E dashboard's `8090`, and any others you
add) to the **public internet**.

It's needed because Docker Swarm publishes ports on `0.0.0.0` and there is no
compose-level way to bind them to loopback. A plain `ufw deny` does **not** work
— Docker writes its own iptables rules and bypasses ufw / the `INPUT` chain.

## How it works

For each port in `ports.txt` the script inserts, into the `DOCKER-USER` chain
(the one chain Docker reserves for users):

```
-i <public-nic> -p <tcp|udp> -m conntrack --ctorigdstport <port> \
  -m comment --comment "docker-public-firewall" -j DROP
```

- `-i <public-nic>` — matches only traffic that **entered on the public NIC**,
  i.e. the internet. Container-to-container traffic arrives on Docker
  bridge/overlay interfaces and never matches; the host's reverse proxy reaches
  `127.0.0.1` over loopback and never traverses this chain at all.
- `--ctorigdstport <port>` — matches the _original_ destination port (the
  packet is already NAT-translated by the time it reaches `DOCKER-USER`).
- `--comment "docker-public-firewall"` — tags the rule so the next run knows
  exactly which rules it owns and can replace them without touching any
  unrelated `DOCKER-USER` rules you (or another tool) added.

It's **declarative + atomic**: each run builds the full new ruleset and applies
it with `iptables-restore --noflush` in a single transaction — the old set is
deleted and the new set inserted together, so the host is never partially
firewalled mid-run. Re-runs never duplicate; editing `ports.txt` reflects both
adds and removes.

### `ports.txt` format

One entry per line:

```text
8090            # tcp is the default
51820/udp       # explicit proto
# 5432         # comments + blank lines ignored
```

## Files

| File                             | Role                                                     |
| -------------------------------- | -------------------------------------------------------- |
| `docker-public-firewall.sh`      | applies the rules; idempotent, re-runnable               |
| `ports.txt`                      | the port list — **edit this** to add/remove ports        |
| `docker-public-firewall.service` | systemd unit — re-applies on every boot / Docker restart |

## Install (run as root on the server)

```bash
mkdir -p /opt/docker-public-firewall
cp docker-public-firewall.sh ports.txt /opt/docker-public-firewall/
chmod +x /opt/docker-public-firewall/docker-public-firewall.sh
cp docker-public-firewall.service /etc/systemd/system/

systemctl daemon-reload
systemctl enable --now docker-public-firewall.service
```

The public NIC is auto-detected from the default route. If detection fails,
pin it: uncomment `Environment=IFACE=enp41s0` in the unit, or run the script
once with `IFACE=enp41s0 /opt/docker-public-firewall/docker-public-firewall.sh`.

## Verify

```bash
systemctl status docker-public-firewall.service     # active (exited)
iptables  -nvL DOCKER-USER                           # DROP rule(s) present
ip6tables -nvL DOCKER-USER
```

Then from **another machine** — the only test that really counts:

```bash
nmap -Pn -p 8090 <server-ip>          # must be filtered/closed, not open
nmap -6 -Pn -p 8090 <server-ipv6>     # this server has a public IPv6 — check it too
```

## Add or remove a port later

Edit `ports.txt`, then:

```bash
systemctl restart docker-public-firewall
```
