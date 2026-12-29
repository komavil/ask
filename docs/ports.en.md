# ASK — Ports and network flows

ASK is a single executable (Windows, Linux) whose web UI listens on 127.0.0.1:8137 by default: nothing is reachable from the network unless --lan is given (and --lan requires an ASK_TOKEN). Every other flow is a probe the administrator starts towards their own targets (restricted by ASK_ALLOWED_NETS) plus a few optional HTTPS downloads.

## Flow table

| Source | Destination | Port | Protocol | Direction | Service | Required | Encrypted | Default | Where to change it |
|---|---|---|---|---|---|---|---|---|---|
| Browser (same machine) | ASK 127.0.0.1 | 8137 | TCP | local | web UI + API (HTTP) | yes | no (loopback) | 8137; double-click: fallback 8080, 8200, 8888, 8090, 9137, then any free port | ask serve -p PORT; service: System › Service (port) |
| Network browser | ASK 0.0.0.0 | 8137 | TCP | inbound | web UI (--lan mode, token required) | optional | no (HTTP): put a TLS proxy in front | off | ask serve --lan -p PORT + ASK_TOKEN; ASK_ALLOWED_HOSTS |
| Browser | TLS reverse proxy | 443 | TCP | inbound | web UI over HTTPS (container) | optional | yes | 443 | proxy configuration |
| ASK workstation | Targets (hosts, routers) | — | ICMP | outbound | ping, continuous ping, duplicate ping (loop) | optional | no | echo request / reply | Linux without root: sysctl net.ipv4.ping_group_range |
| ASK workstation | Targets (hosts, routers) | 33434-34433 | UDP | outbound | traceroute (Linux); ICMP "time exceeded" / "port unreachable" replies | optional | no | 33434 + probe number | fixed |
| ASK workstation | Targets (hosts, routers) | — | ICMP | outbound | traceroute (Windows, like tracert); "where does it block" on Windows | optional | no | echo with increasing TTL | fixed |
| ASK workstation | Targets (hosts, routers) | 1-65535 | TCP | outbound | "where does it block" (Linux: SYN with increasing TTL) | optional | no | entered | Network › Where does it block |
| ASK workstation | Targets (hosts, routers) | 1-65535 | TCP | outbound | port test (full connect); scheduled check s_port_port | optional | no | entered | Network › Port; Summary |
| ASK workstation | Workstation's DNS servers | 53 | TCP+UDP | outbound | A/AAAA/PTR resolution (system resolver; TCP when truncated) | optional | no | 53 | network adapter DNS |
| ASK workstation | Switches, routers | 161 | UDP | outbound | SNMP v2c: scan, MAC port, health, STP, loop, map | optional | no (cleartext community) | 161 | fixed |
| ASK workstation | Switches, routers | 22 | TCP | outbound | LLDP/CDP map over SSH (system ssh / plink) | optional | yes | 22 | fixed (standard port) |
| ASK workstation | Local segment (broadcast) | 50137 | UDP | outbound | loop probe: broadcast 255.255.255.255, listens on the same port | optional | no | 50137 | Switching › Loop (port) |
| ASK workstation | Local segment (broadcast) | 67 | UDP | outbound | DHCP detection: DHCPDISCOVER (giaddr = workstation) | optional | no | 67 | fixed; administrator rights |
| DHCP servers | ASK workstation | 67 | UDP | inbound | DHCPOFFER sent back as unicast to the workstation | optional | no | 67 | fixed |
| Access switch | ASK workstation | — | — | inbound | LLDP / CDP (Ethernet frames, layer 2: no IP port; Linux, NET_RAW) | optional | no | passive listening | Discovery › Interface |
| ASK workstation (DC or RSAT) | Domain controllers | 135, 49152-65535 | TCP | outbound | RPC: repadmin, dcdiag, nltest, DHCP cmdlets | for the AD pages | Kerberos-authenticated, RPC encryption depends on the command | 135 + Windows dynamic range | Windows side (netsh int ipv4 set dynamicport) |
| ASK workstation (DC or RSAT) | Domain controllers | 9389 | TCP | outbound | ADWS: Get-ADDomainController, Get-ADObject (unreplicated objects) | for the AD pages | yes | 9389 | fixed |
| ASK workstation (DC or RSAT) | Domain controllers | 5985 | TCP | outbound | WinRM (Get-CimInstance): diagnostic DNS, time, logs, disk, DFSR | for the AD diagnostic | yes (Kerberos) | 5985 | fixed |
| ASK workstation (DC or RSAT) | Domain controllers | 445 | TCP | outbound | SMB: \\DC\SYSVOL ACL; port check | for the AD diagnostic | depends on SMB signing / encryption | 445 | fixed |
| ASK workstation (DC or RSAT) | Domain controllers | 389, 88, 3268 | TCP | outbound | diagnostic "ports" check (Test-NetConnection): LDAP, Kerberos, GC | optional | connect only (no data) | fixed list 135, 389, 88, 445, 3268 | fixed |
| ASK workstation | SMTP relay | 25 / 587 / 465 | TCP | outbound | summary and alert email | optional | ssl=1: STARTTLS (587) or TLS (465); ssl=0: cleartext | 25 | System › General (smtp, smtp_port, ssl) |
| ASK workstation | api.github.com | 443 | TCP | outbound | update check: latest release of the repository (no data sent) | optional | yes | only with consent (asked on first start: every 24 h) or the "Check now" button | System › Update (automatic check); empty update_repo= in the configuration file = no call |
| ASK workstation | github.com, objects.githubusercontent.com, release-assets.githubusercontent.com | 443 | TCP | outbound | download of the new version and SHA256SUMS (redirects limited to these hosts) | optional | yes | only on a click on "Download and install" | System › Update |
| ASK workstation | download.db-ip.com, www.wireshark.org | 443 | TCP | outbound | offline GeoIP/ASN (DB-IP Lite) and MAC vendor (manuf) databases | optional | yes | on demand; monthly if geoip_auto / oui_auto | System › Databases |
| ASK workstation | Hypervisors (ESXi, vCenter, Proxmox, Hyper-V) | * | TCP | outbound | deployment with ansible-playbook (deploy/ folder shipped separately) | optional | per playbook | ports set by the playbooks | deploy/ folder playbooks |
| Shared network clients | ASK workstation (Windows ICS) | 67 | UDP | inbound | DHCP served by Windows (automatic sharing) | optional | no | 67 | Discovery › Sharing (mode) |
| Shared network clients | ASK workstation (Windows ICS) | 53 | UDP | inbound | Windows DNS proxy (automatic sharing) | optional | no | 53 | Discovery › Sharing (mode) |
| Shared network clients | Internet | 1-65535 | TCP+UDP | outbound | traffic translated (ICS NAT or WinNAT) through the WAN adapter | optional | the clients' own | — | Discovery › Sharing |

### Notes

- Without --lan, ASK only listens on 127.0.0.1: no inbound rule is needed. With --lan, the server refuses to start without ASK_TOKEN; ASK_ALLOWED_HOSTS filters the Host header.
- ASK_ALLOWED_NETS (comma-separated CIDRs) restricts every probe (ping, traceroute, port, SNMP, SSH); empty = no restriction (admin workstation).
- The Active Directory pages run the Windows tools (repadmin, dcdiag, nltest, ActiveDirectory module) from a DC or an RSAT workstation: the AD flows are those of these tools.
- Connection sharing (Windows) configures ICS or WinNAT: DHCP, DNS and NAT are then served by Windows, not by ASK.
- In a container: unprivileged ping = sysctl net.ipv4.ping_group_range on the host; LLDP/CDP listening needs NET_RAW; DHCP detection needs port 67 (privileged).
- Version 1 (nettool) uses the same ports (8137, 33434, 50137, 67, 161).

## Deployment diagrams

### Admin workstation (Windows or Linux), network and switches

Typical use: double-click, UI on 127.0.0.1:8137, probes towards the targets.

![Admin workstation (Windows or Linux), network and switches](images/ports-poste-en.svg)

### Active Directory pages: ASK on a DC or an RSAT workstation

The flows are those of the Windows tools ASK runs (repadmin, dcdiag, nltest, PowerShell).

![Active Directory pages: ASK on a DC or an RSAT workstation](images/ports-ad-en.svg)

### Network mode (--lan) or container behind a TLS reverse proxy

ASK_TOKEN required, ASK_ALLOWED_HOSTS and ASK_ALLOWED_NETS recommended.

![Network mode (--lan) or container behind a TLS reverse proxy](images/ports-lan-en.svg)

### Connection sharing (Windows) and deployment

The workstation shares its WAN adapter with the Ethernet adapter; Windows serves DHCP, DNS and NAT.

![Connection sharing (Windows) and deployment](images/ports-partage-en.svg)

## Firewall rules (appendix)

### Windows (administrator PowerShell): --lan mode and probes

```powershell
# UI in --lan mode, from the admin network only
New-NetFirewallRule -DisplayName 'ASK 8137' -Direction Inbound -Protocol TCP -LocalPort 8137 -RemoteAddress 192.0.2.0/24 -Action Allow
# DHCP detection: DHCPOFFER replies to the workstation's port 67
New-NetFirewallRule -DisplayName 'ASK DHCP 67' -Direction Inbound -Protocol UDP -LocalPort 67 -Action Allow
# Loop probe: broadcast coming back on 50137
New-NetFirewallRule -DisplayName 'ASK loop 50137' -Direction Inbound -Protocol UDP -LocalPort 50137 -RemoteAddress LocalSubnet -Action Allow
# Traceroute / ping: ICMP replies (time exceeded, unreachable, echo reply)
New-NetFirewallRule -DisplayName 'ASK ICMP' -Direction Inbound -Protocol ICMPv4 -IcmpType 0,3,11 -Action Allow
```

### Linux, nftables: --lan mode and probes

```sh
nft add rule inet filter input ip saddr 192.0.2.0/24 tcp dport 8137 accept   # --lan UI
nft add rule inet filter input udp dport 67 accept                           # DHCPOFFER (DHCP detection)
nft add rule inet filter input udp dport 50137 accept                        # loop probe
# unprivileged ping (ICMP "DGRAM" socket) for the user's group
sysctl -w net.ipv4.ping_group_range='0 2147483647'
```

### Domain controllers: inbound flows from the ASK workstation

```powershell
$ask = '192.0.2.10'   # ASK workstation (RSAT)
New-NetFirewallRule -DisplayName 'ASK to DC (TCP)' -Direction Inbound -Protocol TCP -LocalPort 135,389,88,445,3268,5985,9389 -RemoteAddress $ask -Action Allow
New-NetFirewallRule -DisplayName 'ASK to DC (dynamic RPC)' -Direction Inbound -Protocol TCP -LocalPort RPC -RemoteAddress $ask -Action Allow
```

_Page generated by tools/docs/schema-ports.py from tools/docs/ports_data.py._
