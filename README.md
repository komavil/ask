<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo/ask-logo-sombre.svg">
    <img src="docs/logo/ask-logo-clair.svg" alt="ASK" width="240">
  </picture>
</p>

# ASK — Admin Survival Kit

A self-contained network and Active Directory toolbox for administrators, in a **single executable** for Windows and
Linux: run it, a local web interface opens. No installer, no runtime, no system library to deploy.

> **Artificial intelligence is amazing — don't trust it.** ASK was written with the help of an AI: for all its talents,
> it sometimes gets things wrong, exactly like humans do. Check your backups 😊
>
> **L'intelligence artificielle est formidable, ne lui faites pas confiance.** ASK a été écrit avec l'aide d'une IA :
> malgré tous ses talents, elle se trompe parfois, exactement comme les humains. Vérifiez vos sauvegardes 😊

**Current version: 0.0.1-alpha**, the first public alpha: expect rough edges.

## Download

<https://github.com/komavil/ask/releases/latest>, with `SHA256SUMS`:

| System | File | Install |
|---|---|---|
| Windows 10/11, Windows Server (x64) | `ask-<version>-windows-x64.exe` | nothing to install: run it |
| Debian 12+ / Ubuntu 22.04+ (amd64) | `ask_<version>_amd64.deb` | `sudo apt install ./ask_<version>_amd64.deb`, then `ask` |

Check the downloads: `sha256sum -c SHA256SUMS --ignore-missing` (Linux) or `Get-FileHash -Algorithm SHA256 <file>`
(Windows). The Windows executable is not code-signed: SmartScreen may show *More info › Run anyway* on first launch.

## Features

| Area | What it does |
|---|---|
| Network tests | Real ICMP ping (continuous or N), TCP port test, real traceroute with reverse DNS, offline GeoIP/ASN per hop, "where is it blocked?" (TCP SYN traceroute towards a port), DNS / reverse DNS |
| Layer 2 | Broadcast loop probe, duplicate-ping loop detection, SNMP loop localisation (STP changes, broadcast storms, MAC flapping), rogue DHCP server detection |
| Switches (SNMP v2c) | Find the switch port of a MAC address, port health (errors/CRC, half-duplex, slow links), spanning-tree state, SNMP range scan (vendor, model) |
| Discovery | Local interfaces, LLDP/CDP capture (switch, port, VLANs, MTU), gateway, neighbours with MAC vendor (offline OUI database), interface configuration (IP/mask/gateway/MTU/VLAN) and saved profiles |
| Network map | LLDP/CDP topology over SSH (`show lldp/cdp neighbors detail`) or SNMP (LLDP-MIB, CISCO-CDP-MIB, IF-MIB, Q-BRIDGE-MIB): nodes, faceplates, port-to-port links |
| Active Directory | Replication topology (`repadmin`), replication root-cause diagnosis (DNS, time skew, ports, USN rollback, tombstone, SYSVOL/NETLOGON, SYSVOL ACL, DFSR, disk, secure channel), objects/DNS/DHCP not replicated everywhere (with tombstones), whitelisted repair actions with live output |
| Monitoring | Scheduled checks with e-mail summaries and immediate alerts on new problems (native SMTP, STARTTLS/TLS) |
| Windows | Internet connection sharing (ICS or manual NAT), runs as a Windows service |
| Deployment | Launches Ansible playbooks from a `deploy/` folder with live output |

IPv4 only. Active Directory features run on a domain controller (or with RSAT); elsewhere they offer a demo mode.

### Web interface

A dark, dense interface, written in Rust (Leptos, compiled to WebAssembly) and embedded in
the executable: side navigation in seven groups (Network, Switching, Discovery, Active Directory, Deployment, Reports,
System), an overview page with a search box (IP, MAC, host or DC name → the right tool), live results (Server-Sent
Events), long-running tasks that keep going when you change page and can be stopped from the task list, a run log of
every tool execution, French and English. Every screen has an **Example** button that loads sample data (RFC 5737
addresses, `*.example` names), so the interface can be explored on any machine.


## Usage

```text
ask                                     open the web interface (double-click)
ask serve [-p PORT] [--lan]             web interface (--lan: listen on the network, ASK_TOKEN required)
ask install-service [-p PORT] [--lan] [--account DOMAIN\account] [--password-stdin]
ask uninstall-service
ask ping  <host> [-c N | -t] [-w SEC] [-i SEC]
ask port  <host> <port> [-w SEC]
ask trace <host> [-m MAX] [-q N] [-w SEC] [-n]
ask --version
```

Default port: 8137, bound to `127.0.0.1`.

### Environment

| Variable | Purpose |
|---|---|
| `ASK_TOKEN` | Access token. Mandatory with `--lan`. Browser: login form → session cookie; scripts: `Authorization: Bearer <token>` |
| `ASK_ALLOWED_HOSTS` | Comma-separated DNS names accepted in the `Host` header (reverse proxy name). IP literals and `localhost` are always accepted |
| `ASK_ALLOWED_NETS` | Comma-separated CIDRs: only these targets may be probed |
| `ASK_CONFIG` | Configuration file (default `%ProgramData%\ASK\config.txt` on Windows, `$ASK_DATA/config.txt`, else `./ask-config.txt`) |
| `ASK_DATA` | Folder for the offline databases (GeoIP, OUI) |
| `ASK_DEPLOY_DIR` | Folder containing the Ansible `deploy_*.yml` playbooks |
| `ASK_SERVICE_PASSWORD` | Service account password for `install-service` (never on the command line) |

### Privileges

| Feature | Linux | Windows |
|---|---|---|
| Ping, traceroute | unprivileged ICMP sockets (`net.ipv4.ping_group_range`) | ICMP API, no admin |
| LLDP/CDP capture | `CAP_NET_RAW` | not available (needs a capture driver) |
| DHCP detection | root / `CAP_NET_BIND_SERVICE` (UDP 67) | administrator |
| Interface configuration, sharing, service | root | administrator |

## Updates

**System › Update** shows the installed version, the latest release of the repository with its notes, and the
**Check now** and **Download and install** buttons.

- **Consent first**: on the first start ASK asks whether it may check for a new version at startup and every 24 hours;
  until you answer, nothing is sent. The choice can be changed on the same page at any time.
- **Source**: the GitHub releases of `komavil/ask` (anonymous, no data sent). Another repository:
  `update_repo=owner/repo` in the configuration file; `update_repo=` (empty) turns every update call off.
- **Checked download**: the file of this platform (`ask-<version>-windows-x64.exe`, or `ask_<version>_amd64.deb` when
  ASK was installed from the package; a Linux executable built by hand is not updated, the page links to the release) and the
  `SHA256SUMS` of the same release; a missing line or a different checksum refuses the update.
- **Safe replacement**:
  - executable started by hand (Windows): the old file is kept as `ask.exe.old`, the new one is
    put in place and started on the same port; if it does not answer within 30 s it is stopped and the old version
    is put back and keeps running. The page reloads by itself on the new version;
  - Windows service: a detached helper stops the service, replaces the executable, starts it again and checks it
    answers, otherwise puts the old one back (log: `update.log` in the data folder);
  - Debian package: the `.deb` is downloaded and checked, then installed with one click (password prompt through
    `pkexec`) or with the `sudo apt install …` command shown, ready to copy;
  - container: the `docker compose pull && docker compose up -d` command is shown.
- Network flows: [Network ports](docs/ports.en.md) (`api.github.com`, then `github.com` and
  `*.githubusercontent.com` for the download, HTTPS 443).

## HTTP API

Documented in [docs/api.md](docs/api.md): JSON everywhere, uniform errors `{"error","code"}`, live results as
Server-Sent Events. `GET /api/routes` lists every route.

## Ports

By default the web UI listens on `127.0.0.1:8137` only (double-click fallback: 8080, 8200, 8888, 8090, 9137,
then any free port); `--lan` binds `0.0.0.0:8137` and requires `ASK_TOKEN`. Every other flow is a probe you start
towards your own targets (bounded by `ASK_ALLOWED_NETS`) or an optional HTTPS download.

| Flow | Port | Protocol | Direction |
|---|---|---|---|
| Web UI + API (loopback, or `--lan`) | 8137 | TCP | local / inbound |
| Ping, Windows traceroute | — | ICMP | outbound |
| Traceroute (Linux) | 33434-34433 | UDP | outbound |
| Port test, "where does it block" (Linux SYN) | entered port | TCP | outbound |
| DNS (system resolver) | 53 | UDP + TCP | outbound |
| SNMP v2c (scan, switches, loop, map) | 161 | UDP | outbound |
| Network map over SSH | 22 | TCP | outbound |
| Loop probe (broadcast) | 50137 | UDP | outbound + inbound |
| Rogue DHCP detection | 67 | UDP | outbound + inbound |
| LLDP / CDP (Linux, NET_RAW) | — (layer 2) | — | inbound |
| AD pages (repadmin, dcdiag, nltest, DHCP cmdlets) | 135 + 49152-65535 | TCP | outbound |
| AD pages (ActiveDirectory module, ADWS) | 9389 | TCP | outbound |
| AD diagnostic (CIM over WinRM, SYSVOL over SMB) | 5985, 445 | TCP | outbound |
| AD diagnostic port check | 135, 389, 88, 445, 3268 | TCP | outbound |
| Summary email | 25 / 587 / 465 | TCP | outbound |
| Update check, GeoIP and MAC vendor databases | 443 | TCP | outbound |

Full table (encryption, defaults, where to change them), one diagram per deployment and ready-to-paste firewall
rules: [docs/ports.en.md](docs/ports.en.md) (French: [docs/ports.md](docs/ports.md), standalone page:
[docs/ports.html](docs/ports.html)). In the UI: System › Ports.

## Security model

- Loopback only by default; `--lan` refuses to start without a token.
- Random session ids (not the token) in `HttpOnly; SameSite=Strict` cookies, constant-time token comparison.
- `Host` allow-list (DNS rebinding), `Origin` check on every `POST`, strict CSP and security headers (no inline script,
  no `eval`; `'wasm-unsafe-eval'` only lets the browser compile the interface's WebAssembly module).
- Every input is validated server-side (hosts, ports, CIDR ranges capped at 4096 addresses, MAC, interface names,
  communities, AD server names…).
- No shell: external tools are started with separate arguments; PowerShell scripts are constants and receive their
  parameters through environment variables; passwords never appear on a command line.
- Bounded resources: 128 connections, 32 concurrent jobs, header and body size limits, timeouts on every operation.

## Building

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p ask-ui --target wasm32-unknown-unknown -- -D warnings
scripts/build-ui.sh       # web interface → ui/ (embedded by the server at build time)
scripts/build.sh          # ui/, then dist/: .deb, Windows executable, SHA256SUMS
docker build -t ask .     # Linux image (builds the interface too), non-root user, data in /data
```

The interface needs the `wasm32-unknown-unknown` target and `wasm-bindgen-cli` at the exact version pinned in
`crates/ask-ui/Cargo.toml` (`cargo install wasm-bindgen-cli --version 0.2.130`). No Trunk, no Node.js:
`scripts/build-ui.sh` runs `cargo build` + `wasm-bindgen` and writes content-hashed file names.

The Windows executable is cross-compiled from Linux with [cargo-xwin](https://github.com/rust-cross/cargo-xwin)
(clang-cl, lld-link). TLS is pure Rust (rustls + ring, Mozilla root store embedded): no OpenSSL.

The web interface is embedded from the `ui/` folder (generated, not versioned) at build time. When `ui/` is empty,
the server shows the route list instead.

```sh
docker run -d -p 8137:8137 -e ASK_TOKEN=change-me -v ask-data:/data ask
```

## Workspace

- `crates/ask-core` — all the logic (network, SNMP/BER, LLDP/CDP, DHCP, AD, reports, mail…), no HTTP.
- `crates/ask-server` — the `ask` binary: CLI, HTTP server (axum/hyper), authentication, SSE, embedded UI.
- `crates/ask-ui` — the web interface (Leptos CSR → WebAssembly): screens, API client (fetch, `EventSource`,
  streamed `POST`), French/English dictionary (`src/i18n_en.json`, checked by `tests/i18n.rs`).

## Data sources

- IP geolocation and ASN: [DB-IP Lite](https://db-ip.com/db/lite.php) (CC-BY 4.0), downloaded on demand.
- MAC vendors: Wireshark [`manuf`](https://www.wireshark.org/download/automated/data/manuf), downloaded on demand.

## Authors

Gregory Roche and Claude Code.

> **Artificial intelligence is amazing — don't trust it.**
> ASK was written with the help of an AI: for all its talents, it sometimes gets things wrong, exactly like humans do. Check your backups 😊

## License

Copyright © Gregory Roche. [GNU Affero General Public License v3.0 or later](LICENSE) (`AGPL-3.0-or-later`,
<https://www.gnu.org/licenses/agpl-3.0.html>). Source code: <https://github.com/komavil/ask>.
