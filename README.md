<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo/ask-logo-sombre.svg">
    <img alt="ask" src="docs/logo/ask-logo-clair.svg" height="64">
  </picture>
</h1>

**by [Komavil](https://komavil.eu)** · [GitHub](https://github.com/komavil) · [YouTube](https://www.youtube.com/@komavil)

**Network and Active Directory toolbox for administrators.** One executable, nothing to install: run it, the interface
opens in the browser. Alpha version.

| Active Directory replication | Traceroute |
|---|---|
| ![Active Directory replication](docs/screenshots/replication-dark.png) | ![Traceroute](docs/screenshots/traceroute-dark.png) |

## Download

[Latest release](https://github.com/komavil/ask/releases/latest)

| System | File |
|---|---|
| Windows 10/11, Windows Server | `ask-<version>-windows-x64.exe` |
| Debian 12+, Ubuntu 22.04+ | `ask_<version>_amd64.deb` |

Windows shows a warning on first launch (the program is not signed): *More info › Run anyway*.

## Features

- **Network tests**: ping, port test, traceroute, DNS, and where a connection is blocked
- **Switches**: port of a MAC address, port errors, loops, spanning tree
- **Discovery**: LLDP / CDP neighbours, network map, rogue DHCP servers
- **Active Directory**: replication state, diagnosis and repair
- **Monitoring**: scheduled checks and e-mail alerts
- **Deployment**: Ansible playbooks with live output
- **Languages**: English, French

IPv4 only. The Active Directory pages need a domain controller or RSAT.

## Command line

```text
ask                      open the interface
ask ping  <host>
ask port  <host> <port>
ask trace <host>
ask serve --lan          open the interface to the network (set ASK_TOKEN first)
```

## Documentation

[Network ports](docs/ports.en.md) · [HTTP API](docs/api.md) · [Build](docs/building.md) · [Changelog](CHANGELOG.md)

## License

[AGPL-3.0-or-later](LICENSE) — Gregory Roche and Claude Code. Location data: [DB-IP Lite](https://db-ip.com/db/lite.php) (CC BY 4.0).

> **Artificial intelligence is amazing — don't trust it.** Written with the help of an AI: check your backups 😊
