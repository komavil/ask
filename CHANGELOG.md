# Changelog

All notable changes to ASK. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), versions: [SemVer](https://semver.org/).

## [0.0.1-alpha] — 2026-12-29

First public alpha version (Windows x64 and Debian/Ubuntu amd64). Expect rough edges.

- **Network tests**: ping, TCP port test, traceroute with offline GeoIP/ASN, "where is it blocked?", DNS.
- **Layer 2 and switches**: loop detection, rogue DHCP detection, port of a MAC address, port health, spanning tree,
  SNMP range scan.
- **Discovery and map**: LLDP/CDP capture, interface configuration and profiles, topology over SSH or SNMP.
- **Active Directory**: replication topology, root-cause diagnosis, objects not replicated everywhere, repair actions
  from an allow-list.
- **Monitoring**: scheduled checks with e-mail summaries and alerts. **Deployment**: Ansible playbooks with live output.
- **Web interface** embedded in the executable, English and French, example data on every screen.
- **Updates** on consent only, checked against `SHA256SUMS`, with automatic rollback on Windows.

Known limits: the Windows executable is not code-signed (SmartScreen may warn); IPv4 only.
