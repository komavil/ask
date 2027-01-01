// SPDX-License-Identifier: AGPL-3.0-or-later
//! Données des boutons « Exemple » des outils sans démonstration côté serveur (la v1 avait les mêmes boutons
//! « démo ») : découvrir un outil sans réseau. Données fictives uniquement : adresses RFC 5737 (192.0.2.x,
//! 198.51.100.x, 203.0.113.x) et privées 10.x, domaines RFC 2606, AS de documentation (64496–64511).
//! Les écrans Active Directory, Interface locale et Carte utilisent les démonstrations de l'API (`?demo=1`).

use crate::i18n::t;
use crate::model::*;

/// Cibles ping d'exemple : (cible, nom, rôle, répond, RTT moyen).
pub const PING: [(&str, &str, &str, bool, f64); 7] = [
    ("203.0.113.31", "pc-01.corp.example", "PC", true, 0.8),
    ("192.0.2.2", "sw-core-01.corp.example", "Switch", true, 1.2),
    ("192.0.2.1", "gw-01.corp.example", "Routeur", true, 1.4),
    ("203.0.113.1", "vpn-gw.corp.example", "VPN", false, 0.0),
    ("203.0.113.129", "mpls-pe.corp.example", "MPLS", true, 9.6),
    ("198.51.100.53", "resolver.example.net", "Internet", true, 14.2),
    ("www.example.com", "203.0.113.80", "Internet", true, 18.1),
];

#[allow(clippy::too_many_arguments)]
fn hop(ttl: u32, ip: &str, host: &str, c: &str, city: &str, lat: &str, lon: &str, asn: &str, r: f64) -> Hop {
    Hop {
        ttl,
        ip: ip.into(),
        host: host.into(),
        rtt: if ip.is_empty() { vec![] } else { vec![r, r + 0.3, r + 0.1] },
        reached: false,
        note: String::new(),
        country: c.into(),
        city: city.into(),
        lat: lat.into(),
        lon: lon.into(),
        asn: asn.into(),
    }
}

/// Traceroute d'exemple vers www.example.com (11 sauts, un saut muet).
pub fn trace_hops() -> Vec<Hop> {
    let mut v = vec![
        hop(1, "192.0.2.254", "gw.corp.example", "", "", "", "", "", 0.6),
        hop(2, "192.0.2.1", "", "FR", "Paris", "48.86", "2.35", "AS64496 EXAMPLE-ISP", 4.1),
        hop(3, "192.0.2.17", "core1.par.example-isp.net", "FR", "Paris", "48.86", "2.35", "AS64496 EXAMPLE-ISP", 5.8),
        hop(4, "198.51.100.1", "par-ix.example-transit.net", "FR", "Paris", "48.86", "2.35", "AS64500 EXAMPLE-TRANSIT", 7.2),
        hop(5, "198.51.100.5", "fra1.example-transit.net", "DE", &t("Francfort"), "50.11", "8.68", "AS64500 EXAMPLE-TRANSIT", 14.9),
        hop(6, "198.51.100.9", "fra2.example-transit.net", "DE", &t("Francfort"), "50.11", "8.68", "AS64500 EXAMPLE-TRANSIT", 15.7),
        hop(7, "", "", "", "", "", "", "", 0.0),
        hop(8, "203.0.113.1", "ams-edge.example-cdn.net", "NL", "Amsterdam", "52.37", "4.90", "AS64510 EXAMPLE-CDN", 17.0),
        hop(9, "203.0.113.33", "", "NL", "Amsterdam", "52.37", "4.90", "AS64510 EXAMPLE-CDN", 17.4),
        hop(10, "203.0.113.65", "", "NL", "Amsterdam", "52.37", "4.90", "AS64510 EXAMPLE-CDN", 18.2),
        hop(11, "203.0.113.80", "www.example.com", "NL", "Amsterdam", "52.37", "4.90", "AS64510 EXAMPLE-CDN", 18.4),
    ];
    if let Some(last) = v.last_mut() {
        last.reached = true;
    }
    v
}

/// Ports d'un DC d'exemple : (port, ouvert, temps ms).
pub const PORTS: [(u16, bool, f64); 7] = [(53, true, 2.0), (88, true, 2.0), (135, true, 3.0), (389, true, 2.0), (445, true, 3.0), (3268, false, 1.0), (3389, true, 4.0)];

pub fn dns() -> DnsLookup {
    DnsLookup {
        query: "srv-app-01.corp.example".into(),
        kind: "name".into(),
        elapsed_ms: 4.0,
        answers: vec![
            DnsAnswer { kind: "A".into(), value: "192.0.2.15".into(), back: Some("srv-app-01.corp.example".into()), consistent: Some(true) },
            DnsAnswer { kind: "A".into(), value: "192.0.2.115".into(), back: Some("srv-old-07.corp.example".into()), consistent: Some(false) },
        ],
    }
}

pub fn broadcast(ok: bool) -> BroadcastResult {
    if ok {
        BroadcastResult { verdict: "ok".into(), sent: 25, received: 25, max_dup: 1, dup_tokens: 0, amplification: 1.0, others: 0, seconds: 5, port: 50137 }
    } else {
        BroadcastResult { verdict: "loop".into(), sent: 25, received: 213, max_dup: 11, dup_tokens: 24, amplification: 8.52, others: 1, seconds: 5, port: 50137 }
    }
}

pub fn dup_ping() -> DupPing {
    DupPing { verdict: "loop".into(), target: "198.51.100.20".into(), probes: 12, replies: 47, dup_seqs: 9, max_dup: 6 }
}

pub fn snmp_loop() -> SnmpLoop {
    SnmpLoop {
        verdict: "loop".into(),
        switches: vec![
            SwitchLoop {
                ip: "192.0.2.2".into(),
                ok: true,
                error: None,
                name: "sw-core-01".into(),
                stp_topo: Some(1473),
                stp_since_s: Some(2),
                max_pps: 4820.0,
                top_ports: vec![
                    TopPort { port: "Gi1/0/12".into(), pps: 4820.0 },
                    TopPort { port: "Gi1/0/13".into(), pps: 4790.0 },
                    TopPort { port: "Gi1/0/1".into(), pps: 38.0 },
                ],
                flaps: vec![
                    Flap { mac: "00:1b:21:8a:4c:7e".into(), vendor: "Intel Corporate".into(), ip: "198.51.100.42".into(), host: "pc-03.corp.example".into(), from: "Gi1/0/12".into(), to: "Gi1/0/13".into() },
                    Flap { mac: "a4:bb:6d:22:91:0f".into(), vendor: "Hewlett Packard".into(), ip: "198.51.100.58".into(), host: String::new(), from: "Gi1/0/13".into(), to: "Gi1/0/12".into() },
                ],
                verdict: "loop".into(),
            },
            SwitchLoop {
                ip: "192.0.2.3".into(),
                ok: true,
                error: None,
                name: "sw-acc-02".into(),
                stp_topo: Some(31),
                stp_since_s: Some(86_400),
                max_pps: 12.0,
                top_ports: vec![TopPort { port: "Gi0/2".into(), pps: 12.0 }],
                flaps: vec![],
                verdict: "ok".into(),
            },
            SwitchLoop { ip: "192.0.2.4".into(), ok: false, error: Some(t("pas de réponse SNMP (délai dépassé — communauté ou ACL ?)")), verdict: "unreach".into(), ..Default::default() },
        ],
    }
}

pub fn dhcp() -> DhcpScan {
    DhcpScan {
        verdict: "rogue".into(),
        count: 2,
        servers: vec![
            DhcpServer { server: "192.0.2.1".into(), offered: "192.0.2.137".into(), host: "gw.corp.example".into(), mac: "00:0c:29:3e:11:a0".into(), vendor: "VMware".into(), lease: "8 h".into() },
            DhcpServer { server: "192.0.2.66".into(), offered: "192.0.2.201".into(), host: String::new(), mac: "e4:8d:8c:04:2b:19".into(), vendor: "Routerboard.com".into(), lease: t("1 j") },
        ],
    }
}

pub fn findport(found: bool) -> FindPort {
    FindPort {
        mac: "00:1b:21:8a:4c:7e".into(),
        found,
        results: if found {
            vec![
                PortHit { ip: "192.0.2.3".into(), ok: true, error: None, name: "sw-acc-02".into(), port: "Gi0/7".into(), macs_on_port: 1 },
                PortHit { ip: "192.0.2.2".into(), ok: true, error: None, name: "sw-core-01".into(), port: "Gi1/0/24".into(), macs_on_port: 53 },
            ]
        } else {
            vec![]
        },
    }
}

pub fn health() -> Vec<SwitchHealth> {
    vec![
        SwitchHealth {
            ip: "192.0.2.2".into(),
            ok: true,
            error: None,
            name: "sw-core-01".into(),
            bad_ports: vec![
                BadPort { port: "Gi1/0/4".into(), errors: 18_234, half: false, mbps: 1000, detail: t("erreurs CRC") },
                BadPort { port: "Gi1/0/9".into(), errors: 0, half: true, mbps: 10, detail: "half-duplex, 10 Mbit/s".into() },
            ],
            active: Some(37),
        },
        SwitchHealth { ip: "192.0.2.3".into(), ok: true, error: None, name: "sw-acc-02".into(), bad_ports: vec![], active: Some(24) },
    ]
}

pub fn stp() -> Vec<StpInfo> {
    vec![
        StpInfo { ip: "192.0.2.2".into(), ok: true, error: None, name: "sw-core-01".into(), is_root: true, root_mac: "00:1b:21:aa:bb:cc".into(), root_port: String::new(), blocked: vec![] },
        StpInfo { ip: "192.0.2.3".into(), ok: true, error: None, name: "sw-acc-02".into(), is_root: false, root_mac: "00:1b:21:aa:bb:cc".into(), root_port: "Gi0/1".into(), blocked: vec!["Gi0/2".into()] },
        StpInfo { ip: "192.0.2.4".into(), ok: true, error: None, name: "sw-acc-03".into(), is_root: false, root_mac: "00:1b:21:aa:bb:cc".into(), root_port: "Gi0/1".into(), blocked: vec![] },
    ]
}

pub fn snmp_hosts() -> Vec<Probe> {
    let p = |ip: &str, n: &str, v: &str, m: &str, d: &str| Probe { ip: ip.into(), name: n.into(), vendor: v.into(), model: m.into(), descr: d.into() };
    vec![
        p("192.0.2.1", "gw-01", "MikroTik", "RB5009", "RouterOS 7.16"),
        p("192.0.2.2", "sw-core-01", "Cisco", "C9300-48P", "Cisco IOS XE Software, Version 17.9.4"),
        p("192.0.2.3", "sw-acc-02", "Cisco", "C2960X-24", "Cisco IOS Software, C2960X, 15.2(7)E8"),
        p("192.0.2.4", "sw-acc-03", "HPE Aruba", "2930F-24G", "Aruba JL259A 2930F, WC.16.11"),
        p("192.0.2.30", "nas-01", "", "", "Linux nas-01 6.1.0 x86_64"),
    ]
}

pub fn share_adapters() -> Vec<ShareAdapter> {
    vec![
        ShareAdapter { name: "Wi-Fi".into(), status: "Up".into(), descr: "Intel AX211".into(), mac: "3c:7c:3f:10:aa:02".into(), speed: "866 Mbps".into() },
        ShareAdapter { name: "Ethernet".into(), status: "Up".into(), descr: "Realtek USB GbE".into(), mac: "3c:7c:3f:10:aa:01".into(), speed: "1 Gbps".into() },
    ]
}

/// Sortie Ansible d'exemple (simulation), dans la langue de l'interface.
pub fn deploy_log() -> Vec<String> {
    DEPLOY_LOG.iter().map(|l| t(l)).collect()
}

const DEPLOY_LOG: [&str; 16] = [
    "PLAY [Déployer une VM] *********************************************************",
    " ",
    "TASK [Gathering Facts] *********************************************************",
    "ok: [pve-01]",
    " ",
    "TASK [Télécharger l'image cloud] ***********************************************",
    "changed: [pve-01]",
    " ",
    "TASK [Créer la VM 9001] ********************************************************",
    "changed: [pve-01]",
    " ",
    "TASK [Cloud-init : réseau statique 192.0.2.50/24] *******************************",
    "changed: [pve-01]",
    " ",
    "PLAY RECAP *********************************************************************",
    "pve-01 : ok=4  changed=3  unreachable=0  failed=0  skipped=1",
];

#[cfg(test)]
mod tests {
    use super::*;

    /// Anonymisation : uniquement des adresses de documentation ou privées 10.x.
    #[test]
    fn sample_addresses_are_documentation_or_private() {
        let mut ips: Vec<String> = PING.iter().map(|p| p.0.to_string()).collect();
        ips.extend(trace_hops().into_iter().map(|h| h.ip).filter(|i| !i.is_empty()));
        ips.extend(snmp_hosts().into_iter().map(|p| p.ip));
        ips.extend(dhcp().servers.into_iter().flat_map(|s| [s.server, s.offered]));
        for ip in ips {
            if let Ok(a) = ip.parse::<std::net::Ipv4Addr>() {
                let o = a.octets();
                let doc = matches!((o[0], o[1], o[2]), (192, 0, 2) | (198, 51, 100) | (203, 0, 113));
                assert!(doc || o[0] == 10, "{ip}");
            } else {
                assert!(ip.ends_with(".example") || ip.ends_with("example.com"), "{ip}");
            }
        }
        assert!(trace_hops().last().unwrap().reached);
    }
}
