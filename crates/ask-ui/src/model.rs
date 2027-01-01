// SPDX-License-Identifier: AGPL-3.0-or-later
//! Logique pure de l'interface (testée en natif) : structures des réponses de l'API, validation des saisies,
//! diagnostic en cascade du ping, interprétations, exports. Aucune dépendance au navigateur.

use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;

// ───────────────────────────────────────────── Réponses de l'API (champs facultatifs : `default`)

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct Session {
    pub auth_required: bool,
    pub authenticated: bool,
    pub version: String,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct NetInfo {
    pub ip: String,
    pub hostname: String,
    pub os: String,
    pub admin: bool,
    pub admin_features: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct Version {
    pub name: String,
    pub version: String,
    pub license: String,
    pub authors: String,
    pub os: String,
    pub arch: String,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct Access {
    pub lan: bool,
    pub listen: String,
    pub port: u16,
    pub token_set: bool,
    pub token_source: String,
    pub session_ttl_s: u64,
    pub session_remaining_s: Option<u64>,
    pub allowed_hosts: Vec<String>,
    pub allowed_nets: Vec<String>,
    pub data_dir: String,
    pub config_path: String,
    pub admin: bool,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct PortResult {
    pub ip: String,
    pub port: u16,
    pub open: bool,
    pub state: String,
    pub rtt_ms: Option<f64>,
    pub message: String,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct DnsAnswer {
    #[serde(rename = "type")]
    pub kind: String,
    pub value: String,
    pub back: Option<String>,
    pub consistent: Option<bool>,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct DnsLookup {
    pub query: String,
    pub kind: String,
    pub elapsed_ms: f64,
    pub answers: Vec<DnsAnswer>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq)]
#[serde(default)]
pub struct Hop {
    pub ttl: u32,
    pub ip: String,
    pub host: String,
    pub rtt: Vec<f64>,
    pub reached: bool,
    pub note: String,
    pub country: String,
    pub city: String,
    pub lat: String,
    pub lon: String,
    pub asn: String,
}

impl Hop {
    pub fn best_rtt(&self) -> Option<f64> {
        self.rtt.iter().copied().fold(None, |a, b| Some(a.map_or(b, |x: f64| x.min(b))))
    }
    pub fn coords(&self) -> Option<(f64, f64)> {
        Some((self.lat.trim().parse().ok()?, self.lon.trim().parse().ok()?))
    }
    /// (« AS64500 », « EXAMPLE-TRANSIT »).
    pub fn as_parts(&self) -> (String, String) {
        let a = self.asn.trim();
        match a.split_once(' ') {
            Some((n, rest)) => (n.to_string(), rest.trim().to_string()),
            None => (a.to_string(), String::new()),
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct BroadcastResult {
    pub verdict: String,
    pub sent: u64,
    pub received: u64,
    pub max_dup: u64,
    pub dup_tokens: u64,
    pub amplification: f64,
    pub others: u64,
    pub seconds: u64,
    pub port: u16,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct DupPing {
    pub verdict: String,
    pub target: String,
    pub probes: u64,
    pub replies: u64,
    pub dup_seqs: u64,
    pub max_dup: u64,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct TopPort {
    pub port: String,
    pub pps: f64,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct Flap {
    pub mac: String,
    pub vendor: String,
    pub ip: String,
    pub host: String,
    pub from: String,
    pub to: String,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct SwitchLoop {
    pub ip: String,
    pub ok: bool,
    pub error: Option<String>,
    pub name: String,
    pub stp_topo: Option<i64>,
    pub stp_since_s: Option<i64>,
    pub max_pps: f64,
    pub top_ports: Vec<TopPort>,
    pub flaps: Vec<Flap>,
    pub verdict: String,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct SnmpLoop {
    pub verdict: String,
    pub switches: Vec<SwitchLoop>,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct DhcpServer {
    pub server: String,
    pub offered: String,
    pub host: String,
    /// Champs enrichis (exemple) : MAC, constructeur, bail.
    pub mac: String,
    pub vendor: String,
    pub lease: String,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct DhcpScan {
    pub verdict: String,
    pub count: u64,
    pub servers: Vec<DhcpServer>,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct PortHit {
    pub ip: String,
    pub ok: bool,
    pub error: Option<String>,
    pub name: String,
    pub port: String,
    pub macs_on_port: u64,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct FindPort {
    pub mac: String,
    pub found: bool,
    pub results: Vec<PortHit>,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct BadPort {
    pub port: String,
    pub errors: i64,
    pub half: bool,
    /// Débit négocié en Mbit/s (0 = inconnu).
    pub mbps: i64,
    pub detail: String,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct SwitchHealth {
    pub ip: String,
    pub ok: bool,
    pub error: Option<String>,
    pub name: String,
    pub bad_ports: Vec<BadPort>,
    /// Exemple seulement : ports actifs.
    pub active: Option<u64>,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct StpInfo {
    pub ip: String,
    pub ok: bool,
    pub error: Option<String>,
    pub name: String,
    pub is_root: bool,
    pub root_mac: String,
    pub root_port: String,
    pub blocked: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct Switches<T> {
    pub switches: Vec<T>,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct Probe {
    pub ip: String,
    pub name: String,
    pub vendor: String,
    pub model: String,
    pub descr: String,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct Iface {
    pub name: String,
    pub kind: String,
    pub ip: String,
    pub mask: String,
    pub mac: String,
    pub mtu: String,
    pub state: String,
    pub link: bool,
    pub speed: String,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct Vlan {
    pub vid: u32,
    pub name: String,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct Lldp {
    pub switch: String,
    pub chassis: String,
    pub port: String,
    pub port_desc: String,
    pub sys_desc: String,
    pub mgmt: String,
    pub pvid: Option<u32>,
    pub mtu: Option<u32>,
    pub vlans: Vec<Vlan>,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct Cdp {
    pub switch: String,
    pub port: String,
    pub platform: String,
    pub version: String,
    pub native_vlan: Option<u32>,
    pub mgmt: String,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct Gateway {
    pub dev: String,
    pub ip: String,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct Neighbor {
    pub ip: String,
    pub mac: String,
    pub vendor: String,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct DiscoverScan {
    pub iface: String,
    pub listened: u64,
    pub lldp: Option<Lldp>,
    pub cdp: Option<Cdp>,
    pub note: String,
    pub gateway: Option<Gateway>,
    pub neighbors: Vec<Neighbor>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq)]
#[serde(default)]
pub struct Profile {
    pub name: String,
    #[serde(alias = "iface")]
    pub ifname: String,
    pub mode: String,
    pub ip: String,
    pub mask: String,
    pub gw: String,
    pub mtu: String,
    pub vlan: String,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct Dc {
    pub name: String,
    pub site: String,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default, rename_all = "camelCase")]
pub struct ReplLink {
    pub from: String,
    pub to: String,
    pub from_site: String,
    pub to_site: String,
    pub failures: i64,
    pub contexts: u32,
    pub last_success: String,
    pub last_failure: String,
    pub status: String,
    pub in_progress: bool,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct Topology {
    pub dcs: Vec<Dc>,
    pub links: Vec<ReplLink>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq)]
#[serde(default)]
pub struct DiagItem {
    pub dc: String,
    pub severity: String,
    pub detail: String,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq)]
#[serde(default)]
pub struct DiagCheck {
    pub id: String,
    pub label: String,
    pub severity: String,
    pub hint: String,
    pub items: Vec<DiagItem>,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct DiffObj {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub present: Vec<String>,
    pub deleted: Vec<String>,
    pub absent: Vec<String>,
    pub nature: String,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct DiffRow {
    pub name: String,
    #[serde(rename = "type")]
    pub kind_dns: String,
    pub kind: String,
    pub zone: String,
    pub scope: String,
    pub present: Vec<String>,
    pub missing: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct DiffSection {
    pub available: bool,
    pub servers: Option<Vec<String>>,
    pub diffs: Vec<DiffRow>,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct AdDiff {
    pub dcs: Vec<String>,
    pub objects: Vec<DiffObj>,
    pub dns: DiffSection,
    pub dhcp: DiffSection,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct MapPort {
    pub name: String,
    pub speed: String,
    pub mtu: String,
    pub untagged: String,
    pub tagged: String,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct MapNode {
    pub id: String,
    pub hostname: String,
    pub ip: String,
    pub queried: bool,
    pub ports: Vec<MapPort>,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default, rename_all = "camelCase")]
pub struct MapLink {
    pub a: String,
    pub a_port: String,
    pub b: String,
    pub b_port: String,
    pub proto: String,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct NetMap {
    pub nodes: Vec<MapNode>,
    pub links: Vec<MapLink>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct Hv {
    pub key: String,
    pub label: String,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct DeployList {
    pub found: bool,
    pub error: Option<String>,
    pub dir: String,
    pub ansible: bool,
    pub hypervisors: Vec<Hv>,
    pub os: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct JournalEntry {
    pub id: u64,
    pub ts: i64,
    pub tool: String,
    pub target: String,
    pub duration_ms: u64,
    pub result: String,
    pub summary: String,
    pub origin: String,
    pub output: String,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct SectionStatus {
    pub last_run: i64,
    pub problems: u64,
    pub summary: String,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct SchedStatus {
    pub sections: std::collections::BTreeMap<String, SectionStatus>,
    pub last_digest: i64,
    pub last_digest_problems: u64,
    pub last_alert: i64,
    pub last_alert_subject: String,
    pub next_digest: i64,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct GeoStatus {
    pub asn: u64,
    pub loc: u64,
    pub age: Option<u64>,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct OuiStatus {
    pub count: u64,
    pub age: Option<u64>,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct ShareAdapter {
    pub name: String,
    pub status: String,
    pub descr: String,
    pub mac: String,
    pub speed: String,
}

// ───────────────────────────────────────────── Sévérités

/// Sévérité d'affichage : `ok`, `warn`, `ko`, `skip`, `run`, `none`.
pub fn sev_of(api: &str) -> &'static str {
    match api {
        "ok" | "none" => "ok",
        "warn" => "warn",
        "error" | "ko" | "loop" | "rogue" | "unreach" => "ko",
        "run" => "run",
        _ => "skip",
    }
}

// ───────────────────────────────────────────── Validation des saisies

pub fn is_ipv4(s: &str) -> bool {
    s.trim().parse::<Ipv4Addr>().is_ok()
}

/// IPv4 publique (ni privée, ni boucle locale, ni lien local, ni réservée à la documentation).
pub fn is_public_ipv4(s: &str) -> bool {
    match s.trim().parse::<Ipv4Addr>() {
        Ok(ip) => {
            let o = ip.octets();
            !(ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_unspecified()
                || ip.is_broadcast()
                || ip.is_multicast()
                || (o[0] == 100 && (64..128).contains(&o[1])))
        }
        Err(_) => false,
    }
}

/// Nom d'hôte DNS plausible (lettres, chiffres, tirets, points ; 253 caractères au plus).
pub fn is_hostname(s: &str) -> bool {
    let s = s.trim().trim_end_matches('.');
    !s.is_empty()
        && s.len() <= 253
        && !s.starts_with('-')
        && s.split('.').all(|l| !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-') && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'))
}

pub fn is_host(s: &str) -> bool {
    is_ipv4(s) || is_hostname(s)
}

/// Saisie de cibles (puces) : séparateurs virgule, point-virgule, espace ; plage courte `192.0.2.1-5`
/// (16 adresses au plus). Renvoie les cibles et les saisies invalides.
pub fn parse_targets(input: &str) -> (Vec<String>, Vec<String>) {
    let mut ok = Vec::new();
    let mut bad = Vec::new();
    for item in input.split([',', ';', ' ', '\n', '\t']).map(str::trim).filter(|s| !s.is_empty()) {
        if let Some((a, b)) = item.split_once('-') {
            if let (Ok(ip), Ok(end)) = (a.parse::<Ipv4Addr>(), b.parse::<u8>()) {
                let o = ip.octets();
                if end >= o[3] && end - o[3] < 16 {
                    for last in o[3]..=end {
                        ok.push(Ipv4Addr::new(o[0], o[1], o[2], last).to_string());
                    }
                    continue;
                }
                bad.push(item.to_string());
                continue;
            }
        }
        if is_host(item) {
            ok.push(item.to_string());
        } else {
            bad.push(item.to_string());
        }
    }
    (ok, bad)
}

/// MAC dans tous les formats courants → `aa:bb:cc:dd:ee:ff`.
pub fn normalize_mac(s: &str) -> Option<String> {
    let hex: String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    let seps_ok = s.chars().all(|c| c.is_ascii_hexdigit() || matches!(c, ':' | '-' | '.' | ' '));
    if hex.len() != 12 || !seps_ok {
        return None;
    }
    let h = hex.to_ascii_lowercase();
    Some((0..6).map(|i| &h[i * 2..i * 2 + 2]).collect::<Vec<_>>().join(":"))
}

/// Liste de ports « 80, 443, 8000-8010 » : 1 à 65535, 64 au plus. Erreur en français (clé de traduction
/// et paramètre).
pub fn parse_ports(s: &str) -> Result<Vec<u16>, (&'static str, String)> {
    let mut out: Vec<u16> = Vec::new();
    for item in s.split([',', ';', ' ']).map(str::trim).filter(|x| !x.is_empty()) {
        let (a, b) = item.split_once('-').unwrap_or((item, item));
        let pa: u32 = a.trim().parse().map_err(|_| ("« {v} » n'est pas un port valide (1 à 65535).", item.to_string()))?;
        let pb: u32 = b.trim().parse().map_err(|_| ("« {v} » n'est pas un port valide (1 à 65535).", item.to_string()))?;
        for p in [pa, pb] {
            if !(1..=65535).contains(&p) {
                return Err(("« {v} » n'est pas un port valide (1 à 65535).", p.to_string()));
            }
        }
        if pb < pa {
            return Err(("Plage inversée : « {v} ».", item.to_string()));
        }
        for p in pa..=pb {
            if !out.contains(&(p as u16)) {
                out.push(p as u16);
            }
            if out.len() > 64 {
                return Err(("{v} ports au plus.", "64".into()));
            }
        }
    }
    if out.is_empty() {
        return Err(("Indiquez au moins un port.", String::new()));
    }
    Ok(out)
}

/// Plage SNMP (CIDR ou intervalle) → nombre d'adresses ; erreur (clé de traduction, paramètre).
pub fn range_size(s: &str) -> Result<u64, (&'static str, String)> {
    let s = s.trim();
    if s.is_empty() {
        return Err(("Indiquez une plage (CIDR ou intervalle).", String::new()));
    }
    let n: u64 = if let Some((net, bits)) = s.split_once('/') {
        net.trim().parse::<Ipv4Addr>().map_err(|_| ("Adresse « {v} » invalide.", net.trim().to_string()))?;
        let b: u32 = bits.trim().parse().map_err(|_| ("Préfixe /{v} invalide : 0 à 32.", bits.trim().to_string()))?;
        if b > 32 {
            return Err(("Préfixe /{v} invalide : 0 à 32.", b.to_string()));
        }
        let size = 1u64 << (32 - b);
        if b <= 30 {
            size - 2
        } else {
            size
        }
    } else if let Some((lo, hi)) = s.split_once('-') {
        let lo: Ipv4Addr = lo.trim().parse().map_err(|_| ("Adresse « {v} » invalide.", lo.trim().to_string()))?;
        let hi = hi.trim();
        let hi: Ipv4Addr = if hi.contains('.') {
            hi.parse().map_err(|_| ("Adresse « {v} » invalide.", hi.to_string()))?
        } else {
            let o = lo.octets();
            let l: u8 = hi.parse().map_err(|_| ("Adresse « {v} » invalide.", hi.to_string()))?;
            Ipv4Addr::new(o[0], o[1], o[2], l)
        };
        if u32::from(hi) < u32::from(lo) {
            return Err(("Plage inversée : « {v} ».", s.to_string()));
        }
        u64::from(u32::from(hi) - u32::from(lo)) + 1
    } else {
        s.parse::<Ipv4Addr>().map_err(|_| ("Adresse « {v} » invalide.", s.to_string()))?;
        1
    };
    if n > 4096 {
        return Err(("Plage trop large : {v} adresses (4 096 au plus).", n.to_string()));
    }
    Ok(n)
}

// ───────────────────────────────────────────── Recherche universelle (accueil)

#[derive(Debug, Clone, PartialEq)]
pub enum Query {
    Empty,
    Ip(String),
    Mac(String),
    /// Nom qui ressemble à un contrôleur de domaine (`dc…`).
    Dc(String),
    Host(String),
    Text(String),
}

pub fn classify(q: &str) -> Query {
    let q = q.trim();
    if q.is_empty() {
        return Query::Empty;
    }
    if is_ipv4(q) {
        return Query::Ip(q.to_string());
    }
    if let Some(m) = normalize_mac(q) {
        if q.contains([':', '-', '.']) || q.len() == 12 {
            return Query::Mac(m);
        }
    }
    let first = q.split('.').next().unwrap_or("").to_ascii_lowercase();
    if is_hostname(q) && first.starts_with("dc") && first.len() > 2 && first[2..].chars().all(|c| c.is_ascii_digit() || c == '-') {
        return Query::Dc(q.to_string());
    }
    if is_hostname(q) && (q.contains('.') || q.chars().any(|c| c.is_ascii_digit())) {
        return Query::Host(q.to_string());
    }
    Query::Text(q.to_string())
}

/// Recherche sans accents ni casse.
pub fn fold(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            'à' | 'â' | 'ä' | 'À' | 'Â' => 'a',
            'é' | 'è' | 'ê' | 'ë' | 'É' | 'È' | 'Ê' => 'e',
            'î' | 'ï' => 'i',
            'ô' | 'ö' => 'o',
            'ù' | 'û' | 'ü' => 'u',
            'ç' => 'c',
            c => c.to_ascii_lowercase(),
        })
        .collect()
}

// ───────────────────────────────────────────── Ping : rôles et diagnostic en cascade

/// Couches, de la plus proche à la plus lointaine.
pub const ROLES: [&str; 6] = ["PC", "Switch", "Routeur", "VPN", "MPLS", "Internet"];

pub fn role_icon(role: &str) -> &'static str {
    match role {
        "PC" => "pc",
        "Switch" => "switch",
        "Routeur" => "router",
        "VPN" => "lock",
        "MPLS" => "cloud",
        _ => "globe",
    }
}

/// Rôle proposé pour une nouvelle cible : IP publique → Internet, nom de domaine public → Internet,
/// IP privée se terminant par .1 / .254 → Routeur, sinon PC.
pub fn guess_role(host: &str) -> &'static str {
    if is_public_ipv4(host) {
        return "Internet";
    }
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        let last = ip.octets()[3];
        return if last == 1 || last == 254 { "Routeur" } else { "PC" };
    }
    let h = host.to_ascii_lowercase();
    if h.starts_with("www.") || h.ends_with(".com") || h.ends_with(".net") || h.ends_with(".org") {
        "Internet"
    } else {
        "PC"
    }
}

/// Résultat de la cascade : par couche (cibles, cibles HS), et la couche « cause probable ».
#[derive(Debug, Clone, PartialEq)]
pub struct Cascade {
    pub layers: Vec<(&'static str, usize, usize)>,
    pub cause: Option<&'static str>,
}

/// `targets` : (rôle, répond). La première couche (du plus proche au plus lointain) qui a une cible HS est la
/// cause probable ; les couches au-delà ne sont pas mises en cause.
pub fn cascade(targets: &[(String, bool)]) -> Cascade {
    let mut layers = Vec::new();
    let mut cause = None;
    for r in ROLES {
        let n = targets.iter().filter(|(role, _)| role == r).count();
        let down = targets.iter().filter(|(role, up)| role == r && !up).count();
        if cause.is_none() && down > 0 {
            cause = Some(r);
        }
        layers.push((r, n, down));
    }
    Cascade { layers, cause }
}

/// Couleur d'une latence (vert < 20 ms, vert-jaune < 60, orange < 120, rouge au-delà ou perdu).
pub fn rtt_color(ms: Option<f64>) -> &'static str {
    match ms {
        None => "#d06b5e",
        Some(v) if v < 20.0 => "#62a420",
        Some(v) if v < 60.0 => "#a3c43a",
        Some(v) if v < 120.0 => "#f57600",
        _ => "#d06b5e",
    }
}

/// Réseau d'une cible : `local` (même /24 que ce poste), `prive`, `internet`.
pub fn net_kind(target_ip: &str, local_ip: &str) -> &'static str {
    match (target_ip.parse::<Ipv4Addr>(), local_ip.parse::<Ipv4Addr>()) {
        (Ok(t), Ok(l)) if t.octets()[..3] == l.octets()[..3] => "local",
        (Ok(_), _) if is_public_ipv4(target_ip) => "internet",
        (Ok(_), _) => "prive",
        _ => "internet",
    }
}

/// Courbe des 60 dernières secondes (SVG, 150 × 26) : `None` = perdu (barre rouge).
pub fn sparkline(samples: &[Option<f64>], down: bool) -> String {
    let (w, h) = (150.0, 26.0);
    let n = samples.len().clamp(1, 60);
    let tail = &samples[samples.len().saturating_sub(60)..];
    let max = tail.iter().flatten().copied().fold(1.0f64, f64::max) * 1.25;
    let mut path = String::new();
    let mut gaps = String::new();
    for (i, s) in tail.iter().enumerate() {
        let x = if n <= 1 { 0.0 } else { i as f64 / 59.0 * w };
        match s {
            Some(v) => {
                let y = h - (v / max) * (h - 4.0) - 2.0;
                path.push_str(&format!("{}{x:.1} {y:.1}", if path.is_empty() { "M" } else { "L" }));
            }
            None => gaps.push_str(&format!("<rect x=\"{x:.1}\" y=\"0\" width=\"2.6\" height=\"{h}\" fill=\"rgba(208,107,94,.55)\"/>")),
        }
    }
    format!(
        "<svg class=\"spark\" width=\"150\" height=\"26\" viewBox=\"0 0 150 26\" aria-hidden=\"true\">{gaps}<path d=\"{path}\" fill=\"none\" stroke=\"{}\" stroke-width=\"1.4\"/></svg>",
        if down { "#ffb38a" } else { "#49afd9" }
    )
}

// ───────────────────────────────────────────── Test de port

/// Service usuel d'un port TCP (affichage).
pub fn port_service(p: u16) -> &'static str {
    match p {
        20 | 21 => "FTP",
        22 => "SSH",
        23 => "Telnet",
        25 => "SMTP",
        53 => "DNS",
        80 => "HTTP",
        88 => "Kerberos",
        110 => "POP3",
        123 => "NTP",
        135 => "RPC (mappeur)",
        139 => "NetBIOS",
        143 => "IMAP",
        161 => "SNMP",
        389 => "LDAP",
        443 => "HTTPS",
        445 => "SMB",
        464 => "Kerberos (mdp)",
        465 | 587 => "SMTP (soumission)",
        636 => "LDAPS",
        993 => "IMAPS",
        1433 => "SQL Server",
        3268 => "Catalogue global",
        3269 => "Catalogue global (TLS)",
        3306 => "MySQL",
        3389 => "RDP",
        5432 => "PostgreSQL",
        5985 => "WinRM",
        5986 => "WinRM (HTTPS)",
        8080 | 8000 | 8443 => "HTTP (autre)",
        8137 => "ASK",
        9389 => "AD Web Services",
        _ => "",
    }
}

/// Raccourcis de ports (libellé, liste).
pub const PORT_SHORTCUTS: [(&str, &str); 6] = [
    ("Web 80/443", "80, 443"),
    ("AD (DC)", "53, 88, 135, 389, 445, 3268, 3389"),
    ("SSH 22", "22"),
    ("RDP 3389", "3389"),
    ("SMB 445", "445"),
    ("SNMP-TCP / WinRM", "161, 5985, 5986"),
];

// ───────────────────────────────────────────── Traceroute : signature de route

/// Signature d'un chemin : IP de chaque saut (`*` = muet).
pub fn route_signature(hops: &[Hop]) -> Vec<String> {
    hops.iter().map(|h| if h.ip.is_empty() { "*".to_string() } else { h.ip.clone() }).collect()
}

/// Sauts (numéros 1…) qui diffèrent entre deux signatures (sauts muets ignorés).
pub fn route_changes(old: &[String], new: &[String]) -> Vec<usize> {
    let n = old.len().max(new.len());
    (0..n)
        .filter(|&i| {
            let a = old.get(i).map(String::as_str).unwrap_or("");
            let b = new.get(i).map(String::as_str).unwrap_or("");
            a != "*" && b != "*" && a != b
        })
        .map(|i| i + 1)
        .collect()
}

/// Dernier saut qui a répondu (point de blocage quand la destination n'est pas atteinte).
pub fn last_answering(hops: &[Hop]) -> Option<&Hop> {
    hops.iter().rev().find(|h| !h.ip.is_empty())
}

/// Projection équirectangulaire 720 × 360 (fond Natural Earth de la maquette).
pub fn project(lat: f64, lon: f64) -> (f64, f64) {
    ((lon + 180.0) / 360.0 * 720.0, (90.0 - lat) / 180.0 * 360.0)
}

// ───────────────────────────────────────────── Exports

pub fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&#39;")
}

pub fn csv_cell(s: &str) -> String {
    if s.contains([',', '"', '\n', ';']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

pub fn csv(header: &[&str], rows: &[Vec<String>]) -> String {
    let mut out = header.iter().map(|h| csv_cell(h)).collect::<Vec<_>>().join(",");
    out.push('\n');
    for r in rows {
        out.push_str(&r.iter().map(|c| csv_cell(c)).collect::<Vec<_>>().join(","));
        out.push('\n');
    }
    out
}

/// Page HTML autonome (export) : tableau, couleurs conservées, aucune ressource externe.
pub fn html_table_page(title: &str, header: &[String], rows: &[(String, Vec<String>)]) -> String {
    let th: String = header.iter().map(|h| format!("<th>{}</th>", esc(h))).collect();
    let tr: String = rows
        .iter()
        .map(|(cls, cells)| format!("<tr class=\"{}\">{}</tr>", esc(cls), cells.iter().map(|c| format!("<td>{}</td>", esc(c))).collect::<String>()))
        .collect();
    format!(
        "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>{t}</title><style>body{{font-family:system-ui,Segoe UI,sans-serif;background:#17232b;color:#e9ecef;padding:24px}}h1{{font-weight:300}}table{{border-collapse:collapse;width:100%;font-size:13px}}th{{text-align:left;color:#95a1a9;text-transform:uppercase;font-size:12px;border-bottom:1px solid #33434f;padding:8px}}td{{padding:8px;border-bottom:1px solid #2b3b47}}tr.ko td{{background:rgba(184,71,58,.12);color:#eda193}}tr.warn td{{color:#ffb38a}}tr.ok td{{color:#9be38c}}</style></head><body><h1>{t}</h1><table><thead><tr>{th}</tr></thead><tbody>{tr}</tbody></table></body></html>",
        t = esc(title)
    )
}

// ───────────────────────────────────────────── Durées

/// « 38 s », « 4 min 12 s », « 2 h 05 », « 3 j ».
pub fn duration_short(secs: u64) -> String {
    match secs {
        s if s < 60 => format!("{s} s"),
        s if s < 3600 => format!("{} min {:02} s", s / 60, s % 60),
        s if s < 86_400 => format!("{} h {:02}", s / 3600, (s % 3600) / 60),
        s => format!("{} j", s / 86_400),
    }
}

/// Heure locale « HH:MM:SS » à partir de secondes depuis minuit.
pub fn hms(secs_of_day: u64) -> String {
    format!("{:02}:{:02}:{:02}", (secs_of_day / 3600) % 24, (secs_of_day / 60) % 60, secs_of_day % 60)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn targets_parsing() {
        let (ok, bad) = parse_targets("192.0.2.1-3, www.example.com;bad_host!  198.51.100.53");
        assert_eq!(ok, vec!["192.0.2.1", "192.0.2.2", "192.0.2.3", "www.example.com", "198.51.100.53"]);
        assert_eq!(bad, vec!["bad_host!"]);
        assert_eq!(parse_targets("192.0.2.1-200").1, vec!["192.0.2.1-200"]);
    }

    #[test]
    fn mac_and_classify() {
        assert_eq!(normalize_mac("001B.218A.4C7E").unwrap(), "00:1b:21:8a:4c:7e");
        assert_eq!(normalize_mac("00-1B-21-8A-4C-7E").unwrap(), "00:1b:21:8a:4c:7e");
        assert!(normalize_mac("00:1b:21").is_none());
        assert_eq!(classify("203.0.113.1"), Query::Ip("203.0.113.1".into()));
        assert_eq!(classify("00:1b:21:8a:4c:7e"), Query::Mac("00:1b:21:8a:4c:7e".into()));
        assert_eq!(classify("dc-01.corp.example"), Query::Dc("dc-01.corp.example".into()));
        assert_eq!(classify("DC02"), Query::Dc("DC02".into()));
        assert_eq!(classify("www.example.com"), Query::Host("www.example.com".into()));
        assert_eq!(classify("boucle"), Query::Text("boucle".into()));
        assert_eq!(fold("Réplication"), "replication");
    }

    #[test]
    fn ports_and_ranges() {
        assert_eq!(parse_ports("80, 443, 8000-8002").unwrap(), vec![80, 443, 8000, 8001, 8002]);
        assert_eq!(parse_ports("70000").unwrap_err().1, "70000");
        assert!(parse_ports("1-70").is_err());
        assert!(parse_ports("").is_err());
        assert_eq!(range_size("192.0.2.0/24").unwrap(), 254);
        assert_eq!(range_size("192.0.2.1-254").unwrap(), 254);
        assert_eq!(range_size("192.0.2.0/33").unwrap_err(), ("Préfixe /{v} invalide : 0 à 32.", "33".into()));
        assert!(range_size("10.0.0.0/16").is_err());
        assert_eq!(range_size("192.0.2.7").unwrap(), 1);
    }

    #[test]
    fn cascade_first_down_layer() {
        let t = |r: &str, up: bool| (r.to_string(), up);
        let c = cascade(&[t("PC", true), t("Routeur", true), t("VPN", false), t("Internet", false)]);
        assert_eq!(c.cause, Some("VPN"));
        assert_eq!(c.layers[1], ("Switch", 0, 0));
        assert_eq!(cascade(&[t("PC", true)]).cause, None);
        assert_eq!(guess_role("198.51.100.53"), "Routeur".replace("Routeur", "Internet"));
        assert_eq!(guess_role("10.255.255.254"), "Routeur");
        assert_eq!(guess_role("10.255.255.31"), "PC");
        assert!(!is_public_ipv4("100.64.0.1"));
    }

    #[test]
    fn route_change_detection() {
        let h = |ip: &str| Hop { ip: ip.into(), ..Default::default() };
        let a = route_signature(&[h("192.0.2.254"), h("192.0.2.1"), h(""), h("198.51.100.1")]);
        let b = route_signature(&[h("192.0.2.254"), h("192.0.2.9"), h("198.51.100.5"), h("198.51.100.1")]);
        assert_eq!(route_changes(&a, &b), vec![2]);
        let hops = [h("192.0.2.254"), h("192.0.2.1"), h("")];
        assert_eq!(last_answering(&hops).unwrap().ip, "192.0.2.1");
        let hp = Hop { asn: "AS64500 EXAMPLE-TRANSIT".into(), rtt: vec![4.0, 3.5], lat: "48.86".into(), lon: "2.35".into(), ..Default::default() };
        assert_eq!(hp.as_parts(), ("AS64500".into(), "EXAMPLE-TRANSIT".into()));
        assert_eq!(hp.best_rtt(), Some(3.5));
        assert!(hp.coords().is_some());
    }

    #[test]
    fn exports_and_misc() {
        assert_eq!(csv(&["a", "b"], &[vec!["x,y".into(), "z".into()]]), "a,b\n\"x,y\",z\n");
        assert!(html_table_page("<t>", &["A".into()], &[("ko".into(), vec!["<b>".into()])]).contains("&lt;b&gt;"));
        assert_eq!(duration_short(38), "38 s");
        assert_eq!(duration_short(252), "4 min 12 s");
        assert_eq!(hms(52_330), "14:32:10");
        assert_eq!(net_kind("203.0.113.31", "203.0.113.50"), "local");
        assert_eq!(net_kind("10.255.255.2", "203.0.113.50"), "prive");
        assert_eq!(net_kind("198.51.100.53", "203.0.113.50"), "internet");
        assert!(sparkline(&[Some(1.0), None, Some(2.0)], false).contains("<rect"));
        assert_eq!(sev_of("error"), "ko");
        assert_eq!(port_service(3268), "Catalogue global");
    }

    #[test]
    fn api_shapes() {
        let t: Topology = serde_json::from_str(r#"{"dcs":[{"name":"DC01","site":"Site-A"}],"links":[{"from":"DC01","to":"DC02","fromSite":"A","toSite":"B","failures":2,"contexts":3,"lastSuccess":"x","lastFailure":"","status":"1722","inProgress":true}]}"#).unwrap();
        assert!(t.links[0].in_progress && t.links[0].failures == 2 && t.links[0].from_site == "A");
        let m: NetMap = serde_json::from_str(r#"{"nodes":[],"links":[{"a":"x","aPort":"Gi0/1","b":"y","bPort":"Gi0/2","proto":"lldp"}],"warnings":[]}"#).unwrap();
        assert_eq!(m.links[0].b_port, "Gi0/2");
        let d: AdDiff = serde_json::from_str(r#"{"dcs":["A"],"objects":[{"name":"n","type":"user","present":["A"],"deleted":[],"absent":[],"nature":"late"}],"dns":{"available":true,"diffs":[{"name":"x","type":"A","zone":"z","present":["A"],"missing":["B"]}]},"dhcp":{"available":true,"servers":["S"],"diffs":[{"name":"r","kind":"réservation","present":["S"],"missing":[]}]}}"#).unwrap();
        assert_eq!(d.dns.diffs[0].kind_dns, "A");
        assert_eq!(d.dhcp.diffs[0].kind, "réservation");
    }
}
