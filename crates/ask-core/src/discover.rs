// SPDX-License-Identifier: AGPL-3.0-or-later
//! Onglet « Découverte réseau » : interfaces locales, ce que le port « voit »
//! (switch/port/VLAN via LLDP-CDP, passerelle, voisins), configuration de
//! l'interface (IP/masque/passerelle/MTU/VLAN) et profils enregistrables.
//!
//! Linux : socket brut `AF_PACKET` (capacité NET_RAW) + `ip`.
//! Windows : PowerShell/netsh pour la configuration ; l'écoute LLDP/CDP brute
//! demanderait un pilote de capture (Npcap) et n'y est pas disponible.

use crate::lldp::{CdpInfo, LldpInfo};
use crate::{config, validate, Error, Result};
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;

#[derive(Debug, Clone, Serialize, Default)]
pub struct Iface {
    pub name: String,
    /// `filaire` | `wifi`
    pub kind: String,
    pub ip: String,
    pub mask: String,
    pub mac: String,
    pub mtu: String,
    pub state: String,
    pub link: bool,
    pub speed: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Gateway {
    pub dev: String,
    pub ip: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Neighbor {
    pub ip: String,
    pub mac: String,
    pub vendor: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanResult {
    pub iface: String,
    pub listened: u64,
    pub lldp: Option<LldpInfo>,
    pub cdp: Option<CdpInfo>,
    pub note: String,
    pub gateway: Option<Gateway>,
    pub neighbors: Vec<Neighbor>,
}

/// Paramètres réseau tels que saisis (chaînes), validés par [`NetParams::check`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct NetParams {
    pub iface: String,
    /// `dhcp` | `static`
    pub mode: String,
    pub ip: String,
    pub mask: String,
    pub gw: String,
    pub mtu: String,
    pub vlan: String,
}

/// Paramètres validés.
#[derive(Debug, Clone, PartialEq)]
pub struct Valid {
    pub iface: String,
    pub dhcp: bool,
    pub ip: Option<Ipv4Addr>,
    pub prefix: u8,
    pub gw: Option<Ipv4Addr>,
    pub mtu: Option<u32>,
    pub vlan: Option<u16>,
}

impl NetParams {
    pub fn check(&self) -> Result<Valid> {
        let iface = validate::iface(&self.iface)?;
        let dhcp = match self.mode.as_str() {
            "dhcp" => true,
            "static" => false,
            _ => return Err(Error::invalid("mode invalide (attendu : dhcp ou static)")),
        };
        let ip = validate::opt_ipv4("adresse IP", &self.ip)?;
        let gw = validate::opt_ipv4("passerelle", &self.gw)?;
        let prefix = if self.mask.trim().is_empty() { 24 } else { validate::mask_to_prefix(&self.mask)? };
        if !dhcp && ip.is_none() {
            return Err(Error::invalid("mode static : adresse IP requise"));
        }
        Ok(Valid { iface, dhcp, ip, prefix, gw, mtu: validate::opt_mtu(&self.mtu)?, vlan: validate::opt_vlan(&self.vlan)? })
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ApplyResult {
    pub ok: bool,
    pub target: String,
    pub log: Vec<String>,
}

// ───────────────────────────── Profils ─────────────────────────────
// Clés `np.<nom>.<champ>` dans le fichier de configuration (format v1).

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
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

const PROFILE_FIELDS: [&str; 7] = ["ifname", "mode", "ip", "mask", "gw", "mtu", "vlan"];

pub fn profiles_from(m: &config::Config) -> Vec<Profile> {
    let mut names: Vec<String> = m
        .keys()
        .filter_map(|k| k.strip_prefix("np.")?.rsplit_once('.').map(|(n, _)| n.to_string()))
        .collect();
    names.sort();
    names.dedup();
    let g = |n: &str, f: &str| m.get(&format!("np.{n}.{f}")).cloned().unwrap_or_default();
    names
        .into_iter()
        .map(|n| Profile {
            ifname: g(&n, "ifname"),
            mode: g(&n, "mode"),
            ip: g(&n, "ip"),
            mask: g(&n, "mask"),
            gw: g(&n, "gw"),
            mtu: g(&n, "mtu"),
            vlan: g(&n, "vlan"),
            name: n,
        })
        .collect()
}

pub fn profiles() -> Vec<Profile> {
    profiles_from(&config::load())
}

/// Enregistre un profil : nom ET paramètres validés (un profil ne peut pas
/// contenir une valeur que `apply` refuserait).
pub fn profile_save(p: &Profile) -> Result<String> {
    let name = validate::profile_name(&p.name)?;
    NetParams { iface: p.ifname.clone(), mode: p.mode.clone(), ip: p.ip.clone(), mask: p.mask.clone(), gw: p.gw.clone(), mtu: p.mtu.clone(), vlan: p.vlan.clone() }
        .check()?;
    let vals = [&p.ifname, &p.mode, &p.ip, &p.mask, &p.gw, &p.mtu, &p.vlan];
    config::update(|m| {
        for (f, v) in PROFILE_FIELDS.iter().zip(vals) {
            m.insert(format!("np.{name}.{f}"), v.trim().to_string());
        }
    })?;
    Ok(format!("profil « {name} » enregistré"))
}

pub fn profile_delete(name: &str) -> Result<String> {
    let name = validate::profile_name(name)?;
    let pref = format!("np.{name}.");
    config::update(|m| m.retain(|k, _| !k.starts_with(&pref)))?;
    Ok("profil supprimé".into())
}

// ───────────────────────────── Démo ─────────────────────────────

pub fn demo() -> ScanResult {
    use crate::lldp::Vlan;
    let v = |vid, name: &str| Vlan { vid, name: name.into() };
    let nb = |ip: &str, mac: &str, vendor: &str| Neighbor { ip: ip.into(), mac: mac.into(), vendor: vendor.into() };
    ScanResult {
        iface: "eth0".into(),
        listened: 20,
        lldp: Some(LldpInfo {
            switch: "sw-acc-02".into(),
            chassis: "00:00:5e:00:53:02".into(),
            port: "Gi0/7".into(),
            port_desc: "Bureau 2.14 prise B".into(),
            sys_desc: "Cisco IOS Software, C2960X Software, Version 15.2(7)E8".into(),
            mgmt: "192.0.2.3".into(),
            pvid: Some(20),
            mtu: Some(1500),
            vlans: vec![v(20, "bureaux"), v(10, "serveurs"), v(30, "voip"), v(40, "imprimantes"), v(99, "management")],
        }),
        cdp: Some(CdpInfo {
            switch: "sw-acc-02".into(),
            port: "GigabitEthernet0/7".into(),
            platform: "Cisco C2960X-24".into(),
            version: "15.2(7)E8".into(),
            native_vlan: Some(20),
            mgmt: "192.0.2.3".into(),
        }),
        note: String::new(),
        gateway: Some(Gateway { dev: "eth0".into(), ip: "203.0.113.254".into() }),
        neighbors: vec![
            nb("203.0.113.254", "00:0c:29:3e:11:a0", "VMware"),
            nb("203.0.113.31", "3c:7c:3f:21:09:5e", "ASUSTek"),
            nb("203.0.113.77", "00:1b:21:8a:4c:7e", "Intel Corporate"),
        ],
    }
}

/// Parse `/proc/net/route` : (interface, passerelle) de la route par défaut.
pub fn parse_proc_route(txt: &str) -> Option<(String, Ipv4Addr)> {
    txt.lines().skip(1).find_map(|line| {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() >= 3 && f[1] == "00000000" {
            let v = u32::from_str_radix(f[2], 16).ok()?;
            Some((f[0].to_string(), Ipv4Addr::from(v.to_le_bytes())))
        } else {
            None
        }
    })
}

/// Passerelle par défaut si elle passe par `iface` (Linux : `/proc/net/route` ; ailleurs : inconnue).
pub fn gateway_of(iface: &str) -> Option<String> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    let (dev, gw) = parse_proc_route(&std::fs::read_to_string("/proc/net/route").ok()?)?;
    (dev == iface).then(|| gw.to_string())
}

/// Parse `/proc/net/arp` filtré sur `iface` (vide = toutes).
pub fn parse_proc_arp(txt: &str, iface: &str) -> Vec<(String, String)> {
    txt.lines()
        .skip(1)
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            (f.len() >= 6 && (iface.is_empty() || f[5] == iface) && f[3] != "00:00:00:00:00:00").then(|| (f[0].to_string(), f[3].to_string()))
        })
        .collect()
}

fn neighbors_with_vendor(list: Vec<(String, String)>) -> Vec<Neighbor> {
    list.into_iter()
        .take(1024)
        .map(|(ip, mac)| {
            let vendor = crate::oui::lookup_mac(&mac).unwrap_or_default();
            Neighbor { ip, mac, vendor }
        })
        .collect()
}

#[cfg(unix)]
pub use imp_linux::{apply, iface_ipv4s, ifaces, scan};
#[cfg(windows)]
pub use imp_windows::{apply, ifaces, scan};

#[cfg(unix)]
mod imp_linux {
    use super::*;
    use crate::lldp::{classify, Frame};
    use crate::proc;
    use libc::*;
    use std::fs;
    use std::time::{Duration, Instant};

    const CMD_TIMEOUT: Duration = Duration::from_secs(30);

    fn sysfs(iface: &str, key: &str) -> String {
        fs::read_to_string(format!("/sys/class/net/{iface}/{key}")).map(|s| s.trim().to_string()).unwrap_or_default()
    }

    fn exists(iface: &str) -> bool {
        std::path::Path::new(&format!("/sys/class/net/{iface}")).exists()
    }

    /// (interface, IPv4, masque) via getifaddrs.
    pub fn iface_ipv4s() -> Vec<(String, Ipv4Addr, Ipv4Addr)> {
        let mut out = Vec::new();
        // SAFETY: liste chaînée fournie par getifaddrs, parcourue en lecture
        // puis libérée par freeifaddrs ; chaque pointeur est testé avant usage.
        unsafe {
            let mut head: *mut ifaddrs = std::ptr::null_mut();
            if getifaddrs(&mut head) != 0 {
                return out;
            }
            let mut cur = head;
            while !cur.is_null() {
                let a = &*cur;
                if !a.ifa_addr.is_null() && i32::from((*a.ifa_addr).sa_family) == AF_INET {
                    let name = std::ffi::CStr::from_ptr(a.ifa_name).to_string_lossy().into_owned();
                    let ip = sa_ipv4(a.ifa_addr);
                    let mask = if a.ifa_netmask.is_null() { Ipv4Addr::UNSPECIFIED } else { sa_ipv4(a.ifa_netmask) };
                    out.push((name, ip, mask));
                }
                cur = a.ifa_next;
            }
            freeifaddrs(head);
        }
        out
    }

    /// SAFETY (appelant) : `sa` non nul et de famille AF_INET.
    unsafe fn sa_ipv4(sa: *const sockaddr) -> Ipv4Addr {
        let sin = &*(sa as *const sockaddr_in);
        Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes())
    }

    pub fn ifaces() -> Result<Vec<Iface>> {
        let ips = iface_ipv4s();
        let mut names: Vec<String> = fs::read_dir("/sys/class/net")?
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n != "lo")
            .collect();
        names.sort();
        Ok(names
            .into_iter()
            .map(|n| {
                let (ip, mask) = ips.iter().find(|(i, _, _)| *i == n).map(|(_, a, m)| (a.to_string(), m.to_string())).unwrap_or_default();
                let oper = sysfs(&n, "operstate");
                let speed = match sysfs(&n, "speed").parse::<i64>() {
                    Ok(s) if s > 0 => format!("{s} Mb/s"),
                    _ => String::new(),
                };
                Iface {
                    kind: if std::path::Path::new(&format!("/sys/class/net/{n}/wireless")).exists() { "wifi" } else { "filaire" }.into(),
                    ip,
                    mask,
                    mac: sysfs(&n, "address"),
                    mtu: sysfs(&n, "mtu"),
                    link: oper == "up" || sysfs(&n, "carrier") == "1",
                    state: oper,
                    speed,
                    name: n,
                }
            })
            .collect())
    }

    pub fn scan(iface: &str, secs: u64) -> Result<ScanResult> {
        let iface = validate::linux_iface(iface)?;
        if !exists(&iface) {
            return Err(Error::not_found("interface introuvable"));
        }
        let secs = secs.clamp(2, 70);
        let (lldp, cdp, note) = capture(&iface, secs);
        let gateway = fs::read_to_string("/proc/net/route")
            .ok()
            .and_then(|t| parse_proc_route(&t))
            .map(|(dev, ip)| Gateway { dev, ip: ip.to_string() });
        let neighbors = neighbors_with_vendor(fs::read_to_string("/proc/net/arp").map(|t| parse_proc_arp(&t, &iface)).unwrap_or_default());
        Ok(ScanResult { iface, listened: secs, lldp, cdp, note, gateway, neighbors })
    }

    struct Fd(c_int);
    impl Drop for Fd {
        fn drop(&mut self) {
            // SAFETY: descripteur possédé, fermé une seule fois.
            unsafe { close(self.0) };
        }
    }

    fn capture(iface: &str, secs: u64) -> (Option<LldpInfo>, Option<CdpInfo>, String) {
        const ETH_P_ALL: u16 = 0x0003;
        let Ok(c) = std::ffi::CString::new(iface) else {
            return (None, None, "interface invalide".into());
        };
        // SAFETY: chaîne C valide terminée par NUL.
        let ifindex = unsafe { if_nametoindex(c.as_ptr()) };
        if ifindex == 0 {
            return (None, None, "interface introuvable".into());
        }
        // SAFETY: appel système, retour vérifié.
        let fd = unsafe { socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, c_int::from(ETH_P_ALL.to_be())) };
        if fd < 0 {
            return (None, None, "capture L2 impossible (capacité NET_RAW requise : lancer en root ou setcap cap_net_raw+ep)".into());
        }
        let fd = Fd(fd);
        // SAFETY: structures POD initialisées, tailles exactes.
        unsafe {
            let mut sll: sockaddr_ll = std::mem::zeroed();
            sll.sll_family = AF_PACKET as u16;
            sll.sll_protocol = ETH_P_ALL.to_be();
            sll.sll_ifindex = ifindex as i32;
            bind(fd.0, &sll as *const sockaddr_ll as *const sockaddr, std::mem::size_of::<sockaddr_ll>() as socklen_t);
            let tv = timeval { tv_sec: 1, tv_usec: 0 };
            setsockopt(fd.0, SOL_SOCKET, SO_RCVTIMEO, &tv as *const timeval as *const c_void, std::mem::size_of::<timeval>() as socklen_t);
        }
        let deadline = Instant::now() + Duration::from_secs(secs);
        let mut buf = [0u8; 2048];
        let (mut lldp, mut cdp) = (None, None);
        while Instant::now() < deadline && (lldp.is_none() || cdp.is_none()) {
            // SAFETY: tampon de taille connue.
            let n = unsafe { recv(fd.0, buf.as_mut_ptr() as *mut c_void, buf.len(), 0) };
            if n <= 14 {
                continue;
            }
            match classify(&buf[..n as usize]) {
                Frame::Lldp(i) if lldp.is_none() => lldp = Some(i),
                Frame::Cdp(i) if cdp.is_none() => cdp = Some(i),
                _ => {}
            }
        }
        let note = if lldp.is_none() && cdp.is_none() {
            "aucune trame LLDP/CDP reçue (le switch n'en émet peut-être pas ; émission ~30 s → relancer avec une durée plus longue)".into()
        } else {
            String::new()
        };
        (lldp, cdp, note)
    }

    fn step(r: Result<String>, label: &str, log: &mut Vec<String>) {
        match r {
            Ok(_) => log.push(format!("✓ {label}")),
            Err(e) => log.push(format!("✗ {label} : {e}")),
        }
    }

    fn ip(args: &[&str]) -> Result<String> {
        proc::run_ok("ip", args, &[], CMD_TIMEOUT)
    }

    /// Applique la configuration via `ip` (arguments séparés, valeurs validées).
    pub fn apply(p: &NetParams) -> Result<ApplyResult> {
        let v = p.check()?;
        if !exists(&v.iface) {
            return Err(Error::not_found("interface inexistante"));
        }
        let mut log = Vec::new();
        let target = match v.vlan {
            None => v.iface.clone(),
            Some(id) => {
                let vif = format!("{}.{id}", v.iface);
                if vif.len() > 15 {
                    return Err(Error::invalid("nom d'interface VLAN trop long (15 car. max)"));
                }
                if !exists(&vif) {
                    step(ip(&["link", "add", "link", &v.iface, "name", &vif, "type", "vlan", "id", &id.to_string()]), &format!("création VLAN {vif}"), &mut log);
                }
                let _ = ip(&["link", "set", "dev", &vif, "up"]);
                vif
            }
        };
        if let Some(m) = v.mtu {
            step(ip(&["link", "set", "dev", &target, "mtu", &m.to_string()]), &format!("MTU {m}"), &mut log);
        }
        if v.dhcp {
            let _ = ip(&["addr", "flush", "dev", &target]);
            let r = proc::run_ok("udhcpc", &["-i", &target, "-q", "-n"], &[], CMD_TIMEOUT)
                .or_else(|_| proc::run_ok("dhclient", &["-1", &target], &[], CMD_TIMEOUT));
            step(r, "bail DHCP", &mut log);
        } else if let Some(addr) = v.ip {
            let _ = ip(&["addr", "flush", "dev", &target]);
            step(ip(&["addr", "add", &format!("{addr}/{}", v.prefix), "dev", &target]), &format!("IP {addr}/{}", v.prefix), &mut log);
            let _ = ip(&["link", "set", "dev", &target, "up"]);
            if let Some(g) = v.gw {
                // `replace` : jamais de fenêtre sans route par défaut.
                step(ip(&["route", "replace", "default", "via", &g.to_string(), "dev", &target]), &format!("passerelle {g}"), &mut log);
            }
        }
        Ok(ApplyResult { ok: !log.iter().any(|l| l.starts_with('✗')), target, log })
    }
}

#[cfg(windows)]
mod imp_windows {
    use super::*;
    use crate::proc;
    use std::time::Duration;

    const T: Duration = Duration::from_secs(60);

    const PS_IFACES: &str = r#"Get-NetAdapter | ForEach-Object {
  $c = Get-NetIPConfiguration -InterfaceIndex $_.ifIndex -ErrorAction SilentlyContinue
  $a = Get-NetIPAddress -InterfaceIndex $_.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 1
  [Console]::Out.WriteLine("$($_.Name)`t$($_.PhysicalMediaType)`t$($a.IPAddress)`t$($a.PrefixLength)`t$($_.MacAddress)`t$($_.MtuSize)`t$($_.Status)`t$($_.LinkSpeed)")
}"#;

    pub fn ifaces() -> Result<Vec<Iface>> {
        let out = proc::powershell_ok(PS_IFACES, &[], T)?;
        Ok(out
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| {
                let f: Vec<&str> = l.split('\t').map(str::trim).collect();
                let g = |i: usize| f.get(i).copied().unwrap_or("").to_string();
                let media = g(1).to_lowercase();
                let mask = g(3).parse::<u8>().ok().and_then(|p| validate::prefix_to_mask(p).ok()).map(|m| m.to_string()).unwrap_or_default();
                Iface {
                    name: g(0),
                    kind: if media.contains("802.11") || media.contains("wireless") { "wifi" } else { "filaire" }.into(),
                    ip: g(2),
                    mask,
                    mac: g(4).replace('-', ":").to_lowercase(),
                    mtu: g(5),
                    link: g(6) == "Up",
                    state: g(6),
                    speed: g(7),
                }
            })
            .collect())
    }

    const PS_GW: &str = "(Get-NetIPConfiguration -InterfaceAlias $env:ASK_IFACE -ErrorAction SilentlyContinue).IPv4DefaultGateway.NextHop";
    const PS_NEIGH: &str = r#"Get-NetNeighbor -AddressFamily IPv4 -InterfaceAlias $env:ASK_IFACE -State Reachable,Stale -ErrorAction SilentlyContinue | ForEach-Object { [Console]::Out.WriteLine("$($_.IPAddress)`t$($_.LinkLayerAddress)") }"#;

    pub fn scan(iface: &str, _secs: u64) -> Result<ScanResult> {
        let iface = validate::windows_alias(iface)?;
        let env = [("ASK_IFACE", iface.as_str())];
        let gw = proc::powershell_ok(PS_GW, &env, T).unwrap_or_default().trim().to_string();
        let neigh = proc::powershell_ok(PS_NEIGH, &env, T).unwrap_or_default();
        let list = neigh
            .lines()
            .filter_map(|l| {
                let (ip, mac) = l.split_once('\t')?;
                (!mac.trim().is_empty()).then(|| (ip.trim().to_string(), mac.trim().replace('-', ":").to_lowercase()))
            })
            .collect();
        Ok(ScanResult {
            listened: 0,
            lldp: None,
            cdp: None,
            note: "écoute LLDP/CDP indisponible sous Windows sans pilote de capture (Npcap). Passerelle et voisinage affichés nativement ; la configuration réseau fonctionne normalement.".into(),
            gateway: (!gw.is_empty()).then(|| Gateway { dev: iface.clone(), ip: gw }),
            neighbors: neighbors_with_vendor(list),
            iface,
        })
    }

    const PS_VLAN: &str = "Set-NetAdapterAdvancedProperty -Name $env:ASK_IFACE -DisplayName 'VLAN ID' -DisplayValue $env:ASK_VLAN -ErrorAction Stop";

    pub fn apply(p: &NetParams) -> Result<ApplyResult> {
        let v = p.check()?;
        let mut log = Vec::new();
        let name = format!("name={}", v.iface);
        if let Some(id) = v.vlan {
            let id = id.to_string();
            match proc::powershell_ok(PS_VLAN, &[("ASK_IFACE", &v.iface), ("ASK_VLAN", &id)], T) {
                Ok(_) => log.push(format!("✓ VLAN {id}")),
                Err(e) => log.push(format!("✗ VLAN (le pilote ne l'expose peut-être pas) : {e}")),
            }
        }
        if let Some(m) = v.mtu {
            match proc::run_ok("netsh", &["interface", "ipv4", "set", "subinterface", &v.iface, &format!("mtu={m}"), "store=persistent"], &[], T) {
                Ok(_) => log.push(format!("✓ MTU {m}")),
                Err(e) => log.push(format!("✗ MTU : {e}")),
            }
        }
        if v.dhcp {
            match proc::run_ok("netsh", &["interface", "ip", "set", "address", &name, "source=dhcp"], &[], T) {
                Ok(_) => log.push("✓ DHCP activé".into()),
                Err(e) => log.push(format!("✗ DHCP : {e}")),
            }
            let _ = proc::run_ok("netsh", &["interface", "ip", "set", "dnsservers", &name, "source=dhcp"], &[], T);
        } else if let Some(ip) = v.ip {
            let mask = validate::prefix_to_mask(v.prefix)?.to_string();
            let ip_s = ip.to_string();
            let mut args = vec!["interface", "ip", "set", "address", name.as_str(), "static", ip_s.as_str(), mask.as_str()];
            let gw_s = v.gw.map(|g| g.to_string()).unwrap_or_default();
            if v.gw.is_some() {
                args.push(&gw_s);
                args.push("1");
            }
            match proc::run_ok("netsh", &args, &[], T) {
                Ok(_) => log.push(format!("✓ IP {ip}/{}{}", v.prefix, if gw_s.is_empty() { String::new() } else { format!(" gw {gw_s}") })),
                Err(e) => log.push(format!("✗ IP : {e}")),
            }
        }
        Ok(ApplyResult { ok: !log.iter().any(|l| l.starts_with('✗')), target: v.iface, log })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn params_validation() {
        let iface = if cfg!(windows) { "Ethernet 2" } else { "eth0" };
        let ok = NetParams { iface: iface.into(), mode: "static".into(), ip: "192.0.2.10".into(), mask: "255.255.255.0".into(), gw: "192.0.2.1".into(), mtu: "9000".into(), vlan: "20".into() };
        let v = ok.check().unwrap();
        assert_eq!(v.prefix, 24);
        assert_eq!(v.vlan, Some(20));
        for bad in [
            NetParams { mode: "x".into(), ..ok.clone() },
            NetParams { ip: "".into(), ..ok.clone() },
            NetParams { ip: "-1".into(), ..ok.clone() },
            NetParams { gw: "--help".into(), ..ok.clone() },
            NetParams { mask: "255.0.255.0".into(), ..ok.clone() },
            NetParams { mtu: "10".into(), ..ok.clone() },
            NetParams { vlan: "5000".into(), ..ok.clone() },
            NetParams { iface: "-x".into(), ..ok.clone() },
        ] {
            assert!(bad.check().is_err(), "{bad:?}");
        }
        assert!(NetParams { mode: "dhcp".into(), ip: "".into(), ..ok }.check().unwrap().dhcp);
    }

    #[test]
    fn profiles_parse_v1_keys() {
        let m = config::parse("np.Bureau RDC.ifname=eth0\nnp.Bureau RDC.mode=dhcp\nnp.lab.ip=192.0.2.5\nsmtp=x\n");
        let p = profiles_from(&m);
        assert_eq!(p.len(), 2);
        assert_eq!(p[0].name, "Bureau RDC");
        assert_eq!(p[0].mode, "dhcp");
        assert_eq!(p[1].ip, "192.0.2.5");
    }

    #[test]
    fn proc_files() {
        let route = "Iface\tDestination\tGateway\tFlags\nens18\t00000000\t0102000A\t0003\nens18\t0000000A\t00000000\t0001\n";
        assert_eq!(parse_proc_route(route), Some(("ens18".into(), Ipv4Addr::new(10, 0, 2, 1))));
        let arp = "IP address HW type Flags HW address Mask Device\n192.0.2.1 0x1 0x2 00:00:5e:00:53:01 * eth0\n192.0.2.9 0x1 0x0 00:00:00:00:00:00 * eth0\n198.51.100.1 0x1 0x2 00:00:5e:00:53:02 * eth1\n";
        assert_eq!(parse_proc_arp(arp, "eth0"), vec![("192.0.2.1".into(), "00:00:5e:00:53:01".into())]);
        assert_eq!(parse_proc_arp(arp, "").len(), 2);
    }
}
