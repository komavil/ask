// SPDX-License-Identifier: AGPL-3.0-or-later
//! Partage de connexion Internet (Windows) : redistribue l'accès Internet
//! d'une carte (Wi-Fi d'un téléphone…) vers la carte Ethernet.
//! - **Automatique** : ICS natif → DHCP + NAT ;
//! - **Manuel** : IP/MTU/VLAN fixés + WinNAT (`New-NetNat`) + routage.
//!
//! Scripts PowerShell constants ; les valeurs passent par variables
//! d'environnement (`$env:ASK_*`), jamais par concaténation dans le script.

use crate::{validate, Error, Result};
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;

#[derive(Debug, Serialize)]
pub struct Adapter {
    pub name: String,
    pub status: String,
    pub descr: String,
    pub mac: String,
    pub speed: String,
}

#[derive(Debug, Serialize)]
pub struct IcsConn {
    pub name: String,
    /// `internet` | `partage`
    pub role: String,
}

#[derive(Debug, Serialize)]
pub struct Status {
    pub ics: Vec<IcsConn>,
    pub nat: String,
}

#[derive(Debug, Serialize, Default)]
pub struct Card {
    pub status: String,
    pub ip: String,
    pub vlan: String,
    pub mtu: String,
}

#[derive(Debug, Serialize)]
pub struct State {
    pub wan: Card,
    pub lan: Card,
    pub shared: bool,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default)]
pub struct IcsOn {
    #[serde(rename = "pub")]
    pub public: String,
    #[serde(rename = "priv")]
    pub private: String,
    pub scope: String,
    pub prefix: Option<u8>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default)]
pub struct Manual {
    pub ad: String,
    pub ip: String,
    pub prefix: Option<u8>,
    pub mtu: Option<u32>,
    pub vlan: Option<u16>,
    pub wan: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default)]
pub struct Clear {
    pub ad: String,
    pub wan: String,
}

#[derive(Debug, Serialize)]
pub struct Done {
    pub ok: String,
}

/// Plage DHCP ICS : (adresse de la passerelle, masque).
pub type Scope = Option<(Ipv4Addr, Ipv4Addr)>;

/// Valeurs validées de `ics_on` : (carte Internet, carte partagée, plage).
pub fn check_ics(p: &IcsOn) -> Result<(String, String, Scope)> {
    let public = validate::windows_alias(&p.public)?;
    let private = validate::windows_alias(&p.private)?;
    if public == private {
        return Err(Error::invalid("la carte Internet et la carte partagée doivent être différentes"));
    }
    let scope = match validate::opt_ipv4("IP de plage DHCP", &p.scope)? {
        None => None,
        Some(ip) => {
            let prefix = p.prefix.unwrap_or(24);
            if !(1..=30).contains(&prefix) {
                return Err(Error::invalid("préfixe DHCP invalide (1 à 30)"));
            }
            Some((ip, validate::prefix_to_mask(prefix)?))
        }
    };
    Ok((public, private, scope))
}

/// Valeurs validées du mode manuel : (carte, IP, préfixe, réseau CIDR, MTU, VLAN, WAN).
pub type ManualValid = (String, Ipv4Addr, u8, String, u32, u16, String);

pub fn check_manual(p: &Manual) -> Result<ManualValid> {
    let ad = validate::windows_alias(&p.ad)?;
    let wan = validate::windows_alias(&p.wan)?;
    let ip = validate::ipv4("adresse IP", &p.ip)?;
    let prefix = p.prefix.unwrap_or(24);
    if !(1..=32).contains(&prefix) {
        return Err(Error::invalid("préfixe invalide (1 à 32)"));
    }
    let mtu = p.mtu.unwrap_or(1500);
    if !(576..=9216).contains(&mtu) {
        return Err(Error::invalid("MTU invalide (576 à 9216)"));
    }
    let vlan = p.vlan.unwrap_or(0);
    if vlan > 4094 {
        return Err(Error::invalid("VLAN invalide (0 à 4094)"));
    }
    let mask = u32::from(validate::prefix_to_mask(prefix)?);
    let net = format!("{}/{prefix}", Ipv4Addr::from(u32::from(ip) & mask));
    Ok((ad, ip, prefix, net, mtu, vlan, wan))
}

#[cfg(not(windows))]
mod imp {
    use super::*;
    fn no() -> Error {
        crate::error::windows_only("Partage de connexion")
    }
    pub fn adapters() -> Result<Vec<Adapter>> {
        Err(no())
    }
    pub fn status() -> Result<Status> {
        Err(no())
    }
    pub fn ics_on(p: &IcsOn) -> Result<Done> {
        check_ics(p)?;
        Err(no())
    }
    pub fn ics_off() -> Result<Done> {
        Err(no())
    }
    pub fn manual(p: &Manual) -> Result<Done> {
        check_manual(p)?;
        Err(no())
    }
    pub fn clear(_p: &Clear) -> Result<Done> {
        Err(no())
    }
    pub fn state(_wan: &str, _lan: &str) -> Result<State> {
        Err(no())
    }
}

#[cfg(windows)]
mod imp {
    use super::*;
    use crate::proc;
    use std::time::Duration;

    const T: Duration = Duration::from_secs(90);

    fn ps(script: &str, env: &[(&str, &str)]) -> Result<String> {
        proc::powershell_ok(script, env, T)
    }

    const PS_ADAPTERS: &str = r#"Get-NetAdapter | ForEach-Object { [Console]::Out.WriteLine("$($_.Name)`t$($_.Status)`t$($_.InterfaceDescription)`t$($_.MacAddress)`t$($_.LinkSpeed)") }"#;

    pub fn adapters() -> Result<Vec<Adapter>> {
        Ok(ps(PS_ADAPTERS, &[])?
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| {
                let f: Vec<&str> = l.split('\t').collect();
                let g = |i: usize| f.get(i).copied().unwrap_or("").trim().to_string();
                Adapter { name: g(0), status: g(1), descr: g(2), mac: g(3), speed: g(4) }
            })
            .collect())
    }

    const PS_STATUS: &str = r#"$s=New-Object -ComObject HNetCfg.HNetShare
foreach($c in $s.EnumEveryConnection){$p=$s.NetConnectionProps.Invoke($c);$cfg=$s.INetSharingConfigurationForINetConnection.Invoke($c)
 if($cfg.SharingEnabled){[Console]::Out.WriteLine("$($p.Name)`t$($cfg.SharingConnectionType)")}}
$n=Get-NetNat -Name ASKShare -ErrorAction SilentlyContinue; if($n){[Console]::Out.WriteLine("NAT`t$($n.InternalIPInterfaceAddressPrefix)")}"#;

    pub fn status() -> Result<Status> {
        let mut st = Status { ics: Vec::new(), nat: String::new() };
        for l in ps(PS_STATUS, &[])?.lines().filter(|l| !l.trim().is_empty()) {
            let f: Vec<&str> = l.split('\t').collect();
            if f.first() == Some(&"NAT") {
                st.nat = f.get(1).copied().unwrap_or("").trim().to_string();
            } else {
                // 0 = public (Internet), 1 = privé (partagé)
                let role = if f.get(1).map(|t| t.trim()) == Some("0") { "internet" } else { "partage" };
                st.ics.push(IcsConn { name: f[0].trim().to_string(), role: role.into() });
            }
        }
        Ok(st)
    }

    const PS_DISABLE_ALL: &str = r#"$s=New-Object -ComObject HNetCfg.HNetShare
foreach($c in $s.EnumEveryConnection){$cfg=$s.INetSharingConfigurationForINetConnection.Invoke($c);if($cfg.SharingEnabled){$cfg.DisableSharing()}}"#;

    const PS_ICS_ON: &str = r#"$ErrorActionPreference='Stop'
$pub=$env:ASK_PUB; $priv=$env:ASK_PRIV
$s=New-Object -ComObject HNetCfg.HNetShare
foreach($c in $s.EnumEveryConnection){$cfg=$s.INetSharingConfigurationForINetConnection.Invoke($c);if($cfg.SharingEnabled){$cfg.DisableSharing()}}
if($env:ASK_SCOPE){
 $k='HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters'
 Set-ItemProperty -Path $k -Name ScopeAddress -Value $env:ASK_SCOPE
 Set-ItemProperty -Path $k -Name ScopeAddressBackup -Value $env:ASK_SCOPE
 Set-ItemProperty -Path $k -Name StandaloneDhcpAddress -Value $env:ASK_SCOPE
 Set-ItemProperty -Path $k -Name StandaloneDhcpSubnetMask -Value $env:ASK_MASK
 Restart-Service SharedAccess -Force
}
$s=New-Object -ComObject HNetCfg.HNetShare
function G($n){foreach($c in $s.EnumEveryConnection){if($s.NetConnectionProps.Invoke($c).Name -eq $n){return $c}}}
$cp=G $pub; $cv=G $priv
if(-not $cp){throw "carte Internet '$pub' introuvable"}
if(-not $cv){throw "carte partagée '$priv' introuvable"}
$s.INetSharingConfigurationForINetConnection.Invoke($cp).EnableSharing(0)
$s.INetSharingConfigurationForINetConnection.Invoke($cv).EnableSharing(1)"#;

    pub fn ics_on(p: &IcsOn) -> Result<Done> {
        let (public, private, scope) = check_ics(p)?;
        let (scope_s, mask_s) = scope.map(|(a, m)| (a.to_string(), m.to_string())).unwrap_or_default();
        ps(PS_ICS_ON, &[("ASK_PUB", &public), ("ASK_PRIV", &private), ("ASK_SCOPE", &scope_s), ("ASK_MASK", &mask_s)])?;
        Ok(Done {
            ok: if scope_s.is_empty() {
                "Partage ICS activé : le PC branché reçoit une IP de la plage par défaut de Windows et Internet.".into()
            } else {
                format!("Partage ICS activé avec plage DHCP {scope_s} / {mask_s} : le PC branché reçoit une IP dans ce sous-réseau et Internet.")
            },
        })
    }

    pub fn ics_off() -> Result<Done> {
        ps(&format!("$ErrorActionPreference='Stop'\n{PS_DISABLE_ALL}"), &[])?;
        Ok(Done { ok: "Partage ICS désactivé.".into() })
    }

    const PS_MANUAL: &str = r#"$ErrorActionPreference='Stop'
$ad=$env:ASK_AD; $wan=$env:ASK_WAN
$if=(Get-NetAdapter -Name $ad).ifIndex
Get-NetIPAddress -InterfaceIndex $if -AddressFamily IPv4 -ErrorAction SilentlyContinue | Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
Remove-NetRoute -InterfaceIndex $if -Confirm:$false -ErrorAction SilentlyContinue
New-NetIPAddress -InterfaceIndex $if -IPAddress $env:ASK_IP -PrefixLength ([int]$env:ASK_PREFIX) | Out-Null
Set-NetIPInterface -InterfaceIndex $if -NlMtuBytes ([int]$env:ASK_MTU)
try { Set-NetAdapter -Name $ad -VlanID ([int]$env:ASK_VLAN) -Confirm:$false } catch {}
Set-NetIPInterface -InterfaceIndex $if -Forwarding Enabled
$wif=(Get-NetAdapter -Name $wan).ifIndex; Set-NetIPInterface -InterfaceIndex $wif -Forwarding Enabled
Get-NetNat -Name ASKShare -ErrorAction SilentlyContinue | Remove-NetNat -Confirm:$false -ErrorAction SilentlyContinue
New-NetNat -Name ASKShare -InternalIPInterfaceAddressPrefix $env:ASK_NET | Out-Null"#;

    pub fn manual(p: &Manual) -> Result<Done> {
        let (ad, ip, prefix, net, mtu, vlan, wan) = check_manual(p)?;
        let (ip_s, prefix_s, mtu_s, vlan_s) = (ip.to_string(), prefix.to_string(), mtu.to_string(), vlan.to_string());
        ps(PS_MANUAL, &[("ASK_AD", &ad), ("ASK_WAN", &wan), ("ASK_IP", &ip_s), ("ASK_PREFIX", &prefix_s), ("ASK_MTU", &mtu_s), ("ASK_VLAN", &vlan_s), ("ASK_NET", &net)])?;
        Ok(Done { ok: format!("Port configuré ({ip}/{prefix}, MTU {mtu}, VLAN {vlan}) et NAT actif. Configurer le PC branché en statique (passerelle {ip}).") })
    }

    const PS_CLEAR: &str = r#"$ad=$env:ASK_AD; $wan=$env:ASK_WAN
$s=New-Object -ComObject HNetCfg.HNetShare
foreach($c in $s.EnumEveryConnection){$cfg=$s.INetSharingConfigurationForINetConnection.Invoke($c);if($cfg.SharingEnabled){$cfg.DisableSharing()}}
Get-NetNat -Name ASKShare -ErrorAction SilentlyContinue | Remove-NetNat -Confirm:$false -ErrorAction SilentlyContinue
if($ad){ try { $if=(Get-NetAdapter -Name $ad).ifIndex; Set-NetIPInterface -InterfaceIndex $if -Forwarding Disabled
  Get-NetIPAddress -InterfaceIndex $if -AddressFamily IPv4 -ErrorAction SilentlyContinue | Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue } catch {} }
if($wan){ try { $wif=(Get-NetAdapter -Name $wan).ifIndex; Set-NetIPInterface -InterfaceIndex $wif -Forwarding Disabled } catch {} }"#;

    pub fn clear(p: &Clear) -> Result<Done> {
        let opt = |s: &str| if s.trim().is_empty() { Ok(String::new()) } else { validate::windows_alias(s) };
        let (ad, wan) = (opt(&p.ad)?, opt(&p.wan)?);
        ps(PS_CLEAR, &[("ASK_AD", &ad), ("ASK_WAN", &wan)])?;
        Ok(Done { ok: "Partage arrêté (ICS off, NAT supprimé, IP/routage réinitialisés).".into() })
    }

    const PS_STATE: &str = r#"function Info($tag,$n){
 if(-not $n){ [Console]::Out.WriteLine("$tag|absent|||"); return }
 $a=Get-NetAdapter -Name $n -ErrorAction SilentlyContinue
 if(-not $a){ [Console]::Out.WriteLine("$tag|absent|||"); return }
 $i=$a.ifIndex
 $ip=(Get-NetIPAddress -InterfaceIndex $i -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty IPAddress)
 $mtu=(Get-NetIPInterface -InterfaceIndex $i -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty NlMtu)
 [Console]::Out.WriteLine("$tag|$($a.Status)|$ip|$($a.VlanID)|$mtu")
}
Info 'WAN' $env:ASK_WAN
Info 'LAN' $env:ASK_LAN
$sh=$false
try{$s=New-Object -ComObject HNetCfg.HNetShare;foreach($c in $s.EnumEveryConnection){if($s.INetSharingConfigurationForINetConnection.Invoke($c).SharingEnabled){$sh=$true}}}catch{}
if(Get-NetNat -Name ASKShare -ErrorAction SilentlyContinue){$sh=$true}
[Console]::Out.WriteLine("SHARED|$sh")"#;

    pub fn state(wan: &str, lan: &str) -> Result<State> {
        let opt = |s: &str| if s.trim().is_empty() { Ok(String::new()) } else { validate::windows_alias(s) };
        let (wan, lan) = (opt(wan)?, opt(lan)?);
        let out = ps(PS_STATE, &[("ASK_WAN", &wan), ("ASK_LAN", &lan)])?;
        let mut st = State { wan: Card::default(), lan: Card::default(), shared: false };
        for line in out.lines() {
            let f: Vec<&str> = line.trim().split('|').collect();
            let card = || {
                let g = |i: usize| f.get(i).copied().unwrap_or("").trim().to_string();
                Card { status: g(1), ip: g(2), vlan: g(3), mtu: g(4) }
            };
            match f.first().copied() {
                Some("WAN") => st.wan = card(),
                Some("LAN") => st.lan = card(),
                Some("SHARED") => st.shared = f.get(1).is_some_and(|v| v.trim().eq_ignore_ascii_case("true")),
                _ => {}
            }
        }
        Ok(st)
    }
}

pub use imp::*;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manual_validation() {
        let ok = Manual { ad: "Ethernet".into(), ip: "192.0.2.1".into(), prefix: Some(24), mtu: Some(1500), vlan: Some(0), wan: "Wi-Fi".into() };
        let (_, _, _, net, ..) = check_manual(&ok).unwrap();
        assert_eq!(net, "192.0.2.0/24");
        assert!(check_manual(&Manual { ip: "192.0.2.1'; Remove-Item".into(), ..ok.clone() }).is_err());
        assert!(check_manual(&Manual { prefix: Some(33), ..ok.clone() }).is_err());
        assert!(check_manual(&Manual { mtu: Some(100), ..ok.clone() }).is_err());
        assert!(check_manual(&Manual { vlan: Some(4095), ..ok.clone() }).is_err());
        assert!(check_manual(&Manual { ad: "".into(), ..ok }).is_err());
    }

    #[test]
    fn ics_validation() {
        let ok = IcsOn { public: "Wi-Fi".into(), private: "Ethernet".into(), scope: "".into(), prefix: None };
        assert!(check_ics(&ok).unwrap().2.is_none());
        let (_, _, s) = check_ics(&IcsOn { scope: "192.0.2.1".into(), prefix: Some(24), ..ok.clone() }).unwrap();
        assert_eq!(s.unwrap().1, Ipv4Addr::new(255, 255, 255, 0));
        assert!(check_ics(&IcsOn { prefix: Some(31), scope: "192.0.2.1".into(), ..ok.clone() }).is_err());
        assert!(check_ics(&IcsOn { private: "Wi-Fi".into(), ..ok }).is_err());
    }
}
