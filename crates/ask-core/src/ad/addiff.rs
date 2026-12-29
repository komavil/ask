// SPDX-License-Identifier: AGPL-3.0-or-later
//! Objets AD non répliqués partout : chaque DC est interrogé (PowerShell +
//! module ActiveDirectory), les `objectGUID` sont comparés ; tout objet absent
//! d'au moins un DC est signalé (présent / supprimé = tombstone / absent).
//! En plus : enregistrements DNS des zones intégrées AD et étendues/réservations
//! DHCP qui divergent entre serveurs (si les rôles sont installés).
//! Le serveur et le filtre LDAP passent par variables d'environnement.

use crate::{Error, Result};
use serde::Serialize;
use serde_json::{Map, Value};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Obj {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub present: Vec<String>,
    pub deleted: Vec<String>,
    pub absent: Vec<String>,
    /// `residual` (vivant ici, supprimé ailleurs : à purger), `creation`
    /// (vivant sur un seul DC, jamais vu ailleurs : à conserver), `late`
    /// (réplication en retard).
    pub nature: &'static str,
}

impl Obj {
    fn classify(mut self) -> Obj {
        self.nature = if !self.deleted.is_empty() {
            "residual"
        } else if self.present.len() == 1 {
            "creation"
        } else {
            "late"
        };
        self
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Section {
    pub available: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub servers: Option<Vec<String>>,
    pub diffs: Vec<Value>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub dcs: Vec<String>,
    pub objects: Vec<Obj>,
    pub dns: Section,
    pub dhcp: Section,
}

/// Types acceptés : `user` | `computer` | `group` | `all`.
pub fn ldap_filter(f: &str) -> Result<(&'static str, &'static str)> {
    Ok(match f {
        "user" => ("(&(objectCategory=person)(objectClass=user))", "(&(isDeleted=TRUE)(objectClass=user))"),
        "computer" => ("(objectClass=computer)", "(&(isDeleted=TRUE)(objectClass=computer))"),
        "group" => ("(objectClass=group)", "(&(isDeleted=TRUE)(objectClass=group))"),
        "all" => ("(objectClass=*)", "(isDeleted=TRUE)"),
        _ => return Err(Error::invalid("type d'objet inconnu (user, computer, group, all)")),
    })
}

type Rows = Vec<(String, String, String)>;

/// Objets divergents : `live[i]`/`dead[i]` = lignes (guid, classe, nom) du DC i.
pub fn diff_objects(dcs: &[String], live: &[Rows], dead: &[Rows]) -> Vec<Obj> {
    let mut objs: BTreeMap<&str, (&str, &str, Vec<bool>)> = BTreeMap::new();
    for (i, rows) in live.iter().enumerate() {
        for (g, c, n) in rows {
            let e = objs.entry(g).or_insert_with(|| (c, n, vec![false; dcs.len()]));
            if e.1.is_empty() {
                e.1 = n;
            }
            if let Some(b) = e.2.get_mut(i) {
                *b = true;
            }
        }
    }
    let mut del: BTreeMap<&str, Vec<bool>> = BTreeMap::new();
    for (i, rows) in dead.iter().enumerate() {
        for (g, _, _) in rows {
            if let Some(b) = del.entry(g).or_insert_with(|| vec![false; dcs.len()]).get_mut(i) {
                *b = true;
            }
        }
    }
    objs.into_iter()
        .filter(|(_, (_, _, m))| !m.iter().all(|&b| b))
        .map(|(g, (class, name, mask))| {
            let mut o = Obj { name: name.to_string(), kind: class.to_string(), present: vec![], deleted: vec![], absent: vec![], nature: "" };
            for (i, dc) in dcs.iter().enumerate() {
                if mask[i] {
                    o.present.push(dc.clone());
                } else if del.get(g).is_some_and(|m| m[i]) {
                    o.deleted.push(dc.clone());
                } else {
                    o.absent.push(dc.clone());
                }
            }
            o.classify()
        })
        .collect()
}

/// Entrées vues par serveur `(clé, champs)` → entrées divergentes avec
/// `present` / `missing`.
pub fn aggregate(servers: &[String], per_server: &[Vec<(String, Map<String, Value>)>]) -> Vec<Value> {
    let mut map: BTreeMap<&str, (&Map<String, Value>, Vec<bool>)> = BTreeMap::new();
    for (i, rows) in per_server.iter().enumerate() {
        for (k, f) in rows {
            if let Some(b) = map.entry(k).or_insert_with(|| (f, vec![false; servers.len()])).1.get_mut(i) {
                *b = true;
            }
        }
    }
    map.into_values()
        .filter(|(_, m)| !m.iter().all(|&b| b))
        .map(|(f, m)| {
            let mut o = f.clone();
            let pick = |want: bool| Value::from(servers.iter().zip(&m).filter(|(_, &b)| b == want).map(|(s, _)| s.clone()).collect::<Vec<_>>());
            o.insert("present".into(), pick(true));
            o.insert("missing".into(), pick(false));
            Value::Object(o)
        })
        .collect()
}

/// Lignes « a<TAB>b<TAB>c » → triplets.
pub fn parse_rows(out: &str) -> Rows {
    out.lines()
        .filter_map(|l| {
            let p: Vec<&str> = l.splitn(3, '\t').collect();
            (p.len() == 3).then(|| (p[0].trim().to_string(), p[1].trim().to_string(), p[2].trim().to_string()))
        })
        .collect()
}

#[cfg(not(windows))]
pub fn collect(filter: &str) -> Result<Report> {
    ldap_filter(filter)?;
    Err(Error::unsupported("disponible uniquement depuis un contrôleur de domaine Windows (PowerShell + module ActiveDirectory) — essayer le mode démo"))
}

#[cfg(windows)]
pub fn collect(filter: &str) -> Result<Report> {
    use crate::{proc, validate};
    use std::time::Duration;
    const T: Duration = Duration::from_secs(300);
    let (live_f, dead_f) = ldap_filter(filter)?;
    let ps = |script: &str, env: &[(&str, &str)]| -> Result<String> {
        let o = proc::powershell(script, env, T)?;
        if !o.success {
            return Err(Error::failed(format!("requête AD échouée : {} (module ActiveDirectory présent ?)", o.stderr_lossy().trim())));
        }
        Ok(o.stdout_lossy())
    };
    let host_ok = |h: &str| validate::server_name(h).is_ok();
    let dcs: Vec<String> = ps("Get-ADDomainController -Filter * | ForEach-Object { [Console]::Out.WriteLine($_.HostName) }", &[])?
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| host_ok(l))
        .collect();
    if dcs.is_empty() {
        return Err(Error::failed("aucun contrôleur de domaine trouvé"));
    }
    const Q_LIVE: &str = "$ErrorActionPreference='Stop'; Get-ADObject -Server $env:ASK_SERVER -LDAPFilter $env:ASK_LDAP -Properties objectClass,sAMAccountName,name | ForEach-Object { $n = if ($_.sAMAccountName) { $_.sAMAccountName } else { $_.name }; [Console]::Out.WriteLine($_.objectGUID.ToString() + [char]9 + $_.objectClass + [char]9 + $n) }";
    const Q_DEAD: &str = "$ErrorActionPreference='Stop'; Get-ADObject -Server $env:ASK_SERVER -IncludeDeletedObjects -LDAPFilter $env:ASK_LDAP -Properties objectClass,sAMAccountName,name,msDS-LastKnownRDN | ForEach-Object { $n = if ($_.'msDS-LastKnownRDN') { $_.'msDS-LastKnownRDN' } elseif ($_.sAMAccountName) { $_.sAMAccountName } else { $_.name }; [Console]::Out.WriteLine($_.objectGUID.ToString() + [char]9 + $_.objectClass + [char]9 + $n) }";
    // Tous les DC en parallèle (vivants : erreur bloquante ; tombstones : best-effort).
    let (live, dead): (Vec<Result<Rows>>, Vec<Rows>) = std::thread::scope(|s| {
        let hs: Vec<_> = dcs
            .iter()
            .map(|dc| {
                s.spawn(move || {
                    let env = [("ASK_SERVER", dc.as_str()), ("ASK_LDAP", live_f)];
                    let l = ps(Q_LIVE, &env).map(|o| parse_rows(&o));
                    let env = [("ASK_SERVER", dc.as_str()), ("ASK_LDAP", dead_f)];
                    let d = ps(Q_DEAD, &env).map(|o| parse_rows(&o)).unwrap_or_default();
                    (l, d)
                })
            })
            .collect();
        hs.into_iter().map(|h| h.join().unwrap_or_else(|_| (Err(Error::failed("erreur interne")), Vec::new()))).unzip()
    });
    let live: Vec<Rows> = live.into_iter().collect::<Result<_>>()?;
    let objects = diff_objects(&dcs, &live, &dead);

    let has_module = |m: &str| ps("if(Get-Module -ListAvailable $env:ASK_MODULE){'1'}", &[("ASK_MODULE", m)]).is_ok_and(|o| !o.trim().is_empty());

    // DNS : zones intégrées AD (SOA exclus : propres à chaque serveur).
    let dns = if has_module("DnsServer") {
        const Q_DNS: &str = "$ErrorActionPreference='Stop'; $T=[char]9; Get-DnsServerZone -ComputerName $env:ASK_SERVER | Where-Object { $_.IsDsIntegrated -and -not $_.IsAutoCreated } | ForEach-Object { $z=$_.ZoneName; Get-DnsServerResourceRecord -ComputerName $env:ASK_SERVER -ZoneName $z | Where-Object { $_.RecordType -ne 'SOA' } | ForEach-Object { $d=(($_.RecordData | Format-List | Out-String) -replace '\\s+',' ').Trim(); [Console]::Out.WriteLine($z+$T+$_.HostName+$T+$_.RecordType+$T+$d) } }";
        let per: Vec<Vec<(String, Map<String, Value>)>> = dcs
            .iter()
            .map(|dc| {
                ps(Q_DNS, &[("ASK_SERVER", dc)])
                    .unwrap_or_default()
                    .lines()
                    .filter_map(|l| {
                        let p: Vec<&str> = l.splitn(4, '\t').collect();
                        if p.len() != 4 || p[2].eq_ignore_ascii_case("SOA") {
                            return None;
                        }
                        let mut m = Map::new();
                        m.insert("name".into(), format!("{}.{}", p[1], p[0]).into());
                        m.insert("type".into(), p[2].into());
                        m.insert("zone".into(), p[0].into());
                        Some((format!("{}|{}|{}|{}", p[0], p[1], p[2], p[3]), m))
                    })
                    .collect()
            })
            .collect();
        Section { available: true, servers: None, diffs: aggregate(&dcs, &per) }
    } else {
        Section { available: false, servers: None, diffs: vec![] }
    };

    // DHCP : étendues + réservations des serveurs autorisés dans l'AD.
    let dhcp = if has_module("DhcpServer") {
        let servers: Vec<String> = ps("Get-DhcpServerInDC | ForEach-Object { [Console]::Out.WriteLine($_.DnsName) }", &[])
            .unwrap_or_default()
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| host_ok(l))
            .collect();
        const Q_DHCP: &str = "$ErrorActionPreference='Stop'; $T=[char]9; Get-DhcpServerv4Scope -ComputerName $env:ASK_SERVER | ForEach-Object { [Console]::Out.WriteLine('scope'+$T+$_.ScopeId.IPAddressToString+$T+$_.Name); Get-DhcpServerv4Reservation -ComputerName $env:ASK_SERVER -ScopeId $_.ScopeId | ForEach-Object { [Console]::Out.WriteLine('resv'+$T+$_.IPAddress.IPAddressToString+$T+$_.Name) } }";
        let per: Vec<Vec<(String, Map<String, Value>)>> = servers
            .iter()
            .map(|s| {
                parse_rows(&ps(Q_DHCP, &[("ASK_SERVER", s)]).unwrap_or_default())
                    .into_iter()
                    .map(|(kind, id, name)| {
                        let (label, key) = if kind == "scope" { ("étendue", format!("scope|{id}")) } else { ("réservation", format!("resv|{id}")) };
                        let mut m = Map::new();
                        m.insert("name".into(), (if name.is_empty() { id.clone() } else { format!("{name} ({id})") }).into());
                        m.insert("kind".into(), label.into());
                        (key, m)
                    })
                    .collect()
            })
            .collect();
        Section { available: true, diffs: aggregate(&servers, &per), servers: Some(servers) }
    } else {
        Section { available: false, servers: Some(vec![]), diffs: vec![] }
    };
    Ok(Report { dcs, objects, dns, dhcp })
}

/// Démonstration (sans DC) ; `filter` honoré comme en réel.
pub fn demo(filter: &str) -> Result<Report> {
    ldap_filter(filter)?;
    let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    let o = |n: &str, t: &str, p: &[&str], d: &[&str], a: &[&str]| Obj { name: n.into(), kind: t.into(), present: s(p), deleted: s(d), absent: s(a), nature: "" }.classify();
    let all = vec![
        o("j.martin", "user", &["dc-03"], &["dc-01", "dc-02"], &["dc-04"]),
        o("stagiaire-2026", "user", &["dc-01"], &[], &["dc-02", "dc-03", "dc-04"]),
        o("pc-compta-07", "computer", &["dc-01", "dc-03"], &[], &["dc-02", "dc-04"]),
        o("gg-finance", "group", &["dc-02", "dc-03", "dc-04"], &["dc-01"], &[]),
    ];
    let v = |j: &str| serde_json::from_str::<Value>(j).unwrap_or(Value::Null);
    Ok(Report {
        dcs: s(&["dc-01", "dc-02", "dc-03", "dc-04"]),
        objects: all.into_iter().filter(|x| filter == "all" || x.kind == filter).collect(),
        dns: Section {
            available: true,
            servers: None,
            diffs: vec![v(r#"{"name":"srv-old-07","type":"A","zone":"corp.example","present":["dc-01","dc-02"],"missing":["dc-03","dc-04"]}"#)],
        },
        dhcp: Section {
            available: true,
            servers: Some(s(&["dc-01", "dc-02"])),
            diffs: vec![v(r#"{"name":"203.0.113.40 → imp-2e-etage","kind":"réservation","scope":"203.0.113.0/24","present":["dc-01"],"missing":["dc-02"]}"#)],
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(g: &str, n: &str) -> (String, String, String) {
        (g.into(), "user".into(), n.into())
    }

    #[test]
    fn divergence_with_tombstones() {
        let dcs: Vec<String> = ["A", "B", "C"].iter().map(|s| s.to_string()).collect();
        let live = vec![vec![r("g1", "u1"), r("g2", "u2")], vec![r("g2", "u2")], vec![r("g1", "u1"), r("g2", "u2")]];
        let dead = vec![vec![], vec![r("g1", "u1")], vec![]];
        let d = diff_objects(&dcs, &live, &dead);
        assert_eq!(d, vec![Obj { name: "u1".into(), kind: "user".into(), present: vec!["A".into(), "C".into()], deleted: vec!["B".into()], absent: vec![], nature: "residual" }]);
    }

    #[test]
    fn aggregate_flags_divergence() {
        let servers: Vec<String> = ["S1", "S2", "S3"].iter().map(|s| s.to_string()).collect();
        let e = |n: &str| {
            let mut m = Map::new();
            m.insert("name".into(), n.into());
            (format!("k-{n}"), m)
        };
        let out = aggregate(&servers, &[vec![e("a"), e("b")], vec![e("a")], vec![e("a"), e("b")]]);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0]["name"], "b");
        assert_eq!(out[0]["present"], serde_json::json!(["S1", "S3"]));
        assert_eq!(out[0]["missing"], serde_json::json!(["S2"]));
    }

    #[test]
    fn demo_filter_and_validation() {
        let c = demo("computer").unwrap();
        assert_eq!(c.objects.len(), 1);
        let all = demo("all").unwrap().objects;
        assert_eq!(all.len(), 4);
        let nat = |n: &str| all.iter().find(|o| o.name == n).unwrap().nature;
        assert_eq!((nat("j.martin"), nat("stagiaire-2026")), ("residual", "creation"));
        assert!(demo("x').Delete()").is_err());
        assert!(serde_json::to_string(&c).unwrap().contains("\"type\":\"computer\""));
        assert_eq!(parse_rows("a\tb\tc d\nbad\n"), vec![("a".into(), "b".into(), "c d".into())]);
    }
}
