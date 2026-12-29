// SPDX-License-Identifier: AGPL-3.0-or-later
//! Géolocalisation et ASN hors ligne à partir des CSV **DB-IP Lite**
//! (CC-BY 4.0) : `dbip-asn-lite.csv` et `dbip-city-lite.csv` (ou
//! `dbip-country-lite.csv`). Plages triées + recherche dichotomique.

use crate::download;
use crate::Result;
use serde::Serialize;
use std::net::Ipv4Addr;
use std::sync::{OnceLock, RwLock};

#[derive(Default)]
pub struct GeoDb {
    asn: Vec<(u32, u32, String)>,
    loc: Vec<(u32, u32, String)>,
}

static GEO: OnceLock<RwLock<GeoDb>> = OnceLock::new();

fn store() -> &'static RwLock<GeoDb> {
    GEO.get_or_init(|| RwLock::new(GeoDb::load()))
}

pub fn has_data() -> bool {
    let g = store().read().unwrap_or_else(|e| e.into_inner());
    !g.asn.is_empty() || !g.loc.is_empty()
}

/// (« pays\tville\tlat\tlon », « ASnnn opérateur »).
pub fn lookup(ip: Ipv4Addr) -> (Option<String>, Option<String>) {
    let g = store().read().unwrap_or_else(|e| e.into_inner());
    let n = u32::from(ip);
    (find(&g.loc, n), find(&g.asn, n))
}

#[derive(Debug, Serialize)]
pub struct Status {
    pub asn: usize,
    pub loc: usize,
    pub age: Option<u64>,
}

pub fn status() -> Status {
    let g = store().read().unwrap_or_else(|e| e.into_inner());
    Status { asn: g.asn.len(), loc: g.loc.len(), age: db_age_days() }
}

pub fn reload() {
    let db = GeoDb::load();
    *store().write().unwrap_or_else(|e| e.into_inner()) = db;
}

impl GeoDb {
    fn load() -> GeoDb {
        let mut asn = load_csv(&["dbip-asn-lite.csv"], asn_value);
        let mut loc = load_csv(&["dbip-city-lite.csv", "dbip-country-lite.csv"], loc_value);
        asn.sort_by_key(|r| r.0);
        loc.sort_by_key(|r| r.0);
        GeoDb { asn, loc }
    }
}

fn find(v: &[(u32, u32, String)], n: u32) -> Option<String> {
    let i = v.partition_point(|r| r.0 <= n);
    let r = v.get(i.checked_sub(1)?)?;
    (r.1 >= n).then(|| r.2.clone())
}

fn load_csv(names: &[&str], value: fn(&[&str]) -> Option<String>) -> Vec<(u32, u32, String)> {
    for dir in download::data_dirs() {
        for name in names {
            if let Ok(content) = std::fs::read_to_string(dir.join(name)) {
                return parse_csv(&content, value);
            }
        }
    }
    Vec::new()
}

pub fn parse_csv(content: &str, value: fn(&[&str]) -> Option<String>) -> Vec<(u32, u32, String)> {
    content
        .lines()
        .filter_map(|line| {
            let f: Vec<&str> = line.split(',').map(|s| s.trim().trim_matches('"')).collect();
            if f.len() < 3 {
                return None;
            }
            let (a, b) = (f[0].parse::<Ipv4Addr>().ok()?, f[1].parse::<Ipv4Addr>().ok()?);
            Some((u32::from(a), u32::from(b), value(&f)?))
        })
        .collect()
}

/// `début,fin,<numéro AS>,<opérateur>`.
pub fn asn_value(f: &[&str]) -> Option<String> {
    let num = f.get(2).copied().unwrap_or("").trim_start_matches("AS").trim();
    if num.is_empty() {
        return None;
    }
    let org = f.get(3).copied().unwrap_or("").trim();
    Some(if org.is_empty() { format!("AS{num}") } else { format!("AS{num} {org}") })
}

/// Pays : `début,fin,pays` ; ville : `début,fin,continent,pays,région,ville,lat,lon`.
pub fn loc_value(f: &[&str]) -> Option<String> {
    const CONT: [&str; 7] = ["AF", "AN", "AS", "EU", "NA", "OC", "SA"];
    let off = usize::from(f.len() >= 8 && CONT.contains(&f[2].trim().to_ascii_uppercase().as_str()));
    let country = f.get(2 + off).copied().unwrap_or("").trim();
    if country.is_empty() {
        return None;
    }
    let city = f.get(4 + off).copied().unwrap_or("").trim();
    let city = if city == "-" { "" } else { city };
    let lat = f.get(5 + off).copied().unwrap_or("").trim();
    let lon = f.get(6 + off).copied().unwrap_or("").trim();
    Some(format!("{country}\t{city}\t{lat}\t{lon}"))
}

pub fn db_age_days() -> Option<u64> {
    download::data_dirs().iter().find_map(|d| download::age_days(&d.join("dbip-asn-lite.csv")))
}

/// Télécharge les CSV DB-IP Lite du mois (ASN + ville), repli sur le mois
/// précédent (publication quelques jours après le 1er), puis recharge.
pub fn update() -> Result<String> {
    let dir = download::target_dir();
    for n in ["asn", "city"] {
        let dest = dir.join(format!("dbip-{n}-lite.csv"));
        let mut last = None;
        for back in 0..2 {
            let (y, m) = download::year_month(back);
            let url = format!("https://download.db-ip.com/free/dbip-{n}-lite-{y:04}-{m:02}.csv.gz");
            match download::fetch_to(&url, &dest, true) {
                Ok(_) => {
                    last = None;
                    break;
                }
                Err(e) => last = Some(e),
            }
        }
        if let Some(e) = last {
            return Err(e);
        }
    }
    reload();
    let s = status();
    Ok(format!("Base mise à jour : {} plages ASN, {} plages géo (DB-IP Lite, CC-BY 4.0).", s.asn, s.loc))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn city_and_country_rows() {
        let f = ["198.51.100.0", "198.51.100.255", "EU", "FR", "Région", "Ville", "48.85", "2.35"];
        assert_eq!(loc_value(&f).unwrap(), "FR\tVille\t48.85\t2.35");
        assert_eq!(loc_value(&["192.0.2.0", "192.0.2.255", "US"]).unwrap(), "US\t\t\t");
        // « AS » (Samoa américaines) est un vrai pays : pas de décalage.
        assert_eq!(loc_value(&["192.0.2.0", "192.0.2.255", "AS"]).unwrap(), "AS\t\t\t");
    }

    #[test]
    fn csv_and_lookup() {
        let mut v = parse_csv("192.0.2.0,192.0.2.255,64496,Example Net\n2001:db8::,2001:db8::ff,64497,v6\n198.51.100.0,198.51.100.127,AS64511,\n", asn_value);
        v.sort_by_key(|r| r.0);
        assert_eq!(v.len(), 2);
        assert_eq!(find(&v, u32::from(Ipv4Addr::new(192, 0, 2, 77))).unwrap(), "AS64496 Example Net");
        assert_eq!(find(&v, u32::from(Ipv4Addr::new(198, 51, 100, 1))).unwrap(), "AS64511");
        assert_eq!(find(&v, u32::from(Ipv4Addr::new(198, 51, 100, 200))), None);
        assert_eq!(find(&v, 0), None);
    }
}
