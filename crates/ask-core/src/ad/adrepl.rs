// SPDX-License-Identifier: AGPL-3.0-or-later
//! Réplication AD : `repadmin /showrepl * /csv` agrégé par paire
//! source → destination, + file `repadmin /queue *` (liens en cours).

use super::{contains_word, parse_csv_line};
use crate::{Error, Result};
use serde::Serialize;
use std::collections::{BTreeMap, HashSet};

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Dc {
    pub name: String,
    pub site: String,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Link {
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

#[derive(Debug, Clone, Serialize)]
pub struct Topology {
    pub dcs: Vec<Dc>,
    pub links: Vec<Link>,
}

/// Collecte l'état de réplication (DC Windows).
pub fn collect() -> Result<Topology> {
    let csv = run_repadmin(&["/showrepl", "*", "/csv"])?;
    if csv.trim().is_empty() {
        return Err(Error::failed("repadmin n'a rien renvoyé"));
    }
    let queue = run_repadmin(&["/queue", "*"]).ok();
    parse(&csv, queue.as_deref())
}

#[cfg(windows)]
fn run_repadmin(args: &[&str]) -> Result<String> {
    let o = crate::proc::run("repadmin", args, &[], std::time::Duration::from_secs(120))?;
    let text = crate::oem::decode(&o.stdout);
    if text.trim().is_empty() && !o.stderr.is_empty() {
        return Err(Error::failed(format!("repadmin : {}", crate::oem::decode(&o.stderr).trim())));
    }
    Ok(text)
}

#[cfg(not(windows))]
fn run_repadmin(_args: &[&str]) -> Result<String> {
    Err(Error::unsupported("la réplication AD se teste depuis un contrôleur de domaine Windows (repadmin absent ici) — essayer le mode démo"))
}

/// Liens en cours d'après `repadmin /queue *`. Indépendant de la langue :
/// le jeton `/queue` (non traduit) marque l'en-tête de chaque DC cible, puis
/// les noms de DC (non traduits) apparaissent dans les éléments en file.
fn parse_inprogress(queue: &str, dcs: &[String]) -> HashSet<(String, String)> {
    let mut set = HashSet::new();
    let mut dest: Option<String> = None;
    for line in queue.lines() {
        if line.to_lowercase().contains("/queue") {
            dest = dcs.iter().find(|d| contains_word(line, d)).map(|d| d.to_lowercase());
            continue;
        }
        if let Some(d) = &dest {
            for src in dcs {
                let sl = src.to_lowercase();
                if sl != *d && contains_word(line, src) {
                    set.insert((sl, d.clone()));
                }
            }
        }
    }
    set
}

// Colonnes de `repadmin /showrepl /csv` : l'ORDRE est stable quelle que soit
// la langue, seuls les libellés d'en-tête sont traduits → parsing par position.
const C_DST_SITE: usize = 1;
const C_DST: usize = 2;
const C_SRC_SITE: usize = 4;
const C_SRC: usize = 5;
const C_FAIL: usize = 7;
const C_LFAIL: usize = 8;
const C_LSUCC: usize = 9;
const C_STATUS: usize = 10;

pub fn parse(csv: &str, queue: Option<&str>) -> Result<Topology> {
    let rows: Vec<Vec<String>> = csv.lines().filter(|l| !l.trim().is_empty()).map(parse_csv_line).collect();
    let is_marker = |r: &[String], m: &str| r.first().is_some_and(|c| c.trim().eq_ignore_ascii_case(m));
    let data: Vec<&Vec<String>> = rows.iter().filter(|r| is_marker(r, "Showrepl_INFO")).collect();
    let header_seen = rows.iter().any(|r| is_marker(r, "Showrepl_COLUMNS")) || rows.iter().any(|r| r.iter().any(|c| c.to_lowercase().contains("destination dsa")));
    if data.is_empty() && !header_seen {
        return Err(Error::failed("format repadmin inattendu (en-tête introuvable)"));
    }
    let get = |row: &[String], i: usize| row.get(i).map(|s| s.trim().to_string()).unwrap_or_default();
    let mut links: BTreeMap<(String, String), Link> = BTreeMap::new();
    let mut dcs: BTreeMap<String, String> = BTreeMap::new();
    for row in data {
        let (dst, src) = (get(row, C_DST), get(row, C_SRC));
        if dst.is_empty() || src.is_empty() {
            continue;
        }
        let (dst_site, src_site) = (get(row, C_DST_SITE), get(row, C_SRC_SITE));
        dcs.entry(dst.clone()).or_insert_with(|| dst_site.clone());
        dcs.entry(src.clone()).or_insert_with(|| src_site.clone());
        let failures: i64 = get(row, C_FAIL).parse().unwrap_or(0);
        let status = get(row, C_STATUS);
        let e = links.entry((src.clone(), dst.clone())).or_insert_with(|| Link {
            from: src.clone(),
            to: dst.clone(),
            from_site: src_site,
            to_site: dst_site,
            failures: 0,
            contexts: 0,
            last_success: String::new(),
            last_failure: String::new(),
            status: "0".into(),
            in_progress: false,
        });
        e.contexts += 1;
        if failures >= e.failures {
            e.failures = failures;
            e.last_failure = get(row, C_LFAIL);
            if !status.is_empty() {
                e.status = status;
            }
        }
        let succ = get(row, C_LSUCC);
        if succ > e.last_success {
            e.last_success = succ;
        }
    }
    let names: Vec<String> = dcs.keys().cloned().collect();
    let inprog = queue.map(|q| parse_inprogress(q, &names)).unwrap_or_default();
    let links = links
        .into_values()
        .map(|mut l| {
            l.in_progress = inprog.contains(&(l.from.to_lowercase(), l.to.to_lowercase()));
            l
        })
        .collect();
    Ok(Topology { dcs: dcs.into_iter().map(|(name, site)| Dc { name, site }).collect(), links })
}

/// Données de démonstration (sans DC).
pub fn demo() -> Topology {
    let dc = |n: &str, s: &str| Dc { name: n.into(), site: s.into() };
    #[allow(clippy::too_many_arguments)]
    let l = |f: &str, t: &str, fs: &str, ts: &str, fail: i64, ls: &str, lf: &str, st: &str, ip: bool| Link {
        from: f.into(),
        to: t.into(),
        from_site: fs.into(),
        to_site: ts.into(),
        failures: fail,
        contexts: 3,
        last_success: ls.into(),
        last_failure: lf.into(),
        status: st.into(),
        in_progress: ip,
    };
    Topology {
        dcs: vec![dc("dc-01", "Site-Nord"), dc("dc-02", "Site-Nord"), dc("dc-03", "Site-Sud"), dc("dc-04", "Site-Sud")],
        links: vec![
            l("dc-04", "dc-01", "Site-Sud", "Site-Nord", 12, "2026-12-19 23:41:00", "2026-12-20 14:31:40", "1722", false),
            l("dc-02", "dc-03", "Site-Nord", "Site-Sud", 0, "2026-12-20 14:31:58", "", "0", true),
            l("dc-01", "dc-02", "Site-Nord", "Site-Nord", 0, "2026-12-20 14:30:12", "", "0", false),
            l("dc-02", "dc-01", "Site-Nord", "Site-Nord", 0, "2026-12-20 14:30:09", "", "0", false),
            l("dc-03", "dc-04", "Site-Sud", "Site-Sud", 0, "2026-12-20 14:29:40", "", "0", false),
            l("dc-01", "dc-04", "Site-Nord", "Site-Sud", 0, "2026-12-20 14:29:38", "", "0", false),
            l("dc-04", "dc-03", "Site-Sud", "Site-Sud", 0, "2026-12-20 14:28:55", "", "0", false),
            l("dc-03", "dc-02", "Site-Sud", "Site-Nord", 0, "2026-12-20 14:28:51", "", "0", false),
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FR: &str = "Showrepl_COLUMNS,Site du DSA de destination,DSA de destination,Contexte,Site du DSA source,DSA source,Transport,Nombre d'échecs,Heure du dernier échec,Heure de la dernière réussite,État du dernier échec\n\
        Showrepl_INFO,Site-A,DC01,\"DC=corp,DC=example\",Site-A,DC02,RPC,0,0,2026-06-11 09:50:00,0\n\
        Showrepl_INFO,Site-B,DC04,\"DC=corp,DC=example\",Site-B,DC03,RPC,7,2026-06-11 02:10:00,2026-06-10 22:00:00,1722\n";

    #[test]
    fn french_and_english_headers() {
        let t = parse(FR, None).unwrap();
        assert_eq!(t.dcs.len(), 4);
        let bad = t.links.iter().find(|l| l.from == "DC03" && l.to == "DC04").unwrap();
        assert_eq!((bad.failures, bad.status.as_str()), (7, "1722"));
        let en = FR.replacen("Site du DSA de destination,DSA de destination", "Destination DSA Site,Destination DSA", 1);
        assert_eq!(parse(&en, None).unwrap().links, t.links);
        assert!(t.links.iter().all(|l| !l.in_progress));
    }

    #[test]
    fn unexpected_format() {
        assert!(parse("rien,du,tout\n1,2,3,4", None).is_err());
    }

    #[test]
    fn in_progress_from_queue() {
        let csv = "Showrepl_COLUMNS,a,b,c,d,e,f,g,h,i,j\n\
            Showrepl_INFO,Site-A,DC01,\"DC=corp,DC=example\",Site-A,DC02,RPC,0,0,2026-06-11 09:50:00,0\n\
            Showrepl_INFO,Site-A,DC02,\"DC=corp,DC=example\",Site-A,DC01,RPC,0,0,2026-06-11 09:51:00,0\n";
        let queue = "Repadmin: commande /queue contre le DC complet DC01.corp.example\n1 élément\nDSA source: Site-A\\DC02\n\
            Repadmin: commande /queue contre le DC complet DC02.corp.example\n0 élément\n";
        let t = parse(csv, Some(queue)).unwrap();
        let get = |f: &str, to: &str| t.links.iter().find(|l| l.from == f && l.to == to).unwrap().in_progress;
        assert!(get("DC02", "DC01"));
        assert!(!get("DC01", "DC02"));
    }

    #[test]
    fn demo_serializes_camel_case() {
        let j = serde_json::to_string(&demo()).unwrap();
        assert!(j.contains("\"fromSite\":\"Site-Nord\"") && j.contains("\"inProgress\":true"));
    }
}
