// SPDX-License-Identifier: AGPL-3.0-or-later
//! Journal des exécutions : chaque outil lancé depuis l'interface (entrée
//! envoyée par l'interface à la fin du traitement) ou par le planificateur
//! laisse une entrée — date, outil, cible, durée, résultat, résumé, sortie.
//!
//! Les 500 dernières entrées sont gardées en mémoire et dans le fichier
//! `ask-journal.jsonl` du dossier de données (une entrée JSON par ligne,
//! réécrit atomiquement). Aucune donnée ne quitte le poste.

use crate::{msg, Msg};
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};

/// Nombre d'entrées conservées.
pub const MAX_ENTRIES: usize = 500;
/// Taille maximale de la sortie gardée pour une entrée (octets UTF-8).
pub const MAX_OUTPUT: usize = 64 * 1024;
pub const FILE_NAME: &str = "ask-journal.jsonl";

/// Résultats acceptés : `ok`, `warn` (à surveiller), `ko` (problème), `run` (en cours / interrompu).
pub const RESULTS: &[&str] = &["ok", "warn", "ko", "run"];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Entry {
    pub id: u64,
    /// Secondes depuis l'époque Unix (UTC).
    pub ts: i64,
    pub tool: String,
    pub target: String,
    pub duration_ms: u64,
    pub result: String,
    pub summary: Msg,
    /// `ui` | `scheduler`
    pub origin: String,
    #[serde(default)]
    pub output: Msg,
}

/// Entrée proposée (par l'interface ou le planificateur), validée par [`NewEntry::check`].
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct NewEntry {
    pub tool: String,
    pub target: String,
    pub duration_ms: u64,
    pub result: String,
    #[serde(deserialize_with = "plain")]
    pub summary: Msg,
    #[serde(deserialize_with = "plain")]
    pub output: Msg,
}

/// Texte reçu de l'API : toujours brut (les codes ne viennent que du moteur).
fn plain<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Msg, D::Error> {
    String::deserialize(d).map(Msg::raw)
}

fn clean_line(field: impl Into<Msg>, s: &str, max: usize) -> Result<String> {
    let s = s.trim();
    let field = field;
    if s.chars().count() > max {
        return Err(Error::invalid(msg!("journal.too_long", field = field.into(), max = max)));
    }
    if s.chars().any(char::is_control) {
        return Err(Error::invalid(msg!("journal.control", field = field.into())));
    }
    Ok(s.to_string())
}

/// Coupe `s` à `max` octets sans casser un caractère.
pub fn truncate_utf8(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}\n…", &s[..end])
}

impl NewEntry {
    /// Valide et normalise : outil obligatoire, longueurs bornées, résultat connu,
    /// sortie sans caractères de contrôle autres que fin de ligne / tabulation.
    pub fn check(&self) -> Result<NewEntry> {
        let tool = clean_line(msg!("field.tool"), &self.tool, 64)?;
        if tool.is_empty() {
            return Err(Error::invalid(msg!("journal.tool_required")));
        }
        let result = self.result.trim().to_ascii_lowercase();
        if !RESULTS.contains(&result.as_str()) {
            return Err(Error::invalid(msg!("journal.result")));
        }
        // un message à code est écrit par ASK : seuls les textes bruts sont à nettoyer
        let output = if self.output.id().is_empty() {
            let s: String = self.output.to_string().chars().filter(|c| !c.is_control() || matches!(c, '\n' | '\t')).collect();
            Msg::raw(truncate_utf8(&s, MAX_OUTPUT))
        } else {
            self.output.clone()
        };
        let summary = if self.summary.id().is_empty() { Msg::raw(clean_line(msg!("field.summary"), &self.summary.to_string(), 512)?) } else { self.summary.clone() };
        Ok(NewEntry {
            tool,
            target: clean_line(msg!("field.target"), &self.target, 256)?,
            duration_ms: self.duration_ms.min(7 * 24 * 3600 * 1000),
            result,
            summary,
            output,
        })
    }
}

/// Journal borné (logique pure, testable) ; [`global`] lui ajoute le fichier.
#[derive(Debug, Default)]
pub struct Journal {
    entries: VecDeque<Entry>,
    next_id: u64,
}

impl Journal {
    pub fn from_entries(mut v: Vec<Entry>) -> Journal {
        v.sort_by_key(|e| e.id);
        let excess = v.len().saturating_sub(MAX_ENTRIES);
        v.drain(..excess);
        let next_id = v.last().map_or(1, |e| e.id + 1);
        Journal { entries: v.into(), next_id }
    }

    pub fn push(&mut self, e: NewEntry, origin: &str, ts: i64) -> Entry {
        let entry = Entry {
            id: self.next_id.max(1),
            ts,
            tool: e.tool,
            target: e.target,
            duration_ms: e.duration_ms,
            result: e.result,
            summary: e.summary,
            origin: if origin == "scheduler" { "scheduler" } else { "ui" }.to_string(),
            output: e.output,
        };
        self.next_id = entry.id + 1;
        self.entries.push_back(entry.clone());
        while self.entries.len() > MAX_ENTRIES {
            self.entries.pop_front();
        }
        entry
    }

    /// Plus récentes d'abord.
    pub fn list(&self) -> Vec<Entry> {
        self.entries.iter().rev().cloned().collect()
    }

    pub fn get(&self, id: u64) -> Option<Entry> {
        self.entries.iter().find(|e| e.id == id).cloned()
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn to_jsonl(&self) -> String {
        self.entries.iter().filter_map(|e| serde_json::to_value(e).ok()).map(|v| ask_msg::wire(v).to_string() + "\n").collect()
    }

    pub fn parse_jsonl(s: &str) -> Vec<Entry> {
        s.lines().filter_map(|l| ask_msg::read(l)).collect()
    }
}

fn file() -> PathBuf {
    crate::download::target_dir().join(FILE_NAME)
}

fn global() -> &'static Mutex<Journal> {
    static J: OnceLock<Mutex<Journal>> = OnceLock::new();
    J.get_or_init(|| {
        let v = std::fs::read_to_string(file()).map(|s| Journal::parse_jsonl(&s)).unwrap_or_default();
        Mutex::new(Journal::from_entries(v))
    })
}

fn save(j: &Journal) {
    let p = file();
    let tmp = p.with_extension("tmp");
    if std::fs::write(&tmp, j.to_jsonl()).is_ok() {
        let _ = std::fs::rename(&tmp, &p);
    }
}

pub fn now_unix() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

/// Ajoute une entrée (validée) et l'écrit sur disque.
pub fn record(e: &NewEntry, origin: &str) -> Result<Entry> {
    let e = e.check()?;
    let mut j = global().lock().unwrap_or_else(|p| p.into_inner());
    let entry = j.push(e, origin, now_unix());
    save(&j);
    Ok(entry)
}

pub fn list() -> Vec<Entry> {
    global().lock().unwrap_or_else(|p| p.into_inner()).list()
}

pub fn get(id: u64) -> Option<Entry> {
    global().lock().unwrap_or_else(|p| p.into_inner()).get(id)
}

pub fn clear() {
    let mut j = global().lock().unwrap_or_else(|p| p.into_inner());
    j.clear();
    save(&j);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ne(tool: &str, result: &str) -> NewEntry {
        NewEntry { tool: tool.into(), target: "192.0.2.1".into(), duration_ms: 12, result: result.into(), summary: "s".into(), output: "a\nb".into() }
    }

    #[test]
    fn validation() {
        assert!(ne("", "ok").check().is_err());
        assert!(ne("Ping", "bof").check().is_err());
        assert!(ne("Pi\u{7}ng", "ok").check().is_err());
        let mut long = ne("Ping", "OK");
        long.output = Msg::raw("x".repeat(MAX_OUTPUT + 10) + "\u{1b}");
        let c = long.check().unwrap();
        assert_eq!(c.result, "ok");
        let out = c.output.to_string();
        assert!(out.len() <= MAX_OUTPUT + 4 && !out.contains('\u{1b}'));
        assert_eq!(truncate_utf8("éé", 3), "é\n…");
    }

    #[test]
    fn bounded_ring_newest_first_and_roundtrip() {
        let mut j = Journal::default();
        for i in 0..(MAX_ENTRIES + 7) {
            j.push(ne(&format!("t{i}"), "ok").check().unwrap(), "ui", i as i64);
        }
        assert_eq!(j.len(), MAX_ENTRIES);
        let l = j.list();
        assert_eq!(l[0].tool, format!("t{}", MAX_ENTRIES + 6));
        assert_eq!(l.last().unwrap().tool, "t7");
        let k = Journal::from_entries(Journal::parse_jsonl(&j.to_jsonl()));
        assert_eq!(k.list(), l);
        let mut k = k;
        let e = k.push(ne("x", "ko").check().unwrap(), "scheduler", 1);
        assert_eq!(e.id, l[0].id + 1);
        assert_eq!(e.origin, "scheduler");
        assert_eq!(k.get(e.id).unwrap().output, "a\nb");
        k.clear();
        assert!(k.is_empty());
    }
}
