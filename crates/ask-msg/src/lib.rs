// SPDX-License-Identifier: AGPL-3.0-or-later
//! Textes du moteur : un message est un CODE et des VALEURS ([`Msg`]), jamais une phrase.
//! `messages.json` donne la phrase française et anglaise de chaque code ; l'interface choisit la langue.
//!
//! Dans les structures `Serialize`, un `Msg` s'écrit `{"$msg": …}`. Le serveur passe chaque réponse dans
//! [`wire`] : le champ `x` devient le texte français (contrat d'API inchangé) et `x_msg` donne
//! `{"id", "args"}`. L'interface remplace `x` par le texte de sa langue avec [`localize`].
//! Un texte sans code ([`Msg::raw`]) vient du système ou d'un équipement : il est affiché tel quel.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::fmt;
use std::sync::OnceLock;

static JSON: &str = include_str!("messages.json");
const TAG: &str = "$msg";
const SUFFIX: &str = "_msg";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Lang {
    #[default]
    Fr,
    En,
}

impl Lang {
    /// `en` → anglais ; toute autre valeur → français.
    pub fn from_code(s: &str) -> Lang {
        if s.trim().eq_ignore_ascii_case("en") {
            Lang::En
        } else {
            Lang::Fr
        }
    }
}

/// Code → `[français, anglais]`.
pub fn catalog() -> &'static HashMap<String, [String; 2]> {
    static C: OnceLock<HashMap<String, [String; 2]>> = OnceLock::new();
    C.get_or_init(|| serde_json::from_str(JSON).expect("messages.json valide"))
}

/// Message : code du catalogue et valeurs. Code vide = texte brut (système, équipement).
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Msg {
    id: String,
    args: Map<String, Value>,
    raw: String,
}

impl Msg {
    pub fn new(id: &str) -> Msg {
        debug_assert!(catalog().contains_key(id), "code absent de messages.json : {id}");
        Msg { id: id.to_string(), ..Default::default() }
    }
    pub fn raw(s: impl Into<String>) -> Msg {
        Msg { raw: s.into(), ..Default::default() }
    }
    pub fn with(mut self, name: &str, v: impl Arg) -> Msg {
        self.args.insert(name.to_string(), v.arg());
        self
    }
    /// Suite de messages séparés par `sep`.
    pub fn join(sep: &str, list: Vec<Msg>) -> Msg {
        match list.len() {
            0 => Msg::default(),
            1 => list.into_iter().next().unwrap_or_default(),
            _ => Msg::new("list").with("items", json!({ "list": list.iter().map(Msg::to_arg).collect::<Vec<_>>(), "sep": sep })),
        }
    }
    pub fn id(&self) -> &str {
        &self.id
    }
    pub fn is_empty(&self) -> bool {
        self.id.is_empty() && self.raw.is_empty()
    }
    pub fn text(&self, l: Lang) -> String {
        if self.id.is_empty() {
            self.raw.clone()
        } else {
            render(&self.id, &self.args, l)
        }
    }
    fn to_arg(&self) -> Value {
        if self.id.is_empty() {
            Value::String(self.raw.clone())
        } else {
            json!({ "id": self.id, "args": self.args })
        }
    }
    fn from_arg(v: &Value) -> Option<Msg> {
        match v {
            Value::String(s) => Some(Msg::raw(s.clone())),
            Value::Object(o) => Some(Msg { id: o.get("id")?.as_str()?.to_string(), args: o.get("args").and_then(Value::as_object).cloned().unwrap_or_default(), raw: String::new() }),
            _ => None,
        }
    }
}

/// Texte français (journaux du serveur, ligne de commande).
impl fmt::Display for Msg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text(Lang::Fr))
    }
}
impl PartialEq<str> for Msg {
    fn eq(&self, o: &str) -> bool {
        self.text(Lang::Fr) == o
    }
}
impl PartialEq<&str> for Msg {
    fn eq(&self, o: &&str) -> bool {
        self == *o
    }
}
impl From<String> for Msg {
    fn from(s: String) -> Msg {
        Msg::raw(s)
    }
}
impl From<&str> for Msg {
    fn from(s: &str) -> Msg {
        Msg::raw(s)
    }
}
impl Serialize for Msg {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        json!({ TAG: self.to_arg() }).serialize(s)
    }
}
/// Lit `{"$msg": …}` (fichiers d'ASK) ou un texte simple.
impl<'de> Deserialize<'de> for Msg {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Msg, D::Error> {
        let v = Value::deserialize(d)?;
        Msg::from_arg(v.get(TAG).unwrap_or(&v)).ok_or_else(|| serde::de::Error::custom("message attendu"))
    }
}

/// Valeur d'un message.
pub trait Arg {
    fn arg(self) -> Value;
}
macro_rules! arg_str { ($($t:ty),*) => { $(impl Arg for $t { fn arg(self) -> Value { Value::String(self.to_string()) } })* } }
macro_rules! arg_num { ($($t:ty),*) => { $(impl Arg for $t { fn arg(self) -> Value { json!(self) } })* } }
arg_str!(&str, String, &String, char, std::net::Ipv4Addr, &std::net::Ipv4Addr, std::io::Error, &std::io::Error, std::path::Display<'_>, std::process::ExitStatus);
arg_num!(u8, u16, u32, u64, usize, i32, i64);
impl Arg for Msg {
    fn arg(self) -> Value {
        self.to_arg()
    }
}
impl Arg for &Msg {
    fn arg(self) -> Value {
        self.to_arg()
    }
}
impl Arg for Value {
    fn arg(self) -> Value {
        self
    }
}

/// Nombre à décimales : virgule en français, point en anglais. Accepte les deux à l'entrée.
pub fn dec(s: &str) -> Value {
    json!({ "dec": s.trim().replace(',', ".") })
}

/// `msg!("code", nom = valeur, …)`.
#[macro_export]
macro_rules! msg {
    ($id:literal $(, $k:ident = $v:expr)* $(,)?) => {
        $crate::Msg::new($id)$(.with(stringify!($k), $v))*
    };
}

fn arg_text(v: &Value, l: Lang) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Object(o) => {
            if let Some(list) = o.get("list").and_then(Value::as_array) {
                let sep = o.get("sep").and_then(Value::as_str).unwrap_or(", ");
                return list.iter().map(|x| arg_text(x, l)).collect::<Vec<_>>().join(sep);
            }
            if let Some(d) = o.get("dec").and_then(Value::as_str) {
                return if l == Lang::Fr { d.replace('.', ",") } else { d.to_string() };
            }
            Msg::from_arg(v).map(|m| m.text(l)).unwrap_or_default()
        }
        Value::Null => String::new(),
        v => v.to_string(),
    }
}

/// Phrase du code `id` ; les valeurs ne sont jamais relues comme des modèles.
fn render(id: &str, args: &Map<String, Value>, l: Lang) -> String {
    let Some(t) = catalog().get(id) else {
        return id.to_string();
    };
    let mut rest = t[usize::from(l == Lang::En)].as_str();
    let mut out = String::new();
    while let Some(a) = rest.find('{') {
        let Some(b) = rest[a..].find('}') else { break };
        out.push_str(&rest[..a]);
        out.push_str(&arg_text(args.get(&rest[a + 1..a + b]).unwrap_or(&Value::Null), l));
        rest = &rest[a + b + 1..];
    }
    out + rest
}

/// Lit un fichier écrit avec [`wire`] : le texte reste lisible par une version d'ASK sans codes.
pub fn read<T: serde::de::DeserializeOwned>(json: &str) -> Option<T> {
    fn back(v: &mut Value) {
        if let Value::Object(o) = v {
            let keys: Vec<String> = o.keys().filter_map(|k| k.strip_suffix(SUFFIX)).map(String::from).collect();
            for k in keys {
                if let Some(x) = o.remove(&format!("{k}{SUFFIX}")) {
                    o.insert(k, json!({ TAG: x }));
                }
            }
        }
    }
    let mut v = serde_json::from_str(json).ok()?;
    back(&mut v);
    serde_json::from_value(v).ok()
}

fn tagged(v: &Value) -> Option<Msg> {
    v.as_object().filter(|o| o.len() == 1)?.get(TAG).and_then(Msg::from_arg)
}

/// Réponse prête à partir : `x` = texte français, `x_msg` = code et valeurs (absent pour un texte brut).
pub fn wire(v: Value) -> Value {
    match v {
        Value::Object(o) => {
            let mut out = Map::new();
            for (k, x) in o {
                if let Some(m) = tagged(&x) {
                    if !m.id.is_empty() {
                        out.insert(format!("{k}{SUFFIX}"), m.to_arg());
                    }
                    out.insert(k, Value::String(m.to_string()));
                } else if let Some(l) = x.as_array().filter(|l| !l.is_empty()).and_then(|l| l.iter().map(tagged).collect::<Option<Vec<_>>>()) {
                    if l.iter().any(|m| !m.id.is_empty()) {
                        out.insert(format!("{k}{SUFFIX}"), l.iter().map(Msg::to_arg).collect());
                    }
                    out.insert(k, l.iter().map(Msg::to_string).collect());
                } else {
                    out.insert(k, wire(x));
                }
            }
            Value::Object(out)
        }
        Value::Array(l) => Value::Array(l.into_iter().map(wire).collect()),
        v => v,
    }
}

/// Réponse reçue → textes dans la langue `l` ; les champs `…_msg` disparaissent.
pub fn localize(v: &mut Value, l: Lang) {
    match v {
        Value::Object(o) => {
            let keys: Vec<String> = o.keys().filter_map(|k| k.strip_suffix(SUFFIX)).filter(|k| o.contains_key(*k)).map(String::from).collect();
            for k in keys {
                let text = match o.remove(&format!("{k}{SUFFIX}")) {
                    Some(Value::Array(a)) => a.iter().map(|x| arg_text(x, l)).collect(),
                    Some(x) => Value::String(arg_text(&x, l)),
                    None => continue,
                };
                o.insert(k, text);
            }
            o.values_mut().for_each(|x| localize(x, l));
        }
        Value::Array(a) => a.iter_mut().for_each(|x| localize(x, l)),
        _ => {}
    }
}

/// Français visible dans un texte : lettre accentuée ou mot courant (contrôle des tests de chaque crate).
#[doc(hidden)]
pub fn french(s: &str) -> bool {
    const WORDS: &[&str] = &[
        "erreur", "erreurs", "libres", "ouverts", "ouvert", "tous", "toutes", "autres", "actif", "serveur", "serveurs", "bureau", "bureaux", "imprimantes", "compta", "stagiaire",
        "nord", "sud", "sans", "avec", "pas", "jour", "jours", "aucun", "aucune", "lien", "liens", "le", "la", "les", "une", "des", "est", "sur", "dans", "du", "hors", "inconnu",
        "inconnue", "invalide", "impossible à", "introuvable", "obligatoire", "requis", "appareil", "appareils", "perdus", "injoignable", "vers", "pour", "ce",
    ];
    s.chars().any(|c| "àâçéèêëîïôùûüœÀÂÇÉÈÊËÎÏÔÙÛÜŒ«»".contains(c)) || s.to_lowercase().split(|c: char| !c.is_alphabetic()).any(|w| WORDS.contains(&w))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params(s: &str) -> Vec<&str> {
        let mut v: Vec<&str> = s.split('{').skip(1).filter_map(|x| x.split_once('}').map(|p| p.0)).collect();
        v.sort_unstable();
        v
    }

    #[test]
    fn catalogue_complet() {
        for (id, [fr, en]) in catalog() {
            assert!(!fr.is_empty() && !en.is_empty(), "{id}");
            assert_eq!(params(fr), params(en), "{id}");
            assert!(!french(en), "{id} : {en}");
        }
    }

    /// Chaque `msg!("code", …)` du dépôt existe et donne toutes les valeurs de sa phrase ; aucun code inutile.
    #[test]
    fn codes_utilises() {
        fn walk(d: &std::path::Path, out: &mut String) {
            for e in std::fs::read_dir(d).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    walk(&p, out);
                } else if p.extension().is_some_and(|x| x == "rs") {
                    out.push_str(&std::fs::read_to_string(p).unwrap());
                }
            }
        }
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let mut src = String::new();
        for c in ["ask-core/src", "ask-server/src"] {
            walk(&root.join(c), &mut src);
        }
        for call in src.split("msg!(\"").skip(1) {
            let id = call.split('"').next().unwrap();
            let t = catalog().get(id).unwrap_or_else(|| panic!("code absent : {id}"));
            let mut depth = 1;
            let end = call.char_indices().find(|(_, c)| { depth += i32::from(*c == '(') - i32::from(*c == ')'); depth == 0 }).map_or(call.len(), |(i, _)| i);
            for p in params(&t[0]) {
                assert!(call[..end].contains(&format!("{p} =")), "{id} : valeur {p} manquante");
            }
        }
        for id in catalog().keys().filter(|i| *i != "list") {
            assert!(src.contains(id.as_str()), "code inutilisé : {id}");
        }
    }

    /// Aucune phrase française écrite dans le moteur ou le serveur : elle doit être dans `messages.json`.
    /// Exceptions : console (cli, main, server, auth), description des routes, libellés traduits par
    /// l'interface (contrôles AD, actions, hyperviseurs, sections), lignes pour le journal du système.
    #[test]
    fn aucune_phrase_dans_le_code() {
        const CONSOLE: &[&str] = &["cli.rs", "main.rs", "server.rs", "auth.rs"];
        const LABELS: &[&str] = &["const CHECKS", "const ACTIONS", "const HYPERVISORS", "const SECTIONS"];
        fn walk(d: &std::path::Path, bad: &mut Vec<String>) {
            for e in std::fs::read_dir(d).unwrap() {
                let p = e.unwrap().path();
                let name = p.file_name().unwrap().to_string_lossy().into_owned();
                if p.is_dir() {
                    walk(&p, bad);
                } else if name.ends_with(".rs") && !CONSOLE.contains(&name.as_str()) {
                    let src = std::fs::read_to_string(&p).unwrap();
                    let mut labels = false;
                    for (n, l) in src.split("mod tests").next().unwrap().lines().enumerate() {
                        let t = l.trim();
                        labels = (labels || LABELS.iter().any(|x| t.contains(x))) && t != "];";
                        if labels || t.starts_with("//") || t.starts_with("r!(") || t.contains("eprintln!(") || t.contains("println!(") || t.contains("font-family") || t.starts_with("\"« ask service »") {
                            continue;
                        }
                        let code = t.split(" // ").next().unwrap();
                        if code.split('"').skip(1).step_by(2).any(french) {
                            bad.push(format!("{name}:{} {t}", n + 1));
                        }
                    }
                }
            }
        }
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let mut bad = Vec::new();
        for c in ["ask-core/src", "ask-server/src"] {
            walk(&root.join(c), &mut bad);
        }
        assert!(bad.is_empty(), "textes à mettre dans messages.json :\n{}", bad.join("\n"));
    }

    #[test]
    fn aller_retour() {
        let e = Msg::new("common.failed_with").with("e", Msg::raw("x {e}"));
        let v = serde_json::json!({ "error": &e, "l": [&e, Msg::raw("brut")], "r": Msg::raw("brut"), "n": [{ "detail": &e }] });
        let w = wire(v);
        assert_eq!(w["error"], "échec : x {e}");
        assert_eq!(w["error_msg"]["id"], "common.failed_with");
        assert_eq!(w["r"], "brut");
        assert!(w.get("r_msg").is_none());
        let mut en = w.clone();
        localize(&mut en, Lang::En);
        assert_eq!(en, serde_json::json!({ "error": "failed: x {e}", "l": ["failed: x {e}", "brut"], "r": "brut", "n": [{ "detail": "failed: x {e}" }] }));
        let back: Msg = serde_json::from_value(serde_json::to_value(&e).unwrap()).unwrap();
        assert_eq!(back, e);
        assert_eq!(Msg::new("common.failed_with").with("e", dec("4,1")).text(Lang::En), "failed: 4.1");
        assert_eq!(Msg::join(", ", vec![Msg::raw("a"), Msg::raw("b")]).text(Lang::Fr), "a, b");
    }
}
