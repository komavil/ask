// SPDX-License-Identifier: AGPL-3.0-or-later
//! Synthèse HTML (email) : exécute les sections demandées — tests réseau sur
//! les cibles `ping_targets` et contrôles AD — sur des résultats TYPÉS
//! (plus de balayage de JSON), avec échappement HTML de toute donnée.

use crate::config::{self, Config};
use crate::stream::Collect;
use crate::{msg, Lang, Msg};
use std::time::Duration;

const GREEN: &str = "#1a7f37";
const RED: &str = "#c0392b";
const AMBER: &str = "#b8860b";

/// Sections planifiables.
pub const SECTIONS: &[&str] = &["ping", "trace", "port", "adrepl", "diag", "addiff", "loop"];

/// Libellé d'une section (journal, interface).
pub fn section_label(key: &str) -> &'static str {
    match key {
        "ping" => "Surveillance ping",
        "trace" => "Traceroute",
        "port" => "Test de port",
        "adrepl" => "Réplication AD",
        "diag" => "Diagnostic des causes",
        "addiff" => "Objets non répliqués",
        "loop" => "Boucle réseau",
        _ => "?",
    }
}

/// Langue des emails : clé `mail_lang` (`fr` | `en`), écrite par l'interface avec les réglages de la synthèse.
pub fn lang(cfg: &Config) -> Lang {
    Lang::from_code(&config::get(cfg, "mail_lang", "fr"))
}

/// Résultat d'une section : des messages, mis en forme au moment de l'envoi ou de l'affichage.
#[derive(Debug, Clone, PartialEq)]
pub struct Section {
    pub title: Msg,
    pub lines: Vec<Line>,
    pub problems: usize,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Line {
    color: &'static str,
    /// Cible testée, en gras devant le texte.
    target: String,
    text: Msg,
}

impl Section {
    fn one(title: Msg, color: &'static str, text: Msg, problems: usize) -> Section {
        Section { title, lines: vec![Line { color, target: String::new(), text }], problems }
    }

    pub fn html(&self, l: Lang) -> String {
        let mut h = format!("<h3>{}</h3>", esc(&self.title.text(l)));
        for x in &self.lines {
            let t = if x.target.is_empty() { String::new() } else { format!("<b>{}</b> — ", esc(&x.target)) };
            h.push_str(&format!("<div style='color:{}'>{t}{}</div>", x.color, esc(&x.text.text(l))));
        }
        h
    }

    /// Texte du journal des exécutions.
    pub fn text(&self) -> Msg {
        let mut v = vec![self.title.clone()];
        v.extend(self.lines.iter().map(|x| if x.target.is_empty() { x.text.clone() } else { msg!("rep.item", t = &x.target, d = &x.text) }));
        Msg::join("\n", v)
    }
}

/// Ports de la section « port » : liste `53, 88, 8000-8010` (64 au plus).
pub fn port_list(cfg: &Config) -> Vec<u16> {
    crate::validate::port_list(&config::get(cfg, "s_port_port", "")).unwrap_or_default()
}

/// Échappement HTML (texte et attributs).
pub fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            c => o.push(c),
        }
    }
    o
}

pub fn targets(cfg: &Config) -> Vec<String> {
    config::get(cfg, "ping_targets", "").split([',', ';', ' ', '\n']).map(str::trim).filter(|s| !s.is_empty()).take(64).map(String::from).collect()
}

/// Exécute UNE section.
pub fn run_one(cfg: &Config, key: &str) -> Section {
    let t = targets(cfg);
    match key {
        "ping" => section_net(&t, msg!("rep.ping"), ping_one),
        "trace" => section_net(&t, msg!("rep.trace"), trace_one),
        "port" => {
            let ports = port_list(cfg);
            let host = config::get(cfg, "port_host", "");
            let host = host.trim();
            let hosts = if host.is_empty() { t.clone() } else { vec![host.to_string()] };
            let list = ports.iter().map(u16::to_string).collect::<Vec<_>>().join(", ");
            section_net(&hosts, msg!("rep.port", list = list), move |h| ports_one(h, &ports))
        }
        "loop" => section_loop(),
        "adrepl" => section_adrepl(),
        "diag" => match crate::ad::diag::run() {
            Ok(r) => diag_section(&r),
            Err(e) => failed(msg!("rep.diag"), e),
        },
        "addiff" => section_addiff(),
        _ => Section { title: Msg::default(), lines: vec![], problems: 0 },
    }
}

pub fn page(host: &str, intro: &Msg, body: &str, l: Lang) -> String {
    format!(
        "<html><head><meta charset='utf-8'></head><body style='font-family:system-ui,Segoe UI,sans-serif;color:#1a1a1a'>\
         <h2 style='margin:0'>ASK — {}</h2><p style='color:#666;margin:.2rem 0 1rem'>{}</p>{body}</body></html>",
        esc(host),
        esc(&intro.text(l))
    )
}

/// `(sujet, corps HTML)` de la synthèse complète, dans la langue des emails.
pub fn build(cfg: &Config, sections: &[&str]) -> (String, String) {
    compose(cfg, &crate::net::hostname(), &sections.iter().map(|k| run_one(cfg, k)).collect::<Vec<_>>())
}

pub fn compose(cfg: &Config, host: &str, sections: &[Section]) -> (String, String) {
    let l = lang(cfg);
    let problems: usize = sections.iter().map(|s| s.problems).sum();
    let body = if sections.is_empty() { format!("<p>{}</p>", esc(&msg!("rep.no_section").text(l))) } else { sections.iter().map(|s| s.html(l)).collect() };
    let status = if problems > 0 { msg!("rep.detected", n = problems) } else { msg!("rep.all_ok") };
    (subject_line(cfg, host, status).text(l), page(host, &msg!("rep.intro"), &body, l))
}

/// « <objet configuré> — <statut> », sinon « [ASK] <hôte> — <statut> ».
pub fn subject_line(cfg: &Config, host: &str, status: Msg) -> Msg {
    let base = config::get(cfg, "mail_subject", "");
    let base = base.trim();
    msg!("rep.subject", base = if base.is_empty() { format!("[ASK] {host}") } else { base.to_string() }, status = status)
}

fn section_net(targets: &[String], title: Msg, probe: impl Fn(&str) -> (bool, Msg)) -> Section {
    if targets.is_empty() {
        return Section::one(title, RED, msg!("rep.no_target"), 0);
    }
    let mut s = Section { title, lines: vec![], problems: 0 };
    for t in targets {
        let (ok, text) = probe(t);
        s.problems += usize::from(!ok);
        s.lines.push(Line { color: if ok { GREEN } else { RED }, target: t.clone(), text });
    }
    s
}

fn failed(title: Msg, e: crate::Error) -> Section {
    Section::one(title, RED, msg!("rep.error", e = e), 1)
}

fn ping_one(host: &str) -> (bool, Msg) {
    let ip = match crate::net::resolve_target(host) {
        Ok(ip) => ip,
        Err(e) => return (false, e.message),
    };
    let opts = crate::ping::Options { count: Some(3), timeout: Duration::from_secs(2), interval: Duration::from_millis(200), max_duration: Duration::from_secs(15) };
    match crate::ping::run(ip, &opts, &mut Collect::default()) {
        Ok(s) if s.received > 0 => (true, msg!("rep.ping_ok", r = s.received, s = s.sent, ms = format!("{:.0}", s.avg_ms.unwrap_or(0.0)))),
        Ok(_) => (false, msg!("rep.no_answer")),
        Err(e) => (false, e.message),
    }
}

fn ports_one(host: &str, ports: &[u16]) -> (bool, Msg) {
    if ports.is_empty() {
        return (false, msg!("rep.no_port"));
    }
    match crate::net::resolve_target(host) {
        Ok(ip) => {
            let mut bad = Vec::new();
            for &p in ports {
                match crate::portcheck::check(ip, p, Duration::from_secs(3)).state {
                    "open" => {}
                    "closed" => bad.push(msg!("rep.p_closed", p = p)),
                    "filtered" => bad.push(msg!("rep.p_filtered", p = p)),
                    _ => bad.push(msg!("rep.p_error", p = p)),
                }
            }
            if bad.is_empty() {
                (true, msg!("rep.ports_open", n = ports.len()))
            } else {
                (false, msg!("rep.ports_ko", list = Msg::join(", ", bad)))
            }
        }
        Err(e) => (false, e.message),
    }
}

fn section_loop() -> Section {
    match crate::loopcheck::run(crate::loopcheck::DEFAULT_PORT, 5) {
        Ok(r) => {
            let (color, v) = match r.verdict {
                "loop" => (RED, msg!("rep.loop_found")),
                "warn" => (AMBER, msg!("rep.loop_warn")),
                _ => (GREEN, msg!("rep.loop_none")),
            };
            Section::one(msg!("rep.loop"), color, msg!("rep.loop_line", v = v, s = r.sent, r = r.received), usize::from(r.verdict == "loop"))
        }
        Err(e) => failed(msg!("rep.loop"), e),
    }
}

fn trace_one(host: &str) -> (bool, Msg) {
    let ip = match crate::net::resolve_target(host) {
        Ok(ip) => ip,
        Err(e) => return (false, e.message),
    };
    let opts = crate::trace::Options { max_hops: 20, queries: 1, timeout: Duration::from_secs(2), rdns: false };
    let mut c = Collect::default();
    match crate::trace::run(ip, &opts, &mut c) {
        Ok(true) => (true, msg!("rep.trace_ok", n = c.0.iter().filter(|(e, _)| e == "hop").count())),
        Ok(false) => (false, msg!("rep.trace_ko")),
        Err(e) => (false, e.message),
    }
}

fn section_adrepl() -> Section {
    match crate::ad::adrepl::collect() {
        Ok(t) => {
            let fails = t.links.iter().filter(|l| l.failures > 0).count();
            Section::one(msg!("rep.adrepl"), if fails == 0 { GREEN } else { RED }, msg!("rep.adrepl_line", n = t.links.len(), f = fails), usize::from(fails > 0))
        }
        Err(e) => failed(msg!("rep.adrepl"), e),
    }
}

pub fn diag_section(r: &crate::ad::diag::Report) -> Section {
    let mut lines = Vec::new();
    for c in &r.checks {
        let line = |color, text| Line { color, target: String::new(), text };
        match c.severity {
            "error" => lines.push(line(RED, msg!("rep.diag_ko", c = crate::ad::diag::title(c.id)))),
            "warn" => lines.push(line(AMBER, msg!("rep.diag_warn", c = crate::ad::diag::title(c.id)))),
            _ => {}
        }
    }
    let count = |s: &str| r.checks.iter().filter(|c| c.severity == s).count();
    let (err, warn) = (count("error"), count("warn"));
    if lines.is_empty() {
        return Section::one(msg!("rep.diag"), GREEN, msg!("rep.diag_ok"), 0);
    }
    lines.insert(0, Line { color: "#1a1a1a", target: String::new(), text: msg!("rep.diag_line", e = err, w = warn) });
    Section { title: msg!("rep.diag"), lines, problems: err }
}

fn section_addiff() -> Section {
    match crate::ad::addiff::collect("all") {
        Ok(r) => {
            let (o, d, h) = (r.objects.len(), r.dns.diffs.len(), r.dhcp.diffs.len());
            let any = o + d + h > 0;
            Section::one(msg!("rep.addiff"), if any { AMBER } else { GREEN }, msg!("rep.addiff_line", o = o, d = d, h = h), usize::from(any))
        }
        Err(e) => failed(msg!("rep.addiff"), e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escaping_and_subject() {
        assert_eq!(esc("<b a='x'>&\""), "&lt;b a=&#39;x&#39;&gt;&amp;&quot;");
        let mut c = Config::new();
        assert_eq!(subject_line(&c, "srv", "ok".into()), "[ASK] srv — ok");
        c.insert("mail_subject".into(), " Supervision ".into());
        assert_eq!(subject_line(&c, "srv", "ok".into()), "Supervision — ok");
        assert!(page("<x>", &"i".into(), "", Lang::Fr).contains("&lt;x&gt;"));
    }

    #[test]
    fn ports_and_labels() {
        let mut c = Config::new();
        c.insert("s_port_port".into(), "53, 88, 8000-8002".into());
        assert_eq!(port_list(&c), vec![53, 88, 8000, 8001, 8002]);
        assert_eq!(section_label("loop"), "Boucle réseau");
    }

    #[test]
    fn digest_language() {
        let s = diag_section(&crate::ad::diag::demo());
        assert!(s.problems >= 1);
        let mut c = Config::new();
        let (subject, html) = compose(&c, "srv", std::slice::from_ref(&s));
        assert!(subject.contains("problème(s) détecté(s)") && html.contains("à surveiller"));
        c.insert("mail_lang".into(), "en".into());
        let (subject, html) = compose(&c, "srv", &[s]);
        assert!(subject.contains("problem(s) detected") && html.contains("to watch") && html.contains("Domain controller DNS"), "{html}");
    }

    #[test]
    fn empty_targets() {
        let s = run_one(&Config::new(), "ping");
        assert_eq!(s.problems, 0);
        assert!(s.html(Lang::Fr).contains("Aucune cible"));
        c_targets();
    }

    fn c_targets() {
        let mut c = Config::new();
        c.insert("ping_targets".into(), "a.example, 192.0.2.1;b.example".into());
        assert_eq!(targets(&c), vec!["a.example", "192.0.2.1", "b.example"]);
    }
}
