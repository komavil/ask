// SPDX-License-Identifier: AGPL-3.0-or-later
//! Synthèse HTML (email) : exécute les sections demandées — tests réseau sur
//! les cibles `ping_targets` et contrôles AD — sur des résultats TYPÉS
//! (plus de balayage de JSON), avec échappement HTML de toute donnée.

use crate::config::{self, Config};
use crate::stream::Collect;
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

/// Texte brut d'un fragment HTML de rapport (journal des exécutions).
pub fn html_to_text(html: &str) -> String {
    let mut out = String::new();
    let mut in_tag = false;
    let mut tag = String::new();
    for c in html.chars() {
        match c {
            '<' => {
                in_tag = true;
                tag.clear();
            }
            '>' if in_tag => {
                in_tag = false;
                let t = tag.trim_start_matches('/').split_whitespace().next().unwrap_or("").to_ascii_lowercase();
                if matches!(t.as_str(), "div" | "p" | "h3" | "li" | "br" | "ul") && !out.ends_with('\n') && !out.is_empty() {
                    out.push('\n');
                }
            }
            _ if in_tag => tag.push(c),
            _ => out.push(c),
        }
    }
    out.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&#39;", "'").replace("&amp;", "&").trim().to_string()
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

/// Exécute UNE section : `(html, nombre de problèmes)`.
pub fn run_one(cfg: &Config, key: &str) -> (String, usize) {
    let t = targets(cfg);
    match key {
        "ping" => section_net(&t, "Ping", ping_one),
        "trace" => section_net(&t, "Traceroute", trace_one),
        "port" => {
            let ports = port_list(cfg);
            let host = config::get(cfg, "port_host", "");
            let host = host.trim();
            let hosts = if host.is_empty() { t.clone() } else { vec![host.to_string()] };
            let list = ports.iter().map(u16::to_string).collect::<Vec<_>>().join(", ");
            section_net(&hosts, &format!("Test de port {list}"), move |h| ports_one(h, &ports))
        }
        "loop" => section_loop(),
        "adrepl" => section_adrepl(),
        "diag" => section_diag(),
        "addiff" => section_addiff(),
        _ => (String::new(), 0),
    }
}

pub fn page(host: &str, intro: &str, body: &str) -> String {
    format!(
        "<html><head><meta charset='utf-8'></head><body style='font-family:system-ui,Segoe UI,sans-serif;color:#1a1a1a'>\
         <h2 style='margin:0'>ASK — {}</h2><p style='color:#666;margin:.2rem 0 1rem'>{}</p>{body}</body></html>",
        esc(host),
        esc(intro)
    )
}

/// `(sujet, corps HTML)` de la synthèse complète.
pub fn build(cfg: &Config, sections: &[&str]) -> (String, String) {
    let host = crate::net::hostname();
    let mut body = String::new();
    let mut problems = 0;
    for key in sections {
        let (h, p) = run_one(cfg, key);
        problems += p;
        body.push_str(&h);
    }
    if sections.is_empty() {
        body.push_str("<p>Aucune section sélectionnée.</p>");
    }
    let status = if problems > 0 { format!("{problems} problème(s) détecté(s)") } else { "tout est OK".into() };
    (subject_line(cfg, &host, &status), page(&host, "Synthèse périodique.", &body))
}

/// « <objet configuré> — <statut> », sinon « [ASK] <hôte> — <statut> ».
pub fn subject_line(cfg: &Config, host: &str, status: &str) -> String {
    let base = config::get(cfg, "mail_subject", "");
    let base = base.trim();
    if base.is_empty() {
        format!("[ASK] {host} — {status}")
    } else {
        format!("{base} — {status}")
    }
}

fn section_net(targets: &[String], title: &str, probe: impl Fn(&str) -> (bool, String)) -> (String, usize) {
    if targets.is_empty() {
        return (format!("<h3>{}</h3><p style='color:{RED}'>Aucune cible (définir des cibles dans l'onglet Ping).</p>", esc(title)), 0);
    }
    let mut html = format!("<h3>{}</h3>", esc(title));
    let mut prob = 0;
    for t in targets {
        let (ok, detail) = probe(t);
        prob += usize::from(!ok);
        html.push_str(&format!("<div style='color:{}'><b>{}</b> — {}</div>", if ok { GREEN } else { RED }, esc(t), esc(&detail)));
    }
    (html, prob)
}

fn ping_one(host: &str) -> (bool, String) {
    let ip = match crate::net::resolve_target(host) {
        Ok(ip) => ip,
        Err(e) => return (false, e.message),
    };
    let opts = crate::ping::Options { count: Some(3), timeout: Duration::from_secs(2), interval: Duration::from_millis(200), max_duration: Duration::from_secs(15) };
    match crate::ping::run(ip, &opts, &mut Collect::default()) {
        Ok(s) if s.received > 0 => (true, format!("{}/{} reçu(s), RTT moyen {:.0} ms", s.received, s.sent, s.avg_ms.unwrap_or(0.0))),
        Ok(_) => (false, "aucune réponse".into()),
        Err(e) => (false, e.message),
    }
}

fn ports_one(host: &str, ports: &[u16]) -> (bool, String) {
    if ports.is_empty() {
        return (false, "port non défini".into());
    }
    match crate::net::resolve_target(host) {
        Ok(ip) => {
            let mut closed = Vec::new();
            for &port in ports {
                let r = crate::portcheck::check(ip, port, Duration::from_secs(3));
                if !r.open {
                    closed.push(format!("{port} {}", r.state));
                }
            }
            if closed.is_empty() {
                (true, format!("{} port(s) ouvert(s)", ports.len()))
            } else {
                (false, format!("fermé(s) : {}", closed.join(", ")))
            }
        }
        Err(e) => (false, e.message),
    }
}

fn section_loop() -> (String, usize) {
    match crate::loopcheck::run(crate::loopcheck::DEFAULT_PORT, 5) {
        Ok(r) => {
            let (color, txt) = match r.verdict {
                "loop" => (RED, "boucle réseau détectée"),
                "warn" => (AMBER, "doublons suspects"),
                _ => (GREEN, "pas de boucle"),
            };
            let prob = usize::from(r.verdict == "loop");
            (format!("<h3>Sonde de boucle</h3><p style='color:{color}'><b>{txt}</b> — {} jeton(s) émis, {} copie(s) reçue(s).</p>", r.sent, r.received), prob)
        }
        Err(e) => (err_block("Sonde de boucle", &e.message), 1),
    }
}

fn trace_one(host: &str) -> (bool, String) {
    let ip = match crate::net::resolve_target(host) {
        Ok(ip) => ip,
        Err(e) => return (false, e.message),
    };
    let opts = crate::trace::Options { max_hops: 20, queries: 1, timeout: Duration::from_secs(2), rdns: false };
    let mut c = Collect::default();
    match crate::trace::run(ip, &opts, &mut c) {
        Ok(true) => {
            let hops = c.0.iter().filter(|(e, _)| e == "hop").count();
            (true, format!("atteint en {hops} saut(s)"))
        }
        Ok(false) => (false, "non atteint (> 20 sauts)".into()),
        Err(e) => (false, e.message),
    }
}

fn err_block(title: &str, e: &str) -> String {
    format!("<h3>{}</h3><p style='color:{RED}'>Erreur : {}</p>", esc(title), esc(e))
}

fn section_adrepl() -> (String, usize) {
    match crate::ad::adrepl::collect() {
        Ok(t) => {
            let fails = t.links.iter().filter(|l| l.failures > 0).count();
            let color = if fails == 0 { GREEN } else { RED };
            (
                format!("<h3>Réplication AD</h3><p style='color:{color}'><b>{}</b> lien(s) de réplication, <b>{fails}</b> en échec.</p>", t.links.len()),
                usize::from(fails > 0),
            )
        }
        Err(e) => (err_block("Réplication AD", &e.message), 1),
    }
}

fn section_diag() -> (String, usize) {
    match crate::ad::diag::run() {
        Ok(r) => diag_html(&r),
        Err(e) => (err_block("Diagnostic de réplication", &e.message), 1),
    }
}

pub fn diag_html(r: &crate::ad::diag::Report) -> (String, usize) {
    let (mut err, mut warn, mut rows) = (0, 0, String::new());
    for c in &r.checks {
        match c.severity {
            "error" => {
                err += 1;
                rows.push_str(&format!("<li style='color:{RED}'>{} — problème</li>", esc(c.label)));
            }
            "warn" => {
                warn += 1;
                rows.push_str(&format!("<li style='color:{AMBER}'>{} — à surveiller</li>", esc(c.label)));
            }
            _ => {}
        }
    }
    let summary = if err == 0 && warn == 0 {
        format!("<p style='color:{GREEN}'>Tous les contrôles sont au vert.</p>")
    } else {
        format!("<p><b>{err}</b> problème(s), <b>{warn}</b> à surveiller :</p><ul>{rows}</ul>")
    };
    (format!("<h3>Diagnostic de réplication</h3>{summary}"), err)
}

fn section_addiff() -> (String, usize) {
    match crate::ad::addiff::collect("all") {
        Ok(r) => {
            let (o, d, h) = (r.objects.len(), r.dns.diffs.len(), r.dhcp.diffs.len());
            let total = o + d + h;
            let color = if total == 0 { GREEN } else { AMBER };
            (
                format!("<h3>Objets / DNS / DHCP non synchronisés</h3><p style='color:{color}'><b>{o}</b> objet(s) AD, <b>{d}</b> DNS, <b>{h}</b> DHCP divergents.</p>"),
                usize::from(total > 0),
            )
        }
        Err(e) => (err_block("Objets / DNS / DHCP non synchronisés", &e.message), 1),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escaping_and_subject() {
        assert_eq!(esc("<b a='x'>&\""), "&lt;b a=&#39;x&#39;&gt;&amp;&quot;");
        let mut c = Config::new();
        assert_eq!(subject_line(&c, "srv", "ok"), "[ASK] srv — ok");
        c.insert("mail_subject".into(), " Supervision ".into());
        assert_eq!(subject_line(&c, "srv", "ok"), "Supervision — ok");
        assert!(page("<x>", "i", "").contains("&lt;x&gt;"));
    }

    #[test]
    fn text_and_ports() {
        assert_eq!(html_to_text("<h3>Ping</h3><div style='x'><b>a</b> &amp; b</div>"), "Ping\na & b");
        let mut c = Config::new();
        c.insert("s_port_port".into(), "53, 88, 8000-8002".into());
        assert_eq!(port_list(&c), vec![53, 88, 8000, 8001, 8002]);
        assert_eq!(section_label("loop"), "Boucle réseau");
    }

    #[test]
    fn diag_summary_counts() {
        let (html, err) = diag_html(&crate::ad::diag::demo());
        assert!(err >= 1);
        assert!(html.contains("problème(s)"));
    }

    #[test]
    fn empty_targets() {
        let (h, p) = run_one(&Config::new(), "ping");
        assert_eq!(p, 0);
        assert!(h.contains("Aucune cible"));
        c_targets();
    }

    fn c_targets() {
        let mut c = Config::new();
        c.insert("ping_targets".into(), "a.example, 192.0.2.1;b.example".into());
        assert_eq!(targets(&c), vec!["a.example", "192.0.2.1", "b.example"]);
    }
}
