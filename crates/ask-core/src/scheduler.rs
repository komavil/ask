// SPDX-License-Identifier: AGPL-3.0-or-later
//! Surveillance en arrière-plan : chaque section activée (`s_<clé>=1`) est
//! exécutée à sa propre cadence (`s_<clé>_int` secondes) ; un email part
//! périodiquement (`mail_every_hours`) et/ou dès qu'un NOUVEAU problème
//! apparaît (`mail_on_problem`). Plus la mise à jour mensuelle des bases
//! GeoIP/OUI (`geoip_auto`, `oui_auto`).

use crate::{msg, Msg};
use crate::config::{self, Config};
use crate::{journal, mail, report};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Dernier passage d'une section surveillée.
#[derive(Debug, Clone, Serialize, Default, PartialEq)]
pub struct SectionStatus {
    /// Secondes Unix du dernier passage.
    pub last_run: i64,
    pub problems: usize,
    pub summary: Msg,
}

/// État du planificateur (écran « Synthèse par email »). 0 = jamais.
#[derive(Debug, Clone, Serialize, Default)]
pub struct Status {
    pub sections: BTreeMap<String, SectionStatus>,
    pub last_digest: i64,
    pub last_digest_problems: usize,
    pub last_alert: i64,
    pub last_alert_subject: Msg,
    pub next_digest: i64,
}

static STATUS: Mutex<Option<Status>> = Mutex::new(None);

fn with_status(f: impl FnOnce(&mut Status)) {
    let mut g = STATUS.lock().unwrap_or_else(|e| e.into_inner());
    f(g.get_or_insert_with(Status::default));
}

pub fn status() -> Status {
    STATUS.lock().unwrap_or_else(|e| e.into_inner()).clone().unwrap_or_default()
}

/// Résumé d'une section pour le journal : « OK » ou « N problème(s) ».
pub fn summary_of(problems: usize) -> Msg {
    if problems == 0 {
        msg!("sched.ok")
    } else {
        msg!("sched.problems", n = problems)
    }
}

/// Intervalle minimal d'une section (évite de saturer le réseau ou un DC).
pub const MIN_INTERVAL: u64 = 60;

pub fn enabled(cfg: &Config) -> Vec<&'static str> {
    report::SECTIONS.iter().copied().filter(|k| config::get(cfg, &format!("s_{k}"), "0") == "1").collect()
}

pub fn interval(cfg: &Config, key: &str) -> Duration {
    Duration::from_secs(config::get(cfg, &format!("s_{key}_int"), "3600").trim().parse::<u64>().unwrap_or(3600).max(MIN_INTERVAL))
}

/// Lance les deux threads de fond (planificateur + mises à jour de bases).
pub fn spawn() {
    let _ = std::thread::Builder::new().name("ask-scheduler".into()).spawn(scheduler_loop);
    let _ = std::thread::Builder::new().name("ask-dbupdate".into()).spawn(|| {
        std::thread::sleep(Duration::from_secs(30));
        loop {
            let cfg = config::load();
            if config::get(&cfg, "geoip_auto", "0") == "1" && crate::geoip::db_age_days().is_none_or(|d| d >= 30) {
                let _ = crate::geoip::update();
            }
            if config::get(&cfg, "oui_auto", "0") == "1" && crate::oui::db_age_days().is_none_or(|d| d >= 30) {
                let _ = crate::oui::update();
            }
            std::thread::sleep(Duration::from_secs(6 * 3600));
        }
    });
}

fn scheduler_loop() {
    let mut last_run: HashMap<&str, Instant> = HashMap::new();
    let mut in_problem: HashMap<&str, bool> = HashMap::new();
    let mut last_digest = Instant::now();
    loop {
        std::thread::sleep(Duration::from_secs(5));
        let cfg = config::load();
        if config::get(&cfg, "mail_enabled", "0") != "1" {
            continue;
        }
        let on_problem = config::get(&cfg, "mail_on_problem", "0") == "1";
        let every_h: u64 = config::get(&cfg, "mail_every_hours", "24").trim().parse().unwrap_or(24).clamp(1, 24 * 31);
        let lang = report::lang(&cfg);
        let mut alert_body = String::new();
        let mut alert_probs = 0;
        for key in enabled(&cfg) {
            if last_run.get(key).is_some_and(|t| t.elapsed() < interval(&cfg, key)) {
                continue;
            }
            last_run.insert(key, Instant::now());
            let t0 = Instant::now();
            let section = report::run_one(&cfg, key);
            let prob = section.problems;
            let now = journal::now_unix();
            with_status(|st| {
                st.sections.insert(key.to_string(), SectionStatus { last_run: now, problems: prob, summary: summary_of(prob) });
            });
            let _ = journal::record(
                &journal::NewEntry {
                    tool: report::section_label(key).to_string(),
                    target: String::new(),
                    duration_ms: t0.elapsed().as_millis() as u64,
                    result: if prob > 0 { "ko" } else { "ok" }.into(),
                    summary: summary_of(prob),
                    output: section.text(),
                },
                "scheduler",
            );
            let was = in_problem.insert(key, prob > 0).unwrap_or(false);
            if on_problem && prob > 0 && !was {
                alert_probs += prob;
                alert_body.push_str(&section.html(lang));
            }
        }
        if alert_probs > 0 {
            let host = crate::net::hostname();
            let subject = report::subject_line(&cfg, &host, msg!("sched.alert", n = alert_probs));
            if let Err(e) = mail::send(&cfg, &subject.text(lang), &report::page(&host, &msg!("rep.intro_alert"), &alert_body, lang)) {
                eprintln!("ask : alerte email non envoyée : {e}");
            }
            with_status(|st| {
                st.last_alert = journal::now_unix();
                st.last_alert_subject = subject.clone();
            });
        }
        with_status(|st| st.next_digest = journal::now_unix() + (every_h * 3600).saturating_sub(last_digest.elapsed().as_secs()) as i64);
        if last_digest.elapsed() >= Duration::from_secs(every_h * 3600) {
            last_digest = Instant::now();
            let sections = enabled(&cfg);
            if !sections.is_empty() {
                let (subject, html) = report::build(&cfg, &sections);
                match mail::send(&cfg, &subject, &html) {
                    Err(e) => eprintln!("ask : synthèse email non envoyée : {e}"),
                    Ok(()) => with_status(|st| {
                        st.last_digest = journal::now_unix();
                        st.last_digest_problems = st.sections.values().map(|s| s.problems).sum();
                    }),
                }
            }
        }
    }
}

/// Email de test immédiat avec toutes les sections cochées.
pub fn send_test() -> crate::Result<Msg> {
    let cfg = config::load();
    let (subject, html) = report::build(&cfg, &enabled(&cfg));
    mail::send(&cfg, &subject, &html)?;
    Ok(msg!("sched.test_sent"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_and_summary() {
        assert_eq!(summary_of(0), "OK");
        assert_eq!(summary_of(2), "2 problème(s)");
        with_status(|s| s.last_alert = 7);
        assert_eq!(status().last_alert, 7);
    }

    #[test]
    fn enabled_and_interval() {
        let c: Config = [("s_ping", "1"), ("s_ping_int", "5"), ("s_diag", "0"), ("s_trace", "1")].iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        assert_eq!(enabled(&c), vec!["ping", "trace"]);
        assert_eq!(interval(&c, "ping"), Duration::from_secs(MIN_INTERVAL));
        assert_eq!(interval(&c, "trace"), Duration::from_secs(3600));
    }
}
