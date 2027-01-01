// SPDX-License-Identifier: AGPL-3.0-or-later
//! Commandes en ligne : ping, port, traceroute (même syntaxe que la v1).

use ask_core::stream::Sink;
use ask_core::{net, ping, portcheck, trace};
use serde_json::Value;
use std::io::Write;
use std::time::Duration;

pub fn opt_val(args: &[String], flags: &[&str]) -> Option<String> {
    args.iter().position(|a| flags.contains(&a.as_str())).and_then(|i| args.get(i + 1).cloned())
}

pub fn has_flag(args: &[String], flags: &[&str]) -> bool {
    args.iter().any(|a| flags.contains(&a.as_str()))
}

/// Arguments positionnels (ni option, ni valeur d'option).
pub fn positional(args: &[String]) -> Vec<String> {
    const WITH_VAL: &[&str] = &["-c", "-w", "-i", "-m", "-q", "-p", "--account", "-u", "--password", "--pass"];
    let mut out = Vec::new();
    let mut skip = false;
    for a in args {
        if skip {
            skip = false;
        } else if WITH_VAL.contains(&a.as_str()) {
            skip = true;
        } else if !a.starts_with('-') {
            out.push(a.clone());
        }
    }
    out
}

pub fn secs(s: Option<String>, default: f64, min: f64, max: f64) -> Duration {
    let v = s.and_then(|x| x.replace(',', ".").parse::<f64>().ok()).filter(|v| v.is_finite()).unwrap_or(default);
    Duration::from_secs_f64(v.clamp(min, max))
}

fn s(v: &Value, k: &str) -> String {
    match &v[k] {
        Value::String(x) => x.clone(),
        Value::Null => String::new(),
        x => serde_json::from_value::<ask_core::Msg>(x.clone()).map_or_else(|_| x.to_string(), |m| m.to_string()),
    }
}

pub fn cmd_ping(host: &str, count: Option<u32>, timeout: Duration, interval: Duration) -> i32 {
    let ip = match net::resolve_target(host) {
        Ok(ip) => ip,
        Err(e) => {
            eprintln!("ping : {e}");
            return 2;
        }
    };
    let label = if host == ip.to_string() { ip.to_string() } else { format!("{host} ({ip})") };
    let opts = ping::Options { count, timeout, interval, max_duration: Duration::from_secs(7 * 24 * 3600) };
    let mut out = |ev: &str, d: Value| -> bool {
        match ev {
            "start" => println!("PING {label} : ICMP, 32 octets{}", if count.is_none() { " — Ctrl+C pour arrêter" } else { "" }),
            "reply" if d["ok"] == true => {
                let ttl = d["ttl"].as_u64().map(|t| format!(" ttl={t}")).unwrap_or_default();
                println!("réponse de {ip} : seq={}{ttl} temps={}", s(&d, "seq"), net::fmt_rtt(d["rtt_ms"].as_f64().unwrap_or(0.0)));
            }
            "reply" => println!("seq={}  {}", s(&d, "seq"), s(&d, "error")),
            "summary" => {
                println!("--- statistiques {label} ---");
                println!("{} envoyés, {} reçus, {}% perdus", s(&d, "sent"), s(&d, "received"), s(&d, "loss_pct"));
                if let (Some(a), Some(b), Some(c)) = (d["min_ms"].as_f64(), d["avg_ms"].as_f64(), d["max_ms"].as_f64()) {
                    println!("min/moy/max = {a:.1}/{b:.1}/{c:.1} ms");
                }
            }
            "line" => println!("{}", s(&d, "text")),
            _ => {}
        }
        true
    };
    match ping::run(ip, &opts, &mut out) {
        Ok(sum) if sum.received > 0 => 0,
        Ok(_) => 1,
        Err(e) => {
            eprintln!("ping : {e}");
            2
        }
    }
}

pub fn cmd_port(host: &str, port: u16, timeout: Duration) -> i32 {
    match net::resolve_target(host) {
        Ok(ip) => {
            let r = portcheck::check(ip, port, timeout);
            println!("{}", r.message);
            i32::from(!r.open)
        }
        Err(e) => {
            eprintln!("port : {e}");
            2
        }
    }
}

pub fn cmd_trace(host: &str, max_hops: u8, queries: u8, timeout: Duration, numeric: bool) -> i32 {
    let ip = match net::resolve_target(host) {
        Ok(ip) => ip,
        Err(e) => {
            eprintln!("traceroute : {e}");
            return 2;
        }
    };
    println!("traceroute vers {host} ({ip}), {max_hops} sauts max, {queries} sonde(s) par saut");
    let opts = trace::Options { max_hops, queries, timeout, rdns: !numeric };
    let mut out = |ev: &str, d: Value| -> bool {
        match ev {
            "hop" => {
                let ip = s(&d, "ip");
                let mut line = format!("{:>3}  ", s(&d, "ttl"));
                if ip.is_empty() {
                    line.push('*');
                } else {
                    let host = s(&d, "host");
                    line.push_str(&if host.is_empty() { ip } else { format!("{host} ({ip})") });
                    for r in d["rtt"].as_array().into_iter().flatten() {
                        line.push_str(&format!("  {}", net::fmt_rtt(r.as_f64().unwrap_or(0.0))));
                    }
                    let note = s(&d, "note");
                    if !note.is_empty() {
                        line.push_str(&format!(" {note}"));
                    }
                    let asn = s(&d, "asn");
                    if !asn.is_empty() {
                        line.push_str(&format!("  [{asn}]"));
                    }
                }
                println!("{line}");
                let _ = std::io::stdout().flush();
            }
            "done" if d["reached"] != true => println!("destination non atteinte en {max_hops} sauts"),
            _ => {}
        }
        true
    };
    let sink: &mut dyn Sink = &mut out;
    match trace::run(ip, &opts, sink) {
        Ok(true) => 0,
        Ok(false) => 1,
        Err(e) => {
            eprintln!("traceroute : {e}");
            2
        }
    }
}
