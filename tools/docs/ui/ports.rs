// SPDX-License-Identifier: AGPL-3.0-or-later
//! Page « Ports » (Système › Ports) : tableau des flux réseau, schémas par façon de déployer, règles de
//! pare-feu. Données générées par tools/docs/schema-ports.py (tools/docs/ui/ports_data.json, même source que
//! docs/ports.md et docs/ports.html) : textes FR/EN déjà traduits, SVG « inline » dont les couleurs viennent
//! des variables --ps-* posées ici aux couleurs de la charte (thème sombre de l'interface).
//!
//! Branchement dans crates/ask-ui (une fois la réécriture 2.0 commitée) :
//!   - copier ce fichier en crates/ask-ui/src/ui/ports.rs et ports_data.json à côté ;
//!   - ui/mod.rs : `pub mod ports;`, `"ports" => ports::view().into_any(),` dans view_for, "ports" dans NAV_IDS ;
//!   - state.rs (NAV, groupe « Système », avant « apropos ») : `it("ports", "shield", "Ports"),` ;
//!   - i18n_en.json : "Ports": "Ports".

use crate::i18n::{lang, Lang};
use leptos::prelude::*;
use serde::Deserialize;

const DATA: &str = include_str!("ports_data.json");

/// Palette des schémas sur le fond sombre de la charte (contrastes >= 4,5:1, aucun gris sur noir).
const VARS: &str = "--ps-bg:#22313b;--ps-fg:#e9ecef;--ps-fg2:#c5d0d7;--ps-bx:#1b2730;--ps-bd:#8fa3b0;--ps-zone:#1b2730;\
--ps-zbd:#8fa3b0;--ps-tcp:#62b6dd;--ps-udp:#f0a03c;--ps-autre:#b9a2f5;--ps-pill:#22313b";

#[derive(Deserialize, Clone)]
struct Schema {
    id: String,
    titre: String,
    desc: String,
    svg: String,
}

#[derive(Deserialize, Clone)]
struct Pf {
    titre: String,
    code: String,
}

#[derive(Deserialize, Clone)]
struct Langue {
    titre: String,
    intro: String,
    entetes: Vec<String>,
    lignes: Vec<Vec<String>>,
    notes: Vec<String>,
    schemas_titre: String,
    flux_titre: String,
    pf_titre: String,
    notes_titre: String,
    schemas: Vec<Schema>,
    parefeu: Vec<Pf>,
}

#[derive(Deserialize)]
struct Donnees {
    fr: Langue,
    en: Langue,
}

fn donnees() -> Langue {
    let d: Donnees = serde_json::from_str(DATA).expect("ports_data.json illisible");
    if lang() == Lang::Fr { d.fr } else { d.en }
}

pub fn view() -> impl IntoView {
    let d = donnees();
    let entetes = d.entetes.clone();
    view! {
        <div class="page ports-page">
            <div class="page-head"><div><h1>{d.titre.clone()}</h1><div class="sub">{d.intro.clone()}</div></div></div>
            <div class="stack">
                <div class="panel"><div class="head"><h2>{d.flux_titre.clone()}</h2></div>
                    <div class="body" style="overflow-x:auto">
                        <table class="tbl"><thead><tr>{entetes.into_iter().map(|h| view! { <th>{h}</th> }).collect_view()}</tr></thead>
                        <tbody>{d.lignes.into_iter().map(|l| view! {
                            <tr>{l.into_iter().enumerate().map(|(i, c)| if i == 2 { view! { <td class="mono">{c}</td> }.into_any() } else { view! { <td>{c}</td> }.into_any() }).collect_view()}</tr>
                        }).collect_view()}</tbody></table>
                        {(!d.notes.is_empty()).then(|| view! {
                            <h3 style="margin:16px 0 6px;font-size:14px;color:var(--title)">{d.notes_titre.clone()}</h3>
                            <ul style="margin:0;padding-left:20px">{d.notes.iter().map(|n| view! { <li>{n.clone()}</li> }).collect_view()}</ul>
                        })}
                    </div></div>
                <div class="panel"><div class="head"><h2>{d.schemas_titre.clone()}</h2></div>
                    <div class="body" style="display:flex;flex-direction:column;gap:22px">
                        {d.schemas.into_iter().map(|s| view! {
                            <div id=format!("ports-{}", s.id) title=s.titre aria-label=s.desc
                                style=format!("overflow-x:auto;{VARS}") inner_html=s.svg></div>
                        }).collect_view()}
                    </div></div>
                <div class="panel"><div class="head"><h2>{d.pf_titre.clone()}</h2></div>
                    <div class="body" style="display:flex;flex-direction:column;gap:14px">
                        {d.parefeu.into_iter().map(|p| view! {
                            <div><div style="color:var(--title);font-weight:600;margin-bottom:6px">{p.titre}</div>
                            <pre class="console" style="min-height:0;white-space:pre;overflow-x:auto;margin:0">{p.code}</pre></div>
                        }).collect_view()}
                    </div></div>
            </div>
        </div>
    }
}
