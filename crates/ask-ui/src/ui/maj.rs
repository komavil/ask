// SPDX-License-Identifier: AGPL-3.0-or-later
//! Système › Mise à jour : version installée, dernière version publiée et ses notes, recherche (manuelle ou
//! automatique, avec accord), téléchargement vérifié par SHA256SUMS, installation selon le mode (relance sur le
//! même port, service Windows, systemd, paquet Debian, conteneur), progression et commande à copier.
//! Ce qu'on affiche est décidé par `crate::maj` (logique testée en natif).

use super::common::*;
use crate::i18n::{t, tp};
use crate::maj::{self, UpdateStatus};
use crate::state::{self, app};
use leptos::prelude::*;
use leptos::task::spawn_local;

fn row(k: String, v: impl IntoView + 'static) -> impl IntoView {
    view! { <li><span class="k">{k}</span><span class="v">{v}</span></li> }
}

/// Fenêtre de confirmation : ce qui va se passer, étape par étape, selon le mode d'installation.
fn confirm_install(s: &UpdateStatus) {
    let l = s.latest.clone().unwrap_or_default();
    let mut body = vec![t("Étapes, sans autre action de votre part :")];
    body.extend(maj::install_steps(&s.mode, &l.file, l.size).into_iter().enumerate().map(|(i, x)| format!("{}. {x}", i + 1)));
    state::confirm(
        state::Confirm {
            id: 0,
            kind: "warn",
            icon: "download",
            title: tp("Installer ASK {v} ?", &[("v", l.version.clone())]),
            body,
            note: maj::install_warning(&s.mode),
            cmd: String::new(),
            ok_label: t("Télécharger et installer"),
            check: None,
        },
        |_| spawn_local(state::update_install()),
    );
}

/// Barre de progression accessible (`role=progressbar`) ; indéterminée si la taille est inconnue.
fn progress_bar(s: &UpdateStatus) -> impl IntoView {
    let pct = maj::pct(s.got, s.total);
    let txt = maj::progress_text(s.got, s.total);
    let label = if s.step == "installing" { t("Vérification et installation") } else { t("Téléchargement") };
    let width = match (s.step.as_str(), pct) {
        ("installing", _) => "width:100%".to_string(),
        (_, Some(p)) => format!("width:{p}%"),
        _ => String::new(),
    };
    let indet = pct.is_none() && s.step != "installing";
    view! {
        <div class="progress">
            <div class="lbl"><span>{label.clone()}</span><b class="tnum">{txt.clone()}</b></div>
            <div class="track" class:indet=indet role="progressbar" aria-label=label aria-valuemin="0" aria-valuemax="100"
                aria-valuenow=pct.map(|p| p.to_string()) aria-valuetext=txt><i style=width></i></div>
        </div>
    }
}

fn steps_list(s: &UpdateStatus) -> impl IntoView {
    view! {
        <ol class="maj-steps">
            {maj::progress_steps(s).into_iter().map(|(l, st)| {
                let ico = match st { "done" => icon_cls("checkc", "ico-green").into_any(), "run" => icon_cls("refresh", "spin ico-cyan").into_any(), _ => view! { <span class="pt" aria-hidden="true"></span> }.into_any() };
                let etat = match st { "done" => t("terminé"), "run" => t("en cours"), _ => t("à venir") };
                view! { <li class=st>{ico}<span>{l}</span><span class="sr">{format!(" ({etat})")}</span></li> }
            }).collect_view()}
        </ol>
    }
}

fn command_block(cmd: String) -> impl IntoView {
    let c2 = cmd.clone();
    view! {
        <div class="form-row">
            <span class="lbl">{t("Commande à lancer sur ce poste")}</span>
            <div class="cmd-copy"><code class="cmdline">{cmd}</code>
                <button type="button" class="btn btn-ghost btn-sm" on:click=move |_| state::copy_text(&c2)>{icon("copy")}{t("Copier")}</button></div>
        </div>
    }
}

/// Carte de la question « recherche automatique ? » (posée une fois, jamais de recherche sans réponse).
fn consent_card() -> impl IntoView {
    view! {
        <section class="panel consent-card" aria-labelledby="maj-q">
            <div class="head">{icon("refresh")}<h2 id="maj-q">{t("Recherche automatique des mises à jour ?")}</h2></div>
            <div class="body stack-sm">
                <p class="lead">{t("ASK peut vérifier lui-même s'il existe une nouvelle version, au démarrage puis toutes les 24 h. Tant que vous n'avez pas répondu, aucune recherche ne part.")}</p>
                <p class="muted">{privacy()}</p>
            </div>
            <div class="foot">
                <button type="button" class="btn btn-primary" on:click=move |_| spawn_local(state::update_consent(true))>{t("Oui, automatiquement")}</button>
                <button type="button" class="btn btn-ghost" on:click=move |_| spawn_local(state::update_consent(false))>{t("Non, je vérifierai moi-même")}</button>
            </div>
        </section>
    }
}

fn privacy() -> String {
    let v = app().version.with_untracked(|v| v.version.clone());
    tp("Seuls api.github.com, github.com et les serveurs de fichiers de GitHub sont contactés, en HTTPS (port 443). Aucune donnée n'est envoyée, hormis l'en-tête User-Agent « ask/{v} ». Rien n'est installé sans votre clic.", &[("v", if v.is_empty() { "…".into() } else { v })])
}

pub fn view() -> impl IntoView {
    let a = app();
    Effect::new(move |_| {
        if a.route.get() == "maj" {
            spawn_local(state::refresh_update());
        }
    });
    let st = move || a.update.get();
    let config_path = move || a.access.with(|x| x.as_ref().map(|x| x.config_path.clone()).unwrap_or_default());

    let state_panel = move || {
        let Some(s) = st() else {
            return view! { <div class="panel"><div class="body">{progress(t("Lecture…"), String::new(), 30.0)}</div></div> }.into_any();
        };
        let h = maj::headline(&s);
        let act = maj::actions(&s);
        let kind = match h.sev { "ok" => "ok", "warn" => "warn", "ko" => "ko", _ => "" };
        let detail = s.error.as_ref().map(|e| e.detail.clone()).filter(|d| !d.trim().is_empty());
        let latest = s.latest.clone();
        let s_inst = s.clone();
        let restarting = s.step == "restarting";
        let checking = s.step == "checking";
        let last = s.last_check.map(state::fmt_date).unwrap_or_else(|| t("jamais"));
        let installed = if s.os.is_empty() { s.current.clone() } else { format!("{} ({} · {})", s.current, s.os, s.arch) };
        view! {
            <div class="panel">
                <div class="head">{icon("download")}<h2>{t("État")}</h2>
                    <span class="right">{(!s.mode.is_empty()).then(|| view! { <span class="badge">{maj::mode_label(&s.mode)}</span> })}</span></div>
                <div class="body stack-sm">
                    <div role="status" aria-live="polite" aria-atomic="true">
                        {verdict(kind, false, h.icon, h.title, h.text, Vec::new())}
                    </div>
                    {detail.map(|d| view! { <div class="maj-detail"><span class="k">{t("Détail technique")}</span><code class="mono">{d}</code></div> })}
                    {move || (a.restart.get() == "timeout").then(|| view! {
                        <div class="note warn" role="alert"><b>{t("La nouvelle version ne répond pas après 60 s.")}</b>" "
                            {t("Rechargez la page dans un moment ; si l'ancienne version répond, elle a été remise en place.")}
                            " "<button type="button" class="btn-link" on:click=move |_| state::reload()>{t("Recharger la page")}</button></div>
                    })}
                    {act.progress.then(|| progress_bar(&s))}
                    {(act.progress || restarting).then(|| steps_list(&s))}
                    {act.command.clone().map(command_block)}
                    <ul class="spec-list">
                        {row(t("Version installée"), view! { <span class="mono">{installed}</span> })}
                        {row(t("Dernière version publiée"), match &latest {
                            Some(l) if !l.published.is_empty() => format!("{} — {}", l.version, maj::fmt_published(&l.published)),
                            Some(l) => l.version.clone(),
                            None => "—".to_string(),
                        })}
                        {row(t("Dernière recherche"), last)}
                        {row(t("Source"), if s.repo.is_empty() { view! { <span>{t("aucune (rien n'est contacté)")}</span> }.into_any() } else { view! { <span class="mono">{format!("github.com/{}", s.repo)}</span> }.into_any() })}
                    </ul>
                </div>
                <div class="foot">
                    {if checking {
                        busy_btn(t("Recherche…")).into_any()
                    } else {
                        view! { <button type="button" class="btn btn-ghost" disabled=!act.check on:click=move |_| spawn_local(state::update_check())>{icon("refresh")}{t("Rechercher maintenant")}</button> }.into_any()
                    }}
                    {act.page.clone().map(|u| view! {
                        <a class="btn btn-link ext" href=u target="_blank" rel="noopener noreferrer">{t("Page de la version")}" "{icon_cls("ext", "ico-sm")}<span class="sr">{t("(nouvel onglet)")}</span></a>
                    })}
                    <span class="spacer"></span>
                    {act.pkexec.then(|| view! {
                        <button type="button" class="btn btn-outline" on:click=move |_| spawn_local(state::update_pkexec())>{icon("shield")}{t("Installer le paquet")}</button>
                    })}
                    {act.install.then(|| {
                        let v = s_inst.latest_version();
                        view! { <button type="button" class="btn btn-primary" on:click=move |_| confirm_install(&s_inst)>{icon("download")}{tp("Télécharger et installer {v}", &[("v", v)])}</button> }
                    })}
                </div>
            </div>
        }
        .into_any()
    };

    let notes_panel = move || {
        let s = st()?;
        let l = s.latest.clone()?;
        let notes = if l.notes_text.trim().is_empty() { l.notes.clone() } else { l.notes_text.clone() };
        let title = tp("Nouveautés de la version {v}", &[("v", l.version.clone())]);
        Some(view! {
            <div class="panel">
                <div class="head">{icon("list")}<h2>{title.clone()}</h2></div>
                <div class="body">
                    {if notes.trim().is_empty() {
                        view! { <p class="muted">{t("Aucune note de version.")}</p> }.into_any()
                    } else {
                        view! { <div class="maj-notes" tabindex="0" role="region" aria-label=title>{notes}</div> }.into_any()
                    }}
                </div>
            </div>
        })
    };

    let plan_panel = move || {
        let s = st()?;
        if !s.installable || s.busy() || s.step == "ready" || s.step == "done" {
            return None;
        }
        let l = s.latest.clone().unwrap_or_default();
        let steps = maj::install_steps(&s.mode, &l.file, l.size);
        if steps.is_empty() {
            return None;
        }
        let warn = maj::install_warning(&s.mode);
        Some(view! {
            <div class="panel">
                <div class="head">{icon("shield")}<h2>{t("Ce qui va se passer")}</h2></div>
                <div class="body stack-sm">
                    <ol class="maj-plan">{steps.into_iter().map(|x| view! { <li>{x}</li> }).collect_view()}</ol>
                    {(!warn.is_empty()).then(|| view! { <div class="note warn">{warn}</div> })}
                </div>
            </div>
        })
    };

    let auto_panel = move || {
        let s = st()?;
        let on = s.auto();
        let no_source = s.repo.is_empty();
        Some(view! {
            <div class="panel">
                <div class="head">{icon("clock")}<h2>{t("Recherche automatique")}</h2></div>
                <div class="body stack-sm">
                    <label class="sw-row"><span class="switch"><input type="checkbox" prop:checked=on disabled=no_source
                        on:change=move |e| spawn_local(state::update_consent(event_target_checked(&e)))/><span class="slider"></span></span>
                        <span class="t">{t("Rechercher automatiquement au démarrage puis toutes les 24 h")}
                            <small>{if s.consent == "ask" { t("Pas encore choisi : aucune recherche automatique.") } else if on { t("Activée.") } else { t("Désactivée : seulement sur « Rechercher maintenant ».") }}</small></span></label>
                    <p class="muted">{privacy()}</p>
                    <p class="muted">{move || {
                        let p = config_path();
                        if p.is_empty() {
                            t("La source des versions se change seulement dans le fichier de configuration d'ASK, clé update_repo= (vide = aucune source).")
                        } else {
                            tp("La source des versions se change seulement dans le fichier de configuration d'ASK ({p}), clé update_repo= (vide = aucune source).", &[("p", p)])
                        }
                    }}</p>
                </div>
            </div>
        })
    };

    view! {
        <div class="page">
            {page_head("maj", t("Mise à jour"), nothing(),
                t("Version installée et dernière version publiée. Chaque fichier téléchargé est vérifié par son empreinte SHA-256 avant d'être installé.").into_any(), nothing())}
            {move || st().filter(|s| s.ask_consent()).map(|_| consent_card())}
            <div class="cols-2 maj-cols">
                <div class="stack">{state_panel}{plan_panel}</div>
                <div class="stack">{notes_panel}{auto_panel}</div>
            </div>
        </div>
    }
}
