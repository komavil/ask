// SPDX-License-Identifier: AGPL-3.0-or-later
//! Composants communs : icônes du jeu SVG embarqué, en-tête de page, groupe de boutons, saisie en puces,
//! verdicts, états vides, console, progression, graphes zoomables.

use crate::i18n::t;
use crate::state;
use leptos::html;
use leptos::prelude::*;

/// Icône du jeu de symboles (`<symbol id="i-…">` de `index.html`), trait 1,6, `currentColor`.
pub fn icon(name: &'static str) -> impl IntoView {
    view! { <svg class="ico" aria-hidden="true" inner_html=format!("<use href=\"#i-{name}\"></use>")></svg> }
}

pub fn icon_cls(name: &'static str, class: &'static str) -> impl IntoView {
    view! { <svg class=format!("ico {class}") aria-hidden="true" inner_html=format!("<use href=\"#i-{name}\"></use>")></svg> }
}

/// Icône dont le nom change (signal).
pub fn icon_dyn(name: impl Fn() -> String + Send + Sync + 'static, class: &'static str) -> impl IntoView {
    view! { <svg class=format!("ico {class}") aria-hidden="true" inner_html=move || format!("<use href=\"#i-{}\"></use>", name())></svg> }
}

/// En-tête de page : fil d'Ariane (groupe de la barre latérale), titre, badge, sous-titre, actions à droite.
pub fn page_head(view_id: &'static str, title: String, badge: AnyView, sub: AnyView, actions: AnyView) -> impl IntoView {
    let group = state::nav_group(view_id);
    view! {
        <div class="page-head">
            <div>
                {(!group.is_empty()).then(|| view! { <div class="breadcrumb">{t(group)}</div> })}
                <h1>{title}" "{badge}</h1>
                <div class="sub">{sub}</div>
            </div>
            <div class="actions">{actions}</div>
        </div>
    }
}

pub fn badge_exp() -> AnyView {
    view! { <span class="badge violet">{t("Expérimental")}</span> }.into_any()
}

pub fn badge_new() -> AnyView {
    view! { <span class="badge cyan">{t("Nouveau")}</span> }.into_any()
}

pub fn nothing() -> AnyView {
    ().into_any()
}

/// Groupe de boutons à bascule (un seul choix).
pub fn btn_group(aria: String, options: Vec<(String, String)>, sel: RwSignal<String>) -> impl IntoView {
    view! {
        <div class="btn-group" role="group" aria-label=aria>
            {options.into_iter().map(|(v, l)| {
                let v2 = v.clone();
                view! { <button type="button" aria-pressed=move || (sel.get() == v).to_string() on:click=move |_| sel.set(v2.clone())>{l}</button> }
            }).collect_view()}
        </div>
    }
}

/// Saisie en puces (cibles, switchs) : Entrée, virgule, espace ou perte du focus valident ; Retour arrière
/// sur un champ vide retire la dernière puce. `check` signale les puces invalides.
pub fn chips(list: RwSignal<Vec<String>>, aria: String, check: fn(&str) -> bool, id: &'static str) -> impl IntoView {
    let text = RwSignal::new(String::new());
    let commit = move || {
        let raw = text.get_untracked();
        let items: Vec<String> = raw.split([',', ';', ' ', '\n']).map(str::trim).filter(|s| !s.is_empty()).map(str::to_string).collect();
        if !items.is_empty() {
            list.update(|l| {
                for i in items {
                    if !l.contains(&i) {
                        l.push(i);
                    }
                }
            });
        }
        text.set(String::new());
    };
    view! {
        <div class="chips-input">
            <For each=move || list.get() key=|s| s.clone() let:item>
                {
                    let bad = !check(&item);
                    let it2 = item.clone();
                    let lbl = format!("{} {}", t("Retirer"), item);
                    view! {
                        <span class="chip" class:bad=bad title={move || if bad { t("Saisie invalide") } else { String::new() }}>{item.clone()}
                            <button type="button" aria-label=lbl on:click=move |_| list.update(|l| l.retain(|x| x != &it2))>{icon_cls("x", "ico-sm")}</button>
                        </span>
                    }
                }
            </For>
            <input id=id aria-label=aria autocomplete="off" spellcheck="false" prop:value=move || text.get()
                on:input=move |e| {
                    let v = event_target_value(&e);
                    if v.ends_with([',', ';', ' ']) { text.set(v); commit(); } else { text.set(v); }
                }
                on:keydown=move |e: leptos::ev::KeyboardEvent| {
                    if e.key() == "Enter" { e.prevent_default(); commit(); }
                    else if e.key() == "Backspace" && text.get_untracked().is_empty() { list.update(|l| { l.pop(); }); }
                }
                on:blur=move |_| commit()/>
        </div>
    }
}

/// Bloc verdict (grand ou `sm`) : sévérité `ok|warn|ko|info`, icône, titre, texte, faits.
pub fn verdict(kind: &'static str, small: bool, ico: &'static str, title: String, text: String, facts: Vec<(String, String)>) -> impl IntoView {
    let cls = format!("verdict {kind}{}", if small { " sm" } else { "" });
    view! {
        <div class=cls>
            <div class="v-ico">{icon(ico)}</div>
            <div>
                <h3>{title}</h3>
                {(!text.is_empty()).then(|| view! { <p>{text}</p> })}
                {(!facts.is_empty()).then(|| view! {
                    <div class="facts">{facts.into_iter().map(|(k, v)| view! { <span>{k}" "<b>{v}</b></span> }).collect_view()}</div>
                })}
            </div>
        </div>
    }
}

/// État vide d'un panneau.
pub fn empty(ico: &'static str, title: String, text: String, actions: AnyView) -> impl IntoView {
    view! {
        <div class="vide">{icon(ico)}<b>{title}</b><p>{text}</p>{actions}</div>
    }
}

/// Note d'erreur.
pub fn err_note(msg: String) -> impl IntoView {
    view! { <div class="note err" role="alert"><b>{t("Échec.")}</b>" "{msg}</div> }
}

/// Barre de progression.
pub fn progress(label: String, value: String, pct: f64) -> impl IntoView {
    view! {
        <div class="progress"><div class="lbl"><span>{label}</span><b>{value}</b></div>
            <div class="track"><i style=format!("width:{:.0}%", pct.clamp(0.0, 100.0))></i></div></div>
    }
}

/// Ligne de console : (classe `ok|warn|err|meta|dim|""`, texte).
pub type Line = (&'static str, String);

/// Classe d'une ligne de sortie de commande (succès, avertissement, erreur).
pub fn line_class(s: &str) -> &'static str {
    let l = s.to_ascii_lowercase();
    if l.starts_with("ok:") || l.contains("terminée") || l.contains("successful") || l.contains("réussi") || l.contains("passed test") {
        "ok"
    } else if l.contains("erreur") || l.contains("error") || l.starts_with("fatal") || l.contains("failed") || l.contains("échec") || l.contains("unreachable=1") {
        "err"
    } else if l.starts_with("changed:") || l.contains("warning") || l.contains("avertissement") {
        "warn"
    } else {
        ""
    }
}

/// Console : défilement automatique vers le bas si `follow`.
pub fn console(lines: RwSignal<Vec<Line>>, follow: RwSignal<bool>, style: &'static str, cursor: Signal<bool>) -> impl IntoView {
    let node = NodeRef::<html::Div>::new();
    Effect::new(move |_| {
        lines.track();
        if follow.get() {
            if let Some(el) = node.get() {
                el.set_scroll_top(el.scroll_height());
            }
        }
    });
    view! {
        <div class="console" style=style node_ref=node role="log" aria-live="polite">
            {move || {
                let v = lines.get();
                let n = v.len();
                v.into_iter().enumerate().map(|(i, (c, s))| {
                    let last = i + 1 == n;
                    view! { <span class=format!("l {c}")>{s}{(last && cursor.get()).then(|| view! { <span class="cursor"></span> })}</span> }
                }).collect_view()
            }}
        </div>
    }
}

/// Graphe SVG zoomable (molette, boutons) et déplaçable (glisser). `content` = intérieur du SVG,
/// `base` = viewBox de départ (x, y, w, h).
pub fn zoom_graph(content: Signal<String>, base: Signal<(f64, f64, f64, f64)>, aria: Signal<String>, extra_style: &'static str) -> impl IntoView {
    let vb = RwSignal::new(base.get_untracked());
    Effect::new(move |_| vb.set(base.get()));
    let drag = RwSignal::new(None::<(f64, f64, (f64, f64, f64, f64), f64)>);
    let node = NodeRef::<html::Div>::new();
    let zoom = move |f: f64, cx: f64, cy: f64| {
        vb.update(|(x, y, w, h)| {
            let (bw, _) = (base.get_untracked().2, 0.0);
            let nw = (*w * f).clamp(bw / 12.0, bw * 3.0);
            let k = nw / *w;
            let nh = *h * k;
            *x += (*w - nw) * cx;
            *y += (*h - nh) * cy;
            *w = nw;
            *h = nh;
        })
    };
    view! {
        <div class="graph-wrap pan" class:dragging=move || drag.get().is_some() node_ref=node style=extra_style
            on:wheel=move |e: leptos::ev::WheelEvent| {
                e.prevent_default();
                let (cx, cy) = node.get().map(|el| {
                    let r = el.get_bounding_client_rect();
                    (((e.client_x() as f64 - r.left()) / r.width()).clamp(0.0, 1.0), ((e.client_y() as f64 - r.top()) / r.height()).clamp(0.0, 1.0))
                }).unwrap_or((0.5, 0.5));
                zoom(if e.delta_y() > 0.0 { 1.15 } else { 1.0 / 1.15 }, cx, cy);
            }
            on:pointerdown=move |e: leptos::ev::PointerEvent| {
                let w = node.get().map(|el| el.get_bounding_client_rect().width()).unwrap_or(1.0);
                drag.set(Some((e.client_x() as f64, e.client_y() as f64, vb.get_untracked(), w)));
            }
            on:pointermove=move |e: leptos::ev::PointerEvent| {
                if let Some((sx, sy, (x, y, w, h), pw)) = drag.get_untracked() {
                    let k = w / pw.max(1.0);
                    vb.set((x - (e.client_x() as f64 - sx) * k, y - (e.client_y() as f64 - sy) * k, w, h));
                }
            }
            on:pointerup=move |_| drag.set(None)
            on:pointerleave=move |_| drag.set(None)>
            <svg viewBox=move || { let (x, y, w, h) = vb.get(); format!("{x:.2} {y:.2} {w:.2} {h:.2}") } role="img" aria-label=move || aria.get()
                style=move || { let (_, _, w, h) = base.get(); format!("aspect-ratio:{w:.3}/{h:.3}") }
                inner_html=move || content.get()></svg>
            <div class="graph-tools">
                <button type="button" class="icon-btn sm" aria-label=t("Zoom avant") title=t("Zoom avant") on:click=move |_| zoom(1.0 / 1.3, 0.5, 0.5)>{icon("zin")}</button>
                <button type="button" class="icon-btn sm" aria-label=t("Zoom arrière") title=t("Zoom arrière") on:click=move |_| zoom(1.3, 0.5, 0.5)>{icon("zout")}</button>
                <button type="button" class="icon-btn sm" aria-label=t("Recadrer") title=t("Recadrer") on:click=move |_| vb.set(base.get_untracked())>{icon("fit")}</button>
            </div>
        </div>
    }
}

/// Bouton « Exemple » (données de démonstration).
pub fn example_btn(on: impl Fn() + 'static) -> impl IntoView {
    view! { <button type="button" class="btn btn-ghost" on:click=move |_| on()>{icon("flask")}{t("Exemple")}</button> }
}

/// Bouton principal « en cours » (désactivé, icône qui tourne).
pub fn busy_btn(label: String) -> impl IntoView {
    view! { <button type="button" class="btn btn-primary" disabled>{icon_cls("refresh", "spin")}{label}</button> }
}

/// `<option>` d'une liste déroulante.
pub fn opt(value: String, label: String, selected: bool) -> impl IntoView {
    view! { <option value=value selected=selected>{label}</option> }
}

/// Libellé de sévérité (pastille + texte) du diagnostic.
pub fn sev_view(sev: &str) -> AnyView {
    let (ic, lb, cl) = match sev {
        "ok" => ("checkc", t("OK"), "ok-t"),
        "warn" => ("alert", t("À surveiller"), "warn-t"),
        "ko" | "error" => ("xc", t("Problème"), "ko-t"),
        "run" => ("refresh", t("En cours…"), "warn-t"),
        _ => ("minusc", t("Non vérifié"), ""),
    };
    if sev == "run" {
        view! { <span class=format!("sev {cl}")>{icon_cls(ic, "spin")}{lb}</span> }.into_any()
    } else {
        view! { <span class=format!("sev {cl}")>{icon(ic)}{lb}</span> }.into_any()
    }
}

/// Champ mot de passe / communauté SNMP réutilisé par plusieurs écrans (mémorisé pour la session de la page).
pub fn community_input(id: &'static str, sig: RwSignal<String>) -> impl IntoView {
    view! {
        <div class="form-row"><label for=id>{t("Communauté")}</label>
            <input id=id class="input mono w-sm" type="password" autocomplete="off" prop:value=move || sig.get() on:input=move |e| sig.set(event_target_value(&e))/></div>
    }
}

/// Conteneur d'infobulles : tout élément SVG portant `data-tip="Titre|clé:valeur|…"` (ou `|!texte` pour une
/// ligne libre) affiche une infobulle au survol.
pub fn tip_wrap(inner: AnyView) -> impl IntoView {
    let tip = RwSignal::new(None::<(f64, f64, String)>);
    let on_move = move |e: leptos::ev::MouseEvent| {
        use wasm_bindgen::JsCast;
        let mut el = e.target().and_then(|x| x.dyn_into::<web_sys::Element>().ok());
        let mut data = None;
        for _ in 0..4 {
            let Some(cur) = el else { break };
            if let Some(d) = cur.get_attribute("data-tip") {
                data = Some(d);
                break;
            }
            el = cur.parent_element();
        }
        match (data, e.current_target().and_then(|x| x.dyn_into::<web_sys::Element>().ok())) {
            (Some(d), Some(wrap)) => {
                let r = wrap.get_bounding_client_rect();
                let x = (e.client_x() as f64 - r.left() + 14.0).min(r.width() - 240.0).max(0.0);
                tip.set(Some((x, e.client_y() as f64 - r.top() + 12.0, d)));
            }
            _ => tip.set(None),
        }
    };
    view! {
        <div style="position:relative" on:mousemove=on_move on:mouseleave=move |_| tip.set(None)>
            {inner}
            {move || tip.get().map(|(x, y, d)| {
                let mut parts = d.split('|');
                let title = parts.next().unwrap_or("").to_string();
                let rows: Vec<String> = parts.map(str::to_string).collect();
                view! { <div class="svg-tip graph-tip" style=format!("left:{x:.0}px;top:{y:.0}px")><b>{title}</b>
                    {rows.into_iter().map(|r| match r.strip_prefix('!') {
                        Some(free) => {
                            let (cls, txt) = match free.split_once(':') { Some(("ko", x)) => ("color:#eda193", x.to_string()), Some(("warn", x)) => ("color:#ffb38a", x.to_string()), _ => ("", free.to_string()) };
                            view! { <div style=cls>{txt}</div> }.into_any()
                        }
                        None => {
                            let (k, v) = r.split_once(':').map(|(a, b)| (a.to_string(), b.to_string())).unwrap_or((r.clone(), String::new()));
                            view! { <div class="r"><span>{k}</span><span>{v}</span></div> }.into_any()
                        }
                    }).collect_view()}</div> }
            })}
        </div>
    }
}
