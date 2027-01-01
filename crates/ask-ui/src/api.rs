// SPDX-License-Identifier: AGPL-3.0-or-later
//! Accès à l'API du serveur `ask` : JSON (fetch) et flux Server-Sent Events (EventSource pour les GET,
//! fetch + lecture du corps pour les POST). Même origine, cookie de session `ask_session` envoyé d'office.

use js_sys::{Reflect, Uint8Array};
use serde::de::DeserializeOwned;
use serde_json::Value;
use std::cell::RefCell;
use std::rc::Rc;
use wasm_bindgen::prelude::*;
use wasm_bindgen::JsCast;
use wasm_bindgen_futures::JsFuture;
use web_sys::{AbortController, EventSource, MessageEvent, Request, RequestCredentials, RequestInit, Response};

/// Erreur d'appel : message dans la langue de l'interface, code machine, statut HTTP.
#[derive(Clone, Debug, PartialEq)]
pub struct ApiError {
    pub message: String,
    pub code: String,
    pub status: u16,
}

impl ApiError {
    fn net(e: &JsValue) -> ApiError {
        let m = e.as_string().or_else(|| Reflect::get(e, &"message".into()).ok().and_then(|v| v.as_string())).unwrap_or_else(|| crate::i18n::t("erreur réseau"));
        ApiError { message: format!("{} ({m})", crate::i18n::t("Serveur ASK injoignable")), code: "network".into(), status: 0 }
    }
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

/// Encode une valeur de paramètre d'URL.
pub fn enc(s: &str) -> String {
    String::from(js_sys::encode_uri_component(s))
}

async fn send(method: &str, url: &str, body: Option<&Value>, signal: Option<&web_sys::AbortSignal>) -> Result<Response, ApiError> {
    let init = RequestInit::new();
    init.set_method(method);
    init.set_credentials(RequestCredentials::SameOrigin);
    if let Some(s) = signal {
        init.set_signal(Some(s));
    }
    let headers = web_sys::Headers::new().map_err(|e| ApiError::net(&e))?;
    let _ = headers.set("Accept", "application/json");
    if let Some(b) = body {
        let _ = headers.set("Content-Type", "application/json");
        init.set_body(&JsValue::from_str(&b.to_string()));
    }
    init.set_headers(&headers);
    let req = Request::new_with_str_and_init(url, &init).map_err(|e| ApiError::net(&e))?;
    let win = web_sys::window().ok_or_else(|| ApiError::net(&"window".into()))?;
    let resp: Response = JsFuture::from(win.fetch_with_request(&req)).await.map_err(|e| ApiError::net(&e))?.unchecked_into();
    if resp.status() == 401 {
        crate::state::session_lost();
    }
    Ok(resp)
}

async fn text_of(resp: &Response) -> String {
    match resp.text() {
        Ok(p) => JsFuture::from(p).await.ok().and_then(|v| v.as_string()).unwrap_or_default(),
        Err(_) => String::new(),
    }
}

/// JSON du serveur, textes du moteur dans la langue de l'interface.
fn read(text: &str) -> serde_json::Result<Value> {
    let mut v = serde_json::from_str(text)?;
    crate::i18n::localize(&mut v);
    Ok(v)
}

fn error_of(status: u16, text: &str) -> ApiError {
    let v: Value = read(text).unwrap_or(Value::Null);
    let message = v["error"].as_str().map(str::to_string).unwrap_or_else(|| if text.trim().is_empty() { format!("HTTP {status}") } else { text.trim().chars().take(300).collect() });
    ApiError { message, code: v["code"].as_str().unwrap_or("").to_string(), status }
}

async fn decode<T: DeserializeOwned>(resp: Response) -> Result<T, ApiError> {
    let status = resp.status();
    let text = text_of(&resp).await;
    if !resp.ok() {
        return Err(error_of(status, &text));
    }
    read(&text).and_then(serde_json::from_value).map_err(|e| ApiError { message: crate::i18n::tp("réponse illisible : {e}", &[("e", e.to_string())]), code: "decode".into(), status })
}

pub async fn get<T: DeserializeOwned>(url: &str) -> Result<T, ApiError> {
    decode(send("GET", url, None, None).await?).await
}

pub async fn post<T: DeserializeOwned>(url: &str, body: &Value) -> Result<T, ApiError> {
    decode(send("POST", url, Some(body), None).await?).await
}

/// `{"ok": "message"}` → message.
pub async fn post_ok(url: &str, body: &Value) -> Result<String, ApiError> {
    let v: Value = post(url, body).await?;
    Ok(match &v["ok"] {
        Value::String(s) => s.clone(),
        _ => String::new(),
    })
}

/// Requête longue annulable (AbortController) : `Abort::abort()` interrompt le fetch en cours.
#[derive(Clone)]
pub struct Abort(Rc<AbortController>);

impl Abort {
    pub fn new() -> Abort {
        Abort(Rc::new(AbortController::new().expect("AbortController")))
    }
    pub fn abort(&self) {
        self.0.abort();
    }
    pub fn signal(&self) -> web_sys::AbortSignal {
        self.0.signal()
    }
}

impl Default for Abort {
    fn default() -> Self {
        Abort::new()
    }
}

pub async fn get_abortable<T: DeserializeOwned>(url: &str, ab: &Abort) -> Result<T, ApiError> {
    decode(send("GET", url, None, Some(&ab.signal())).await?).await
}

pub async fn post_abortable<T: DeserializeOwned>(url: &str, body: &Value, ab: &Abort) -> Result<T, ApiError> {
    decode(send("POST", url, Some(body), Some(&ab.signal())).await?).await
}

pub fn is_abort(e: &ApiError) -> bool {
    e.code == "network" && (e.message.contains("abort") || e.message.contains("Abort"))
}

// ───────────────────────────────────────────── Flux SSE

/// Événement d'un flux : nom (`start`, `reply`, `hop`, `line`, `done`, `error`, `end`…) et données JSON.
/// Le flux se termine toujours par un événement `end` (émis aussi en cas de coupure réseau ou d'arrêt).
pub type OnEvent = Rc<dyn Fn(&str, Value)>;

/// Flux en cours : `stop()` ferme la connexion (le serveur arrête la tâche dès qu'il ne peut plus écrire).
#[derive(Clone)]
pub struct Stream {
    inner: Rc<RefCell<StreamInner>>,
}

struct StreamInner {
    es: Option<EventSource>,
    abort: Option<Abort>,
    closures: Vec<Closure<dyn FnMut(web_sys::Event)>>,
    ended: bool,
    on: OnEvent,
}

impl Stream {
    fn new(on: OnEvent) -> Stream {
        Stream { inner: Rc::new(RefCell::new(StreamInner { es: None, abort: None, closures: Vec::new(), ended: false, on })) }
    }

    /// Ferme le flux et émet `end` (une seule fois).
    pub fn stop(&self) {
        self.finish(true);
    }

    fn finish(&self, emit_stopped: bool) {
        let (on, was) = {
            let mut i = self.inner.borrow_mut();
            let was = i.ended;
            i.ended = true;
            if let Some(es) = i.es.take() {
                es.close();
            }
            if let Some(a) = i.abort.take() {
                a.abort();
            }
            (i.on.clone(), was)
        };
        if !was {
            if emit_stopped {
                on("stopped", Value::Null);
            }
            on("end", Value::Null);
        }
        // Les fermetures JS restent vivantes tant que `Stream` existe ; on les libère quand il n'y a plus d'appel en cours.
        let s = self.clone();
        wasm_bindgen_futures::spawn_local(async move {
            s.inner.borrow_mut().closures.clear();
        });
    }

    pub fn ended(&self) -> bool {
        self.inner.borrow().ended
    }

    fn emit(&self, name: &str, v: Value) {
        if self.inner.borrow().ended {
            return;
        }
        let on = self.inner.borrow().on.clone();
        if name == "end" {
            self.finish(false);
        } else {
            on(name, v);
        }
    }
}

/// Flux GET par EventSource. `events` : noms des événements attendus (en plus de `line`, `error`, `end`).
pub fn sse(url: &str, events: &[&str], on: OnEvent) -> Stream {
    let st = Stream::new(on);
    let es = match EventSource::new(url) {
        Ok(es) => es,
        Err(e) => {
            st.emit("error", serde_json::json!({ "error": ApiError::net(&e).message, "code": "network" }));
            st.emit("end", Value::Null);
            return st;
        }
    };
    let mut names: Vec<String> = events.iter().map(|s| s.to_string()).collect();
    for n in ["line", "end"] {
        if !names.iter().any(|x| x == n) {
            names.push(n.to_string());
        }
    }
    let mut closures = Vec::new();
    for name in names {
        let s2 = st.clone();
        let n2 = name.clone();
        let cb = Closure::<dyn FnMut(web_sys::Event)>::new(move |ev: web_sys::Event| {
            let data = ev.dyn_ref::<MessageEvent>().and_then(|m| m.data().as_string()).unwrap_or_default();
            let v: Value = read(&data).unwrap_or(Value::Null);
            s2.emit(&n2, v);
        });
        let _ = es.add_event_listener_with_callback(&name, cb.as_ref().unchecked_ref());
        closures.push(cb);
    }
    // `error` : soit l'événement envoyé par le serveur (données JSON), soit une coupure de connexion.
    let s3 = st.clone();
    let cb = Closure::<dyn FnMut(web_sys::Event)>::new(move |ev: web_sys::Event| {
        match ev.dyn_ref::<MessageEvent>().and_then(|m| m.data().as_string()) {
            Some(data) => {
                let v: Value = read(&data).unwrap_or(Value::Null);
                s3.emit("error", v);
            }
            None => {
                s3.emit("error", serde_json::json!({ "error": crate::i18n::t("Connexion au flux perdue."), "code": "network" }));
                s3.emit("end", Value::Null);
            }
        }
    });
    let _ = es.add_event_listener_with_callback("error", cb.as_ref().unchecked_ref());
    closures.push(cb);
    {
        let mut i = st.inner.borrow_mut();
        i.es = Some(es);
        i.closures = closures;
    }
    st
}

/// Découpe un tampon SSE en événements complets ; renvoie ce qui reste.
pub fn parse_sse(buf: &str) -> (Vec<(String, String)>, String) {
    let norm = buf.replace("\r\n", "\n");
    let mut out = Vec::new();
    let mut rest = norm.as_str();
    while let Some(pos) = rest.find("\n\n") {
        let block = &rest[..pos];
        rest = &rest[pos + 2..];
        let mut name = "message".to_string();
        let mut data = Vec::new();
        for line in block.lines() {
            if let Some(v) = line.strip_prefix("event:") {
                name = v.trim().to_string();
            } else if let Some(v) = line.strip_prefix("data:") {
                data.push(v.strip_prefix(' ').unwrap_or(v).to_string());
            }
        }
        if !data.is_empty() || name != "message" {
            out.push((name, data.join("\n")));
        }
    }
    (out, rest.to_string())
}

/// Flux POST (corps JSON) lu par fetch : même protocole d'événements que `sse`.
pub fn post_sse(url: &str, body: Value, on: OnEvent) -> Stream {
    let st = Stream::new(on);
    let ab = Abort::new();
    st.inner.borrow_mut().abort = Some(ab.clone());
    let url = url.to_string();
    let s2 = st.clone();
    wasm_bindgen_futures::spawn_local(async move {
        let resp = match send("POST", &url, Some(&body), Some(&ab.signal())).await {
            Ok(r) => r,
            Err(e) => {
                if !s2.ended() {
                    s2.emit("error", serde_json::json!({ "error": e.message, "code": e.code }));
                }
                s2.emit("end", Value::Null);
                return;
            }
        };
        if !resp.ok() {
            let status = resp.status();
            let e = error_of(status, &text_of(&resp).await);
            s2.emit("error", serde_json::json!({ "error": e.message, "code": e.code }));
            s2.emit("end", Value::Null);
            return;
        }
        let Some(body) = resp.body() else {
            s2.emit("end", Value::Null);
            return;
        };
        let reader: web_sys::ReadableStreamDefaultReader = match body.get_reader().dyn_into() {
            Ok(r) => r,
            Err(_) => {
                s2.emit("end", Value::Null);
                return;
            }
        };
        let decoder = web_sys::TextDecoder::new().expect("TextDecoder");
        let mut buf = String::new();
        loop {
            if s2.ended() {
                let _ = reader.cancel();
                return;
            }
            let chunk = match JsFuture::from(reader.read()).await {
                Ok(c) => c,
                Err(_) => break,
            };
            if Reflect::get(&chunk, &"done".into()).ok().and_then(|v| v.as_bool()).unwrap_or(true) {
                break;
            }
            let value = Reflect::get(&chunk, &"value".into()).unwrap_or(JsValue::UNDEFINED);
            let arr: Uint8Array = value.unchecked_into();
            let opts = web_sys::TextDecodeOptions::new();
            opts.set_stream(true);
            let text = decoder.decode_with_js_u8_array_and_options(&arr, &opts).unwrap_or_default();
            buf.push_str(&text);
            let (events, rest) = parse_sse(&buf);
            buf = rest;
            for (name, data) in events {
                let v: Value = read(&data).unwrap_or(Value::Null);
                s2.emit(&name, v);
            }
        }
        s2.emit("end", Value::Null);
    });
    st
}

/// Message d'erreur d'un événement `error` d'un flux.
pub fn stream_error(v: &Value) -> String {
    v["error"].as_str().map(str::to_string).unwrap_or_else(|| crate::i18n::t("Erreur inconnue."))
}
