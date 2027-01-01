// SPDX-License-Identifier: AGPL-3.0-or-later
//! Briques communes de l'API : état partagé, erreurs JSON uniformes,
//! extracteurs qui renvoient des erreurs JSON, exécution bornée des travaux.

use crate::auth::Auth;
use ask_core::{msg, Error, ErrorKind, Msg};
use axum::extract::{FromRequest, FromRequestParts, Request};
use axum::http::request::Parts;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::de::DeserializeOwned;
use serde::Serialize;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Mutex, OwnedMutexGuard, OwnedSemaphorePermit, Semaphore};

/// Travaux bloquants simultanés (requêtes JSON longues + flux en direct).
pub const MAX_JOBS: usize = 32;

#[derive(Clone)]
pub struct AppState {
    pub auth: Arc<Auth>,
    pub jobs: Arc<Semaphore>,
    pub locks: Arc<Locks>,
    pub listen: Listen,
}

/// Mode d'écoute (écran « Accès et sécurité »).
#[derive(Clone, Copy, Debug)]
pub struct Listen {
    pub lan: bool,
    pub port: u16,
}

/// Verrous « un seul à la fois » (ports privilégiés, scans lourds, mises à jour).
#[derive(Default)]
pub struct Locks {
    pub snmpscan: Arc<Mutex<()>>,
    pub loopcheck: Arc<Mutex<()>>,
    pub dhcp: Arc<Mutex<()>>,
    pub dbupdate: Arc<Mutex<()>>,
    pub deploy: Arc<Mutex<()>>,
    pub system: Arc<Mutex<()>>,
}

impl AppState {
    pub fn new(auth: Auth) -> AppState {
        AppState { auth: Arc::new(auth), jobs: Arc::new(Semaphore::new(MAX_JOBS)), locks: Arc::new(Locks::default()), listen: Listen { lan: false, port: 8137 } }
    }

    pub fn with_listen(mut self, lan: bool, port: u16) -> AppState {
        self.listen = Listen { lan, port };
        self
    }

    pub fn permit(&self) -> Result<OwnedSemaphorePermit, ApiError> {
        self.jobs.clone().try_acquire_owned().map_err(|_| ApiError::busy(msg!("srv.busy")))
    }
}

pub fn exclusive(lock: &Arc<Mutex<()>>, what: Msg) -> Result<OwnedMutexGuard<()>, ApiError> {
    lock.clone().try_lock_owned().map_err(|_| ApiError::conflict(msg!("srv.running", what = what)))
}

/// Erreur d'API : `{"error": message, "code": code}` + statut HTTP.
#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: Msg,
}

impl ApiError {
    pub fn busy(m: impl Into<Msg>) -> Self {
        ApiError { status: StatusCode::SERVICE_UNAVAILABLE, code: "busy", message: m.into() }
    }
    pub fn conflict(m: impl Into<Msg>) -> Self {
        ApiError { status: StatusCode::CONFLICT, code: "conflict", message: m.into() }
    }
    pub fn unauthorized() -> Self {
        ApiError { status: StatusCode::UNAUTHORIZED, code: "unauthorized", message: msg!("srv.auth") }
    }
}

impl From<Error> for ApiError {
    fn from(e: Error) -> Self {
        let status = match e.kind {
            ErrorKind::Invalid => StatusCode::BAD_REQUEST,
            ErrorKind::Forbidden => StatusCode::FORBIDDEN,
            ErrorKind::Unsupported => StatusCode::NOT_IMPLEMENTED,
            ErrorKind::NotFound => StatusCode::NOT_FOUND,
            ErrorKind::Timeout => StatusCode::GATEWAY_TIMEOUT,
            ErrorKind::Failed => StatusCode::BAD_GATEWAY,
        };
        ApiError { status, code: e.code(), message: e.message }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(serde_json::json!({ "error": self.message, "code": self.code }))).into_response()
    }
}

/// Réponse JSON : chaque message du moteur part en texte français et en code + valeurs (voir `ask_msg::wire`).
pub struct Json<T>(pub T);

impl<T: Serialize> IntoResponse for Json<T> {
    fn into_response(self) -> Response {
        match serde_json::to_value(self.0) {
            Ok(v) => axum::Json(ask_msg::wire(v)).into_response(),
            Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        }
    }
}

pub type ApiResult<T> = Result<T, ApiError>;

/// Corps JSON ; rejet → 400 JSON.
pub struct ApiJson<T>(pub T);

impl<S: Send + Sync, T: DeserializeOwned> FromRequest<S> for ApiJson<T> {
    type Rejection = ApiError;
    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        axum::Json::<T>::from_request(req, state).await.map(|axum::Json(v)| ApiJson(v)).map_err(|r| ApiError::from(Error::invalid(r.body_text())))
    }
}

/// Paramètres de requête ; rejet → 400 JSON.
pub struct ApiQuery<T>(pub T);

impl<S: Send + Sync, T: DeserializeOwned> FromRequestParts<S> for ApiQuery<T> {
    type Rejection = ApiError;
    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        axum::extract::Query::<T>::from_request_parts(parts, state)
            .await
            .map(|axum::extract::Query(v)| ApiQuery(v))
            .map_err(|r| ApiError::from(Error::invalid(r.body_text())))
    }
}

/// Exécute `f` dans un thread bloquant borné, avec délai de réponse.
/// Au-delà du délai : 504 (le travail se termine seul : chaque fonction du
/// cœur a ses propres délais et garde son jeton jusqu'au bout).
pub async fn job<T, F>(st: &AppState, timeout: Duration, f: F) -> ApiResult<Json<T>>
where
    T: Serialize + Send + 'static,
    F: FnOnce() -> ask_core::Result<T> + Send + 'static,
{
    let permit = st.permit()?;
    let h = tokio::task::spawn_blocking(move || {
        let _p = permit;
        f()
    });
    match tokio::time::timeout(timeout, h).await {
        Err(_) => Err(Error::timeout(msg!("srv.timeout")).into()),
        Ok(Err(_)) => Err(Error::failed(msg!("srv.internal")).into()),
        Ok(Ok(r)) => r.map(Json).map_err(ApiError::from),
    }
}
