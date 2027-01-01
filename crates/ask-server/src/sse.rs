// SPDX-License-Identifier: AGPL-3.0-or-later
//! Pont entre un traitement bloquant (qui émet via `ask_core::stream::Sink`)
//! et une réponse Server-Sent Events.
//!
//! Le producteur tourne dans un thread bloquant borné (jeton de la file de
//! travaux). Canal borné : si le client ne lit plus pendant 30 s, il est
//! considéré parti et le traitement s'arrête. Chaque flux se termine par un
//! événement `end` (le client doit alors fermer son `EventSource`, sinon le
//! navigateur se reconnecte) ; une erreur produit `error {error, code}`.

use ask_core::stream::Sink;
use axum::response::sse::{Event, KeepAlive, KeepAliveStream, Sse};
use futures_util::Stream;
use serde_json::{json, Value};
use std::convert::Infallible;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, OwnedSemaphorePermit};

const CHANNEL: usize = 256;
const SLOW_CLIENT: Duration = Duration::from_secs(30);

pub struct ChannelSink {
    tx: mpsc::Sender<Event>,
    gone: bool,
}

impl Sink for ChannelSink {
    fn emit(&mut self, event: &str, data: Value) -> bool {
        if self.gone {
            return false;
        }
        let mut ev = Event::default().event(event).data(ask_msg::wire(data).to_string());
        let start = Instant::now();
        loop {
            match self.tx.try_send(ev) {
                Ok(()) => return true,
                Err(mpsc::error::TrySendError::Closed(_)) => break,
                Err(mpsc::error::TrySendError::Full(back)) => {
                    if start.elapsed() > SLOW_CLIENT {
                        break;
                    }
                    ev = back;
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
        }
        self.gone = true;
        false
    }
}

type BoxStream = std::pin::Pin<Box<dyn Stream<Item = Result<Event, Infallible>> + Send>>;
pub type SseStream = Sse<KeepAliveStream<BoxStream>>;

/// Lance `f` dans un thread bloquant et renvoie le flux SSE correspondant.
pub fn spawn(permit: OwnedSemaphorePermit, f: impl FnOnce(&mut dyn Sink) -> ask_core::Result<()> + Send + 'static) -> SseStream {
    let (tx, mut rx) = mpsc::channel::<Event>(CHANNEL);
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let mut sink = ChannelSink { tx, gone: false };
        if let Err(e) = f(&mut sink) {
            sink.emit("error", json!({ "error": e.message, "code": e.code() }));
        }
        sink.emit("end", json!({}));
    });
    let stream = futures_util::stream::poll_fn(move |cx| rx.poll_recv(cx).map(|o| o.map(Ok)));
    Sse::new(Box::pin(stream) as BoxStream).keep_alive(KeepAlive::default())
}
