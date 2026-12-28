//! A response body wrapper that forwards frames untouched while enforcing the
//! idle timeout and recording how the stream ended.
//!
//! When the response can carry usage, each frame is also offered to a reader
//! running beside the stream. The offer never waits: if the reader has fallen
//! behind, it is given up on and the request is recorded without usage.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use homebase_api::RequestSummary;
use http_body::{Body, Frame, SizeHint};
use hyper::body::Incoming;
use pin_project_lite::pin_project;
use tokio::sync::{mpsc, oneshot};
use tokio::time::Sleep;

use crate::asked;
use crate::gateway::Gateway;
use crate::limits::Charge;
use crate::metrics::Open;
use crate::rpc;
use crate::usage::{self, Observer, Plan};

/// How many frames may wait for the usage reader before it is given up on.
const TAP_DEPTH: usize = 256;

type BoxError = Box<dyn std::error::Error + Send + Sync>;

#[derive(Debug, thiserror::Error)]
#[error("upstream sent nothing for {0:?}; closing the stream")]
pub struct IdleTimeout(pub Duration);

/// What to report when the stream ends.
pub struct StreamInfo {
    pub summary: RequestSummary,
    pub started: Instant,
    pub gateway: Arc<Gateway>,
    /// The reader of the request, when the request says what it used.
    pub asked: Option<asked::Shared>,
    /// The reader of a call to an MCP server, when its headers did not say
    /// what it was for.
    pub called: Option<rpc::Shared>,
    /// The limits the request is counted under once it has ended.
    pub charge: Option<Arc<Charge>>,
    /// Counts the request as open for as long as its answer is.
    pub _open: Open,
}

/// The stream's side of a usage reader.
pub struct Tap {
    frames: mpsc::Sender<Bytes>,
    done: Option<oneshot::Sender<RequestSummary>>,
    /// Set once a frame could not be handed over; the reader's result is
    /// then incomplete and is discarded.
    lost: Arc<AtomicBool>,
}

impl Tap {
    /// Start a reader for one response. It reports the request, with
    /// whatever usage it found, once the stream has ended.
    pub fn start(plan: Plan, gateway: Arc<Gateway>, charge: Option<Arc<Charge>>) -> Self {
        let (frames, mut incoming) = mpsc::channel::<Bytes>(TAP_DEPTH);
        let (done, ended) = oneshot::channel::<RequestSummary>();
        let lost = Arc::new(AtomicBool::new(false));
        let gave_up = lost.clone();
        tokio::spawn(async move {
            let mut observer = Observer::new(plan);
            while let Some(frame) = incoming.recv().await {
                observer.feed(&frame);
            }
            let Ok(mut summary) = ended.await else {
                return;
            };
            // The request arrives carrying what it asked for; the answer
            // adds what it reported.
            if !gave_up.load(Ordering::Relaxed) {
                summary.usage = usage::combine(summary.usage.take(), observer.finish());
            }
            gateway.finished(summary, charge.as_deref());
        });
        Self {
            frames,
            done: Some(done),
            lost,
        }
    }

    /// Hand the finished request to the reader, which reports it once it has
    /// read what is still queued. Returns the request when there is no
    /// reader left to do that.
    fn finish(&mut self, summary: RequestSummary) -> Option<RequestSummary> {
        match self.done.take() {
            Some(done) => done.send(summary).err(),
            None => Some(summary),
        }
    }

    fn offer(&self, frame: &Bytes) {
        if self.lost.load(Ordering::Relaxed) {
            return;
        }
        // Cloning shares the buffer; nothing is copied on the stream's path.
        if let Err(mpsc::error::TrySendError::Full(_)) = self.frames.try_send(frame.clone()) {
            self.lost.store(true, Ordering::Relaxed);
        }
    }
}

pin_project! {
    /// Passes every frame through exactly as received. Dropping it drops the
    /// upstream body, which is what cancels generation when a client goes away.
    pub struct ObservedBody {
        #[pin]
        inner: Incoming,
        idle: Option<Duration>,
        sleep: Option<Pin<Box<Sleep>>>,
        bytes: u64,
        // The length the upstream declared, when it declared one.
        expected: Option<u64>,
        finished: bool,
        info: StreamInfo,
        tap: Option<Tap>,
    }

    impl PinnedDrop for ObservedBody {
        fn drop(this: Pin<&mut Self>) {
            let this = this.project();
            let mut summary = this.info.summary.clone();
            summary.usage = this.info.asked.as_ref().and_then(asked::read);
            if let Some(called) = &this.info.called {
                rpc::read(called).note(&mut summary);
            }
            summary.bytes = *this.bytes;
            summary.ms = this.info.started.elapsed().as_millis() as u64;
            // With a known Content-Length the server stops polling once it has
            // every byte, so the final `None` may never be observed; and an
            // HTTP/2 upstream does not report end-of-stream until it is
            // polled again. Having every declared byte is complete.
            summary.completed = *this.finished
                || this.inner.is_end_stream()
                || *this.expected == Some(*this.bytes);
            // Said in full when the request is reported; here only for
            // someone following a stream closely.
            tracing::debug!(
                provider = %summary.provider,
                status = summary.status,
                bytes = summary.bytes,
                ms = summary.ms,
                "{}",
                if summary.completed {
                    "stream complete"
                } else {
                    "stream ended early (client disconnected or upstream failed)"
                }
            );
            // With a reader, the reader reports the request once it has
            // read what is still queued; otherwise it is reported here.
            let unread = match this.tap.as_mut() {
                Some(tap) => tap.finish(summary),
                None => Some(summary),
            };
            if let Some(summary) = unread {
                this.info.gateway.finished(summary, this.info.charge.as_deref());
            }
        }
    }
}

impl ObservedBody {
    pub fn new(
        inner: Incoming,
        idle: Option<Duration>,
        info: StreamInfo,
        tap: Option<Tap>,
    ) -> Self {
        let sleep = idle.map(|d| Box::pin(tokio::time::sleep(d)));
        let expected = inner.size_hint().exact();
        Self {
            inner,
            idle,
            sleep,
            bytes: 0,
            expected,
            finished: false,
            info,
            tap,
        }
    }
}

impl Body for ObservedBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = self.project();
        match this.inner.poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    *this.bytes += data.len() as u64;
                    if let Some(tap) = this.tap.as_ref() {
                        tap.offer(data);
                    }
                }
                if let (Some(d), Some(sleep)) = (*this.idle, this.sleep.as_mut()) {
                    sleep.as_mut().reset(tokio::time::Instant::now() + d);
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(e))) => Poll::Ready(Some(Err(e.into()))),
            Poll::Ready(None) => {
                *this.finished = true;
                Poll::Ready(None)
            }
            Poll::Pending => {
                if let (Some(d), Some(sleep)) = (*this.idle, this.sleep.as_mut())
                    && sleep.as_mut().poll(cx).is_ready()
                {
                    return Poll::Ready(Some(Err(IdleTimeout(d).into())));
                }
                Poll::Pending
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gateway::StateLocation;
    use crate::route::SurfaceKind;
    use homebase_api::EventKind;
    use http::{HeaderMap, HeaderValue, Method, StatusCode};

    fn summary() -> RequestSummary {
        RequestSummary {
            provider: "p".into(),
            surface: "openai".into(),
            client: "-".into(),
            method: "POST".into(),
            path: "/v1/chat/completions".into(),
            status: 200,
            bytes: 0,
            ms: 0,
            completed: true,
            usage: None,
            rpc_method: None,
            rpc_name: None,
            remote: None,
        }
    }

    fn json_plan() -> Plan {
        let mut headers = HeaderMap::new();
        headers.insert("content-type", HeaderValue::from_static("application/json"));
        crate::usage::plan(SurfaceKind::OpenAi, &Method::POST, StatusCode::OK, &headers).unwrap()
    }

    async fn reported(gateway: &Gateway) -> RequestSummary {
        let (_, mut events) = gateway.events.subscribe(Some(0));
        // The reader may already have reported.
        if let crate::events::Backlog::Events(past) = gateway.events.subscribe(Some(0)).0 {
            for event in past {
                if let EventKind::RequestFinished(summary) = event.kind {
                    return summary;
                }
            }
        }
        loop {
            if let EventKind::RequestFinished(summary) = events.recv().await.unwrap().kind {
                return summary;
            }
        }
    }

    // One thread: the reader cannot run until the test yields, so the test
    // decides exactly how far behind it is.
    #[tokio::test]
    async fn a_reader_that_falls_behind_is_given_up_on_and_the_request_still_reported() {
        let body = br#"{"model":"m","usage":{"prompt_tokens":3,"completion_tokens":2}}"#;

        let gateway = Gateway::open(Default::default(), StateLocation::Memory).unwrap();
        let mut tap = Tap::start(json_plan(), gateway.clone(), None);
        tap.offer(&Bytes::from_static(body));
        assert!(tap.finish(summary()).is_none());
        drop(tap);
        let usage = reported(&gateway).await.usage.expect("usage was read");
        assert_eq!(
            (usage.input_tokens, usage.output_tokens),
            (Some(3), Some(2))
        );

        // More frames than the reader's queue holds, before it runs at all.
        // What it did get is a complete answer followed by blank space, so
        // only the knowledge that frames are missing keeps it from counting.
        let gateway = Gateway::open(Default::default(), StateLocation::Memory).unwrap();
        let mut tap = Tap::start(json_plan(), gateway.clone(), None);
        tap.offer(&Bytes::from_static(body));
        for _ in 0..TAP_DEPTH - 1 {
            tap.offer(&Bytes::from_static(b" "));
        }
        assert!(!tap.lost.load(Ordering::Relaxed));
        tap.offer(&Bytes::from_static(b" "));
        assert!(tap.lost.load(Ordering::Relaxed));
        assert!(tap.finish(summary()).is_none());
        drop(tap);
        // Reported, and without usage: what was read is not the whole answer.
        let report = reported(&gateway).await;
        assert_eq!(report.status, 200);
        assert_eq!(report.usage, None);
    }
}
