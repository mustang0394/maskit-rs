//! 一个代理调用一个上下文。流式响应在 handler 返回之后仍要继续关联事件。
use super::SharedState;
use crate::store::{
    db::{requests::RequestSummary, EventStore},
    events::{now_secs, Event, EventType},
    usage::RequestUsage,
};
use axum::{body::Body, extract::Request, response::Response};
use hyper::body::{Body as HttpBody, Bytes, Frame, SizeHint};
use std::{
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::Instant,
};

#[derive(Clone)]
struct ContextData {
    store: Arc<EventStore>,
    summary: Arc<Mutex<RequestSummary>>,
    start: Instant,
}

tokio::task_local! { static CURRENT: ContextData; }

pub(super) fn record_usage(usage: RequestUsage) {
    let _ = CURRENT.try_with(|ctx| {
        ctx.summary.lock().unwrap().usage = Some(usage);
    });
}

/// 在总线分配事件 ID 后关联，避免通过路径、时间或相邻行猜测。
pub(super) fn record_event(ev: &Event) {
    let _ = CURRENT.try_with(|ctx| {
        let mut row = ctx.summary.lock().unwrap();
        row.event_ids.push(ev.id);
        if !ev.model.is_empty() {
            row.model.clone_from(&ev.model);
        }
        if !ev.protocol.is_empty() {
            row.protocol.clone_from(&ev.protocol);
        }
        row.request_bytes = row.request_bytes.max(ev.req_bytes as u64);
        row.mask_ms = row.mask_ms.or(ev.mask_ms);
        row.warning_count += ev.warned as u64 + u64::from(ev.unknown_shape);
        match ev.event_type {
            EventType::Restore => {
                row.restore_count = ev.restored as u64;
                row.unresolved_count = ev.unresolved as u64;
                if ev.restore_status == "blocked" {
                    row.state = "blocked".into();
                }
            }
            EventType::ScanWarn | EventType::CmdHit => row.warning_count += 1,
            EventType::Err => {
                if row.action.is_empty() {
                    row.action = "ERR".into();
                }
                row.state = "failed".into();
            }
            action => {
                row.action = action.as_str().into();
                if action == EventType::Block {
                    row.state = "blocked".into();
                }
                if action == EventType::Mask {
                    row.mask_count = ev.count as u64;
                }
                if action != EventType::Block {
                    ctx.store.enqueue_request(row.clone());
                }
            }
        }
    });
}

pub(super) fn upstream_send() {
    let _ = CURRENT.try_with(|ctx| {
        ctx.summary.lock().unwrap().upstream_send_ms =
            Some(ctx.start.elapsed().as_secs_f64() * 1000.0);
    });
}

pub(super) fn upstream_headers(status: u16, streaming: bool) {
    let _ = CURRENT.try_with(|ctx| {
        let mut row = ctx.summary.lock().unwrap();
        row.upstream_headers_ms = Some(ctx.start.elapsed().as_secs_f64() * 1000.0);
        row.http_status = status;
        row.stream = streaming;
        if streaming {
            row.state = "streaming".into();
            ctx.store.enqueue_request(row.clone());
        }
    });
}

/// 取消等待上游、未轮询就丢弃流、流式中途断开，均由守卫结算。
struct Guard(Option<ContextData>);

impl Guard {
    fn finish(&mut self, interrupted: bool) {
        let Some(ctx) = self.0.take() else { return };
        let mut row = ctx.summary.lock().unwrap();
        row.finished_at = Some(now_secs());
        row.duration_ms = Some(ctx.start.elapsed().as_secs_f64() * 1000.0);
        if row.state != "blocked" && row.state != "failed" {
            row.state = if interrupted {
                "interrupted"
            } else if row.http_status >= 400 {
                "failed"
            } else {
                "completed"
            }
            .into();
        }
        ctx.store.enqueue_request(std::mem::take(&mut *row));
    }
}
impl Drop for Guard {
    fn drop(&mut self) {
        self.finish(true);
    }
}

pub(super) async fn run(state: SharedState, req: Request) -> Response {
    let Some(store) = state.event_store.clone() else {
        return super::proxy::dispatch(state, req).await;
    };
    let row = RequestSummary {
        request_id: uuid::Uuid::new_v4().to_string(),
        started_at: now_secs(),
        method: req.method().to_string(),
        path: req.uri().path().to_owned(),
        state: "processing".into(),
        ..Default::default()
    };
    store.enqueue_request_start(row.clone());
    let ctx = ContextData {
        store,
        summary: Arc::new(Mutex::new(row)),
        start: Instant::now(),
    };
    let mut guard = Guard(Some(ctx.clone()));
    let response = CURRENT
        .scope(ctx.clone(), super::proxy::dispatch(state, req))
        .await;
    let size = response.body().size_hint().exact();
    {
        let mut row = ctx.summary.lock().unwrap();
        row.http_status = response.status().as_u16();
        if let Some(len) = size {
            row.response_bytes = len;
            if len != 0 {
                row.first_byte_ms = Some(ctx.start.elapsed().as_secs_f64() * 1000.0);
            }
        }
    }
    if size.is_some() {
        guard.finish(false);
        response
    } else {
        response.map(|inner| Body::new(TrackedBody { inner, guard }))
    }
}

struct TrackedBody {
    inner: Body,
    guard: Guard,
}

impl HttpBody for TrackedBody {
    type Data = Bytes;
    type Error = axum::Error;
    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let Some(ctx) = self.guard.0.clone() else {
            return Poll::Ready(None);
        };
        let result = CURRENT.sync_scope(ctx.clone(), || Pin::new(&mut self.inner).poll_frame(cx));
        match &result {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref().filter(|b| !b.is_empty()) {
                    let mut row = ctx.summary.lock().unwrap();
                    row.response_bytes += data.len() as u64;
                    if row.first_byte_ms.is_none() {
                        row.first_byte_ms = Some(ctx.start.elapsed().as_secs_f64() * 1000.0);
                        ctx.store.enqueue_request(row.clone());
                    }
                }
                if self.inner.is_end_stream() {
                    self.guard.finish(false);
                }
            }
            Poll::Ready(None) => self.guard.finish(false),
            Poll::Ready(Some(Err(_))) => self.guard.finish(true),
            Poll::Pending => {}
        }
        result
    }
}
