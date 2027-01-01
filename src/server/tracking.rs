//! 一个代理调用一个上下文。流式响应在 handler 返回之后仍要继续关联事件。
use super::SharedState;
use crate::detect::Protocol;
use crate::store::{
    db::{
        requests::{valid_effort_token, RequestSummary, ThinkingSummary},
        EventStore,
    },
    events::{now_secs, Event, EventType},
    usage::RequestUsage,
};
use axum::{body::Body, extract::Request, response::Response};
use hyper::body::{Body as HttpBody, Bytes, Frame, SizeHint};
use serde_json::Value;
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

fn clean_effort(v: &Value) -> Option<String> {
    let s = v.as_str()?.trim().to_ascii_lowercase();
    valid_effort_token(&s).then_some(s)
}

/// 从已解析的客户端请求体提取思考配置（零额外 JSON 解析）。
/// 只提取当前协议标准字段；未传任何字段时返回 None，不猜测默认等级。
pub(super) fn extract_thinking(v: &Value, protocol: Protocol) -> Option<ThinkingSummary> {
    let (effort, mode, budget_tokens) = match protocol {
        Protocol::ChatCompletions => (v.get("reasoning_effort").and_then(clean_effort), None, None),
        Protocol::Responses => (
            v.pointer("/reasoning/effort").and_then(clean_effort),
            None,
            None,
        ),
        Protocol::Anthropic => {
            let obj = v.get("thinking").and_then(Value::as_object);
            let mode = obj
                .and_then(|o| o.get("type"))
                .and_then(Value::as_str)
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|m| matches!(m.as_str(), "enabled" | "disabled" | "adaptive"));
            let budget = obj
                .and_then(|o| o.get("budget_tokens"))
                .and_then(Value::as_u64)
                .or_else(|| v.get("thinking_budget").and_then(Value::as_u64));
            (
                v.pointer("/output_config/effort").and_then(clean_effort),
                mode,
                budget,
            )
        }
        Protocol::Unknown => return None,
    };
    (effort.is_some() || mode.is_some() || budget_tokens.is_some()).then_some(ThinkingSummary {
        effort,
        mode,
        budget_tokens,
    })
}

pub(super) fn record_thinking(thinking: Option<ThinkingSummary>) {
    if let Some(thinking) = thinking {
        let _ = CURRENT.try_with(|ctx| {
            ctx.summary.lock().unwrap().thinking = Some(thinking);
        });
    }
}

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_chat_and_responses_effort() {
        let chat: Value = serde_json::from_str(r#"{"reasoning_effort":" HIGH "}"#).unwrap();
        assert_eq!(
            extract_thinking(&chat, Protocol::ChatCompletions)
                .unwrap()
                .effort
                .as_deref(),
            Some("high")
        );
        let responses: Value = serde_json::from_str(r#"{"reasoning":{"effort":"xHigh"}}"#).unwrap();
        assert_eq!(
            extract_thinking(&responses, Protocol::Responses)
                .unwrap()
                .effort
                .as_deref(),
            Some("xhigh")
        );
        assert!(extract_thinking(&chat, Protocol::Unknown).is_none());
        assert!(extract_thinking(&serde_json::json!({}), Protocol::ChatCompletions).is_none());
        assert!(extract_thinking(
            &serde_json::json!({"reasoning_effort": "<script>alert(1)</script>"}),
            Protocol::ChatCompletions
        )
        .is_none());
        assert!(extract_thinking(
            &serde_json::json!({"reasoning_effort": "x".repeat(30)}),
            Protocol::ChatCompletions
        )
        .is_none());
    }

    #[test]
    fn extract_anthropic_modes_and_budget() {
        let enabled: Value =
            serde_json::from_str(r#"{"thinking":{"type":"enabled","budget_tokens":16000}}"#)
                .unwrap();
        let t = extract_thinking(&enabled, Protocol::Anthropic).unwrap();
        assert_eq!(t.mode.as_deref(), Some("enabled"));
        assert_eq!(t.budget_tokens, Some(16000));
        assert_eq!(t.effort, None);

        let adaptive: Value = serde_json::from_str(
            r#"{"thinking":{"type":"adaptive"},"output_config":{"effort":"Max"}}"#,
        )
        .unwrap();
        let t = extract_thinking(&adaptive, Protocol::Anthropic).unwrap();
        assert_eq!(t.mode.as_deref(), Some("adaptive"));
        assert_eq!(t.effort.as_deref(), Some("max"));

        let disabled: Value = serde_json::from_str(r#"{"thinking":{"type":"disabled"}}"#).unwrap();
        let t = extract_thinking(&disabled, Protocol::Anthropic).unwrap();
        assert_eq!(t.mode.as_deref(), Some("disabled"));
        assert_eq!(t.budget_tokens, None);

        let zero: Value =
            serde_json::from_str(r#"{"thinking":{"type":"enabled","budget_tokens":0}}"#).unwrap();
        assert_eq!(
            extract_thinking(&zero, Protocol::Anthropic)
                .unwrap()
                .budget_tokens,
            Some(0)
        );
        let combined: Value = serde_json::from_str(
            r#"{"thinking":{"type":"disabled","budget_tokens":8000},"output_config":{"effort":"max"}}"#,
        )
        .unwrap();
        let ct = extract_thinking(&combined, Protocol::Anthropic).unwrap();
        assert_eq!(ct.mode.as_deref(), Some("disabled"));
        assert_eq!(ct.effort.as_deref(), Some("max"));
        assert_eq!(ct.budget_tokens, Some(8000));
        let fallback: Value = serde_json::from_str(r#"{"thinking_budget":4096}"#).unwrap();
        assert_eq!(
            extract_thinking(&fallback, Protocol::Anthropic)
                .unwrap()
                .budget_tokens,
            Some(4096)
        );
    }
}
