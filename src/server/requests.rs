//! 请求维度的只读查询。SQLite 连接和序列化均在阻塞线程执行。
use crate::server::{error_response, SharedState};
use crate::store::db::{requests::RequestFilter, EventStore};
use axum::{
    extract::{Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use serde_json::{json, Value};
use std::sync::Arc;

async fn query(
    state: SharedState,
    work: impl FnOnce(Arc<EventStore>) -> Result<Response, String> + Send + 'static,
) -> Response {
    let Some(store) = state.event_store.clone() else {
        return error_response(StatusCode::SERVICE_UNAVAILABLE, "request_store_unavailable");
    };
    match tokio::task::spawn_blocking(move || work(store)).await {
        Ok(Ok(res)) => res,
        Ok(Err(e)) if e == "generation_mismatch" => {
            error_response(StatusCode::CONFLICT, "generation_mismatch")
        }
        Ok(Err(e)) if e.starts_with("invalid thinking filter") => error_response(
            StatusCode::BAD_REQUEST,
            "思考筛选无效：支持 high 等等级，或 关闭 / 自适应 / 按预算 / 未指定",
        ),
        Ok(Err(e)) if e == "invalid cache filter" => {
            error_response(StatusCode::BAD_REQUEST, "缓存筛选值无效")
        }
        _ => error_response(StatusCode::INTERNAL_SERVER_ERROR, "request_query_failed"),
    }
}

pub(super) async fn list(
    State(state): State<SharedState>,
    Query(filter): Query<RequestFilter>,
) -> Response {
    query(state, move |store| {
        Ok(Json(store.request_page(&filter)?).into_response())
    })
    .await
}

#[derive(serde::Deserialize)]
pub(super) struct DetailQuery {
    id: u64,
    gen: Option<u64>,
}

pub(super) async fn detail(
    State(state): State<SharedState>,
    Query(q): Query<DetailQuery>,
) -> Response {
    let cfg = state.config.get();
    let enabled = cfg.full_trace_count > 0 && crate::config::log_keeps_credential_plaintext(&cfg);
    query(state, move |store| {
        let Some((request, events)) = store.request_detail(q.id, q.gen)? else {
            return Ok(error_response(StatusCode::NOT_FOUND, "request_not_found"));
        };
        let trace_event_id = events
            .iter()
            .find(|e| enabled && !e.session_id.is_empty() && store.has_trace(&e.session_id))
            .map(|e| e.id);
        Ok(
            Json(json!({"request":request,"events":events,"trace_event_id":trace_event_id}))
                .into_response(),
        )
    })
    .await
}

pub(super) async fn export(
    State(state): State<SharedState>,
    Query(mut filter): Query<RequestFilter>,
) -> Response {
    query(state, move |store| {
        const MAX_ROWS: usize = 5000;
        const MAX_BYTES: usize = 32 * 1024 * 1024;
        filter.limit = Some(500);
        filter.before_id = None;
        let mut body = br#"{"ok":true,"masked_export":true,"requests":["#.to_vec();
        let mut count = 0;
        let truncated = 'pages: loop {
            let page = store.request_page(&filter)?;
            if page["generation_mismatch"] == true {
                return Err("generation_mismatch".into());
            }
            filter.gen = page["generation"].as_u64();
            let rows = page["requests"].as_array().ok_or("bad_page")?;
            for row in rows {
                if count == MAX_ROWS {
                    break 'pages true;
                }
                // 只允许请求元数据。后续详情字段的扩展不会进入导出。
                let mut safe = Value::Object(Default::default());
                for key in [
                    "id",
                    "request_id",
                    "started_at",
                    "finished_at",
                    "method",
                    "path",
                    "protocol",
                    "model",
                    "state",
                    "action",
                    "http_status",
                    "stream",
                    "mask_count",
                    "restore_count",
                    "unresolved_count",
                    "warning_count",
                    "mask_ms",
                    "duration_ms",
                    "upstream_send_ms",
                    "upstream_headers_ms",
                    "first_byte_ms",
                    "request_bytes",
                    "response_bytes",
                    "usage",
                    "thinking",
                ] {
                    if let Some(v) = row.get(key) {
                        safe[key] = v.clone();
                    }
                }
                let encoded = serde_json::to_vec(&safe).map_err(|_| "bad_summary")?;
                if body.len() + encoded.len() + 64 > MAX_BYTES {
                    break 'pages true;
                }
                if count > 0 {
                    body.push(b',');
                }
                body.extend(encoded);
                count += 1;
            }
            if page["has_more"] != true {
                break false;
            }
            let cursor = page["next_before_id"].as_u64().ok_or("missing_cursor")?;
            if filter.before_id.is_some_and(|old| cursor >= old) {
                return Err("bad_cursor".into());
            }
            filter.before_id = Some(cursor);
        };
        body.extend(format!(r#"],"truncated":{truncated},"count":{count}}}"#).as_bytes());
        let mut res = (
            [
                ("content-type", "application/json"),
                (
                    "content-disposition",
                    "attachment; filename=maskit-requests.json",
                ),
            ],
            body,
        )
            .into_response();
        if truncated {
            res.headers_mut().insert(
                "x-maskit-truncated",
                axum::http::HeaderValue::from_static("true"),
            );
        }
        Ok(res)
    })
    .await
}
