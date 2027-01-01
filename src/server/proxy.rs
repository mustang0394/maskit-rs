//! 反代管线：请求侧完整流程 + fail-closed 判定矩阵（PLAN §2.2）。
//!
//! **总原则（D6）**：是否脱敏只由三个事实决定 —— 请求是否落在已配置的上游路由上、
//! `fail_closed`、body 能否被解析。`detect_protocol` 只决定「用哪套解析/还原通道 +
//! 哪套路径感知豁免表」，**不决定是否脱敏**。

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::Response;
use bytes::Bytes;
use hyper::body::Incoming;

use crate::config::ConfigCenter;
use crate::detect::{self, Protocol};
use crate::error::ErrorKind;
use crate::mask::engine::{CustomWords, MaskCtx};
use crate::mask::session::SessionStore;
use crate::mask::tree;
use crate::server::{error_response, SharedState};
use crate::store::events::{Event, EventBus, EventItem, EventType};

/// 只读方法（对齐 Python `_READONLY_METHODS`：不含 DELETE）。
fn is_readonly(method: &Method) -> bool {
    matches!(method, &Method::GET | &Method::HEAD | &Method::OPTIONS)
}

/// content-type 是否声明 JSON。
fn is_json_ct(ct: &str) -> bool {
    ct.to_ascii_lowercase().contains("json")
}

/// 管线共享上下文（每次请求构造一次）。
pub struct Pipeline {
    pub config: std::sync::Arc<ConfigCenter>,
    pub bus: std::sync::Arc<EventBus>,
    pub store: &'static SessionStore,
    pub custom: std::sync::Arc<CustomWords>,
}

/// 强制上游以未压缩形态回响应（`accept-encoding: identity`）。
///
/// 为什么必须**无条件**注入（不能只看流式）：
/// 响应侧 `restorable()` 对任何非 identity 的 `content-encoding` 直接返回 false，
/// 于是 gzip 响应会**整段透传、完全不还原** —— 占位符原样交给客户端，
/// 且既不产生 RESTORE 事件也不计 `unresolved`（统计上看不见的静默漏）。
/// 早期只在「body 含 `"stream":true`」时注入，非流式 JSON 全靠客户端头
/// 碰运气（客户端普遍自带 `accept-encoding: gzip`）。
///
/// 本网关在本地 hop-by-hop，压缩收益远小于「占位符泄漏」的代价。
pub fn force_identity_encoding(headers: &mut HeaderMap) {
    headers.insert(
        "accept-encoding",
        axum::http::HeaderValue::from_static("identity"),
    );
}

/// 把已解码(或已聚合)响应体的还原结果下发。
///
/// 与流式/非流式分支共用同一套头部规则：
///   * `content-length` 必须去掉(还原会改变长度，响应按 chunked 下发)；
///   * `eff_enc` 有值时保留 `content-encoding`(解码失败/未解码)；为空时
///     **必须剥掉**原头 —— 体已是明文，再声明 gzip 会让客户端解压失败。
fn build_decoded_response(
    status: StatusCode,
    outcome: crate::server::response::ResponseOutcome,
    resp_headers: &hyper::HeaderMap,
    eff_enc: &str,
) -> Response {
    let mut out = Response::builder().status(if outcome.blocked {
        StatusCode::SERVICE_UNAVAILABLE
    } else {
        status
    });
    if outcome.blocked {
        let body = serde_json::json!({
            "error": {"code": "shield_command_blocked",
                      "reason": "dangerous_command_in_response"}
        })
        .to_string();
        let h = out.headers_mut().unwrap();
        h.insert("content-type", "application/json".parse().unwrap());
        return out.body(Body::from(body)).unwrap();
    }
    {
        let h = out.headers_mut().unwrap();
        for (name, v) in resp_headers.iter() {
            let n = name.as_str();
            if n.eq_ignore_ascii_case("content-length") {
                continue;
            }
            // 体已解码为明文：不带 content-encoding（空 eff_enc）时剥头
            if n.eq_ignore_ascii_case("content-encoding") && eff_enc.is_empty() {
                continue;
            }
            h.append(name.clone(), v.clone());
        }
    }
    out.body(Body::from(outcome.body)).unwrap()
}

/// 解码路径的 token 用量落库（只统计数量）。
fn emit_decoded_usage(state: &SharedState, model: &str, usage: &crate::store::usage::Usage) {
    if !usage.is_empty() {
        if let Some(es) = &state.event_store {
            es.add_tokens(model, *usage);
        }
    }
}

/// 事件构建辅助。
#[allow(clippy::too_many_arguments)]
fn emit(
    bus: &EventBus,
    event_type: EventType,
    method: &str,
    path: &str,
    status: u16,
    reason: &str,
    protocol: Protocol,
    model: &str,
    sid: &str,
    source: &RequestMeta,
) -> u64 {
    let ev = Event {
        id: 0,
        ts: 0.0,
        event_type,
        method: method.into(),
        path: path.into(),
        status,
        reason: reason.into(),
        protocol: protocol.as_str().into(),
        model: model.into(),
        session_id: sid.into(),
        mask_ms: source.mask_ms,
        first_byte_ms: None,
        upstream_ms: None,
        req_bytes: source.req_bytes,
        resp_bytes: 0,
        items: vec![],
        new_count: 0,
        reused_count: 0,
        unresolved: 0,
        unresolved_samples: vec![],
        unknown_shape: source.unknown_shape,
        message: source.message.clone(),
        request_headers: source.request_headers.clone(),
        ..Default::default()
    };
    let ev = bus.emit(ev);
    ev.id
}

/// 请求元信息（事件用）。
#[derive(Default, Clone)]
pub struct RequestMeta {
    pub req_bytes: usize,
    pub unknown_shape: bool,
    pub message: String,
    /// 事件耗时（BLOCK 等非 MASK 事件用）。
    pub mask_ms: Option<f64>,
    pub body_shape: Option<String>,
    /// 客户端请求头（已按 `log_credential_plaintext` 决定是否打码凭据值）。
    /// 在 `handler()` 入口采集一次，整条生命周期共用。
    pub request_headers: Vec<(String, String)>,
}

/// 反代 handler（完整管线，M6）。
/// 根路径 `/` 的代理入口（上游已配置时，`/` 属于上游资源，不劫持）。
pub async fn proxy_root(state: SharedState) -> Response {
    let req = Request::builder()
        .method("GET")
        .uri("/")
        .body(Body::empty())
        .expect("build GET /");
    handler(State(state), req).await
}

pub async fn handler(State(state): State<SharedState>, req: Request) -> Response {
    super::tracking::run(state, req).await
}

pub(super) async fn dispatch(state: SharedState, req: Request) -> Response {
    let (mut parts, body) = req.into_parts();
    let method = parts.method.clone();
    let method_str = method.as_str().to_string();
    let path = parts.uri.path().to_string();

    // 请求头只采集一次，整条生命周期（Block/Bypass/Pass/MASK/RESTORE）共用。
    // 凭据头的值按 `log_credential_plaintext` 决定是否打码 —— 与 `dialog` 同一开关。
    let log_headers = crate::upstream::http_client::collect_log_headers(
        &parts.headers,
        crate::config::log_keeps_credential_plaintext(&state.config.get()),
    );

    // ── 判定①：上游未配置 → 502（新单上游模型下等价 Python 的 no_reverse_route） ──
    let cfg = state.config.get();
    if cfg.upstream.target.is_empty() {
        let bus = state.bus.clone();
        emit(
            &bus,
            EventType::Block,
            &method_str,
            &path,
            502,
            "no_reverse_route",
            Protocol::Unknown,
            "",
            "",
            &RequestMeta::default(),
        );
        return error_response(StatusCode::BAD_GATEWAY, "no_reverse_route");
    }

    let max_body = state.config.max_body_bytes();

    // ── 判定⑥：读 body（超限一律 413，不看 fail_closed 与协议形态） ──
    let body_bytes = match axum::body::to_bytes(body, max_body).await {
        Ok(b) => b,
        Err(_) => {
            emit(
                &state.bus,
                EventType::Block,
                &method_str,
                &path,
                413,
                "request_too_large",
                Protocol::Unknown,
                "",
                "",
                &RequestMeta {
                    req_bytes: max_body,
                    request_headers: log_headers.clone(),
                    ..Default::default()
                },
            );
            return error_response(StatusCode::PAYLOAD_TOO_LARGE, "request_too_large");
        }
    };
    let req_bytes = body_bytes.len();

    // ── 判定②：只读方法直接转发（无请求体，无需脱敏） ──
    if is_readonly(&method) {
        let bus = state.bus.clone();
        emit(
            &bus,
            EventType::Pass,
            &method_str,
            &path,
            0,
            "readonly_method",
            Protocol::Unknown,
            "",
            "",
            &RequestMeta {
                req_bytes,
                request_headers: log_headers.clone(),
                ..Default::default()
            },
        );
        return forward_raw(&state, &method_str, &parts.uri, &parts.headers, body_bytes).await;
    }

    // ── 判定③：脱敏暂停 → 纯透传（记 BYPASS；暂停语义完整，不做任何 fail-closed 阻断） ──
    if state.config.paused() || !cfg.mask.enabled {
        let bus = state.bus.clone();
        emit(
            &bus,
            EventType::Bypass,
            &method_str,
            &path,
            0,
            "filter_disabled",
            Protocol::Unknown,
            "",
            "",
            &RequestMeta {
                req_bytes,
                request_headers: log_headers.clone(),
                ..Default::default()
            },
        );
        // 脱敏暂停也强制 identity：即便本跳不还原，也不能让下游拿到 gzip
        // （客户端解压后看到的仍是占位符，且与本网关处理策略不一致）。
        let mut headers = parts.headers.clone();
        force_identity_encoding(&mut headers);
        return forward_raw(&state, &method_str, &parts.uri, &headers, body_bytes).await;
    }

    let fail_closed = state.config.fail_closed();
    let ct = parts
        .headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();

    // ── 判定③.5：请求体压缩 → 先解压再脱敏 ──
    //
    // 回归（审查发现 #1）：此前请求侧只按 `content-type` 判断，**从不看
    // `content-encoding`**。压缩 JSON 无法当文本解析，于是 `fail_closed=true`
    // 时合法 gzip 请求被拒成 400 invalid_json（功能不可用），`fail_closed=false`
    // 时压缩体被原样转发 —— 其中 PII 从未经过脱敏（隐私边界失效）。
    //
    // 语义：解压成功 → 后续管线全部基于明文，转发时剥掉 `content-encoding`；
    // 解压失败/不支持/多重编码 → **一律拒绝**（不看 fail_closed），按「未脱敏
    // 体不得出网」的同一原则处理。
    // 多个 `Content-Encoding` 头等价于逗号拼接（HTTP 语义），必须全部取出；
    // 头值不是可见 ASCII 时 `to_str` 失败 —— 不能当成「无编码」放过，
    // 否则压缩体又会被当文本透传（正是本次修复的漏洞形态）。
    let mut req_enc_bad = false;
    let mut req_enc_parts: Vec<String> = Vec::new();
    for v in parts.headers.get_all("content-encoding") {
        match v.to_str() {
            Ok(s) => req_enc_parts.push(s.trim().to_string()),
            Err(_) => req_enc_bad = true,
        }
    }
    let req_enc = req_enc_parts.join(",");
    let req_enc_norm = crate::stream::decode::normalize_encoding(&req_enc);
    let mut decoded_req_body: Option<Bytes> = None;
    if req_enc_bad || req_enc_parts.len() > 1 {
        emit(
            &state.bus,
            EventType::Block,
            &method_str,
            &path,
            415,
            "request_decode_failed",
            Protocol::Unknown,
            "",
            "",
            &RequestMeta {
                req_bytes,
                message: "content-encoding 非法或多重编码".to_string(),
                request_headers: log_headers.clone(),
                ..Default::default()
            },
        );
        return error_response(StatusCode::UNSUPPORTED_MEDIA_TYPE, "request_decode_failed");
    }
    if !req_enc_norm.is_empty() && req_enc_norm != "identity" {
        match crate::stream::decode::decode_request(&body_bytes, &req_enc, max_body) {
            Ok(Some(plain)) => {
                if plain.len() > max_body {
                    emit(
                        &state.bus,
                        EventType::Block,
                        &method_str,
                        &path,
                        413,
                        "request_decoded_too_large",
                        Protocol::Unknown,
                        "",
                        "",
                        &RequestMeta {
                            req_bytes: plain.len(),
                            request_headers: log_headers.clone(),
                            ..Default::default()
                        },
                    );
                    return error_response(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "request_decoded_too_large",
                    );
                }
                tracing::debug!(
                    enc = %req_enc_norm,
                    compressed = body_bytes.len(),
                    decoded = plain.len(),
                    "请求体已解压后脱敏"
                );
                decoded_req_body = Some(Bytes::from(plain));
            }
            Ok(None) => {}
            Err(e) => {
                // 明确拒绝而不是透传：压缩体未经脱敏不得出网。
                // 解出超过 `max_body` 与「编码不支持/损坏」区分开：前者是 413
                // （与未压缩请求超限一致），后者是 415。
                let too_large = e.starts_with(crate::stream::decode::DECODE_TOO_LARGE_PREFIX);
                let (status, reason) = if too_large {
                    (413, "request_decoded_too_large")
                } else {
                    (415, "request_decode_failed")
                };
                emit(
                    &state.bus,
                    EventType::Block,
                    &method_str,
                    &path,
                    status,
                    reason,
                    Protocol::Unknown,
                    "",
                    "",
                    &RequestMeta {
                        req_bytes,
                        message: format!("{req_enc_norm}: {e}").chars().take(200).collect(),
                        request_headers: log_headers.clone(),
                        ..Default::default()
                    },
                );
                let status = if too_large {
                    StatusCode::PAYLOAD_TOO_LARGE
                } else {
                    StatusCode::UNSUPPORTED_MEDIA_TYPE
                };
                return error_response(status, reason);
            }
        }
    }
    let req_was_decoded = decoded_req_body.is_some();
    let body_bytes = decoded_req_body.unwrap_or(body_bytes);
    // 解压后 body 已是明文：所有后续转发路径（含 fail-open 的 invalid_json /
    // non_llm_json）都必须剥掉编码头，否则上游会拿 gzip 头解明文而失败。
    if req_was_decoded {
        parts.headers.remove("content-encoding");
    }
    // 事件与完整报文的字节口径统一为「实际处理（解压后）字节」，
    // 否则同一请求在事件列表里高压缩比时会低估上千倍。
    let req_bytes = body_bytes.len();

    // ── 判定④：声明非 JSON ──
    if !is_json_ct(&ct) {
        if fail_closed {
            emit(
                &state.bus,
                EventType::Block,
                &method_str,
                &path,
                503,
                "non_json_body",
                Protocol::Unknown,
                "",
                "",
                &RequestMeta {
                    req_bytes,
                    message: ct.chars().take(80).collect(),
                    request_headers: log_headers.clone(),
                    ..Default::default()
                },
            );
            return error_response(StatusCode::SERVICE_UNAVAILABLE, "non_json_body");
        }
        emit(
            &state.bus,
            EventType::Bypass,
            &method_str,
            &path,
            0,
            "non_json_body",
            Protocol::Unknown,
            "",
            "",
            &RequestMeta {
                req_bytes,
                request_headers: log_headers.clone(),
                ..Default::default()
            },
        );
        return forward_raw(&state, &method_str, &parts.uri, &parts.headers, body_bytes).await;
    }

    // ── 多模态/编码载荷外置（C）：解析前把值位置上的 data URI / 大块 base64
    //    替换成短 token，转发前再按原始字节拼回。
    //
    // 位置很关键：必须在 `load_json_pairs` **之前**。否则解析、重复键检测、
    // dialog 抽取仍会为每个大 base64 分配/复制一次，C 的收益会少一半。
    // 计时从「载荷扫描」开始：事件里的 `mask_ms` 应覆盖外置成本，否则
    // README 的「5~10s → 百毫秒」无法从事件口径复核。
    let mask_t0 = std::time::Instant::now();
    let blob_cfg = cfg.mask.multimodal_blob.clone();
    let blob_policy = crate::mask::blob::BlobPolicy::from_config(&blob_cfg);
    // 32MiB body 的字节级扫描不能压在 tokio worker 线程上（spawn_blocking）。
    // 只 clone 一个 `Bytes`（引用计数），零字节复制。
    let body_for_extract = body_bytes.clone();
    let extraction = tokio::task::spawn_blocking(move || {
        crate::mask::blob::extract(&body_for_extract, &blob_policy)
    })
    .await
    .ok()
    .flatten();
    let blob_count = extraction.as_ref().map(|e| e.blobs.len()).unwrap_or(0);
    let blob_bytes = extraction.as_ref().map(|e| e.skipped_bytes).unwrap_or(0);
    // 无 blob 时零复制；有 blob 时后续管线只处理小 body（转发前拼回）。
    let eff_body: &[u8] = extraction
        .as_ref()
        .map(|e| e.body.as_slice())
        .unwrap_or(body_bytes.as_ref());
    let blob_note = if blob_count > 0 {
        format!("blob_skipped={blob_count} bytes={blob_bytes}")
    } else {
        String::new()
    };

    // ── 判定⑤：JSON 解析失败 ──
    let text = String::from_utf8_lossy(eff_body).to_string();
    let parsed = tree::load_json_pairs(&text);
    let Some(parsed) = parsed else {
        if fail_closed {
            emit(
                &state.bus,
                EventType::Block,
                &method_str,
                &path,
                400,
                "invalid_json",
                Protocol::Unknown,
                "",
                "",
                &RequestMeta {
                    req_bytes,
                    request_headers: log_headers.clone(),
                    ..Default::default()
                },
            );
            return error_response(StatusCode::BAD_REQUEST, "invalid_json");
        }
        emit(
            &state.bus,
            EventType::Bypass,
            &method_str,
            &path,
            0,
            "invalid_json",
            Protocol::Unknown,
            "",
            "",
            &RequestMeta {
                req_bytes,
                request_headers: log_headers.clone(),
                ..Default::default()
            },
        );
        return forward_raw(
            &state,
            &method_str,
            &parts.uri,
            &parts.headers,
            body_bytes.clone(),
        )
        .await;
    };

    // ── 判定⑦：协议探测（只选通道，不 gate 脱敏） ──
    let protocol = detect::detect_protocol(&path, Some(&parsed.value));
    let model = tree::extract_model(&parsed.value);
    let is_llm_shape = protocol != Protocol::Unknown;
    if matches!(
        protocol,
        Protocol::ChatCompletions | Protocol::Responses | Protocol::Anthropic
    ) {
        super::tracking::record_thinking(super::tracking::extract_thinking(
            &parsed.value,
            protocol,
        ));
    }

    // 已路由 + 形态未知 + fail_closed=false → 透传
    if !is_llm_shape && !fail_closed {
        emit(
            &state.bus,
            EventType::Bypass,
            &method_str,
            &path,
            0,
            "non_llm_json",
            protocol,
            &model,
            "",
            &RequestMeta {
                req_bytes,
                request_headers: log_headers.clone(),
                ..Default::default()
            },
        );
        return forward_raw(
            &state,
            &method_str,
            &parts.uri,
            &parts.headers,
            body_bytes.clone(),
        )
        .await;
    }

    // ── 走脱敏管线（spawn_blocking：CPU 密集不阻塞 IO 线程） ──
    let sid = make_session_id(&parts.headers, &parsed.value);
    let store = state.sessions;
    store.new_session(&sid);
    let stream_req = detect::is_stream_request(Some(&parsed.value));
    if let Some(mut s) = store.get_mut(&sid) {
        s.model = model.clone();
        s.stream_mode = if stream_req {
            "stream".into()
        } else {
            "non_stream".into()
        };
        s.inflight = true;
    }
    // 取消安全：从 new_session 起就持守卫。客户端在脱敏中/等上游头阶段断开
    // 会让 handler future 被 drop，此前的裸路径不会执行任何清理 → 会话永久泄漏
    // （sweep 跳过 inflight）。进入 forward_inner 前 disarm，由那边的守卫接管。
    let mut early_guard = crate::server::response::SessionGuard::new(sid.clone(), store);

    let custom = state.custom_words();
    let config = state.config.clone();
    let raw = eff_body.to_vec();
    // 回退重跑用原始 body（token 被改写时用，极罕见；`Bytes::clone` 零复制）。
    let orig_raw = body_bytes.clone();
    let sid2 = sid.clone();
    let unknown_shape = !is_llm_shape;
    let blob_tokens: Vec<String> = extraction
        .as_ref()
        .map(|e| e.blobs.iter().map(|b| b.token.clone()).collect())
        .unwrap_or_default();
    let extraction_task = extraction;
    let mask_result = tokio::task::spawn_blocking(move || {
        let cfg_ref = config.get();
        let ctx =
            MaskCtx::new(&cfg_ref, store, sid2.clone(), &custom).with_blob_tokens(blob_tokens);
        // 事件日志 dialog：与遮蔽同一次解析里抽出**原始**对话文本，
        // 避免为了拿全文再解一遍 JSON。
        let dialog = extract_dialog_from_raw(&raw);
        let masked = tree::mask_body(&raw, &ctx)?;
        // 同样抽一份**脱敏后**的对话文本 = 真正发给上游的内容，
        // 供控制台做「原文 / 发给上游」对照。
        let masked_dialog = extract_dialog_from_raw(masked.text.as_bytes());
        // 拼回外置载荷。若 token 在脱敏阶段被改写（自定义词恰好命中 nonce），
        // 绝不能把残留 token 发给上游 —— 回退到「未外置」路径重跑一次
        // （慢，但正确；触发条件极罕见）。
        let mut outcome = ctx.take_outcome();
        let final_text = match &extraction_task {
            Some(e) => match crate::mask::blob::reinject_checked(&masked.text, &e.blobs) {
                Some(t) => t,
                None => {
                    tracing::warn!("blob token 在脱敏后被改写，回退到未外置路径（本请求会变慢）");
                    let fallback = tree::mask_body(&orig_raw, &ctx)?.text;
                    // warn 不改写文本，同一逻辑请求重跑会重复计数；合并而不是累加。
                    outcome.merge_retry(ctx.take_outcome());
                    fallback
                }
            },
            None => masked.text.clone(),
        };
        Ok::<_, String>((masked, dialog, masked_dialog, final_text, outcome))
    })
    .await;

    let (masked, req_dialog, req_masked_dialog, final_text, outcome) = match mask_result {
        Ok(Ok(m)) => m,
        Ok(Err(e)) => {
            // ── 判定⑨：脱敏抛异常 → 503（与协议无关） ──
            store.drop_session(&sid);
            let bus = state.bus.clone();
            emit(
                &bus,
                EventType::Block,
                &method_str,
                &path,
                503,
                "mask_pipeline_failed",
                protocol,
                &model,
                &sid,
                &RequestMeta {
                    req_bytes,
                    message: e.chars().take(200).collect(),
                    request_headers: log_headers.clone(),
                    ..Default::default()
                },
            );
            return error_response(StatusCode::SERVICE_UNAVAILABLE, "shield_mask_failed");
        }
        Err(e) => {
            store.drop_session(&sid);
            emit(
                &state.bus,
                EventType::Err,
                &method_str,
                &path,
                503,
                "mask_join_failed",
                protocol,
                &model,
                &sid,
                &RequestMeta {
                    req_bytes,
                    message: e.to_string(),
                    request_headers: log_headers.clone(),
                    ..Default::default()
                },
            );
            return error_response(StatusCode::SERVICE_UNAVAILABLE, "shield_mask_failed");
        }
    };
    let mask_ms = mask_t0.elapsed().as_secs_f64() * 1000.0;
    let cfg_now = state.config.get();
    let keep_plaintext = crate::config::log_keeps_credential_plaintext(&cfg_now);

    // ── rule_actions=block：已脱敏但拒绝转发 ──
    // 不 drop session（历史映射仍需复用）；只释放 inflight 租约，返回 503。
    if !outcome.blocked_labels.is_empty() {
        let labels: Vec<String> = outcome.blocked_labels.iter().cloned().collect();
        early_guard.keep_session();
        let bus = state.bus.clone();
        emit(
            &bus,
            EventType::Block,
            &method_str,
            &path,
            503,
            "rule_action_block",
            protocol,
            &model,
            &sid,
            &RequestMeta {
                req_bytes,
                unknown_shape,
                message: format!("按规则三态设置阻断（命中类型：{}）", labels.join(",")),
                mask_ms: Some(mask_ms),
                request_headers: log_headers.clone(),
                ..Default::default()
            },
        );
        // 被 block 的请求也要进完整报文取证环（排查「为什么被拦」）。
        if keep_plaintext && cfg_now.full_trace_count > 0 {
            let max = cfg_now.full_trace_max_bytes;
            let (req_raw, raw_tr) = crate::store::trace::cap_body_bytes(&body_bytes, max);
            let (req_masked, masked_tr) = crate::store::trace::cap_body(&masked.text, max);
            state.bus.put_trace(crate::store::trace::TraceBlob {
                sid: sid.clone(),
                kind: crate::store::trace::TraceKind::Req,
                ts: crate::store::events::now_secs(),
                method: method_str.clone(),
                path: path.clone(),
                protocol: protocol.as_str().to_string(),
                model: model.clone(),
                stream: stream_req,
                primary_body: req_raw,
                secondary_body: req_masked,
                primary_bytes: body_bytes.len(),
                secondary_bytes: masked.text.len(),
                truncated: raw_tr || masked_tr,
                extra: serde_json::Value::Null,
                keep: cfg_now.full_trace_count,
                budget_bytes: cfg_now.full_trace_total_bytes,
            });
        }
        return crate::server::rule_block_response(&labels);
    }

    // MASK 事件（含命中明细 + 用户消息原文）
    let items = build_event_items(store, &sid, keep_plaintext);
    let new_count = store.get(&sid).map(|s| s.new_orig.len()).unwrap_or(0);
    let mut ev_meta = RequestMeta {
        req_bytes,
        unknown_shape,
        request_headers: log_headers.clone(),
        ..Default::default()
    };
    ev_meta.body_shape = masked.body_shape.map(str::to_string);
    let ev = Event {
        id: 0,
        ts: 0.0,
        event_type: EventType::Mask,
        method: method_str.clone(),
        path: path.clone(),
        status: 0,
        reason: String::new(),
        protocol: protocol.as_str().into(),
        model: model.clone(),
        session_id: sid.clone(),
        mask_ms: Some((mask_ms * 10.0).round() / 10.0),
        first_byte_ms: None,
        upstream_ms: None,
        req_bytes,
        resp_bytes: 0,
        // 关掉 `log_credential_plaintext` 时，凭据原文也不能从 `dialog` 漏出去
        // （此前只清了 `items[].original`，dialog 仍存全文明文 → 与文档承诺不符）。
        dialog: if keep_plaintext {
            req_dialog.clone()
        } else {
            crate::server::response::redact_credentials(&req_dialog, &cfg_now.mask.secret_prefixes)
        },
        // warn/allow 可能让原文保留在 masked_dialog 中：关掉凭据明文开关时
        // 必须与 dialog 同口径再洗一遍（否则凭据红线被绕过）。
        masked_dialog: if keep_plaintext {
            req_masked_dialog.clone()
        } else {
            crate::server::response::redact_credentials(
                &req_masked_dialog,
                &cfg_now.mask.secret_prefixes,
            )
        },
        items,
        count: new_count.max(store.get(&sid).map(|s| s.last_hits.len()).unwrap_or(0)),
        masked_total: store.get(&sid).map(|s| s.fwd.len()).unwrap_or(0),
        new_count,
        reused_count: store.get(&sid).map(|s| s.reused_count).unwrap_or(0),
        warned: outcome.warned,
        warned_labels: outcome.warned_labels.iter().cloned().collect(),
        unresolved: 0,
        unresolved_samples: vec![],
        unknown_shape,
        message: blob_note.clone(),
        request_headers: log_headers.clone(),
        ..Default::default()
    };
    if let Some(mut s) = store.get_mut(&sid) {
        s.mask_ms = mask_ms;
    }
    // 落库交给总线内部的钩子（赋 id 之后），这里只负责发事件
    state.bus.emit(ev);

    // 完整报文诊断环（请求侧）：保留最近 N 条，且**凭据明文开关关闭时不存**
    // （完整报文必然含 API Key 等明文，不能绕过 `log_credential_plaintext` 红线）。
    if keep_plaintext && cfg_now.full_trace_count > 0 {
        let max = cfg_now.full_trace_max_bytes;
        // 原始侧按字节截断（避免先把 32MiB 全量转 String 再截掉 31MiB）；
        // 脱敏侧存 token 形态 —— 大 base64 前缀对排障没有信息量，token 更可读。
        let (req_raw, raw_tr) = crate::store::trace::cap_body_bytes(&body_bytes, max);
        let (req_masked, masked_tr) = crate::store::trace::cap_body(&masked.text, max);
        state.bus.put_trace(crate::store::trace::TraceBlob {
            sid: sid.clone(),
            kind: crate::store::trace::TraceKind::Req,
            ts: crate::store::events::now_secs(),
            method: method_str.clone(),
            path: path.clone(),
            protocol: protocol.as_str().to_string(),
            model: model.clone(),
            stream: stream_req,
            primary_body: req_raw,
            secondary_body: req_masked,
            primary_bytes: body_bytes.len(),
            secondary_bytes: masked.text.len(),
            truncated: raw_tr || masked_tr,
            extra: serde_json::Value::Null,
            keep: cfg_now.full_trace_count,
            budget_bytes: cfg_now.full_trace_total_bytes,
        });
    }

    // 映射落盘（随机后缀 → 原文）：保证进程重启后历史占位符仍可还原。
    // **必须无条件 drain**：否则事件库不可用时该集合永不回收，会泄漏。
    // 落盘本身是非阻塞入队（写线程异步执行），不影响本请求延迟。
    let pending = state.sessions.drain_pending_persist(&sid);
    if !pending.is_empty() {
        if let Some(es) = &state.event_store {
            let ttl = state.config.get().mask.mapping_ttl;
            let n = es.save_mappings(&pending, ttl);
            tracing::debug!(count = n, "占位符映射已入队落盘");
        }
    }

    // 转发（脱敏后的 body）+ 响应侧还原
    let mut headers = parts.headers.clone();
    force_identity_encoding(&mut headers);
    // 请求体若在入口解压，`parts.headers` 已剥掉 content-encoding（见上）；
    // content-length 由 `build_request` 按实际 body 长度重算。
    // `final_text` = 脱敏结果 + 外置载荷已按原始字节拼回（见 spawn_blocking 内）。
    let out_body = Bytes::from(final_text.into_bytes());
    // 事件日志 dialog：从**原始**请求体抽对话文本（用户消息）。
    // 这是用户实际发出去的明文，与 items[].original 合起来构成可核对的对照。
    let sess = RestoreSession {
        sid: sid.clone(),
        protocol: protocol.as_str().to_string(),
        model: model.clone(),
        req_bytes,
        req_dialog,
        request_headers: log_headers,
    };
    early_guard.disarm();
    forward_with_restore(&state, &method_str, &parts.uri, &headers, out_body, sess).await
}

/// 从原始请求体（未经脱敏）抽对话文本；非 JSON 或抽不出时回退截断预览。
fn extract_dialog_from_raw(raw: &[u8]) -> String {
    serde_json::from_slice::<serde_json::Value>(raw)
        .map(|v| crate::mask::tree::extract_dialog_text(&v))
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| {
            // 非 JSON：给前 512 字符，至少让详情页有东西可看
            let t = String::from_utf8_lossy(raw);
            t.chars().take(512).collect()
        })
}

/// 会话键：`<SHA-256(client_ip + 首个 user 内容) 前 8 字节 hex>` + 每请求唯一后缀。
///
/// **为什么必须每请求唯一**（对齐 Python 版的 uuid4，而非纯确定性键）：
/// 会话槽位承载的是 per-request 状态 —— `fwd`/`rev`/`last_hits`、事件命中明细，
/// 以及**流式半截占位符的 `pending` 缓冲** —— 且请求（含流）结束即
/// `drop_session`（`pipeline_tests::stream_session_is_released` 守着不泄漏）。
/// 早先把它做成纯确定性键（`hash(ip + 首条 user)`）时，两个「同 IP + 同首条
/// user 消息」的并发请求（客户端重试／并行发送是常态）会：
///   * 共用同一槽位，后到的 `new_session` **清空**前者已登记的映射；
///   * 事件命中明细互相串号；
///   * 流式 `pending` 按协议槽位（content/arguments…）索引，两路互相污染；
///   * 先结束的一路 `drop_session` 把仍在跑的另一路的会话一起删掉
///     （`drain_pending_persist` 拿不到 → 映射丢失，违背「全部落盘」）。
///
/// 确定性键的唯一收益是「日志能把同一对话归组」，用**前缀**保留：
/// `session_id = <对话摘要>-<请求 nonce>`，同一对话仍可按前缀过滤；
/// 而跨请求的占位符一致性本来就由全局 `recent_fwd`/`recent_rev` 负责，不靠 sid。
fn make_session_id(headers: &HeaderMap, body: &serde_json::Value) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    if let Some(ip) = headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(',').next())
    {
        h.update(ip.trim().as_bytes());
    }
    if let Some(seed) = first_user_content(body) {
        h.update(seed.as_bytes());
    }
    let out = h.finalize();
    let digest: String = out.iter().take(8).map(|b| format!("{b:02x}")).collect();
    format!("{digest}-{:08x}", rand::random::<u32>())
}

/// 取首个 user 内容作为会话键素材。
fn first_user_content(body: &serde_json::Value) -> Option<String> {
    let msgs = body.get("messages")?.as_array()?;
    for m in msgs {
        if m.get("role").and_then(|r| r.as_str()) == Some("user") {
            if let Some(c) = m.get("content") {
                return Some(c.to_string());
            }
        }
    }
    None
}

/// 构建 MASK 事件明细（凭据类只留 digest/preview）。
pub(crate) fn build_event_items(
    store: &SessionStore,
    sid: &str,
    keep_plaintext: bool,
) -> Vec<EventItem> {
    let Some(s) = store.get(sid) else {
        return vec![];
    };
    let mut items = Vec::new();
    let mut ordered: Vec<&String> = s
        .last_hits
        .iter()
        .filter(|o| s.fwd.contains_key(*o))
        .collect();
    ordered.sort();
    let mut rest: Vec<&String> = s.fwd.keys().filter(|o| !s.last_hits.contains(*o)).collect();
    rest.sort();
    ordered.extend(rest);
    for orig in ordered.into_iter().take(30) {
        let Some(token) = s.fwd.get(orig) else {
            continue;
        };
        let label = s.labels.get(orig).cloned().unwrap_or_default();
        let cred = crate::config::is_credential_label(&label);
        let mut item = EventItem {
            label: label.clone(),
            token: token.clone(),
            original: String::new(),
            cred,
            digest: String::new(),
            preview: crate::mask::engine::preview(orig, &label),
            length: orig.chars().count(),
            hash: crate::mask::placeholder::token_suffix(token),
            restored: false,
        };
        // 日志是否保留凭据明文由 mask.log_credential_plaintext 决定（默认全留）。
        // 摘要始终计算：即使有明文，sha256 仍是跨库/跨天的同一性对照。
        if cred {
            item.digest = crate::mask::validators::cred_digest(orig);
        }
        if keep_plaintext || !cred {
            item.original = orig.clone();
        }
        items.push(item);
    }
    items
}

/// 原样转发（无会话：只读方法/暂停/透传路径）。
async fn forward_raw(
    state: &SharedState,
    method: &str,
    uri: &axum::http::Uri,
    headers: &HeaderMap,
    body: Bytes,
) -> Response {
    forward_inner(state, method, uri, headers, body, None).await
}

/// 转发 + 响应侧还原（有会话时）。
#[allow(clippy::too_many_arguments)]
async fn forward_with_restore(
    state: &SharedState,
    method: &str,
    uri: &axum::http::Uri,
    headers: &HeaderMap,
    body: Bytes,
    session: RestoreSession,
) -> Response {
    forward_inner(state, method, uri, headers, body, Some(session)).await
}

/// 响应还原所需的会话上下文。
#[derive(Clone)]
pub struct RestoreSession {
    pub sid: String,
    pub protocol: String,
    pub model: String,
    pub req_bytes: usize,
    pub req_dialog: String,
    /// 客户端请求头（随 RESTORE 事件落库，与 MASK 事件同一份）。
    pub request_headers: Vec<(String, String)>,
}

async fn forward_inner(
    state: &SharedState,
    method: &str,
    uri: &axum::http::Uri,
    headers: &HeaderMap,
    body: Bytes,
    session: Option<RestoreSession>,
) -> Response {
    let fwd = crate::upstream::http_client::forward_headers(headers);
    let path_and_query = uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
    let upstream = state.upstream();
    // 会话必须在**所有**退出路径上释放。
    //
    // 回归：请求开始时会话被置为 `inflight = true`（防空窗被 sweep 误删），而
    // `sweep` 会**跳过** inflight 会话 —— 所以一旦某条离开路径忘了 drop，
    // 那个槽位就**永久**留在 `sessions` 里。上游不可达（连接被拒）是最常见的
    // 触发场景：实测打 12 次即残留 12 个会话，长时间跑就是无界内存泄漏。
    let release = |sess: &Option<RestoreSession>| {
        if let Some(s) = sess {
            state.sessions.drop_session(&s.sid);
        }
    };
    // 守卫覆盖 forward_inner 的全部提前返回（build/send/聚合/解码失败）。
    // 流式分支不 disarm，而是把所有权移入 stream_response 的生成器。
    let mut session_guard = session
        .as_ref()
        .map(|s| crate::server::response::SessionGuard::new(s.sid.clone(), state.sessions));
    let req = match upstream.build_request(method, path_and_query, &fwd, body) {
        Ok(r) => r,
        Err(e) => {
            release(&session);
            return error_response(
                StatusCode::BAD_GATEWAY,
                &format!("upstream_build_failed: {e}"),
            );
        }
    };
    super::tracking::upstream_send();
    let send_t0 = std::time::Instant::now();
    match upstream.send(req).await {
        Ok(resp) => {
            let upstream_ms = send_t0.elapsed().as_millis() as u64;
            // 用 Option 持有，body 只能被取一次（流式/整包/透传三选一）。
            let mut resp = Some(resp);
            let resp_ref = resp.as_ref().expect("刚赋值");
            let status = resp_ref.status();
            let resp_headers = crate::upstream::http_client::forward_headers(resp_ref.headers());
            let ct = resp_ref
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            super::tracking::upstream_headers(
                status.as_u16(),
                super::response::is_streaming_response(&ct),
            );
            let enc = resp_ref
                .headers()
                .get("content-encoding")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();

            // 未压缩时保留原始 body，供后续流式/整包/透传路径使用。
            let mut pending_body: Option<Incoming> = None;

            // 有会话 + 响应可还原 → 走还原管线
            if let Some(sess) = session {
                // 压缩体先解码再还原（见 `stream::decode`）。
                //
                // 回归：请求侧已注入 `accept-encoding: identity`，但上游不保证遵守
                // （中转自行压缩 / 非标客户端）。未解码时 `restorable()` 只能返回
                // false → 整段透传、占位符原样下发，且不产生 RESTORE 事件
                // （restored/unresolved 全 0，静默泄漏）。
                //
                // 解码成功就**剥掉 content-encoding**（以明文下发）；
                // 解码失败保持原样,退回「不可还原则透传」。
                let stream_enabled = state.config.get().stream_response;
                let mut stream_decoder: Option<crate::stream::decode::StreamDecoder> = None;
                let (body_bytes, eff_enc): (Option<Bytes>, String) =
                    if crate::stream::decode::is_decodable(&enc) {
                        // gzip/deflate + 流式响应 + observe：边解压边还原，
                        // 不再等整包；br/zstd 仍走整包（增量 API 复杂）。
                        let try_stream = crate::server::response::is_streaming_response(&ct)
                            && !state.cmdblock().requires_whole_body()
                            && stream_enabled;
                        let kind = if try_stream {
                            crate::stream::decode::streaming_decodable(&enc)
                        } else {
                            None
                        };
                        if let Some(kind) = kind {
                            pending_body = Some(resp.take().expect("body 未被取过").into_body());
                            stream_decoder = Some(crate::stream::decode::StreamDecoder::new(kind));
                            (None, String::new())
                        } else {
                            let raw_body = resp.take().expect("body 未被取过").into_body();
                            match crate::stream::sse::aggregate_stream(raw_body).await {
                                Ok(raw) => match crate::stream::decode::decode(&raw, &enc) {
                                    Ok(Some(plain)) => (Some(Bytes::from(plain)), String::new()),
                                    // identity：体没动，但头也别再带出去（大小写变体统一）
                                    Ok(None) => (Some(raw), String::new()),
                                    Err(e) => {
                                        tracing::warn!(
                                            "[decode] 压缩体解码失败({enc}): {e};按原样透传"
                                        );
                                        (Some(raw), enc.clone())
                                    }
                                },
                                Err(e) => {
                                    state.sessions.drop_session(&sess.sid);
                                    return error_response(
                                        StatusCode::BAD_GATEWAY,
                                        &format!("upstream_read_failed: {e}"),
                                    );
                                }
                            }
                        }
                    } else {
                        pending_body = Some(resp.take().expect("body 未被取过").into_body());
                        // identity 的各种大小写/空白变体归一化成「无编码」，
                        // 与 `restorable` 共用同一判定，避免头体语义不一致。
                        let eff = if crate::stream::decode::is_identity(&enc) {
                            String::new()
                        } else {
                            crate::stream::decode::normalize_encoding(&enc)
                        };
                        (None, eff)
                    };
                let can_restore = crate::server::response::restorable(&ct, &eff_enc);
                if can_restore {
                    let cfg_meta = state.config.get();
                    let keep_plaintext = crate::config::log_keeps_credential_plaintext(&cfg_meta);
                    // 完整报文诊断环：凭据明文开关关闭时一并关闭（完整报文含凭据明文）
                    let (trace_max_bytes, trace_keep, trace_budget) =
                        if keep_plaintext && cfg_meta.full_trace_count > 0 {
                            (
                                cfg_meta.full_trace_max_bytes,
                                cfg_meta.full_trace_count,
                                cfg_meta.full_trace_total_bytes,
                            )
                        } else {
                            (0, 0, 0)
                        };
                    let meta = crate::server::response::StreamMeta {
                        host: uri.host().unwrap_or("").to_string(),
                        method: method.to_string(),
                        path: uri.path().to_string(),
                        model: sess.model.clone(),
                        protocol: sess.protocol.clone(),
                        status: status.as_u16(),
                        req_bytes: sess.req_bytes,
                        req_dialog: sess.req_dialog.clone(),
                        resp_dialog: String::new(), // 流式由响应侧回填
                        keep_plaintext,
                        ipv4_skip_net_broadcast: cfg_meta.mask.ipv4_skip_net_broadcast,
                        secret_prefixes: cfg_meta.mask.secret_prefixes.clone(),
                        trace_max_bytes,
                        trace_keep,
                        trace_budget,
                        request_headers: sess.request_headers.clone(),
                        response_scan: cfg_meta.response_scan,
                        builtin_rules: cfg_meta.mask.builtin_rules.clone(),
                        resp_bytes: 0,
                        upstream_ms,
                        first_byte_ms: upstream_ms,
                        audit_enabled: cfg_meta.audit.enabled,
                        audit_passive: cfg_meta.audit.passive,
                        audit_signals: cfg_meta.audit.signals.clone(),
                        audit_floor: crate::audit::Severity::parse(&cfg_meta.audit.severity_floor),
                    };
                    let cmdblock = state.cmdblock();
                    let store: &'static crate::mask::session::SessionStore = state.sessions;
                    // 压缩体已聚合/已解码：一律走整包还原（不再是流式字节流）。
                    // 非压缩体保留原流式路径（首字延迟更低）。
                    if let Some(decoded) = body_bytes {
                        let outcome = crate::server::response::process_and_emit(
                            &decoded, &ct, &sess.sid, store, &cmdblock, &state.bus, &meta,
                        );
                        emit_decoded_usage(state, &sess.model, &outcome.usage);
                        store.drop_session(&sess.sid);
                        return build_decoded_response(status, outcome, &resp_headers, &eff_enc);
                    }
                    if crate::server::response::is_streaming_response(&ct)
                        && !cmdblock.requires_whole_body()
                        && stream_enabled
                    {
                        let framing = crate::server::response::framing_of(&ct)
                            .unwrap_or(crate::stream::sse::Framing::Sse);
                        let bus = state.bus.clone();
                        let out_body = crate::server::response::stream_response(
                            pending_body.take().expect("未压缩路径必有 body"),
                            framing,
                            sess.sid.clone(),
                            store,
                            session_guard
                                .take()
                                .expect("流式分支必有已 armed 的会话守卫"),
                            stream_decoder.take(),
                            cmdblock.clone(),
                            bus,
                            meta,
                        );
                        let mut out = Response::builder().status(status);
                        {
                            let h = out.headers_mut().unwrap();
                            for (k, v) in resp_headers {
                                if let Some(name) = k {
                                    // 还原后长度变化:移除 content-length,改 chunked
                                    if name.as_str().eq_ignore_ascii_case("content-length") {
                                        continue;
                                    }
                                    // 流式解压后已是明文：必须剥掉 content-encoding
                                    if eff_enc.is_empty()
                                        && name.as_str().eq_ignore_ascii_case("content-encoding")
                                    {
                                        continue;
                                    }
                                    h.append(name, v);
                                }
                            }
                        }
                        return out.body(out_body).unwrap();
                    }
                    // 非流式:聚合并还原
                    match crate::stream::sse::aggregate_stream(
                        pending_body.take().expect("未压缩路径必有 body"),
                    )
                    .await
                    {
                        Ok(bytes) => {
                            let outcome = crate::server::response::process_and_emit(
                                &bytes, &ct, &sess.sid, store, &cmdblock, &state.bus, &meta,
                            );
                            // RESTORE / 审计事件的落库已收束到总线钩子(见 `AppState::new`),
                            // 这里不再自己按 id 捡 ring 尾巴——那种写法既有竞态(并发请求
                            // 会捡错事件),又因为事件 id 尚未赋定而落库 id 恒为 0。
                            // token 用量落库(只统计数量)
                            if !outcome.usage.is_empty() {
                                if let Some(es) = &state.event_store {
                                    es.add_tokens(&sess.model, outcome.usage);
                                }
                            }
                            store.drop_session(&sess.sid);
                            let mut out = Response::builder().status(if outcome.blocked {
                                StatusCode::SERVICE_UNAVAILABLE
                            } else {
                                status
                            });
                            if outcome.blocked {
                                let body = serde_json::json!({
                                    "error": {"code": "shield_command_blocked",
                                              "reason": "dangerous_command_in_response"}
                                })
                                .to_string();
                                let h = out.headers_mut().unwrap();
                                h.insert("content-type", "application/json".parse().unwrap());
                                return out.body(Body::from(body)).unwrap();
                            }
                            {
                                let h = out.headers_mut().unwrap();
                                for (k, v) in resp_headers {
                                    if let Some(name) = k {
                                        if name.as_str().eq_ignore_ascii_case("content-length") {
                                            continue;
                                        }
                                        h.append(name, v);
                                    }
                                }
                            }
                            return out.body(Body::from(outcome.body)).unwrap();
                        }
                        Err(e) => {
                            store.drop_session(&sess.sid);
                            return error_response(
                                StatusCode::BAD_GATEWAY,
                                &format!("upstream_read_failed: {e}"),
                            );
                        }
                    }
                }
                // 不可还原（压缩体等）：透传但清理会话
                state.sessions.drop_session(&sess.sid);

                // 已聚合的压缩体不能丢:把聚合字节原样回给客户端。
                if let Some(raw) = body_bytes {
                    let mut out = Response::builder().status(status);
                    {
                        let h = out.headers_mut().unwrap();
                        for (name, v) in resp_headers.iter() {
                            h.append(name.clone(), v.clone());
                        }
                    }
                    return out.body(Body::from(raw)).unwrap();
                }
            }

            // 无会话(build_session 失败等)或不可还原路径:原样透传。
            // body 可能已在解压分支被聚合取出,统一从 `pending_body` 取。
            let raw_body =
                pending_body.unwrap_or_else(|| resp.take().expect("body 未被取过").into_body());
            let chunks = crate::stream::sse::aggregate_stream(raw_body).await;
            match chunks {
                Ok(bytes) => {
                    let mut out = Response::builder().status(status);
                    {
                        let h = out.headers_mut().unwrap();
                        for (k, v) in resp_headers {
                            if let Some(name) = k {
                                h.append(name, v);
                            }
                        }
                    }
                    out.body(Body::from(bytes)).unwrap()
                }
                Err(e) => error_response(
                    StatusCode::BAD_GATEWAY,
                    &format!("upstream_read_failed: {e}"),
                ),
            }
        }
        Err(e) => {
            release(&session);
            error_response(StatusCode::BAD_GATEWAY, &format!("upstream_failed: {e}"))
        }
    }
}

/// 事件原因码 → 是否 fail-closed 阻断（供测试断言）。
pub fn error_status_for(kind: ErrorKind) -> u16 {
    kind.status()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn readonly_methods_exclude_delete() {
        assert!(is_readonly(&Method::GET));
        assert!(is_readonly(&Method::HEAD));
        assert!(is_readonly(&Method::OPTIONS));
        assert!(
            !is_readonly(&Method::DELETE),
            "DELETE 可带 body，必须走管线"
        );
    }

    #[test]
    fn json_content_type_detection() {
        assert!(is_json_ct("application/json"));
        assert!(is_json_ct("application/json; charset=utf-8"));
        assert!(is_json_ct("application/x-ndjson"));
        assert!(!is_json_ct("multipart/form-data"));
        assert!(!is_json_ct("text/plain"));
    }

    #[test]
    fn session_id_is_unique_per_request_but_groups_by_context() {
        let body = json!({"messages": [{"role": "user", "content": "hello"}]});
        let h = HeaderMap::new();
        let a = make_session_id(&h, &body);
        let b = make_session_id(&h, &body);
        // 同一对话上下文：摘要前缀相同 → 日志仍可按前缀归组
        let a_prefix = a.split('-').next().unwrap();
        let b_prefix = b.split('-').next().unwrap();
        assert_eq!(a_prefix, b_prefix);
        assert_eq!(a_prefix.len(), 16);
        // 但每请求唯一：并发/重试不会共用同一会话槽位
        assert_ne!(a, b, "每请求必须拿到独立会话槽位");
        assert_eq!(a.len(), 16 + 1 + 8);
        // 不同内容 → 不同摘要前缀
        let body2 = json!({"messages": [{"role": "user", "content": "other"}]});
        assert_ne!(
            a_prefix,
            make_session_id(&h, &body2).split('-').next().unwrap()
        );
    }

    #[test]
    fn identity_is_forced_on_pipeline_requests() {
        // 任何走脱敏管线的请求都必须声明 identity：否则 gzip 响应会被
        // `response::restorable` 判为不可还原而整段透传（占位符泄漏）。
        let mut h = HeaderMap::new();
        h.insert("content-type", "application/json".parse().unwrap());
        h.insert("accept-encoding", "gzip, br".parse().unwrap());
        force_identity_encoding(&mut h);
        assert_eq!(h.get("accept-encoding").unwrap(), "identity");
        // 无 content-type 也照样注入（非 JSON 请求同样可能带占位符）
        let mut h2 = HeaderMap::new();
        force_identity_encoding(&mut h2);
        assert_eq!(h2.get("accept-encoding").unwrap(), "identity");
    }
}
