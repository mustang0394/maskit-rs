//! axum 路由装配：/console（内嵌 UI + 管理 API）与其余全部路径（LLM 反代）。

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use std::sync::Arc;

use crate::config::ConfigCenter;

pub mod console_api;
pub mod proxy;
mod requests;
pub mod response;
pub mod static_ui;
mod tracking;

use crate::mask::engine::CustomWords;
use crate::mask::session::SessionStore;
use crate::store::events::EventBus;
use crate::upstream::UpstreamClient;

/// 全局共享状态。
pub struct AppState {
    pub config: Arc<ConfigCenter>,
    pub bus: Arc<EventBus>,
    /// 上游客户端(**配置变更时热重载**:改 upstream.target 无需重启)
    upstream: std::sync::RwLock<Arc<UpstreamClient>>,
    /// 会话存储。生产环境是进程唯一的全局 `STORE`;测试可注入各自实例。
    ///
    /// 回归(CI 实测,与 `main.rs` 里钩子那段同源的坑):早期这里硬编码
    /// `&STORE`,而 `AppState::new` 会在其上 `register_words` —— 该函数会
    /// **删除**不在本次 enabled 列表里的词。并发测试时,用例 A 刚播种的
    /// `ltdsj` 会被用例 B 的 `Harness::new` 当「过期词」删掉,断言随机失败。
    pub sessions: &'static SessionStore,
    /// SQLite 事件库(可选:打开失败时退化为仅内存 ring)
    pub event_store: Option<Arc<crate::store::db::EventStore>>,
    /// 命令拦截引擎
    cmdblock: std::sync::RwLock<Arc<crate::cmdblock::CmdBlockEngine>>,
    /// 自定义词/正则引擎(配置变更时重建)
    custom_words: std::sync::RwLock<Arc<CustomWords>>,
    /// 实际监听地址（bind 发生在 AppState 构造之后，由 main 回填）。
    bound: std::sync::OnceLock<(String, u16)>,
}

impl AppState {
    /// 用进程全局 `STORE` 构造(生产环境的唯一入口)。
    pub fn new(
        config: Arc<ConfigCenter>,
        bus: Arc<EventBus>,
        upstream: Arc<UpstreamClient>,
        event_store: Option<Arc<crate::store::db::EventStore>>,
    ) -> Self {
        Self::with_store(
            config,
            bus,
            upstream,
            event_store,
            &crate::mask::session::STORE,
        )
    }

    /// 注入自定义会话存储(测试用:每个用例一份,避免全局副作用互串)。
    pub fn with_store(
        config: Arc<ConfigCenter>,
        bus: Arc<EventBus>,
        upstream: Arc<UpstreamClient>,
        event_store: Option<Arc<crate::store::db::EventStore>>,
        sessions: &'static SessionStore,
    ) -> Self {
        let cfg = config.get();
        // 内存映射 TTL 跟随 mapping_ttl（启动即对齐，热更新在 rebuild_runtime 中再对齐）。
        sessions.set_ttl(cfg.mask.mapping_ttl);
        let custom = Arc::new(CustomWords::build(&cfg));
        // 播种自定义词确定性占位符(跨重启稳定)。注意：写的是**本实例的**
        // store，不是全局 STORE —— 否则并发用例会互相删词。
        custom.register_words(sessions);
        let cmdblock = Arc::new(crate::cmdblock::CmdBlockEngine::new(&cfg));
        // 事件/审计落库收束到总线内部:钩子在**赋 id 之后**被调用,
        // 从而保证库里 id 与内存 ring 一致(早先调用方自己 enqueue,
        // 库里 id 恒为 0 → 列表能看、点开 404;流式 RESTORE 还完全没落库)。
        if let Some(es) = &event_store {
            let e1 = es.clone();
            let e2 = es.clone();
            let e3 = es.clone();
            bus.set_hooks(
                Arc::new(move |ev: &crate::store::events::Event| {
                    e1.enqueue(ev.clone());
                    tracking::record_event(ev);
                }),
                Arc::new(move |ev: &crate::store::events::AuditEvent| e2.enqueue_audit(ev.clone())),
            );
            // 完整报文诊断环：只有注入钩子后 `put_trace` 才会真正落库；
            // 无事件库（纯内存降级）时自动丢弃，不影响代理。
            bus.set_trace_hook(Arc::new(move |t| e3.enqueue_trace(t)));
        }
        Self {
            config,
            bus,
            upstream: std::sync::RwLock::new(upstream),
            sessions,
            event_store,
            custom_words: std::sync::RwLock::new(custom),
            cmdblock: std::sync::RwLock::new(cmdblock),
            bound: std::sync::OnceLock::new(),
        }
    }

    /// 记录实际监听地址（main 在 bind 成功后调用）。
    pub fn set_bound_addr(&self, host: String, port: u16) {
        let _ = self.bound.set((host, port));
    }

    pub fn bound_addr(&self) -> Option<&(String, u16)> {
        self.bound.get()
    }

    /// 取当前上游客户端。
    pub fn upstream(&self) -> Arc<UpstreamClient> {
        self.upstream.read().unwrap().clone()
    }

    /// 取命令拦截引擎。
    pub fn cmdblock(&self) -> Arc<crate::cmdblock::CmdBlockEngine> {
        self.cmdblock.read().unwrap().clone()
    }

    /// 取当前自定义词引擎（配置热更新后由 rebuild_custom_words 替换）。
    pub fn custom_words(&self) -> Arc<CustomWords> {
        self.custom_words.read().unwrap().clone()
    }

    /// 配置变更后重建运行时组件（词表 / 命令拦截 / 上游客户端）。
    ///
    /// 上游热重载是必需的：否则控制台改了 target 却不生效，用户以为配好了
    /// （真实冒烟实测：改配置后请求仍打到启动时的占位上游 → 502）。
    pub fn rebuild_runtime(&self) {
        let cfg = self.config.get();
        self.sessions.set_ttl(cfg.mask.mapping_ttl);
        let custom = Arc::new(CustomWords::build(&cfg));
        // 配置热更新后必须重新播种自定义词映射：
        // 新增/改名/删除的敏感词要同步进 custom_fwd/custom_rev（永久映射），
        // 否则新词只能拿到**随机**占位符（跨重启不稳定，历史消息还原不回来）。
        // 幂等：seed_custom_words 会保留未变词的旧映射、清理已删词。
        custom.register_words(self.sessions);
        *self.custom_words.write().unwrap() = custom;
        *self.cmdblock.write().unwrap() = Arc::new(crate::cmdblock::CmdBlockEngine::new(&cfg));
        if let Ok(new_upstream) = UpstreamClient::new(&cfg.upstream) {
            *self.upstream.write().unwrap() = Arc::new(new_upstream);
        } else {
            // target 为空/非法：保持占位客户端（请求会得到 502 并留痕）
            *self.upstream.write().unwrap() =
                Arc::new(UpstreamClient::new_or_placeholder(&cfg.upstream));
        }
    }
}

pub type SharedState = Arc<AppState>;

pub fn build_router(state: SharedState) -> Router {
    let console = Router::new()
        // UI
        .route("/console", get(static_ui::index))
        .route("/console/", get(static_ui::index))
        .route("/console/style.css", get(static_ui::static_asset_named))
        .route("/console/app.js", get(static_ui::static_asset_named))
        // 配置
        .route(
            "/console/api/config",
            get(console_api::get_config).post(console_api::put_config),
        )
        .route("/console/api/config/patch", post(console_api::patch_config))
        // 状态与启停
        .route("/console/api/status", get(console_api::get_status))
        .route("/console/api/health", get(console_api::health))
        .route("/console/api/proxy/pause", post(console_api::pause))
        .route("/console/api/proxy/resume", post(console_api::resume))
        // 日志
        .route("/console/api/requests", get(requests::list))
        .route("/console/api/requests/detail", get(requests::detail))
        .route("/console/api/requests/export", get(requests::export))
        .route("/console/api/logs", get(console_api::get_logs))
        .route("/console/api/logs/detail", get(console_api::get_log_detail))
        .route("/console/api/logs/clear", post(console_api::clear_logs))
        .route("/console/api/logs/export", get(console_api::export_logs))
        .route(
            "/console/api/logs/trace/download",
            get(console_api::download_trace),
        )
        // 统计
        .route("/console/api/stats/today", get(console_api::stats_today))
        .route(
            "/console/api/stats/history",
            get(console_api::stats_history),
        )
        .route("/console/api/stats/models", get(console_api::stats_models))
        // 审计
        .route(
            "/console/api/audit/events",
            get(console_api::get_audit_events),
        )
        .route(
            "/console/api/audit/clear",
            post(console_api::clear_audit_events),
        )
        // 运维
        .route(
            "/console/api/upstream/test",
            post(console_api::test_upstream),
        )
        .route("/console/api/demo/mask", post(console_api::demo_mask))
        .route("/console/api/mask/test", post(console_api::mask_test))
        .route("/console/api/rotate-token", post(console_api::rotate_token))
        .route("/console/api/data-dir", get(console_api::data_dir))
        .route("/console/{*rest}", get(static_ui::static_asset));

    Router::new()
        // 根路径：上游未配置时返回引导页（直接 502 对首次使用者毫无信息量）。
        // 上游一旦配置，/ 仍原样透传给上游，不劫持真实 API 的根端点。
        .route("/", get(root_landing))
        // 浏览器会自动请求 /favicon.ico。不接管就会被当成反代流量转发给上游，
        // 并在事件日志里刷一条 PASS —— 实测**一次页面加载就是一条**，
        // 把用户想看的真实事件冲得看不见。这里直接 204 + 长缓存。
        .route("/favicon.ico", get(favicon))
        .merge(console)
        .fallback(proxy::handler)
        .layer(axum::middleware::from_fn(security_headers_middleware))
        .layer(axum::middleware::from_fn(
            crate::server::console_api::origin_middleware,
        ))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            crate::server::console_api::auth_middleware,
        ))
        .with_state(state)
}

/// `/favicon.ico`：204 + 长缓存，避免它被当成反代流量转发给上游并污染事件日志。
async fn favicon() -> Response {
    (
        StatusCode::NO_CONTENT,
        [(axum::http::header::CACHE_CONTROL, "public, max-age=604800")],
    )
        .into_response()
}

/// 根路径引导页：仅在「上游未配置」时替代 502。
///
/// 上游一旦配置，`/` 属于上游的资源，交给反代管线原样透传，不劫持。
async fn root_landing(State(state): State<SharedState>) -> Response {
    let cfg = state.config.get();
    if !cfg.upstream.target.trim().is_empty() {
        return crate::server::proxy::proxy_root(state).await;
    }
    let html = r#"<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><title>Maskit-RS</title>
<style>
 body{font:15px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI","Noto Sans CJK SC",sans-serif;
      background:#0f1115;color:#e6e8ec;max-width:640px;margin:12vh auto;padding:0 24px}
 a{color:#4f9cf9} code{background:#1e222b;padding:2px 6px;border-radius:4px;font-size:13px}
 h1{font-size:22px;margin:0 0 6px} p{color:#b8bec9} ul{padding-left:20px;color:#b8bec9}
 .box{background:#171a21;border:1px solid #2a2f3a;border-radius:10px;padding:16px 20px;margin-top:18px}
</style></head><body>
<h1>Maskit-RS</h1>
<p>本地 LLM 脱敏网关正在运行。</p>
<div class="box">
  <p><strong>Web 控制台：</strong><a href="/console">/console</a></p>
  <p><strong>下一步：</strong>到控制台「设置」页填入上游地址（如 <code>https://api.your-relay.com</code>），保存后立即生效。</p>
</div>
<p style="margin-top:22px">客户端接入：</p>
<ul>
  <li>OpenAI SDK / Cursor / Codex：<code>base_url = http://127.0.0.1:18701/v1</code></li>
  <li>Anthropic SDK / Claude Code：<code>ANTHROPIC_BASE_URL=http://127.0.0.1:18701</code></li>
  <li>健康检查：<code>GET /console/api/health</code></li>
</ul>
</body></html>"#;
    (
        StatusCode::OK,
        [
            ("content-type", "text/html; charset=utf-8"),
            ("content-security-policy", CSP),
        ],
        html,
    )
        .into_response()
}

/// 安全响应头（对齐 Python `security_headers` 的核心语义）。
async fn security_headers_middleware(req: Request, next: axum::middleware::Next) -> Response {
    let path = req.uri().path().to_string();
    let is_api = path.starts_with("/console/api/");
    // CSP 只给**我们自己的** HTML 页面加（/console 与根引导页）。
    // 不能按「响应是 text/html」判：这个网关会把任意路径反代给上游，
    // 上游若返回 HTML 页面，注入我们的 CSP 会直接把它的内联脚本打死。
    let is_own_html = path == "/console" || path == "/console/";
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    if let Ok(v) = axum::http::HeaderValue::from_str("nosniff") {
        h.insert("x-content-type-options", v);
    }
    if let Ok(v) = axum::http::HeaderValue::from_str("DENY") {
        h.insert("x-frame-options", v);
    }
    if let Ok(v) = axum::http::HeaderValue::from_str("no-referrer") {
        h.insert("referrer-policy", v);
    }
    // 控制台 API 的响应体含 `panel_token`（/config）、日志/审计原文等敏感内容，
    // 一律禁止任何层级的缓存（浏览器 / 中间代理的磁盘缓存）。
    if is_api {
        if let Ok(v) = axum::http::HeaderValue::from_str("no-store") {
            h.insert("cache-control", v);
        }
    }
    if is_own_html {
        if let Ok(v) = axum::http::HeaderValue::from_str(CSP) {
            h.insert("content-security-policy", v);
        }
    }
    resp
}

/// 控制台自己的 CSP。
///
/// 控制台是嵌入式单页（脚本全部外链，无内联 script）；`style-src` 需要
/// `'unsafe-inline'` 是因为根路径引导页用了内联 `<style>` 块。
/// 作用是纵深防御：控制台一旦被注入，CSP 是挡住凭据外发的第二道防线。
const CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; \
     img-src 'self' data:; connect-src 'self'; font-src 'self'; object-src 'none'; \
     base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

/// 透传转发 handler（M1：body 原样转发上游，响应原样回写）。
/// M6 将替换为完整脱敏管线。
pub async fn passthrough(
    state: &SharedState,
    method: &str,
    uri: &Uri,
    headers: &HeaderMap,
    body: bytes::Bytes,
) -> Response {
    let mut fwd = crate::upstream::http_client::forward_headers(headers);
    // SSE 请求声明 identity：上游压缩会让流式接管退化（对齐 Python）
    let ct = headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    if ct.contains("json") {
        fwd.insert(
            "accept-encoding",
            axum::http::HeaderValue::from_static("identity"),
        );
    }
    let upstream = state.upstream();
    let req = match upstream.build_request(
        method,
        uri.path_and_query().map(|p| p.as_str()).unwrap_or("/"),
        &fwd,
        body,
    ) {
        Ok(r) => r,
        Err(e) => {
            return error_response(
                StatusCode::BAD_GATEWAY,
                &format!("upstream_build_failed: {e}"),
            );
        }
    };
    match upstream.send(req).await {
        Ok(resp) => {
            let status = resp.status();
            let resp_headers = crate::upstream::http_client::forward_headers(resp.headers());
            let body_bytes = match crate::upstream::http_client::read_body_limited(
                resp.into_body(),
                64 * 1024 * 1024,
            )
            .await
            {
                Ok(b) => b,
                Err(e) => {
                    return error_response(
                        StatusCode::BAD_GATEWAY,
                        &format!("upstream_read_failed: {e}"),
                    )
                }
            };
            let mut out = Response::builder().status(status);
            {
                let h = out.headers_mut().unwrap();
                for (k, v) in resp_headers {
                    if let Some(name) = k {
                        h.append(name, v);
                    }
                }
            }
            out.body(Body::from(body_bytes)).unwrap()
        }
        Err(e) => error_response(StatusCode::BAD_GATEWAY, &format!("upstream_failed: {e}")),
    }
}

/// rule_actions=block 的 503 响应（带命中标签与禁止重试头）。
pub fn rule_block_response(labels: &[String]) -> Response {
    let body = serde_json::json!({
        "error": {
            "code": "shield_rule_blocked",
            "reason": "rule_action_block",
            "labels": labels,
        }
    });
    let mut resp = (
        StatusCode::SERVICE_UNAVAILABLE,
        [(axum::http::header::CONTENT_TYPE, "application/json")],
        serde_json::to_string(&body).unwrap_or_default(),
    )
        .into_response();
    resp.headers_mut().insert(
        axum::http::header::HeaderName::from_static("x-should-retry"),
        axum::http::header::HeaderValue::from_static("false"),
    );
    resp
}

/// 结构化错误响应（JSON body，对齐 Python 的 error 形态）。
pub fn error_response(status: StatusCode, message: &str) -> Response {
    let body = serde_json::json!({ "error": message });
    (
        status,
        [(axum::http::header::CONTENT_TYPE, "application/json")],
        serde_json::to_string(&body).unwrap_or_default(),
    )
        .into_response()
}

/// 统一入口：M1 阶段所有反代路径走 passthrough。
/// （M6 起 proxy::handler 承接完整管线；此函数保留为模块内工具。）
#[allow(dead_code)]
pub async fn forward_all(state: SharedState, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let body_bytes = match axum::body::to_bytes(body, state.config.max_body_bytes()).await {
        Ok(b) => b,
        Err(e) => {
            return error_response(StatusCode::BAD_REQUEST, &format!("body_read_failed: {e}"))
        }
    };
    let method = parts.method.as_str().to_string();
    passthrough(&state, &method, &parts.uri, &parts.headers, body_bytes).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rule_block_response_has_status_headers_and_labels() {
        let labels = vec!["PHONE".to_string(), "CARD".to_string()];
        let resp = rule_block_response(&labels);
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            resp.headers()
                .get(axum::http::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("application/json")
        );
        assert_eq!(
            resp.headers()
                .get("x-should-retry")
                .and_then(|v| v.to_str().ok()),
            Some("false")
        );
    }
}
