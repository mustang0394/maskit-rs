//! 上游 HTTP 客户端：连接池 / 超时 / 透传转发。
//!
//! 使用 hyper 客户端直连（PLAN §9 风险对策：reqwest 对流式回写细粒度控制不足）。

use http_body_util::BodyExt;
use hyper::body::{Bytes, Incoming};
use hyper::header::{HeaderMap, HeaderName, HeaderValue};
use hyper::Request;
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::{connect::HttpConnector, Client};
use hyper_util::rt::{TokioExecutor, TokioTimer};
use std::time::Duration;

/// 上游请求构建所需的最小信息（与 scheme/host/port 解耦，见 parse_target）。
#[derive(Debug, Clone, PartialEq)]
pub struct TargetParts {
    pub scheme: String, // "http" | "https"
    pub host: String,   // 不含端口
    pub port: u16,
    /// 上游目标自带的路径前缀（如 target=https://relay.example.com/v1 → "/v1"）
    pub path_prefix: String,
}

/// 解析 upstream.target（对齐 Python `_parse_upstream_target`）。
/// 支持 `https://host:port/base/path` 形态；缺省 scheme=https，缺省端口按 scheme。
pub fn parse_target(target: &str) -> Result<TargetParts, String> {
    let t = target.trim();
    if t.is_empty() {
        return Err("upstream.target 为空".into());
    }
    let (scheme, rest) = if let Some(r) = t.strip_prefix("https://") {
        ("https", r)
    } else if let Some(r) = t.strip_prefix("http://") {
        ("http", r)
    } else {
        return Err(format!("upstream.target 缺少 scheme: {t}"));
    };
    // 分离 host[:port] 与 path
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], rest[i..].to_string()),
        None => (rest, String::new()),
    };
    // IPv6 字面量 [::1]:8080
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        match stripped.find(']') {
            Some(j) => {
                let h = &stripped[..j];
                let after = &stripped[j + 1..];
                let p = after
                    .strip_prefix(':')
                    .and_then(|s| s.parse::<u16>().ok())
                    .unwrap_or(if scheme == "https" { 443 } else { 80 });
                (h.to_string(), p)
            }
            None => return Err(format!("非法 IPv6 authority: {authority}")),
        }
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => match p.parse::<u16>() {
                Ok(p) => (h.to_string(), p),
                Err(_) => (
                    authority.to_string(),
                    if scheme == "https" { 443 } else { 80 },
                ),
            },
            None => (
                authority.to_string(),
                if scheme == "https" { 443 } else { 80 },
            ),
        }
    };
    if host.is_empty() {
        return Err("upstream.target host 为空".into());
    }
    let path_prefix = if path.is_empty() || path == "/" {
        String::new()
    } else {
        path.trim_end_matches('/').to_string()
    };
    Ok(TargetParts {
        scheme: scheme.into(),
        host,
        port,
        path_prefix,
    })
}

/// 上游客户端。整个进程一个实例（连接池内建）。
pub struct UpstreamClient {
    http: Client<HttpsConnector<HttpConnector>, http_body_util::Full<Bytes>>,
    pub target: TargetParts,
    pub extra_headers: Vec<(HeaderName, HeaderValue)>,
    connect_timeout: Duration,
    /// 等待响应头的超时（0 = 300s 安全上限）
    read_timeout_secs: u64,
}

impl UpstreamClient {
    /// 永不失败的构造：target 为空/非法时回落到不可达占位（反代路径会返回 502）。
    /// main 与测试都走这个入口，保证「未配置上游」也能起服务。
    pub fn new_or_placeholder(cfg: &crate::config::UpstreamConfig) -> Self {
        match Self::new(cfg) {
            Ok(c) => c,
            Err(_) => {
                let mut fallback = cfg.clone();
                fallback.target = "http://127.0.0.1:9".into(); // 不可达（discard 端口）
                Self::new(&fallback).expect("占位上游构建失败")
            }
        }
    }

    pub fn new(cfg: &crate::config::UpstreamConfig) -> Result<Self, String> {
        Self::with_tls(cfg, HttpsConnectorBuilder::new().with_webpki_roots())
    }

    fn with_tls(
        cfg: &crate::config::UpstreamConfig,
        tls: HttpsConnectorBuilder<hyper_rustls::builderstates::WantsSchemes>,
    ) -> Result<Self, String> {
        let target = parse_target(&cfg.target)?;
        let mut http_connector = HttpConnector::new();
        // scheme 由外层 HTTPS 连接器校验，内层只负责建立 TCP 连接。
        http_connector.enforce_http(false);
        http_connector
            .set_connect_timeout(Some(Duration::from_secs(cfg.connect_timeout_secs.max(1))));
        http_connector.set_nodelay(true);
        let connector = tls
            .https_or_http()
            .enable_http1()
            .wrap_connector(http_connector);
        let client: Client<_, http_body_util::Full<Bytes>> = Client::builder(TokioExecutor::new())
            .pool_idle_timeout(Duration::from_secs(90))
            .pool_timer(TokioTimer::new())
            .build(connector);
        let extra = {
            let mut v = Vec::new();
            for (k, val) in &cfg.extra_headers {
                let name = HeaderName::from_bytes(k.as_bytes())
                    .map_err(|e| format!("extra_headers 非法头名 {k}: {e}"))?;
                let value = HeaderValue::from_str(val)
                    .map_err(|e| format!("extra_headers 非法头值 {k}: {e}"))?;
                v.push((name, value));
            }
            v
        };
        Ok(Self {
            http: client,
            target,
            extra_headers: extra,
            connect_timeout: Duration::from_secs(cfg.connect_timeout_secs.max(1)),
            read_timeout_secs: cfg.read_timeout_secs,
        })
    }

    /// 构造发往上游的请求。
    ///
    /// * `client_path` — 客户端原始 path+query（已剥除 console 前缀）
    /// * `headers` — 转发头（调用方已剔除逐跳头）
    /// * `body` — 请求体
    #[allow(clippy::too_many_arguments)]
    pub fn build_request(
        &self,
        method: &str,
        client_path: &str,
        headers: &HeaderMap,
        body: Bytes,
    ) -> Result<Request<http_body_util::Full<Bytes>>, String> {
        let host = bracketed_host(&self.target.host);
        let uri = format!(
            "{}://{}:{}{}{}",
            self.target.scheme, host, self.target.port, self.target.path_prefix, client_path,
        );
        let uri: hyper::Uri = uri.parse().map_err(|e| format!("上游 URI 非法: {e}"))?;
        let body_len = body.len();
        let mut req = Request::builder()
            .method(method)
            .uri(uri)
            .body(http_body_util::Full::new(body))
            .map_err(|e| format!("构建上游请求失败: {e}"))?;
        // 先放逐跳剔除后的客户端头，再补 Host 与逐 hop 必需头
        *req.headers_mut() = forward_headers(headers);
        let host_hdr = if self.target.port == 443 && self.target.scheme == "https"
            || self.target.port == 80 && self.target.scheme == "http"
        {
            host.clone()
        } else {
            format!("{}:{}", host, self.target.port)
        };
        if let Ok(v) = HeaderValue::from_str(&host_hdr) {
            req.headers_mut().insert(hyper::header::HOST, v);
        }
        // Full body：声明 content-length
        if body_len > 0 {
            req.headers_mut()
                .insert(hyper::header::CONTENT_LENGTH, HeaderValue::from(body_len));
        }
        for (k, v) in &self.extra_headers {
            req.headers_mut().append(k.clone(), v.clone());
        }
        Ok(req)
    }

    /// 发送请求并返回响应。注意：响应 body 是 Incoming 流，由调用方决定
    /// 整包聚合还是流式转发。
    pub async fn send(
        &self,
        req: Request<http_body_util::Full<Bytes>>,
    ) -> Result<hyper::Response<Incoming>, String> {
        // 外层预算 = 连接预算 + 等待响应头预算。
        // `read_timeout_secs=0` 保持旧的 300s 安全上限（SSE 的 body 读取不受
        // 此超时影响：http.request() 在响应头到达时即完成）。
        let read = if self.read_timeout_secs == 0 {
            Duration::from_secs(300)
        } else {
            Duration::from_secs(self.read_timeout_secs)
        };
        let fut = self.http.request(req);
        match tokio::time::timeout(self.connect_timeout + read, fut).await {
            Ok(Ok(resp)) => Ok(resp),
            Ok(Err(e)) => Err(format!("上游请求失败: {e}")),
            Err(_) => Err("上游请求超时".into()),
        }
    }
}

/// 日志用请求头上限。
///
/// 防滥用：请求头是**客户端完全可控**的，不设上限时恶意客户端可以用
/// 几百个超大自定义头把事件库撑爆（每个头都会随 payload 落 SQLite）。
const LOG_HEADERS_MAX_COUNT: usize = 100;
const LOG_HEADERS_MAX_VALUE_LEN: usize = 2048;
const LOG_HEADERS_MAX_TOTAL_BYTES: usize = 16 * 1024;

/// 采集请求头供事件日志展示（**保序 + 保留同名重复头**）。
///
/// * `keep_plaintext` — 为 false 时把凭据类头的**值**换成 `***`
///   （头名保留，否则排查时看不出客户端到底带了哪些认证头）。
///   与 `dialog` 的 `log_credential_plaintext` 同一开关、同一语义。
///
/// 头名统一转小写（HTTP 头名大小写不敏感，归一化后更好检索与比对）；
/// 非 UTF-8 头值用 lossy 转换（`HeaderValue` 里的原始字节无法直接当字符串）。
///
/// 超限行为：单值超长截断并带 `…` 后缀；头数或总字节超限则**停止采集并追加
/// 一条 `x-shield-truncated` 标记**，而不是静默丢头 —— 日志里必须看得出
/// 「这里被截了」，否则会误导排查。
pub fn collect_log_headers(headers: &HeaderMap, keep_plaintext: bool) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> =
        Vec::with_capacity(headers.len().min(LOG_HEADERS_MAX_COUNT));
    let mut total = 0usize;
    let mut truncated = false;
    for (name, value) in headers {
        if out.len() >= LOG_HEADERS_MAX_COUNT {
            truncated = true;
            break;
        }
        let key = name.as_str().to_ascii_lowercase();
        let val = if !keep_plaintext && is_credential_header(&key) {
            "***".to_string()
        } else {
            let s = String::from_utf8_lossy(value.as_bytes()).to_string();
            if s.len() > LOG_HEADERS_MAX_VALUE_LEN {
                // 按字符边界安全截断（不能切在多字节序列中间）
                let mut cut = LOG_HEADERS_MAX_VALUE_LEN;
                while cut > 0 && !s.is_char_boundary(cut) {
                    cut -= 1;
                }
                format!("{}…", &s[..cut])
            } else {
                s
            }
        };
        let cost = key.len() + val.len();
        if total + cost > LOG_HEADERS_MAX_TOTAL_BYTES {
            truncated = true;
            break;
        }
        total += cost;
        out.push((key, val));
    }
    if truncated {
        out.push(("x-shield-truncated".to_string(), "true".to_string()));
    }
    out
}

/// 判定是否为凭据类请求头（PLAN §2.2 / Python `_CREDENTIAL_HEADER_NAMES`）。
/// extra_headers 注入时凭据头一律跳过——凭据归客户端所有。
pub fn is_credential_header(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "authorization"
            | "proxy-authorization"
            | "cookie"
            | "x-api-key"
            | "api-key"
            | "apikey"
            | "x-goog-api-key"
            | "x-auth-token"
            | "x-access-token"
            | "x-token"
            | "x-session-token"
            | "private-token"
            | "x-gitlab-token"
            | "x-github-token"
            | "x-amz-security-token"
            | "x-amz-credential"
            | "x-client-secret"
            | "client-secret"
    )
}

/// HTTP 逐跳头（转发时必须剔除）。
pub fn is_hop_by_hop_header(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    matches!(
        n.as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
            | "host"
            | "content-length"
    )
}

/// 空 body 的快捷构造。
#[allow(dead_code)] // M6+ 使用
pub fn empty_body() -> http_body_util::Full<Bytes> {
    http_body_util::Full::new(Bytes::new())
}

/// Incoming body 聚合为 Bytes（带上限）。
pub async fn read_body_limited(mut body: Incoming, limit: usize) -> Result<Bytes, String> {
    let mut buf = bytes::BytesMut::with_capacity(8 * 1024);
    while let Some(frame) = body.frame().await {
        let data = frame.map_err(|e| format!("读取 body 失败: {e}"))?;
        if let Some(slice) = data.data_ref() {
            if buf.len() + slice.len() > limit {
                return Err(crate::error::ErrorKind::BodyTooLarge.reason().to_string());
            }
            buf.extend_from_slice(slice);
        }
    }
    Ok(buf.freeze())
}

/// 从 HeaderMap 克隆转发头（剔除逐跳头）。
pub fn forward_headers(headers: &HeaderMap) -> HeaderMap {
    let mut out = HeaderMap::new();
    for (k, v) in headers {
        if is_hop_by_hop_header(k.as_str()) {
            continue;
        }
        // append 保留同名多值（多个 accept / set-cookie），insert 会压成最后一个
        out.append(k.clone(), v.clone());
    }
    out
}

/// IPv6 字面量在 URI/Host 中必须加方括号；域名/IPv4 原样。
pub fn bracketed_host(host: &str) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    }
}

/// `host:port` 形式（IPv6 自动加方括号），供 TCP connect / 展示使用。
pub fn authority(host: &str, port: u16) -> String {
    format!("{}:{}", bracketed_host(host), port)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn https_proxy_checks_certificates_and_serves_json_and_sse() {
        use crate::config::ConfigCenter;
        use crate::mask::session::SessionStore;
        use crate::server::{build_router, AppState};
        use crate::store::events::EventBus;
        use axum::body::Body;
        use std::sync::Arc;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio_rustls::{rustls, TlsAcceptor};
        use tower::ServiceExt;

        for (name, trusted, stream) in [
            ("127.0.0.1", true, false),
            ("127.0.0.1", true, true),
            ("127.0.0.1", false, false),
            ("localhost", true, false),
        ] {
            let cert = rcgen::generate_simple_self_signed(vec![name.into()]).unwrap();
            let der = cert.cert.der().clone();
            // 测试端与 hyper-rustls 的 ring 构建选项保持一致。
            #[allow(deprecated)]
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let server = rustls::ServerConfig::builder_with_provider(provider.clone())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![der.clone()],
                    rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der())
                        .into(),
                )
                .unwrap();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let dir = tempfile::tempdir().unwrap();
            let (center, _) = ConfigCenter::load_or_init(dir.path()).unwrap();
            let mut cfg = center.get();
            cfg.upstream.target = format!("https://{}", listener.local_addr().unwrap());
            let client = if trusted {
                let mut roots = rustls::RootCertStore::empty();
                roots.add(der).unwrap();
                let tls = rustls::ClientConfig::builder_with_provider(provider)
                    .with_safe_default_protocol_versions()
                    .unwrap()
                    .with_root_certificates(roots)
                    .with_no_client_auth();
                UpstreamClient::with_tls(
                    &cfg.upstream,
                    HttpsConnectorBuilder::new().with_tls_config(tls),
                )
            } else {
                UpstreamClient::new(&cfg.upstream)
            }
            .unwrap();
            center.update(cfg);
            let app = build_router(Arc::new(AppState::with_store(
                center,
                EventBus::new(),
                Arc::new(client),
                None,
                Box::leak(Box::new(SessionStore::new())),
            )));
            let (ct, payload, tail) = if stream {
                ("text/event-stream", "data: {}\n\n", "data: [DONE]\n\n")
            } else {
                ("application/json", r#"{"ok":true}"#, "")
            };
            let (received, first_event) = tokio::sync::oneshot::channel();
            let valid = trusted && name == "127.0.0.1";
            let peer = tokio::spawn(async move {
                let (socket, _) = listener.accept().await.unwrap();
                let result = TlsAcceptor::from(Arc::new(server)).accept(socket).await;
                if !valid {
                    assert!(result.is_err());
                    return;
                }
                let mut tls = result.unwrap();
                let mut buf = [0; 4096];
                assert!(tls.read(&mut buf).await.unwrap() > 0);
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                    payload.len() + tail.len()
                );
                tls.write_all(response.as_bytes()).await.unwrap();
                if stream {
                    tls.flush().await.unwrap();
                    first_event.await.unwrap();
                    tls.write_all(tail.as_bytes()).await.unwrap();
                }
                tls.shutdown().await.unwrap();
            });
            let body = serde_json::json!({
                "messages": [{"role":"user","content":"hi"}], "stream":stream
            });
            let request = Request::post("/v1/chat/completions")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap();
            tokio::time::timeout(Duration::from_secs(10), async {
                let response = app.oneshot(request).await.unwrap();
                assert_eq!(response.status(), if valid { 200 } else { 502 });
                if valid {
                    let mut body = response.into_body();
                    if stream {
                        let first = body.frame().await.unwrap().unwrap().into_data().unwrap();
                        assert_eq!(first, payload);
                        received.send(()).unwrap();
                    }
                    let bytes = axum::body::to_bytes(body, 4096).await.unwrap();
                    assert_eq!(bytes, if stream { tail } else { payload });
                }
                peer.await.unwrap();
            })
            .await
            .unwrap();
        }
    }

    #[test]
    fn parse_target_basic() {
        let t = parse_target("https://api.example.com").unwrap();
        assert_eq!(t.scheme, "https");
        assert_eq!(t.host, "api.example.com");
        assert_eq!(t.port, 443);
        assert_eq!(t.path_prefix, "");

        let t = parse_target("http://127.0.0.1:8000/v1").unwrap();
        assert_eq!(t.scheme, "http");
        assert_eq!(t.port, 8000);
        assert_eq!(t.path_prefix, "/v1");

        let t = parse_target("https://relay.example.com/v1/").unwrap();
        assert_eq!(t.path_prefix, "/v1");
    }

    #[test]
    fn parse_target_ipv6() {
        let t = parse_target("http://[::1]:9000").unwrap();
        assert_eq!(t.host, "::1");
        assert_eq!(t.port, 9000);
        assert_eq!(bracketed_host(&t.host), "[::1]");
        assert_eq!(authority(&t.host, t.port), "[::1]:9000");
    }

    #[test]
    fn forward_headers_preserves_multi_values() {
        let mut h = HeaderMap::new();
        h.append("set-cookie", "a=1".parse().unwrap());
        h.append("set-cookie", "b=2".parse().unwrap());
        let out = forward_headers(&h);
        let vals: Vec<_> = out
            .get_all("set-cookie")
            .iter()
            .map(|v| v.to_str().unwrap().to_string())
            .collect();
        assert_eq!(vals, vec!["a=1", "b=2"]);
    }

    #[test]
    fn parse_target_errors() {
        assert!(parse_target("").is_err());
        assert!(parse_target("api.example.com").is_err());
        assert!(parse_target("https://").is_err());
    }

    #[test]
    fn credential_header_detection() {
        assert!(is_credential_header("Authorization"));
        assert!(is_credential_header("x-api-key"));
        assert!(is_credential_header("X-GitHub-Token"));
        assert!(!is_credential_header("anthropic-version"));
        assert!(!is_credential_header("content-type"));
    }

    /// 采集：保序 + 同名头不丢掉 + 头名归一化为小写。
    #[test]
    fn collect_log_headers_preserves_order_and_duplicates() {
        let mut h = HeaderMap::new();
        h.append("accept", HeaderValue::from_static("text/event-stream"));
        h.append("accept", HeaderValue::from_static("application/json"));
        h.insert("Content-Type", HeaderValue::from_static("application/json"));
        h.insert("anthropic-version", HeaderValue::from_static("2023-06-01"));
        let got = collect_log_headers(&h, true);
        // 头名全小写
        assert!(got.iter().all(|(k, _)| *k == k.to_ascii_lowercase()));
        // 同名 accept 两条都在
        let accepts: Vec<&str> = got
            .iter()
            .filter(|(k, _)| k == "accept")
            .map(|(_, v)| v.as_str())
            .collect();
        assert_eq!(accepts, vec!["text/event-stream", "application/json"]);
        assert!(got
            .iter()
            .any(|(k, v)| k == "content-type" && v == "application/json"));
        assert!(got
            .iter()
            .any(|(k, v)| k == "anthropic-version" && v == "2023-06-01"));
    }

    /// 凭据头：开关关闭时值打码，但**头名必须保留**（否则看不出带了认证头）。
    #[test]
    fn collect_log_headers_redacts_credential_values() {
        let mut h = HeaderMap::new();
        h.insert(
            "authorization",
            HeaderValue::from_static("Bearer sk-supersecret123456"),
        );
        h.insert("x-api-key", HeaderValue::from_static("AIzaSyAAAsecret"));
        h.insert("cookie", HeaderValue::from_static("session=abc"));
        h.insert("user-agent", HeaderValue::from_static("curl/8"));

        let redacted = collect_log_headers(&h, false);
        for (k, v) in &redacted {
            assert!(!v.contains("supersecret"), "凭据值泄漏：{k}={v}");
            assert!(!v.contains("AIzaSyAAAsecret"), "凭据值泄漏：{k}={v}");
            assert!(!v.contains("session=abc"), "凭据值泄漏：{k}={v}");
        }
        // 头名保留
        assert!(redacted.iter().any(|(k, _)| k == "authorization"));
        assert!(redacted.iter().any(|(k, _)| k == "x-api-key"));
        assert!(redacted.iter().any(|(k, _)| k == "cookie"));
        // 非凭据头不受影响
        assert!(redacted
            .iter()
            .any(|(k, v)| k == "user-agent" && v == "curl/8"));

        // keep_plaintext=true 时保留明文（与 dialog 同策略）
        let plain = collect_log_headers(&h, true);
        assert!(plain
            .iter()
            .any(|(k, v)| k == "authorization" && v.contains("supersecret")));
    }

    /// 恶意客户端不能用超大/超多头把事件库撑爆。
    #[test]
    fn collect_log_headers_is_bounded() {
        let mut h = HeaderMap::new();
        // 超长值 → 截断且带标记
        let long = "x".repeat(LOG_HEADERS_MAX_VALUE_LEN + 500);
        h.insert("x-big", HeaderValue::from_str(&long).unwrap());
        let got = collect_log_headers(&h, true);
        let big = got.iter().find(|(k, _)| k == "x-big").unwrap();
        assert!(big.1.ends_with('…'), "超长值应截断");
        assert!(big.1.len() <= LOG_HEADERS_MAX_VALUE_LEN + 3);

        // 超多头数 → 停采并标记
        let mut many = HeaderMap::new();
        for i in 0..(LOG_HEADERS_MAX_COUNT + 20) {
            many.insert(
                HeaderName::from_bytes(format!("x-h{i}").as_bytes()).unwrap(),
                HeaderValue::from_static("v"),
            );
        }
        let got = collect_log_headers(&many, true);
        assert!(
            got.iter().any(|(k, _)| k == "x-shield-truncated"),
            "超限必须留下截断标记"
        );
        assert!(got.len() <= LOG_HEADERS_MAX_COUNT + 1);
    }

    #[test]
    fn hop_by_hop() {
        assert!(is_hop_by_hop_header("Transfer-Encoding"));
        assert!(is_hop_by_hop_header("host"));
        assert!(!is_hop_by_hop_header("accept"));
    }
}
