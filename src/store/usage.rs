//! token 用量提取（对齐 Python `shield_defaults.extract_usage`）。
//!
//! **只统计 token 数量，不做价格/费用计算**（用户明确要求：去掉价格逻辑，降低复杂度）。
//!
//! 支持三种响应形态：
//! - OpenAI chat/completions 非流式：顶层 `usage.{prompt_tokens,completion_tokens}`
//! - Anthropic messages：`usage.{input_tokens,output_tokens}`（含 SSE 的 message_start/message_delta）
//! - OpenAI Responses：`response.usage.{input_tokens,output_tokens}`
//!
//! 用量是**累计计数**：只更新本次出现的字段，不相加、不把缺失字段清零
//! （SSE 分片里 usage 会逐步补齐）。

use serde::{Deserialize, Serialize};

/// 一次响应里提取到的 token 用量。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Usage {
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
}

impl Usage {
    pub fn total(&self) -> u64 {
        self.prompt_tokens + self.completion_tokens
    }
    pub fn is_empty(&self) -> bool {
        self.prompt_tokens == 0 && self.completion_tokens == 0
    }
    /// 合并另一份采样（同一次响应的后续分片）。
    pub fn merge(&mut self, other: &Usage) {
        if other.prompt_tokens > 0 {
            self.prompt_tokens = other.prompt_tokens;
        }
        if other.completion_tokens > 0 {
            self.completion_tokens = other.completion_tokens;
        }
    }
}

/// 从单条 SSE 事件的 JSON 负载里提取 usage（尽力而为，认不出来就返回空）。
pub fn extract_usage_from_event(data: &serde_json::Value) -> Usage {
    let mut out = Usage::default();
    // 顶层 usage
    collect(data.get("usage"), &mut out);
    // Anthropic: message_start.message.usage / message_delta.usage
    if out.is_empty() {
        if let Some(msg) = data.get("message") {
            collect(msg.get("usage"), &mut out);
        }
    }
    // OpenAI Responses: response.completed.response.usage
    if out.is_empty() {
        if let Some(resp) = data.get("response") {
            collect(resp.get("usage"), &mut out);
        }
    }
    // Cohere / 兼容形态：meta.tokens
    if out.is_empty() {
        if let Some(meta) = data.get("meta") {
            collect(meta.get("tokens"), &mut out);
        }
    }
    out
}

/// 从响应 body（整包 JSON 或 SSE 文本）里提取 usage。
pub fn extract_usage(body: &str) -> Usage {
    let mut total = Usage::default();
    // 先按整包 JSON 试
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(body) {
        let u = extract_usage_from_event(&v);
        if !u.is_empty() {
            return u;
        }
    }
    // SSE / NDJSON：逐行累加（后出现的非零值覆盖，取流末的最终计数）
    for line in body.lines() {
        let payload = line
            .strip_prefix("data:")
            .map(str::trim)
            .or_else(|| line.trim().strip_prefix('{').map(|_| line.trim()))
            .unwrap_or("");
        if payload.is_empty() || payload == "[DONE]" {
            continue;
        }
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(payload) {
            total.merge(&extract_usage_from_event(&v));
        }
    }
    total
}

/// 从 `usage` 对象里读字段（认 4 个别名：input/output 与 prompt/completion）。
fn collect(u: Option<&serde_json::Value>, out: &mut Usage) {
    let Some(u) = u.and_then(|v| v.as_object()) else {
        return;
    };
    let get = |keys: &[&str]| -> Option<u64> {
        for k in keys {
            if let Some(v) = u.get(*k).and_then(|x| x.as_i64()) {
                if v >= 0 {
                    return Some(v as u64);
                }
            }
        }
        None
    };
    if let Some(v) = get(&["prompt_tokens", "input_tokens"]) {
        out.prompt_tokens = v;
    }
    if let Some(v) = get(&["completion_tokens", "output_tokens"]) {
        out.completion_tokens = v;
    }
    // 只有 total_tokens 时按全算输入侧（统计口径可解释：总量不丢）
    if out.is_empty() {
        if let Some(v) = get(&["total_tokens"]) {
            out.prompt_tokens = v;
        }
    }
}

/// 一次请求的累计用量。缺失、显式 0 和无效值分别处理。
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct RequestUsage {
    pub input_tokens: Option<u64>,
    pub output_tokens: Option<u64>,
    pub total_tokens: Option<u64>,
    pub cache_read_tokens: Option<u64>,
    pub cache_write_tokens: Option<u64>,
    pub cache_miss_tokens: Option<u64>,
    pub reasoning_tokens: Option<u64>,
    pub cache_hit_rate: Option<f64>,
    pub invalid: bool,
    /// 超过采集上限的帧可能带有更新的计数。
    pub incomplete: bool,
}

impl RequestUsage {
    /// 兼容原统计的 total-only 回退，不将它当成缓存率的分母。
    pub fn legacy(&self) -> Usage {
        let mut out = Usage {
            prompt_tokens: self.input_tokens.unwrap_or_default(),
            completion_tokens: self.output_tokens.unwrap_or_default(),
        };
        if self.input_tokens.is_none() && self.output_tokens.is_none() {
            out.prompt_tokens = self.total_tokens.unwrap_or_default();
        }
        out
    }
}

/// 兼容层常把另一套别名补成 0。只有同帧的非零值一致时才采用它。
/// 单独上报的 0 仍是有效更新，不能对整个流取最大值。
fn sample(fields: &[Option<&serde_json::Value>], invalid: &mut bool) -> Option<u64> {
    let mut next = None;
    for value in fields.iter().flatten().filter(|v| !v.is_null()) {
        match value.as_u64().filter(|&n| n <= i64::MAX as u64) {
            Some(n) if next.is_none() || next == Some(0) => next = Some(n),
            Some(n) if n == 0 || next == Some(n) => {}
            _ => *invalid = true,
        }
    }
    next
}

#[derive(Default)]
struct UsageSamples {
    counts: RequestUsage,
    // Messages 的 input_tokens 仅是普通输入，流末统一加上缓存，避免重复累计。
    messages: bool,
    responses: bool,
    cache_invalid: bool,
    infer_messages: bool,
}

impl UsageSamples {
    fn record(&mut self, v: &serde_json::Value, on_frame: &mut impl FnMut(&serde_json::Value)) {
        self.event(v);
        on_frame(v);
    }

    fn new(protocol: &str) -> Self {
        let messages = matches!(
            protocol.trim().to_ascii_lowercase().as_str(),
            "anthropic" | "messages" | "anthropic_messages" | "anthropic-messages" | "/v1/messages"
        );
        Self {
            messages,
            responses: protocol.trim().eq_ignore_ascii_case("responses"),
            infer_messages: matches!(protocol.trim(), "" | "unknown"),
            ..Self::default()
        }
    }

    fn event(&mut self, data: &serde_json::Value) {
        let top = data.get("usage");
        let response = data.pointer("/response/usage");
        let message = data.pointer("/message/usage");
        let candidates = if self.messages {
            [message, top, response]
        } else if self.responses {
            [response, top, message]
        } else {
            [top, response, message]
        };
        // 先选有实际明细的对象，再选仅有正总量的对象；同级优先原生协议位置。
        let source_rank = |v: &&serde_json::Value| {
            let positive = |key: &str| v.get(key).and_then(|n| n.as_u64()).is_some_and(|n| n > 0);
            if [
                "input_tokens",
                "prompt_tokens",
                "output_tokens",
                "completion_tokens",
                "cache_read_input_tokens",
                "cache_creation_input_tokens",
                "prompt_cache_hit_tokens",
                "prompt_cache_miss_tokens",
                "cache_read_tokens",
                "cache_write_tokens",
                "cached_tokens",
            ]
            .into_iter()
            .any(positive)
            {
                0
            } else if positive("total_tokens") {
                1
            } else {
                2
            }
        };
        let Some(u) = candidates
            .into_iter()
            .chain([data.pointer("/meta/tokens")])
            .flatten()
            .filter(|v| v.as_object().is_some_and(|obj| !obj.is_empty()))
            .min_by_key(source_rank)
        else {
            return;
        };
        if self.infer_messages {
            if u.get("prompt_tokens").is_some() || u.get("input_tokens_details").is_some() {
                self.infer_messages = false;
                self.messages = false;
            } else {
                self.messages |= u.get("cache_read_input_tokens").is_some()
                    || u.get("cache_creation_input_tokens").is_some();
            }
        }
        let native = self.messages || self.responses;
        let pair = |standard, chat| {
            if native {
                [standard, chat]
            } else {
                [chat, standard]
            }
        };
        let mut cache_invalid = false;
        let mut invalid = false;
        let input = sample(
            &pair(u.get("input_tokens"), u.get("prompt_tokens")),
            &mut cache_invalid,
        );
        let output = sample(
            &pair(u.get("output_tokens"), u.get("completion_tokens")),
            &mut invalid,
        );
        let total = sample(&[u.get("total_tokens")], &mut invalid);
        // 正输入不可能同时零命中、零未命中。只忽略该对占位，保留其他来源。
        let hit = u.get("prompt_cache_hit_tokens");
        let miss = u.get("prompt_cache_miss_tokens");
        let (hit, miss) = if input.or(self.counts.input_tokens).is_some_and(|n| n > 0)
            && hit.and_then(|v| v.as_u64()) == Some(0)
            && miss.and_then(|v| v.as_u64()) == Some(0)
        {
            (None, None)
        } else {
            (hit, miss)
        };
        let read = sample(
            &[
                hit,
                u.pointer("/prompt_tokens_details/cached_tokens"),
                u.pointer("/input_tokens_details/cached_tokens"),
                u.get("cache_read_input_tokens"),
                u.get("cache_read_tokens"),
                u.get("cached_tokens"),
            ],
            &mut cache_invalid,
        );
        let write = sample(
            &[
                u.get("cache_creation_input_tokens"),
                u.pointer("/input_tokens_details/cache_write_tokens"),
                u.pointer("/prompt_tokens_details/cache_write_tokens"),
                u.get("cache_write_tokens"),
                u.get("cache_creation_tokens"),
            ],
            &mut cache_invalid,
        );
        let miss = sample(&[miss, u.get("cache_miss_tokens")], &mut cache_invalid);
        let reasoning = sample(
            &[
                u.pointer("/completion_tokens_details/reasoning_tokens"),
                u.pointer("/output_tokens_details/reasoning_tokens"),
                u.get("reasoning_tokens"),
            ],
            &mut invalid,
        );
        let s = &mut self.counts;
        if s.incomplete && (input.is_none() || cache_invalid) {
            return;
        }
        // 全零明细与正总量矛盾：只保留总量或前面已采集的有效帧。
        // 不让尾帧的占位值把已知用量抹掉，也不把未知分母当成 0。
        if !invalid
            && !cache_invalid
            && input == Some(0)
            && output == Some(0)
            && [read, write, miss, reasoning]
                .into_iter()
                .flatten()
                .all(|n| n == 0)
            && [total, s.total_tokens, s.input_tokens, s.output_tokens]
                .into_iter()
                .flatten()
                .any(|n| n > 0)
        {
            if total.is_some_and(|n| n > 0) {
                s.total_tokens = total;
            }
            return;
        }
        s.incomplete = false;
        self.cache_invalid |= cache_invalid;
        s.invalid |= invalid;
        s.input_tokens = input.or(s.input_tokens);
        s.output_tokens = output.or(s.output_tokens);
        s.total_tokens = total.or(s.total_tokens);
        s.cache_read_tokens = read.or(s.cache_read_tokens);
        s.cache_write_tokens = write.or(s.cache_write_tokens);
        s.cache_miss_tokens = miss.or(s.cache_miss_tokens);
        s.reasoning_tokens = reasoning.or(s.reasoning_tokens);
    }

    fn finish(self) -> RequestUsage {
        let mut s = self.counts;
        let mut cache_invalid = self.cache_invalid;
        if s.incomplete {
            return RequestUsage {
                incomplete: true,
                ..Default::default()
            };
        }
        // 分帧时正总量可能在零明细之后才到达。
        if !s.invalid
            && !cache_invalid
            && s.total_tokens.is_some_and(|n| n > 0)
            && s.input_tokens == Some(0)
            && s.output_tokens == Some(0)
            && [
                s.cache_read_tokens,
                s.cache_write_tokens,
                s.cache_miss_tokens,
                s.reasoning_tokens,
            ]
            .into_iter()
            .flatten()
            .all(|n| n == 0)
        {
            return RequestUsage {
                total_tokens: s.total_tokens,
                ..Default::default()
            };
        }
        let add = |a: u64, b: u64| a.checked_add(b).filter(|&n| n <= i64::MAX as u64);
        if self.messages {
            if let Some(plain) = s.input_tokens {
                s.input_tokens = add(plain, s.cache_read_tokens.unwrap_or_default())
                    .and_then(|n| add(n, s.cache_write_tokens.unwrap_or_default()));
                cache_invalid |= s.input_tokens.is_none();
            }
        } else if let (Some(hit), Some(miss)) = (s.cache_read_tokens, s.cache_miss_tokens) {
            let input = add(hit, miss);
            cache_invalid |=
                input.is_none() || (s.input_tokens.is_some() && input != s.input_tokens);
            s.input_tokens = s.input_tokens.or(input);
        }
        if let (Some(input), Some(output)) = (s.input_tokens, s.output_tokens) {
            let total = add(input, output);
            s.invalid |= total.is_none() || (s.total_tokens.is_some() && total != s.total_tokens);
            s.total_tokens = s.total_tokens.or(total);
        }
        if let Some(total) = s.total_tokens {
            cache_invalid |= s.input_tokens.is_some_and(|n| n > total);
            s.invalid |= s.output_tokens.is_some_and(|n| n > total);
        }
        if let Some(output) = s.output_tokens {
            s.invalid |= s.reasoning_tokens.is_some_and(|n| n > output);
        }
        if let Some(input) = s.input_tokens {
            cache_invalid |= s.cache_miss_tokens.is_some_and(|n| n > input)
                || s.cache_write_tokens.is_some_and(|n| n > input);
            if let Some(read) = s.cache_read_tokens {
                let miss = input.checked_sub(read);
                cache_invalid |= miss.is_none()
                    || s.cache_write_tokens
                        .zip(miss)
                        .is_some_and(|(write, remaining)| write > remaining)
                    || (s.cache_miss_tokens.is_some() && miss != s.cache_miss_tokens);
                s.cache_miss_tokens = s.cache_miss_tokens.or(miss);
                if !cache_invalid && input > 0 {
                    s.cache_hit_rate = Some(read as f64 / input as f64);
                }
            }
        }
        s.invalid |= cache_invalid;
        s
    }
}

/// 已解码的整包响应可复用已有 JSON，避免为计数复制或解析第二份正文。
pub fn request_usage_from_value(v: &serde_json::Value, protocol: &str) -> RequestUsage {
    let mut samples = UsageSamples::new(protocol);
    samples.event(v);
    samples.finish()
}

pub fn extract_request_usage(body: &str, protocol: &str) -> RequestUsage {
    if let Ok(v) = serde_json::from_str(body) {
        return request_usage_from_value(&v, protocol);
    }
    let mut collector = UsageCollector::new(protocol);
    collector.push(body.as_bytes());
    collector.finish()
}

/// 仅缓存当前行和当前多行 SSE，不随流长度增长。超长行丢至行尾，后续事件照常采集。
const MAX_FRAME_BYTES: usize = 1024 * 1024;
pub struct UsageCollector {
    samples: UsageSamples,
    line: Vec<u8>,
    multiline: Vec<u8>,
    skipping_line: bool,
    skip_lf: bool,
}

impl UsageCollector {
    pub fn new(protocol: &str) -> Self {
        Self {
            samples: UsageSamples::new(protocol),
            line: Vec::new(),
            multiline: Vec::new(),
            skipping_line: false,
            skip_lf: false,
        }
    }

    pub fn push(&mut self, data: &[u8]) {
        self.push_with(data, |_| {});
    }

    fn discard_oversized(&mut self) {
        self.multiline.clear();
        self.samples.cache_invalid = false;
        self.samples.counts = RequestUsage {
            incomplete: true,
            ..Default::default()
        };
    }

    pub fn push_with(&mut self, data: &[u8], mut on_frame: impl FnMut(&serde_json::Value)) {
        // 先按字节分行，待完整帧再解析，UTF-8 可跨任意网络分片。
        for &b in data {
            if self.skip_lf && b == b'\n' {
                self.skip_lf = false;
                continue;
            }
            self.skip_lf = b == b'\r';
            if matches!(b, b'\n' | b'\r') {
                self.end_line(&mut on_frame);
            } else if !self.skipping_line {
                if self.line.len() == MAX_FRAME_BYTES {
                    self.skipping_line = true;
                    self.line.clear();
                    self.discard_oversized();
                } else {
                    self.line.push(b);
                }
            }
        }
    }

    fn end_line(&mut self, on_frame: &mut impl FnMut(&serde_json::Value)) {
        if self.skipping_line {
            self.skipping_line = false;
            return;
        }
        let line = self.line.trim_ascii();
        if line.is_empty() {
            self.end_event(on_frame);
        } else if let Some(data) = line.strip_prefix(b"data:") {
            let data = data.trim_ascii();
            if !self.multiline.is_empty() {
                if self.multiline.len() + 1 + data.len() <= MAX_FRAME_BYTES {
                    self.multiline.push(b'\n');
                    self.multiline.extend_from_slice(data);
                } else {
                    self.discard_oversized();
                }
            } else if !data.is_empty() && data != b"[DONE]" {
                // 单行立即处理，兼容仅用单个换行分帧的中转。
                match serde_json::from_slice(data) {
                    Ok(v) => self.samples.record(&v, on_frame),
                    Err(err) if err.is_eof() => self.multiline.extend_from_slice(data),
                    Err(_) => {}
                }
            }
        } else if line.starts_with(b"{") {
            if let Ok(v) = serde_json::from_slice(line) {
                self.samples.record(&v, on_frame);
            }
        }
        self.line.clear();
    }

    fn end_event(&mut self, on_frame: &mut impl FnMut(&serde_json::Value)) {
        if !self.multiline.is_empty() {
            if let Ok(v) = serde_json::from_slice(&self.multiline) {
                self.samples.record(&v, on_frame);
            }
            self.multiline.clear();
        }
    }

    pub fn finish(self) -> RequestUsage {
        self.finish_with(|_| {})
    }

    pub fn finish_with(mut self, mut on_frame: impl FnMut(&serde_json::Value)) -> RequestUsage {
        self.end_line(&mut on_frame);
        self.end_event(&mut on_frame);
        self.samples.finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compatible_protocols_preserve_nonzero_aliases() {
        let body = r#"{"usage":{"input_tokens":0,"output_tokens":0,"prompt_tokens":2000,"completion_tokens":248,"total_tokens":2248,"prompt_cache_hit_tokens":0,"prompt_cache_miss_tokens":0,"prompt_tokens_details":{"cached_tokens":1800},"reasoning_tokens":0,"completion_tokens_details":{"reasoning_tokens":128}}}"#;
        for protocol in ["chat_completions", "deepseek", "unknown"] {
            let u = extract_request_usage(body, protocol);
            assert_eq!(u.input_tokens, Some(2000));
            assert_eq!(u.output_tokens, Some(248));
            assert_eq!(u.reasoning_tokens, Some(128));
            assert_eq!(u.cache_miss_tokens, Some(200));
            assert_eq!(u.cache_hit_rate, Some(0.9));
            assert!(!u.invalid);
        }
    }

    #[test]
    fn nested_usage_takes_precedence_over_wrapper_placeholders() {
        let responses = r#"data: {"usage":{"total_tokens":0},"response":{"usage":{"input_tokens":100,"output_tokens":5,"input_tokens_details":{"cached_tokens":80,"cache_write_tokens":10},"output_tokens_details":{"reasoning_tokens":3}}}}"#;
        let messages = concat!(
            r#"{"usage":{"total_tokens":0},"message":{"usage":{"input_tokens":10,"cache_creation_input_tokens":10,"cache_read_input_tokens":80}}}"#,
            "\n",
            r#"{"usage":{"output_tokens":5}}"#,
        );
        for (body, protocol) in [(responses, "responses"), (messages, "anthropic")] {
            let u = extract_request_usage(body, protocol);
            assert_eq!(u.total_tokens, Some(105));
            assert_eq!(u.cache_write_tokens, Some(10));
            assert_eq!(u.cache_hit_rate, Some(0.8));
            assert!(!u.invalid);
        }
    }

    #[test]
    fn placeholder_summary_is_not_a_zero_measurement() {
        let empty = r#"{"usage":{"input_tokens":0,"output_tokens":0,"total_tokens":2248,"cached_tokens":0,"cache_miss_tokens":0,"reasoning_tokens":0}}"#;
        let only = extract_request_usage(empty, "responses");
        assert_eq!(
            only,
            RequestUsage {
                total_tokens: Some(2248),
                ..Default::default()
            }
        );
        let valid = r#"{"usage":{"input_tokens":2000,"output_tokens":248,"cache_read_tokens":1800,"cache_write_tokens":100,"reasoning_tokens":128}}"#;
        let stream = format!("data: {valid}\n\ndata: {empty}\n\n");
        let u = extract_request_usage(&stream, "responses");
        assert_eq!(u, extract_request_usage(valid, "responses"));
        assert_eq!(u.cache_write_tokens, Some(100));
        assert_eq!(u.cache_hit_rate, Some(0.9));
        let zero = extract_request_usage(
            r#"{"usage":{"input_tokens":0,"output_tokens":0,"total_tokens":0}}"#,
            "responses",
        );
        assert_eq!(zero.input_tokens, Some(0));
        assert_eq!(zero.output_tokens, Some(0));
        assert!(!zero.invalid);
    }

    #[test]
    fn zero_wrappers_and_split_placeholders_do_not_hide_details() {
        let wrapped = r#"{"usage":{"prompt_tokens":0,"completion_tokens":0},"response":{"usage":{"input_tokens":100,"output_tokens":10,"cached_tokens":60}}}"#;
        let tail = r#"{"usage":{"prompt_tokens":100,"prompt_cache_hit_tokens":0,"prompt_cache_miss_tokens":0}}"#;
        let u = extract_request_usage(&format!("{wrapped}\n{tail}"), "chat_completions");
        assert_eq!(u.cache_hit_rate, Some(0.6));
        assert_eq!(u.total_tokens, Some(110));
        assert_eq!(
            extract_request_usage(tail, "chat_completions").cache_hit_rate,
            None
        );
        let split = concat!(
            r#"{"usage":{"prompt_tokens":0,"completion_tokens":0}}"#,
            "\n",
            r#"{"usage":{"total_tokens":110}}"#,
        );
        let only = extract_request_usage(split, "chat_completions");
        assert_eq!(
            only,
            RequestUsage {
                total_tokens: Some(110),
                ..Default::default()
            }
        );
        let nested = r#"{"usage":{"prompt_tokens":0,"completion_tokens":0},"response":{"usage":{"total_tokens":110}}}"#;
        assert_eq!(extract_request_usage(nested, "chat_completions"), only);
    }

    #[test]
    fn cache_validation_is_independent_of_output() {
        let u = extract_request_usage(
            r#"{"usage":{"prompt_tokens":50,"completion_tokens":5,"reasoning_tokens":10,"cached_tokens":35}}"#,
            "chat_completions",
        );
        assert!(u.invalid);
        assert_eq!(u.cache_hit_rate, Some(0.7));
        let bad = extract_request_usage(
            r#"{"usage":{"input_tokens":100,"prompt_tokens":40,"cached_tokens":35}}"#,
            "responses",
        );
        assert!(bad.invalid && bad.cache_hit_rate.is_none());
    }

    #[test]
    fn chat_cache_aliases_and_reasoning() {
        let u = extract_request_usage(
            r#"{"usage":{"prompt_tokens":100,"prompt_cache_hit_tokens":85,"prompt_cache_miss_tokens":15,"prompt_tokens_details":{"cached_tokens":85},"completion_tokens":14,"completion_tokens_details":{"reasoning_tokens":10}}}"#,
            "chat_completions",
        );
        assert_eq!(u.cache_hit_rate, Some(0.85));
        assert_eq!(u.cache_read_tokens, Some(85));
        assert_eq!(u.cache_miss_tokens, Some(15));
        assert_eq!(u.reasoning_tokens, Some(10));
        assert_eq!(u.total_tokens, Some(114));
        assert_eq!(u.legacy().total(), 114);
        let u = extract_request_usage(
            r#"{"usage":{"prompt_cache_hit_tokens":3,"prompt_cache_miss_tokens":1}}"#,
            "deepseek",
        );
        assert_eq!(u.input_tokens, Some(4));
        assert_eq!(u.cache_hit_rate, Some(0.75));
    }

    #[test]
    fn compatible_usage_counts_cache_once() {
        for protocol in ["chat_completions", "responses", "unknown"] {
            let value = extract_request_usage(
                r#"{"usage":{"prompt_tokens":100,"cache_read_input_tokens":80,"prompt_tokens_details":{"cached_tokens":80}}}"#,
                protocol,
            );
            assert_eq!(value.cache_hit_rate, Some(0.8));
        }
        let bad = extract_request_usage(
            r#"{"usage":{"input_tokens":100,"input_tokens_details":{"cached_tokens":80,"cache_write_tokens":30}}}"#,
            "responses",
        );
        assert!(bad.invalid && bad.cache_hit_rate.is_none());
    }

    #[test]
    fn responses_cache_write_is_already_in_input() {
        let u = extract_request_usage(
            r#"{"type":"response.completed","response":{"usage":{"input_tokens":100,"input_tokens_details":{"cached_tokens":80,"cache_write_tokens":10},"output_tokens":20,"output_tokens_details":{"reasoning_tokens":5},"total_tokens":120}}}"#,
            "responses",
        );
        assert_eq!(u.cache_hit_rate, Some(0.8));
        assert_eq!(u.cache_miss_tokens, Some(20));
        assert_eq!(u.cache_write_tokens, Some(10));
        assert_eq!(u.reasoning_tokens, Some(5));
        assert_eq!(u.legacy().prompt_tokens, 100);
    }

    #[test]
    fn messages_stream_every_byte_boundary() {
        let body = concat!(
            "event: message_start\r\n",
            r#"data: {"message":{"usage":{"input_tokens":10,"cache_read_input_tokens":70,"cache_creation_input_tokens":20}}}"#,
            "\r\n\r\n",
            r#"data: {"delta":{"text":"合成测试"}}"#,
            "\n\n",
            r#"data: {"usage":{"output_tokens":12}}"#,
            "\n",
            r#"data: {"usage":{"output_tokens":15}}"#,
            "\n\n",
            "data: [DONE]\n\n",
        );
        let expected = extract_request_usage(body, "anthropic");
        assert_eq!(expected.input_tokens, Some(100));
        assert_eq!(expected.total_tokens, Some(115));
        assert_eq!(expected.cache_miss_tokens, Some(30));
        assert_eq!(expected.cache_hit_rate, Some(0.7));
        for i in 0..=body.len() {
            let mut c = UsageCollector::new("messages");
            let mut frames = 0;
            let (head, tail) = body.as_bytes().split_at(i);
            c.push_with(head, |_| frames += 1);
            c.push_with(tail, |_| frames += 1);
            assert_eq!(c.finish_with(|_| frames += 1), expected, "split at {i}");
            assert_eq!(frames, 4);
        }
    }

    #[test]
    fn ndjson_zero_is_explicit_and_last_line_can_lack_newline() {
        let body = concat!(
            r#"{"usage":{"prompt_tokens":10,"prompt_tokens_details":{"cached_tokens":7}}}"#,
            "\r\n",
            r#"{"usage":{"completion_tokens":2}}"#,
            "\n",
            r#"{"usage":{"prompt_tokens_details":{"cached_tokens":0}}}"#,
        );
        let mut c = UsageCollector::new("chat_completions");
        for byte in body.as_bytes().chunks(1) {
            c.push(byte);
        }
        let mut called = false;
        let u = c.finish_with(|_| called = true);
        assert!(called);
        assert_eq!(u.cache_hit_rate, Some(0.0));
        assert_eq!(u.cache_miss_tokens, Some(10));
        assert_eq!(u.total_tokens, Some(12));
    }

    #[test]
    fn missing_and_invalid_counters() {
        for body in [
            r#"{"usage":{"input_tokens":10}}"#,
            r#"{"usage":{"prompt_tokens":0,"prompt_cache_hit_tokens":0}}"#,
            r#"{"usage":null}"#,
        ] {
            let u = extract_request_usage(body, "unknown");
            assert!(!u.invalid);
            assert_eq!(u.cache_hit_rate, None);
        }
        let u = extract_request_usage(r#"{"usage":{"total_tokens":128}}"#, "unknown");
        assert_eq!(u.input_tokens, None);
        assert_eq!(u.legacy().prompt_tokens, 128);
        for usage in [
            r#"{"prompt_tokens":2,"prompt_cache_hit_tokens":3}"#,
            r#"{"prompt_tokens":2,"prompt_cache_hit_tokens":1,"prompt_cache_miss_tokens":2}"#,
            r#"{"prompt_tokens":2,"prompt_cache_hit_tokens":1,"prompt_tokens_details":{"cached_tokens":2}}"#,
            r#"{"input_tokens":-1}"#,
            r#"{"prompt_tokens":1.5}"#,
            r#"{"prompt_tokens":"10"}"#,
            r#"{"input_tokens":18446744073709551615}"#,
            r#"{"input_tokens":9223372036854775807,"cache_read_input_tokens":1}"#,
        ] {
            let body = format!(r#"{{"usage":{usage}}}"#);
            let u = extract_request_usage(&body, "unknown");
            assert!(u.invalid, "{body}");
            assert_eq!(u.cache_hit_rate, None);
        }
    }

    #[test]
    fn oversized_final_usage_does_not_report_stale_rate() {
        let mut c = UsageCollector::new("responses");
        c.push(
            br#"data: {"usage":{"input_tokens":100,"input_tokens_details":{"cached_tokens":70}}}

data: {"type":"response.completed","response":{"output":""#,
        );
        c.push(&vec![b'x'; MAX_FRAME_BYTES]);
        c.push(
            br#"","usage":{"input_tokens":200}}}

"#,
        );
        c.push(b"data: {\"usage\":{\"input_tokens\":null}}\n\n");
        let usage = c.finish();
        assert!(usage.incomplete);
        assert!(usage.input_tokens.is_none() && usage.cache_hit_rate.is_none());
    }

    #[test]
    fn oversized_frame_does_not_block_multiline_sse() {
        let mut c = UsageCollector::new("chat_completions");
        c.push(&vec![b'x'; MAX_FRAME_BYTES + 64]);
        assert!(c.line.len() <= MAX_FRAME_BYTES);
        c.push(b"\n\ndata: {\r\ndata: \"usage\": {\"prompt_tokens\":4,\"prompt_cache_hit_tokens\":4}}\r\n\r\n");
        assert_eq!(c.finish().cache_hit_rate, Some(1.0));
    }

    #[test]
    fn openai_nonstream_usage() {
        let body = r#"{"usage":{"prompt_tokens":11,"completion_tokens":22},"choices":[]}"#;
        assert_eq!(
            extract_usage(body),
            Usage {
                prompt_tokens: 11,
                completion_tokens: 22
            }
        );
    }

    #[test]
    fn anthropic_usage() {
        let body = r#"{"usage":{"input_tokens":10,"output_tokens":8}}"#;
        assert_eq!(
            extract_usage(body),
            Usage {
                prompt_tokens: 10,
                completion_tokens: 8
            }
        );
    }

    #[test]
    fn responses_api_usage() {
        let body = r#"{"type":"response.completed","response":{"usage":{"input_tokens":7,"output_tokens":3}}}"#;
        assert_eq!(
            extract_usage(body),
            Usage {
                prompt_tokens: 7,
                completion_tokens: 3
            }
        );
    }

    #[test]
    fn sse_usage_accumulates_latest() {
        // Anthropic 流：message_start 给 input，message_delta 逐步给 output
        let sse = concat!(
            "data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":10}}}\n\n",
            "data: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":5}}\n\n",
            "data: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":8}}\n\n",
            "data: [DONE]\n\n"
        );
        assert_eq!(
            extract_usage(sse),
            Usage {
                prompt_tokens: 10,
                completion_tokens: 8
            },
            "后出现的非零值应覆盖（累计计数语义）"
        );
    }

    #[test]
    fn sse_openai_usage() {
        let sse = concat!(
            "data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n",
            "data: {\"choices\":[{\"delta\":{}}],\"usage\":{\"prompt_tokens\":30,\"completion_tokens\":12}}\n\n",
            "data: [DONE]\n\n"
        );
        assert_eq!(
            extract_usage(sse),
            Usage {
                prompt_tokens: 30,
                completion_tokens: 12
            }
        );
    }

    #[test]
    fn total_tokens_only() {
        let body = r#"{"usage":{"total_tokens":128}}"#;
        assert_eq!(
            extract_usage(body),
            Usage {
                prompt_tokens: 128,
                completion_tokens: 0
            }
        );
    }

    #[test]
    fn cohere_meta_tokens() {
        let body = r#"{"meta":{"tokens":{"input_tokens":42}}}"#;
        assert_eq!(
            extract_usage(body),
            Usage {
                prompt_tokens: 42,
                completion_tokens: 0
            }
        );
    }

    #[test]
    fn no_usage_returns_empty() {
        assert!(extract_usage(r#"{"choices":[{"message":{"content":"hi"}}]}"#).is_empty());
        assert!(extract_usage("not json at all").is_empty());
        assert!(extract_usage("").is_empty());
    }

    #[test]
    fn merge_semantics() {
        let mut a = Usage {
            prompt_tokens: 10,
            completion_tokens: 5,
        };
        // 缺失字段不应把已有计数清零
        a.merge(&Usage {
            prompt_tokens: 0,
            completion_tokens: 8,
        });
        assert_eq!(
            a,
            Usage {
                prompt_tokens: 10,
                completion_tokens: 8
            }
        );
    }
}
