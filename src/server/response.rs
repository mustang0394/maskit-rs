//! 响应侧管线：JSON / SSE / NDJSON 三路径还原 + RESTORE 事件 + 响应侧 PII 扫描 +
//! 命令拦截挂点（M7）。
//!
//! 对齐 Python `response()` / `responseheaders()` / `_handle_json` / `_handle_sse`
//! / `_handle_ndjson` / `_scan_response`。

use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::body::Body;

use crate::mask::engine::RestoreStats;
use crate::mask::session::SessionStore;
use crate::store::events::{Event, EventBus, EventItem, EventType};
use crate::store::usage::{request_usage_from_value, RequestUsage, UsageCollector};
use crate::stream::sse::{is_ndjson_ct, Framing, StreamState};

/// 响应处理结果。
pub struct ResponseOutcome {
    pub body: Bytes,
    /// 本次响应观测到的 token 用量（只统计数量，不做价格计算）
    pub usage: crate::store::usage::Usage,
    pub restored: u64,
    pub unresolved: u64,
    pub degraded: u64,
    pub unresolved_samples: Vec<String>,
    /// 响应用到的实际方式（stream / whole / none）
    pub stream_actual: &'static str,
    /// 是否发生了阻断（命令拦截 block 模式）
    pub blocked: bool,
}

/// 判断响应是否可还原（content-type + 是否声明的可流式）。
///
/// ⚠️ 这里的语义是「**能不能碰这段字节**」，而不是「用什么方式还原」：
/// 只要响应是文本类，就该试着还原（没有占位符时还原是空转），
/// 因为占位符是**我们自己签发**的 —— 放行等于把 `{{PHONE_xxx}}` 送到客户端。
///
/// 回归：早期只认 `json` / `event-stream`，于是
/// `content-type: text/plain`（不少中转会这么发 JSON）与**完全不发 content-type**
/// 的响应直接跳过了还原，占位符原样下发（真机报告的那类「思考内容里还是占位符」
/// 完全可能是这个原因）。
///
/// 仍然拒绝的两类：
///   * **压缩体**（`content-encoding: gzip/br`）—— 解码前不能按字节处理；
///   * **二进制体**（image/audio/octet-stream/pdf…）—— `from_utf8_lossy`
///     会不可逆地弄坏它们，宁可不动。
pub fn restorable(ct: &str, content_encoding: &str) -> bool {
    // 与解码侧共用同一套规范化（trim + 小写）：`IDENTITY` / ` Identity ` 都必须
    // 等同「无编码」。否则解码判为「不需要解」，还原判为「不可还原」，
    // 上游回 `Content-Encoding: IDENTITY` 时占位符会原样下发。
    if !crate::stream::decode::is_identity(content_encoding) {
        return false;
    }
    let c = ct.to_ascii_lowercase();
    if c.contains("json") || c.contains("event-stream") {
        return true;
    }
    // 未声明 content-type：上游漏发或有中转吞了头。宁可试一次还原。
    if c.trim().is_empty() {
        return true;
    }
    c.starts_with("text/") || c.contains("xml")
}

/// 响应侧是否应按流式逐事件处理。
pub fn is_streaming_response(ct: &str) -> bool {
    let c = ct.to_ascii_lowercase();
    c.contains("event-stream") || is_ndjson_ct(&c)
}

/// 判断响应侧 framing。
pub fn framing_of(ct: &str) -> Option<Framing> {
    let c = ct.to_ascii_lowercase();
    if c.contains("event-stream") {
        Some(Framing::Sse)
    } else if is_ndjson_ct(&c) {
        Some(Framing::Ndjson)
    } else {
        None
    }
}

/// 按**体内容**嗅探 framing（不信 content-type）。
///
/// 用途：JSON 解析失败时的回退 —— 上游/中转常常声明 `application/json`
/// 却吐 SSE（`data: {...}` 逐事件）或 NDJSON，于是整个响应被当成「坏 JSON」
/// 静默透传，占位符原样下发。行列式为：
///   * 里面有 `data:` 开头的行 → SSE
///   * 逐行都能解析成 JSON 对象 → NDJSON
///   * 否则 → None（交给整段文本还原）
fn sniff_framing(text: &str) -> Option<Framing> {
    if text.lines().any(|l| l.trim_start().starts_with("data:")) {
        return Some(Framing::Sse);
    }
    let mut seen = 0usize;
    for l in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
        seen += 1;
        if serde_json::from_str::<serde_json::Value>(l).is_err() {
            return None;
        }
        if seen >= 2 {
            // 至少两行都能解析才当 NDJSON（单行容器无法区分）
            return Some(Framing::Ndjson);
        }
    }
    None
}

/// 对整包 SSE/NDJSON 逐事件做命令拦截（rewrite/block 专用）。
///
/// `process_and_emit` 的 JSON 分支本来就有 `process_tree`，但 SSE/NDJSON 分支
/// 之前完全不接 cmdblock —— 聚合后的压缩流/block 模式因此形同虚设。
fn apply_cmd_to_encoded(
    text: &str,
    sse: bool,
    sid: &str,
    store: &SessionStore,
    cmdblock: &crate::cmdblock::CmdBlockEngine,
    blocked: &mut bool,
) -> String {
    use crate::stream::slots;

    // 拆成「块 → 行」；保留原始行文本，解析成功的 `data:` 载荷单独记下。
    // 统一按行处理：SSE 的 `data:` 行与 NDJSON 的整行 JSON 都能解析；
    // 空行与 `event:`/`id:` 等非数据行原样保留。分块信息只在最后拼接时用到 ——
    // SSE 用 `\n\n` 分隔事件，NDJSON 用 `\n` 分隔行。
    let mut blocks: Vec<Vec<(String, Option<serde_json::Value>)>> = Vec::new();
    if sse {
        for block in text.split("\n\n") {
            let mut lines = Vec::new();
            for line in block.split('\n') {
                lines.push(parse_data_line(line));
            }
            blocks.push(lines);
        }
    } else {
        let mut lines = Vec::new();
        for line in text.split('\n') {
            lines.push(parse_data_line(line));
        }
        blocks.push(lines);
    }

    // 工具参数槽位按 channel 跨帧累积：客户端最终使用的是拼接后的完整参数，
    // 逐帧判定既漏拦被切开的命令，也会把 `rm -rf /tmp` 的前半段误判成 `/`。
    let mut fragments: Vec<(usize, usize, String, String)> = Vec::new(); // (块, 行, 通道, 片段)
    let mut agg: Vec<(String, String)> = Vec::new();
    let mut slot_of: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for (bi, lines) in blocks.iter().enumerate() {
        for (li, (_, val)) in lines.iter().enumerate() {
            let Some(v) = val else { continue };
            for (channel, frag, _) in slots::text_slots(v) {
                if crate::cmdblock::CmdBlockEngine::channel_kind(&channel) != "tool" {
                    continue;
                }
                match slot_of.get(&channel) {
                    Some(&n) => agg[n].1.push_str(&frag),
                    None => {
                        slot_of.insert(channel.clone(), agg.len());
                        agg.push((channel.clone(), frag.clone()));
                    }
                }
                fragments.push((bi, li, channel, frag));
            }
        }
    }

    // 完整参数判定 + 把改写结果按原片段长度分配回去（客户端是拼接使用，
    // 任意切分都等价，只要总串一致）。
    let mut rewrites: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    for (channel, full) in &agg {
        let (new_text, b) = cmdblock.process_aggregated_tool(full, sid, store);
        if b {
            *blocked = true;
        }
        if new_text != *full {
            rewrites.insert(channel.clone(), new_text);
        }
    }
    if !*blocked {
        for (channel, new_text) in &rewrites {
            let chars: Vec<char> = new_text.chars().collect();
            let mut pos = 0usize;
            let mine: Vec<&(usize, usize, String, String)> =
                fragments.iter().filter(|f| &f.2 == channel).collect();
            for (n, f) in mine.iter().enumerate() {
                let want = f.3.chars().count();
                let take = if n + 1 == mine.len() {
                    chars.len().saturating_sub(pos)
                } else {
                    want.min(chars.len().saturating_sub(pos))
                };
                let piece: String = chars[pos..pos + take].iter().collect();
                pos += take;
                if let Some(val) = blocks[f.0][f.1].1.as_mut() {
                    slots::set_slot(val, channel, &piece);
                }
            }
        }
    }

    // 逐帧：只处理「未被聚合器接管」的部分。
    //
    // `process_tree_defer_streamed` 的语义是「工具参数子树里的字符串一律跳过」——
    // 增量的确该跳过（已按通道拼接），但**完成快照**（`function_call_arguments.done`
    // / `output_item.done` / `response.completed` / 整包 `message.tool_calls`）
    // 带的是完整参数，必须在这里检查，否则客户端从完成事件取到的仍是原值。
    for lines in blocks.iter_mut() {
        for (_, val) in lines.iter_mut() {
            if let Some(v) = val.take() {
                let mut v = cmdblock.process_tree_defer_streamed(v, sid, store, blocked);
                let snaps = slots::snapshot_tool_slots(&v);
                for (channel, text, _escape) in snaps {
                    let (new_text, b) = cmdblock.process_aggregated_tool(&text, sid, store);
                    if b {
                        *blocked = true;
                    }
                    if new_text != text {
                        slots::set_snapshot_tool(&mut v, &channel, &new_text);
                    }
                }
                *val = Some(v);
            }
        }
    }

    // 回写：解析过的行重新序列化，其余行保持原样。
    blocks
        .into_iter()
        .map(|lines| {
            lines
                .into_iter()
                .map(|(raw, val)| match val {
                    Some(v) => {
                        let json = serde_json::to_string(&v).unwrap_or_else(|_| raw.clone());
                        if let Some(rest) = raw.strip_prefix("data:") {
                            if rest.starts_with(' ') {
                                format!("data: {json}")
                            } else {
                                format!("data:{json}")
                            }
                        } else {
                            json
                        }
                    }
                    None => raw,
                })
                .collect::<Vec<_>>()
                .join("\n")
        })
        .collect::<Vec<_>>()
        .join("\n\n")
}

/// 解析一行 SSE `data:` / NDJSON 载荷；非数据行或不合法 JSON 返回 `None`。
fn parse_data_line(line: &str) -> (String, Option<serde_json::Value>) {
    let Some(rest) = line.strip_prefix("data:") else {
        // NDJSON：整行就是 JSON
        return match serde_json::from_str::<serde_json::Value>(line) {
            Ok(v) => (line.to_string(), Some(v)),
            Err(_) => (line.to_string(), None),
        };
    };
    let payload = rest.strip_prefix(' ').unwrap_or(rest);
    if payload.trim() == "[DONE]" {
        return (line.to_string(), None);
    }
    match serde_json::from_str::<serde_json::Value>(payload) {
        Ok(v) => (line.to_string(), Some(v)),
        Err(_) => (line.to_string(), None),
    }
}

/// 只摘取明确的回复文本。流式片段先拼接再清洗，避免凭据被分片后逃过匹配。
/// 签名、工具参数、元数据及不透明的推理块不写入摘要。
#[derive(Default)]
struct ReplyPreview {
    text: String,
    chars: usize,
    truncated: bool,
    last: Option<&'static str>,
}

impl ReplyPreview {
    fn append(&mut self, value: &str) {
        let room = crate::mask::tree::DIALOG_MAX_CHARS - self.chars;
        let mut chars = value.chars();
        for ch in chars.by_ref().take(room) {
            self.text.push(ch);
            self.chars += 1;
        }
        self.truncated |= chars.next().is_some();
    }

    fn add(&mut self, kind: &'static str, value: &str) {
        if self.truncated || value.is_empty() {
            return;
        }
        if self.last != Some(kind) {
            if self.last.is_some() {
                self.append("\n");
            }
            self.last = Some(kind);
            self.append(kind);
        }
        self.append(value);
    }

    fn tool(&mut self, name: Option<&str>) {
        if let Some(name) = name.filter(|s| !s.is_empty()) {
            self.last = None;
            if !self.text.is_empty() {
                self.append("\n");
            }
            self.add("[工具] ", name);
        } else if self.last != Some("[工具] ") {
            self.add("[工具] ", "参数已省略");
        }
    }

    fn content(&mut self, v: &serde_json::Value, kind: &'static str) {
        if let Some(s) = v.as_str() {
            self.add(kind, s);
            return;
        }
        if let Some(items) = v.as_array() {
            for item in items {
                if self.truncated {
                    break;
                }
                self.block(item, kind);
            }
        }
    }

    fn block(&mut self, v: &serde_json::Value, kind: &'static str) {
        match v["type"].as_str().unwrap_or("") {
            "thinking" => self.add("[推理] ", v["thinking"].as_str().unwrap_or_default()),
            "tool_use" | "function_call" | "custom_tool_call" => self.tool(v["name"].as_str()),
            "text" | "output_text" | "summary_text" | "reasoning_text" | "reasoning.text" | "" => {
                self.add(
                    kind,
                    v["text"]
                        .as_str()
                        .or_else(|| v.as_str())
                        .unwrap_or_default(),
                );
            }
            "refusal" => self.add(kind, v["refusal"].as_str().unwrap_or_default()),
            _ => {}
        }
    }

    fn message(&mut self, msg: &serde_json::Value) {
        for key in [
            "reasoning_content",
            "reasoning",
            "reasoning_details",
            "thinking",
        ] {
            self.content(&msg[key], "[推理] ");
        }
        self.content(&msg["content"], "");
        self.content(&msg["refusal"], "");
        if let Some(tools) = msg["tool_calls"].as_array() {
            for tool in tools {
                if self.truncated {
                    break;
                }
                self.tool(tool["function"]["name"].as_str());
            }
        }
        if msg["function_call"].is_object() {
            self.tool(msg["function_call"]["name"].as_str());
        }
    }

    fn frame(&mut self, v: &serde_json::Value) {
        if self.truncated {
            return;
        }
        let delta = &v["delta"];
        match v["type"].as_str().unwrap_or("") {
            "response.output_text.delta" | "response.refusal.delta" => self.content(delta, ""),
            "response.reasoning_summary_text.delta" | "response.reasoning_text.delta" => {
                self.content(delta, "[推理] ")
            }
            "response.output_item.added" => self.block(&v["item"], ""),
            "response.function_call_arguments.delta" => self.tool(None),
            "content_block_start" => self.block(&v["content_block"], ""),
            "content_block_delta" => match delta["type"].as_str() {
                Some("input_json_delta") => self.tool(None),
                Some("signature_delta") => {}
                _ => {
                    self.content(&delta["thinking"], "[推理] ");
                    self.content(&delta["text"], "");
                }
            },
            // 完成帧通常重放先前已累计的所有 delta。只在没有增量时读取快照。
            "response.completed" if self.text.is_empty() => self.snapshot(&v["response"]),
            ty if ty.starts_with("response.") => {}
            _ => self.snapshot(v),
        }
    }

    fn snapshot(&mut self, v: &serde_json::Value) {
        if let Some(choices) = v["choices"].as_array() {
            for choice in choices {
                if self.truncated {
                    break;
                }
                self.message(choice.get("delta").unwrap_or(&choice["message"]));
                self.content(&choice["text"], "");
            }
        } else if let Some(output) = v["output"].as_array() {
            for item in output {
                if self.truncated {
                    break;
                }
                match item["type"].as_str() {
                    Some("reasoning") => self.content(&item["summary"], "[推理] "),
                    Some("message") => self.message(item),
                    _ => self.block(item, ""),
                }
            }
        } else {
            self.message(v.get("message").unwrap_or(v));
            for key in ["output_text", "text", "response"] {
                if let Some(s) = v[key].as_str() {
                    self.add("", s);
                }
            }
        }
    }

    fn finish(mut self, meta: &StreamMeta) -> String {
        if self.truncated && !meta.keep_plaintext {
            // 截断可能切开凭据，去掉末尾未完成的字串后再执行统一清洗。
            self.text.truncate(
                self.text
                    .rfind(|c: char| c.is_whitespace() || !c.is_ascii())
                    .unwrap_or(0),
            );
        }
        let mut text = dialog_for_log(&self.text, meta.keep_plaintext, &meta.secret_prefixes);
        if self.truncated {
            text.push_str("\n…（已截断）");
        }
        text
    }

    // 限制上游摘要观察范围，但流尾用量必须继续采集。
    fn observe(&mut self, usage: &mut UsageCollector, data: &[u8], left: &mut usize) {
        let take = (*left).min(data.len());
        usage.push_with(&data[..take], |v| self.frame(v));
        *left -= take;
        if take < data.len() {
            self.truncated = true;
            usage.push(&data[take..]);
        }
    }

    fn encoded(bytes: &[u8], protocol: &str) -> (Self, RequestUsage) {
        let mut summary = Self::default();
        let mut collector = UsageCollector::new(protocol);
        collector.push_with(bytes, |v| summary.frame(v));
        let usage = collector.finish_with(|v| summary.frame(v));
        (summary, usage)
    }
}

#[derive(Default)]
struct WholeCapture {
    upstream: ReplyPreview,
    restored: ReplyPreview,
    usage: RequestUsage,
}

impl WholeCapture {
    fn json(&mut self, v: &serde_json::Value, protocol: &str) {
        self.usage = request_usage_from_value(v, protocol);
        self.upstream.frame(v);
    }
}

/// 处理整包响应(非流式路径)。
///
/// 关键约束：**已路由的流量绝不能让占位符原样出去**（与请求侧 `fail_closed`
/// 同一哲学）。因此「体不合预期」时不能直接透传，而是一路回退到能还原为止。
pub fn process_whole(
    body: &[u8],
    ct: &str,
    sid: &str,
    store: &SessionStore,
    cmdblock: &crate::cmdblock::CmdBlockEngine,
) -> ResponseOutcome {
    process_whole_inner(
        body,
        ct,
        sid,
        store,
        cmdblock,
        "",
        &mut WholeCapture::default(),
    )
}

fn process_whole_inner(
    body: &[u8],
    ct: &str,
    sid: &str,
    store: &SessionStore,
    cmdblock: &crate::cmdblock::CmdBlockEngine,
    protocol: &str,
    capture: &mut WholeCapture,
) -> ResponseOutcome {
    let mut stats = RestoreStats::default();
    let text = String::from_utf8_lossy(body).to_string();
    let c = ct.to_ascii_lowercase();
    let mut blocked = false;
    let mut parsed = false;

    let restored_text = if c.contains("json") && !is_ndjson_ct(&c) {
        // 整包 JSON:整树还原
        match serde_json::from_str::<serde_json::Value>(&text) {
            Ok(v) => {
                parsed = true;
                capture.json(&v, protocol);
                let out = crate::mask::tree::restore_tree(&v, sid, store, &mut stats, 0);
                // 命令拦截(非流式:通道由 JSON 键名判定,final=true)
                let out = cmdblock.process_tree(out, sid, store, &mut blocked);
                capture.restored.frame(&out);
                serde_json::to_string(&out).unwrap_or(text.clone())
            }
            Err(_) => {
                // JSON 解析失败 —— **绝不能**原样透传。
                //
                // 回归（真机报告）：Windows 目录名 `C:\work\ltdsj-cxzd` 被模型/
                // 中转以**单反斜杠**吐出（`C:\work\...`，`\w` 不是合法 JSON 转义），
                // 整个 payload 就成了非法 JSON → 原代码走 `text.clone()` 直接透传，
                // 一个占位符都不还原，且 `restored/unresolved` 都是 0（控制台显示
                // `no_sensitive_data`，静默泄漏）。
                //
                // 这里按**体形态**回退：SSE/NDJSON 逐事件还原；否则对整段做
                // 字节保真的文本还原（不解析 JSON，因此不会被转义问题卡住）。
                restore_non_json_body(&text, sid, store, &mut stats, cmdblock, &mut blocked)
            }
        }
    } else if is_ndjson_ct(&c) {
        let mut lines = Vec::new();
        let all: Vec<&str> = text.split('\n').collect();
        // `final_frame` 必须落在**最后一个非空行**上。
        //
        // 回归：NDJSON body 通常以 `\n` 结尾，`split('\n')` 的最后一项是空串，
        // 而 `restore_ndjson_line` 对空行直接短路返回 —— 于是**任何通道都拿不到
        // final 收尾**，被扣住的半截占位符既不还原也不补发。
        let last = all
            .iter()
            .rposition(|l| !l.trim().is_empty())
            .unwrap_or(all.len().saturating_sub(1));
        for (i, line) in all.iter().enumerate() {
            let r =
                crate::stream::sse::restore_ndjson_line(line, sid, store, &mut stats, i == last);
            lines.push(r);
        }
        // 与 event-stream 分支对称：流末补发各通道滞留的半截占位符。
        // 缺这一步时残片会**静默丢弃**（既不下发也不计数）。
        let mut joined = lines.join("\n");
        let tail = crate::stream::sse::flush_pending(sid, store, Framing::Ndjson, &mut stats);
        if !tail.is_empty() {
            if !joined.ends_with('\n') {
                joined.push('\n');
            }
            joined.push_str(tail.trim_end_matches('\n'));
            joined.push('\n');
        }
        // 同 SSE 分支：observe 也必须扫描，否则整包 NDJSON 的工具参数命中丢失。
        if cmdblock.has_channels() {
            joined = apply_cmd_to_encoded(&joined, false, sid, store, cmdblock, &mut blocked);
        }
        joined
    } else if c.contains("event-stream") {
        let mut blocks = Vec::new();
        // 上游可能用合法 CRLF 事件边界（\r\n\r\n）；不归一化会导致整个
        // 响应被当成一个 block，多个事件的 JSON 被拼进同一个 SSE 事件。
        let normalized = text.replace("\r\n", "\n");
        for block in normalized.split("\n\n") {
            blocks.push(crate::stream::sse::restore_sse_event(
                block, sid, store, &mut stats, false,
            ));
        }
        let mut joined = blocks.join("\n\n");
        let tail = crate::stream::sse::flush_pending(sid, store, Framing::Sse, &mut stats);
        if !tail.is_empty() {
            joined = format!("{}\n\n{}", joined.trim_end_matches('\n'), tail);
        }
        // observe 也要走这里：整包 SSE 在「上游非流式 / stream_response=false」
        // 时不会经过流式逐帧扫描，若只按 requires_whole_body 判断，observe
        // 会完全漏掉工具参数命中（CMDHIT 永远不出现）。
        if cmdblock.has_channels() {
            joined = apply_cmd_to_encoded(&joined, true, sid, store, cmdblock, &mut blocked);
        }
        joined
    } else if c.starts_with("text/") || c.contains("xml") || c.trim().is_empty() {
        // 纯文本 / XML / 未声明类型的响应：既不是 JSON 也不是 SSE。
        // 直接对整段做一次还原（先试 JSON 树，能解析就按树还原以免弄坏转义）。
        match serde_json::from_str::<serde_json::Value>(&text) {
            Ok(v) => {
                parsed = true;
                capture.json(&v, protocol);
                let restored = crate::mask::tree::restore_tree(&v, sid, store, &mut stats, 0);
                capture.restored.frame(&restored);
                serde_json::to_string(&restored).unwrap_or_else(|_| text.clone())
            }
            Err(_) => crate::mask::engine::restore_final(&text, sid, false, store, &mut stats),
        }
    } else {
        text.clone()
    };

    if !parsed
        && c.starts_with("text/plain")
        && !text.trim_start().starts_with(['{', '['])
        && !text.lines().any(|l| l.trim_start().starts_with("data:"))
    {
        capture.upstream.add("", &text);
        capture.restored.add("", &restored_text);
    } else if !parsed {
        // 整包聚合的 SSE/NDJSON 复用流式分帧，不把帧协议、签名或元数据作为正文。
        (capture.upstream, capture.usage) = ReplyPreview::encoded(body, protocol);
        capture.restored = ReplyPreview::encoded(restored_text.as_bytes(), protocol).0;
    }
    ResponseOutcome {
        body: Bytes::from(restored_text.into_bytes()),
        usage: capture.usage.legacy(),
        restored: stats.restored,
        unresolved: stats.unresolved,
        degraded: stats.degraded,
        unresolved_samples: stats.samples,
        stream_actual: "whole",
        blocked,
    }
}

/// 「体不合预期」时的回退还原（见 `process_whole` 的 `Err(_)` 分支）。
///
/// 三档回退，按信息量从多到少：
///   1. 体是 SSE（含 `data:` 行）→ 逐事件走 `restore_sse_event`（保留槽位/扣留）
///   2. 体是 NDJSON（逐行可解析）→ 逐行走 `restore_ndjson_line`
///   3. 都不是 → 对整段做 `restore_final`（纯字节替换，不碰 JSON 结构）
///
/// 第 3 档是**保底**：即使 JSON 语法坏了（如 Windows 单反斜杠路径），
/// 占位符本身仍是完整字符串，文本级还原照样能把它换回去。
/// 唯一做不到的是「跨事件拆开的半截占位符」—— 那种情形得靠第 1/2 档的槽位扣留。
fn restore_non_json_body(
    text: &str,
    sid: &str,
    store: &SessionStore,
    stats: &mut RestoreStats,
    cmdblock: &crate::cmdblock::CmdBlockEngine,
    blocked: &mut bool,
) -> String {
    match sniff_framing(text) {
        Some(Framing::Sse) => {
            let mut blocks = Vec::new();
            // 与 event-stream 声明分支同口径：声明成 JSON 但实际是 CRLF SSE
            // 的回退体也必须先归一化，否则整个响应被当成一个事件。
            let normalized = text.replace("\r\n", "\n");
            for block in normalized.split("\n\n") {
                blocks.push(crate::stream::sse::restore_sse_event(
                    block, sid, store, stats, false,
                ));
            }
            let mut joined = blocks.join("\n\n");
            let tail = crate::stream::sse::flush_pending(sid, store, Framing::Sse, stats);
            if !tail.is_empty() {
                joined = format!("{}\n\n{}", joined.trim_end_matches('\n'), tail);
            }
            joined
        }
        Some(Framing::Ndjson) => {
            let all: Vec<&str> = text.split('\n').collect();
            let last = all
                .iter()
                .rposition(|l| !l.trim().is_empty())
                .unwrap_or(all.len().saturating_sub(1));
            let mut lines = Vec::new();
            for (i, line) in all.iter().enumerate() {
                lines.push(crate::stream::sse::restore_ndjson_line(
                    line,
                    sid,
                    store,
                    stats,
                    i == last,
                ));
            }
            let mut joined = lines.join("\n");
            let tail = crate::stream::sse::flush_pending(sid, store, Framing::Ndjson, stats);
            if !tail.is_empty() {
                if !joined.ends_with('\n') {
                    joined.push('\n');
                }
                joined.push_str(tail.trim_end_matches('\n'));
                joined.push('\n');
            }
            joined
        }
        None => {
            // 保底：整段文本还原。如果这段恰好是工具的 arguments（JSON 字符串
            // 内部），还原后原文里的引号需要 JSON 转义才能保持外层结构合法 ——
            // 但既然外层 JSON 已经坏了（未转义的单反斜杠），这里不再叠加转义，
            // 以免反而把**好**的部分弄坏。命令拦截同样交出处理：
            let out = crate::mask::engine::restore_final(text, sid, false, store, stats);
            let (o, b) = cmdblock.process_stream_bytes(out.as_bytes(), sid, store, true);
            *blocked = b;
            String::from_utf8_lossy(&o).to_string()
        }
    }
}

/// 会话释放守卫：Drop 时清 `inflight` 并删除会话。
///
/// 可 `disarm()` 移交所有权（例如从 handler 移交到 `forward_inner`）。
/// 流式路径必须把 **armed 的 guard 按值移入生成器**：若先 disarm 再依赖
/// 生成器内部构造，而响应 Body 从未被 poll（客户端已断开、hyper 直接丢弃），
/// 生成器体从未执行 → 两个守卫都不存在 → 会话永久泄漏。
pub struct SessionGuard {
    sid: String,
    store: &'static SessionStore,
    armed: bool,
}

impl SessionGuard {
    pub(crate) fn new(sid: impl Into<String>, store: &'static SessionStore) -> Self {
        Self {
            sid: sid.into(),
            store,
            armed: true,
        }
    }

    pub(crate) fn disarm(&mut self) {
        self.armed = false;
    }

    /// 保留会话但释放 inflight 租约（rule_actions=block 用）。
    ///
    /// block 不转发、但不应删除同 sid 的历史映射；同时必须清 inflight，
    /// 否则 sweep 会一直把它当在途会话跳过。
    pub(crate) fn keep_session(&mut self) {
        if let Some(mut sess) = self.store.get_mut(&self.sid) {
            sess.inflight = false;
        }
        self.armed = false;
    }
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        if let Some(mut sess) = self.store.get_mut(&self.sid) {
            sess.inflight = false;
        }
        self.store.drop_session(&self.sid);
    }
}

/// 流式处理上游响应 body（逐 chunk 还原后下发）。
///
/// 用 `Body::from_stream` 把处理后的 chunk 直接下发 —— 首字延迟不等待整段生成。
#[allow(clippy::too_many_arguments)] // 上游/回调/会话/上下文参数天然多；已用结构体承载 meta
pub fn stream_response<B>(
    body: B,
    framing: Framing,
    sid: String,
    store: &'static SessionStore,
    guard: SessionGuard,
    mut decoder: Option<crate::stream::decode::StreamDecoder>,
    cmdblock: std::sync::Arc<crate::cmdblock::CmdBlockEngine>,
    bus: std::sync::Arc<EventBus>,
    meta: StreamMeta,
) -> axum::body::Body
where
    B: Body<Data = Bytes> + Unpin + Send + 'static,
    B::Error: Send,
{
    let mut state = StreamState::new(framing);
    let stream = async_stream::stream! {
        // 守卫按值捕获在生成器状态里：正常结束、断连、未 poll 即丢弃、panic
        // 任一情况都会 Drop 并释放会话。`inflight=true` 会让 sweep 跳过该会话，
        // 漏释放就是**永久**内存泄漏。
        let _session_guard = guard;
        let mut stats_total = RestoreStats::default();
        let mut usage = UsageCollector::new(&meta.protocol);
        let mut upstream = ReplyPreview::default();
        let mut preview_left = state.keep_max;
        let mut out_total = 0usize;
        let mut first_byte_ms = 0u64;
        let stream_t0 = std::time::Instant::now();
        let mut s = body;
        // 流式路径已不允许 rewrite/block（forward_inner 会先分流为整包），
        // 这里只保留 observe 扫描，blocked 恒为 false。
        let blocked = false;
        // 完整报文诊断环：累积上游原始响应 + 下发给客户端的还原后响应。
        // 两边各自封顶（`trace_max`），超出后仍继续计数 `*_total`，但不再追加内容。
        let trace_max = meta.trace_max_bytes;
        let mut trace_raw: Vec<u8> = Vec::new();
        let mut trace_out: Vec<u8> = Vec::new();
        let mut trace_raw_total = 0usize;
        let mut trace_out_total = 0usize;
        let mut trace_truncated = false;
        // 响应头已发送。用 body 错误通知下游，并记录实际收到的上游状态码。
        let fail = |reason: &'static str, resp_bytes| {
            bus.emit(Event {
                event_type: EventType::Err,
                method: meta.method.clone(),
                path: meta.path.clone(),
                status: meta.status,
                reason: reason.into(),
                protocol: meta.protocol.clone(),
                model: meta.model.clone(),
                session_id: sid.clone(),
                req_bytes: meta.req_bytes,
                resp_bytes,
                stream_actual: "stream".into(),
                ..Default::default()
            });
            std::io::Error::other(reason)
        };
        while let Some(frame) = s.frame().await {
            let Ok(f) = frame else {
                yield Err(fail("upstream_stream_read_failed", out_total));
                return;
            };
            let Some(raw) = f.data_ref() else { continue };
            if trace_max > 0 {
                trace_raw_total += raw.len();
                if trace_raw.len() < trace_max {
                    let n = (trace_max - trace_raw.len()).min(raw.len());
                    trace_raw.extend_from_slice(&raw[..n]);
                    if n < raw.len() {
                        trace_truncated = true;
                    }
                } else {
                    trace_truncated = true;
                }
            }
            // 流式解压（gzip/deflate）：解出的明文再交给 SSE/NDJSON 状态机。
            let decoded_buf: Vec<u8>;
            let data: &[u8] = if let Some(dec) = decoder.as_mut() {
                let mut buf = Vec::new();
                if let Err(e) = dec.push(raw, &mut buf) {
                    tracing::warn!("[decode] 流式解压失败: {e}；流将中断");
                    yield Err(fail("upstream_stream_decode_failed", out_total));
                    return;
                }
                decoded_buf = buf;
                &decoded_buf
            } else {
                raw
            };
            // 空切片是 StreamState 的 EOF 信号。中间分片可能尚未解出明文。
            if data.is_empty() {
                continue;
            }
            let (out, stats) = state.push(data, &sid, store);
            if first_byte_ms == 0 && !out.is_empty() {
                first_byte_ms =
                    meta.upstream_ms + stream_t0.elapsed().as_millis() as u64;
            }
            // 上游原始分片可能跨事件边界，甚至尚未产生下行字节。
            upstream.observe(&mut usage, data, &mut preview_left);
            // 计数与样本一起合并：只加计数会让流式响应永远没有未还原样本，
            // 控制台只能显示「未还原 N 处」而看不到具体字符串。
            stats_total.merge(&stats);
            out_total += out.len();
            // 命令拦截：observe 模式按真实槽位记录；rewrite/block 已在
            // forward_inner 强制整包处理，不会进入流式路径。
            cmdblock.scan_encoded_output(&out, &sid, store);
            if trace_max > 0 && !out.is_empty() {
                trace_out_total += out.len();
                if trace_out.len() < trace_max {
                    let n = (trace_max - trace_out.len()).min(out.len());
                    trace_out.extend_from_slice(&out[..n]);
                    if n < out.len() {
                        trace_truncated = true;
                    }
                } else {
                    trace_truncated = true;
                }
            }
            if !out.is_empty() {
                yield Ok::<Bytes, std::io::Error>(Bytes::from(out));
            }
        }
        // 流末：先刷解压器尾部（gzip 的 trailer/残留明文），再 flush 状态机残余
        if let Some(dec) = decoder.as_mut() {
            let mut tail_bytes = Vec::new();
            match dec.finish(&mut tail_bytes) {
                Ok(()) if !tail_bytes.is_empty() => {
                    upstream.observe(&mut usage, &tail_bytes, &mut preview_left);
                    let (out, stats) = state.push(&tail_bytes, &sid, store);
                    stats_total.merge(&stats);
                    out_total += out.len();
                    if first_byte_ms == 0 && !out.is_empty() {
                        first_byte_ms =
                            meta.upstream_ms + stream_t0.elapsed().as_millis() as u64;
                    }
                    cmdblock.scan_encoded_output(&out, &sid, store);
                    if trace_max > 0 && !out.is_empty() {
                        trace_out_total += out.len();
                        if trace_out.len() < trace_max {
                            let n = (trace_max - trace_out.len()).min(out.len());
                            trace_out.extend_from_slice(&out[..n]);
                            if n < out.len() {
                                trace_truncated = true;
                            }
                        } else {
                            trace_truncated = true;
                        }
                    }
                    if !out.is_empty() {
                        yield Ok::<Bytes, std::io::Error>(Bytes::from(out));
                    }
                }
                Ok(()) => {}
                Err(e) => {
                    tracing::warn!("[decode] 流式解压收尾失败: {e}");
                    yield Err(fail("upstream_stream_finish_failed", out_total));
                    return;
                }
            }
        }
        // 流末：flush 残余
        let (tail, stats) = state.push(b"", &sid, store);
        stats_total.merge(&stats);
        out_total += tail.len();
        if !tail.is_empty() {
            cmdblock.scan_encoded_output(&tail, &sid, store);
            if trace_max > 0 {
                trace_out_total += tail.len();
                if trace_out.len() < trace_max {
                    let n = (trace_max - trace_out.len()).min(tail.len());
                    trace_out.extend_from_slice(&tail[..n]);
                    if n < tail.len() {
                        trace_truncated = true;
                    }
                } else {
                    trace_truncated = true;
                }
            }
            yield Ok(Bytes::from(tail));
        }
        // 工具参数缓冲的最终判定（observe）：跨帧参数只有流末才完整，
        // 逐帧判定会漏拦被切开的命令，也会把 `rm -rf /tmp` 的前半段当成删根。
        cmdblock.flush_tool_fragments(&sid, store);

        // RESTORE 事件 + 响应扫描
        // dialog 取 state.kept —— 那是**还原后**的正文（上游回的是占位符，
        // 用户看到的是原文，事件里也该记原文）。
        let mut rmeta = meta.clone();
        rmeta.resp_bytes = out_total;
        rmeta.first_byte_ms = first_byte_ms.max(meta.upstream_ms);
        let request_usage = usage.finish_with(|v| upstream.frame(v));
        let usage_total = request_usage.legacy();
        let (mut restored, _) = ReplyPreview::encoded(state.kept.as_bytes(), &meta.protocol);
        restored.truncated |= out_total > state.kept.len();
        rmeta.resp_dialog = restored.finish(&meta);
        let upstream_dialog = upstream.finish(&meta);
        crate::server::tracking::record_usage(request_usage);
        emit_restore_with_preview(&bus, &sid, &rmeta, &stats_total, store, blocked, "stream", upstream_dialog);

        // 完整报文（响应侧）：上游原始 SSE/NDJSON 字节 + 还原后下发字节。
        if trace_max > 0 {
            bus.put_trace(crate::store::trace::TraceBlob {
                sid: sid.clone(),
                kind: crate::store::trace::TraceKind::Resp,
                ts: crate::store::events::now_secs(),
                method: meta.method.clone(),
                path: meta.path.clone(),
                protocol: meta.protocol.clone(),
                model: meta.model.clone(),
                stream: true,
                primary_body: String::from_utf8_lossy(&trace_raw).to_string(),
                secondary_body: String::from_utf8_lossy(&trace_out).to_string(),
                primary_bytes: trace_raw_total,
                secondary_bytes: trace_out_total,
                truncated: trace_truncated,
                extra: serde_json::json!({
                    "unresolved": stats_total.unresolved,
                    "unresolved_samples": stats_total.samples.iter().take(5).cloned().collect::<Vec<_>>(),
                }),
                keep: meta.trace_keep,
            budget_bytes: meta.trace_budget,
            });
        }

        if let Some(hook) = USAGE_HOOK.get() {
            hook(&meta.model, &usage_total);
        }
        if meta.response_scan {
            let findings = scan_response_with_prefixes(
                &state.kept,
                &sid,
                store,
                &meta.builtin_rules,
                meta.keep_plaintext,
                crate::mask::rules::CheckOptions {
                    ipv4_skip_net_broadcast: meta.ipv4_skip_net_broadcast,
                },
            &meta.secret_prefixes,
            );
            emit_scanwarn(&bus, &sid, &meta, findings);
        }
        crate::audit::on_response(&bus, &sid, store, &state.kept, &meta);
    };
    axum::body::Body::from_stream(stream)
}

/// 流式响应元信息。
/// 派生 Default：后续新增字段时，既有构造点用 `..Default::default()` 即可，
/// 不必逐处补全（曾因新增 resp_dialog/keep_plaintext 打断所有测试构造）。
#[derive(Clone, Default)]
pub struct StreamMeta {
    pub host: String,
    pub method: String,
    pub path: String,
    pub model: String,
    pub protocol: String,
    pub status: u16,
    pub req_bytes: usize,
    pub req_dialog: String,
    /// 还原后的**助手回复**文本（RESTORE 事件的 dialog）。
    /// 与 req_dialog 区分：Python 口径是「MASK 行 dialog=用户消息，
    /// RESTORE 行 dialog=助手回复」，此前两者混用了 req_dialog。
    pub resp_dialog: String,
    /// 日志是否保留凭据类明文（构造时从配置快照，避免热路径读锁）。
    pub keep_plaintext: bool,
    /// 当前生效的密钥前缀（构造时从配置快照）。日志清洗必须用真实配置，
    /// 不能用写死的默认值 —— 否则控制台里加的前缀会在日志里漏明文。
    pub secret_prefixes: Vec<String>,
    /// 完整报文诊断环：单侧字节上限（0 = 关闭）。关闭时不采集，`put_trace` 不被调用。
    pub trace_max_bytes: usize,
    /// 完整报文诊断环：保留最近多少组（写线程淘汰用）。
    pub trace_keep: usize,
    /// 完整报文诊断环：总字节预算（写线程超出后按最旧 sid 整组淘汰）。
    pub trace_budget: usize,
    /// 客户端请求头（随 RESTORE 事件落库，与同请求的 MASK 事件同一份）。
    pub request_headers: Vec<(String, String)>,
    /// 响应侧 PII 扫描开关（配置快照）。
    pub response_scan: bool,
    /// 内置规则开关快照（响应扫描用，避免热路径读配置锁）。
    pub builtin_rules: std::collections::BTreeMap<String, bool>,
    /// 按 /24 假设跳过 IPv4 网络号/广播地址（配置快照，响应扫描与请求侧同口径）。
    pub ipv4_skip_net_broadcast: bool,
    /// 审计配置快照（门控 + 信号过滤 + 严重度门槛）。
    pub audit_enabled: bool,
    pub audit_passive: bool,
    pub audit_signals: std::collections::BTreeMap<String, bool>,
    pub audit_floor: crate::audit::Severity,
    /// 响应体字节数 / 上游等待毫秒 / 首字节毫秒（事件计量）。
    pub resp_bytes: usize,
    pub upstream_ms: u64,
    pub first_byte_ms: u64,
}

/// 发 SCANWARN 事件（响应侧幻觉/泄漏 PII）。
fn emit_scanwarn(bus: &EventBus, sid: &str, meta: &StreamMeta, findings: Vec<EventItem>) {
    if findings.is_empty() {
        return;
    }
    let ev = Event {
        id: 0,
        ts: 0.0,
        event_type: EventType::ScanWarn,
        method: meta.method.clone(),
        path: meta.path.clone(),
        status: meta.status,
        reason: "response_pii".into(),
        protocol: meta.protocol.clone(),
        model: meta.model.clone(),
        session_id: sid.into(),
        req_bytes: meta.req_bytes,
        count: findings.len(),
        items: findings,
        request_headers: meta.request_headers.clone(),
        message: "response_scan".into(),
        ..Default::default()
    };
    bus.emit(ev);
}

/// 发 RESTORE 事件（对齐 `_emit_restore_summary`）。
pub fn emit_restore(
    bus: &EventBus,
    sid: &str,
    meta: &StreamMeta,
    stats: &RestoreStats,
    store: &SessionStore,
    blocked: bool,
    stream_actual: &str,
) {
    emit_restore_with_preview(
        bus,
        sid,
        meta,
        stats,
        store,
        blocked,
        stream_actual,
        String::new(),
    );
}

#[allow(clippy::too_many_arguments)]
fn emit_restore_with_preview(
    bus: &EventBus,
    sid: &str,
    meta: &StreamMeta,
    stats: &RestoreStats,
    store: &SessionStore,
    blocked: bool,
    stream_actual: &str,
    upstream_dialog: String,
) {
    let (status, restored, unresolved) = if blocked {
        ("blocked", stats.restored, stats.unresolved)
    } else if stats.unresolved > 0 {
        ("unresolved", stats.restored, stats.unresolved)
    } else if stats.restored > 0 {
        ("restored", stats.restored, 0)
    } else {
        ("no_sensitive_data", 0, 0)
    };
    let items = build_restore_items(store, sid, stats, meta.keep_plaintext);
    let ev = Event {
        id: 0,
        ts: 0.0,
        event_type: EventType::Restore,
        method: meta.method.clone(),
        path: meta.path.clone(),
        status: meta.status,
        reason: status.into(),
        protocol: meta.protocol.clone(),
        model: meta.model.clone(),
        session_id: sid.into(),
        mask_ms: store.get(sid).map(|s| s.mask_ms),
        first_byte_ms: (meta.first_byte_ms > 0).then_some(meta.first_byte_ms as f64),
        upstream_ms: (meta.upstream_ms > 0).then_some(meta.upstream_ms as f64),
        req_bytes: meta.req_bytes,
        resp_bytes: meta.resp_bytes,
        items,
        new_count: 0,
        reused_count: store.get(sid).map(|s| s.reused_count).unwrap_or(0),
        unresolved: unresolved as usize,
        unresolved_samples: stats.samples.iter().take(5).cloned().collect(),
        unknown_shape: false,
        stream_actual: stream_actual.to_string(),
        restore_status: status.to_string(),
        restored: restored as usize,
        count: restored as usize,
        dialog: meta.resp_dialog.clone(),
        masked_dialog: upstream_dialog,
        request_headers: meta.request_headers.clone(),
        message: String::new(),
        ..Default::default()
    };
    bus.emit(ev);
}

fn build_restore_items(
    store: &SessionStore,
    sid: &str,
    stats: &RestoreStats,
    keep_plaintext: bool,
) -> Vec<EventItem> {
    let Some(s) = store.get(sid) else {
        return vec![];
    };
    let mut items = Vec::new();
    let mut origs: Vec<&String> = s.fwd.keys().collect();
    origs.sort();
    for orig in origs.into_iter().take(30) {
        let Some(token) = s.fwd.get(orig) else {
            continue;
        };
        let label = s.labels.get(orig).cloned().unwrap_or_default();
        let restored = s.restored_tokens.contains(token);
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
            restored,
        };
        if cred {
            item.digest = crate::mask::validators::cred_digest(orig);
        }
        if keep_plaintext || !cred {
            item.original = orig.clone();
        }
        if !restored {
            // 未还原项标记（供前端区分）
            item.length = item.length.max(1);
        }
        let _ = stats;
        items.push(item);
    }
    items
}

/// 整包响应处理 + RESTORE 事件（供非流式路径调用）。
#[allow(clippy::too_many_arguments)]
pub fn process_and_emit(
    body: &[u8],
    ct: &str,
    sid: &str,
    store: &'static SessionStore,
    cmdblock: &crate::cmdblock::CmdBlockEngine,
    bus: &EventBus,
    meta: &StreamMeta,
) -> ResponseOutcome {
    let mut capture = WholeCapture::default();
    let outcome = process_whole_inner(body, ct, sid, store, cmdblock, &meta.protocol, &mut capture);
    let mut meta = meta.clone();
    meta.resp_bytes = outcome.body.len();
    meta.resp_dialog = capture.restored.finish(&meta);
    let upstream_dialog = capture.upstream.finish(&meta);
    let meta = &meta;
    let stats = RestoreStats {
        restored: outcome.restored,
        unresolved: outcome.unresolved,
        degraded: outcome.degraded,
        samples: outcome.unresolved_samples.clone(),
    };
    crate::server::tracking::record_usage(capture.usage);
    emit_restore_with_preview(
        bus,
        sid,
        meta,
        &stats,
        store,
        outcome.blocked,
        "whole",
        upstream_dialog,
    );
    // 响应侧完整报文：上游原始响应（含占位符，排查未还原的关键证据）+ 还原后响应。
    if meta.trace_max_bytes > 0 {
        let max = meta.trace_max_bytes;
        let (resp_raw, raw_tr) = crate::store::trace::cap_body(&String::from_utf8_lossy(body), max);
        let (resp_out, out_tr) =
            crate::store::trace::cap_body(&String::from_utf8_lossy(&outcome.body), max);
        bus.put_trace(crate::store::trace::TraceBlob {
            sid: sid.to_string(),
            kind: crate::store::trace::TraceKind::Resp,
            ts: crate::store::events::now_secs(),
            method: meta.method.clone(),
            path: meta.path.clone(),
            protocol: meta.protocol.clone(),
            model: meta.model.clone(),
            stream: false,
            primary_body: resp_raw,
            secondary_body: resp_out,
            primary_bytes: body.len(),
            secondary_bytes: outcome.body.len(),
            truncated: raw_tr || out_tr,
            extra: serde_json::json!({
                "unresolved": outcome.unresolved,
                "unresolved_samples": outcome.unresolved_samples,
            }),
            keep: meta.trace_keep,
            budget_bytes: meta.trace_budget,
        });
    }
    // 响应侧 PII 扫描 + 审计
    let text = String::from_utf8_lossy(&outcome.body).to_string();
    if meta.response_scan {
        let findings = scan_response_with_prefixes(
            &text,
            sid,
            store,
            &meta.builtin_rules,
            meta.keep_plaintext,
            crate::mask::rules::CheckOptions {
                ipv4_skip_net_broadcast: meta.ipv4_skip_net_broadcast,
            },
            &meta.secret_prefixes,
        );
        emit_scanwarn(bus, sid, meta, findings);
    }
    crate::audit::on_response(bus, sid, store, &text, meta);
    outcome
}

/// token 用量落库钩子（进程内单例，由启动流程安装）。
///
/// 响应侧只负责观测与上报，落库交给持有 `EventStore` 的启动流程，
/// 这样响应模块不必知道 SQLite 的存在（也便于测试里替换）。
pub type UsageHook = Box<dyn Fn(&str, &crate::store::usage::Usage) + Send + Sync>;
static USAGE_HOOK: std::sync::OnceLock<UsageHook> = std::sync::OnceLock::new();

/// 安装 token 用量落库钩子（只生效一次）。
pub fn set_usage_hook(hook: UsageHook) {
    let _ = USAGE_HOOK.set(hook);
}

/// 响应侧 PII 扫描（对齐 `_scan_response`：本会话未脱敏过的 PII = 模型幻觉/泄漏）。
pub fn scan_response_pii(
    text: &str,
    sid: &str,
    store: &SessionStore,
    builtin_rules: &std::collections::BTreeMap<String, bool>,
    keep_plaintext: bool,
    check_opts: crate::mask::rules::CheckOptions,
) -> Vec<EventItem> {
    let prefixes = crate::mask::engine::default_secret_prefixes()
        .iter()
        .map(|p| p.to_string())
        .collect::<Vec<_>>();
    scan_response_with_prefixes(
        text,
        sid,
        store,
        builtin_rules,
        keep_plaintext,
        check_opts,
        &prefixes,
    )
}

fn scan_response_with_prefixes(
    text: &str,
    sid: &str,
    store: &SessionStore,
    builtin_rules: &std::collections::BTreeMap<String, bool>,
    keep_plaintext: bool,
    check_opts: crate::mask::rules::CheckOptions,
    prefixes: &[String],
) -> Vec<EventItem> {
    use crate::mask::rules::{self, RULES};
    let s = store.get(sid);
    let known: std::collections::HashSet<String> = s
        .as_ref()
        .map(|s| {
            let mut k: std::collections::HashSet<String> = s.fwd.keys().cloned().collect();
            k.extend(s.restored_origs.iter().cloned());
            k
        })
        .unwrap_or_default();
    drop(s);
    // 扫描前段（对齐 _SCAN_BODY_MAX = 512KB）；按字符边界截断，避免 CJK 响应 panic。
    let scan_text = crate::util::truncate_utf8(text, 512 * 1024);
    let mut found: Vec<EventItem> = Vec::new();
    let mut seen: std::collections::HashSet<(String, String)> = std::collections::HashSet::new();
    let mut record = |label: &str, orig: &str| {
        if found.len() >= 10
            || known.contains(orig)
            || !seen.insert((label.to_owned(), orig.to_owned()))
        {
            return;
        }
        let cred = crate::config::is_credential_label(label);
        let mut item = EventItem {
            label: label.to_string(),
            token: String::new(),
            original: String::new(),
            cred,
            digest: String::new(),
            preview: crate::mask::engine::preview(orig, label),
            length: orig.chars().count(),
            hash: String::new(),
            restored: false,
        };
        if cred {
            item.digest = crate::mask::validators::cred_digest(orig);
        }
        if keep_plaintext || !cred {
            item.original = orig.to_string();
        }
        found.push(item);
    };
    if rules::rule_enabled("API_KEY", builtin_rules) {
        if let Some(rx) = crate::mask::engine::prefix_regex(prefixes) {
            for (s, e) in crate::mask::engine::prefix_match_spans(scan_text, &rx, prefixes) {
                record("API_KEY", &scan_text[s..e]);
            }
        }
    }
    // 跨规则豁免集（CONNSTR 否决 → EMAIL 跳过）。
    // 与 `engine::mask` 同口径：存原文片段而非坐标（那边会因为 splice 而
    // 坐标失效；本函数虽不 splice，也统一用文本判定避免两边语义漂移）。
    let mut exempt_conn: Vec<String> = Vec::new();
    fn contains_span(parents: &[std::ops::Range<usize>], range: &std::ops::Range<usize>) -> bool {
        let i = parents.partition_point(|p| p.end <= range.start);
        parents
            .get(i)
            .is_some_and(|p| p.start <= range.start && p.end >= range.end)
    }
    let mut emails = Vec::new();
    let mut ibans = Vec::new();
    // 两条 IPv6 规则分别按原文顺序产出，分开查找，避免依赖 IPv4 开关或跨规则排序。
    let mut private_v6 = Vec::new();
    let mut public_v6 = Vec::new();
    for rule in RULES.iter() {
        if !rules::rule_enabled(rule.label, builtin_rules) {
            continue;
        }
        if !rule.may_hit(scan_text) {
            continue;
        }
        let nested = rules::NestedFields::collect(rule.label, scan_text, builtin_rules, check_opts);
        for (caps, mut range) in rule.candidates(scan_text) {
            let m0 = caps.get(0).unwrap();
            let m = caps.get(rule.value_group).unwrap_or(m0);
            let orig = m.as_str();
            if !rule.checks.iter().all(|c| c(scan_text, m0, &caps)) {
                continue;
            }
            if !rules::semantic_check_with(rule.label, orig, scan_text, m0, &caps, check_opts) {
                if rule.exempt_on_reject && exempt_conn.len() < 512 {
                    exempt_conn.push(rules::connstr_exempt_text(scan_text, m0));
                }
                continue;
            }
            if rule.avoid_exempt
                && exempt_conn
                    .iter()
                    .any(|s| s.contains(m0.as_str()) || m0.as_str().contains(s))
            {
                continue;
            }
            // 在过滤会话已知值前记录完整范围，按位置抑制被父字段覆盖的候选。
            let covered = match rule.label {
                "PHONE" | "LANDLINE" | "IBAN" => contains_span(&emails, &range),
                "CARD" => contains_span(&emails, &range) || contains_span(&ibans, &range),
                "IP_PRIVATE" | "IP_INTERNAL" | "IP_PUBLIC" => {
                    contains_span(&private_v6, &range) || contains_span(&public_v6, &range)
                }
                _ => false,
            };
            if covered {
                continue;
            }
            nested.expand(&mut range, |_, _| {});
            match rule.label {
                "EMAIL" => emails.push(range.clone()),
                "IBAN" => ibans.push(range.clone()),
                "IPV6_PRIVATE" if orig.contains('.') => private_v6.push(range.clone()),
                "IPV6_PUBLIC" if orig.contains('.') => public_v6.push(range.clone()),
                _ => {}
            }
            record(rule.label, &scan_text[range]);
        }
    }
    found
}

/// 落库前的 dialog 清洗：`log_credential_plaintext=false` 时把凭据明文抹掉。
///
/// 回归：此前该开关只作用于 `items[].original`，`dialog` / `resp_dialog` 仍存
/// 凭据全文明文 —— 与 README 「只留 sha256 摘要与打码预览，原文不落库」的承诺不符。
fn dialog_for_log(text: &str, keep_plaintext: bool, prefixes: &[String]) -> String {
    if keep_plaintext {
        text.to_string()
    } else {
        redact_credentials(text, prefixes)
    }
}

/// 凭据清洗（对齐 `_redact_credentials`：日志 dialog/preview 落库前洗凭据）。
///
/// `prefixes` 必须是**当前生效配置**里的 `mask.secret_prefixes`（不是写死的
/// 默认值）：否则用户在控制台加的 `ak-` 之类前缀，流量里脱敏了、日志却照存明文。
pub fn redact_credentials(text: &str, prefixes: &[String]) -> String {
    use crate::mask::rules::RULES;
    let mut out = text.to_string();
    for rule in RULES.iter() {
        if crate::config::is_credential_label(rule.label) {
            out = rule.rx.replace_all(&out, "[REDACTED]").to_string();
        }
    }
    // 前缀规则（sk-/ah-…）不在 RULES 表里，必须单独过一遍
    // （否则 `sk-…` 明文会随 dialog/preview 落库）。
    // 用 `redact_prefixes` 而非 `replace_all`：前者与 `MaskCtx::mask` 共用
    // 左边界判定，否则 `ask_user_question` 会在日志里被洗成 `a[REDACTED]`。
    if let Some(cleaned) = crate::mask::engine::redact_prefixes(&out, prefixes, "[REDACTED]") {
        out = cleaned;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::mask::engine::{CustomWords, MaskCtx};

    fn setup() -> (Config, SessionStore, CustomWords) {
        let mut cfg = Config::default();
        for k in crate::config::ALL_BUILTIN_RULES {
            cfg.mask.builtin_rules.insert(k.to_string(), true);
        }
        let store = SessionStore::new();
        store.new_session("r");
        let custom = CustomWords::build(&cfg);
        (cfg, store, custom)
    }

    fn mask_and_register(parts: &(Config, SessionStore, CustomWords), text: &str) -> String {
        let ctx = MaskCtx::new(&parts.0, &parts.1, "r".into(), &parts.2);
        ctx.mask(text)
    }

    #[test]
    fn request_log_whole_preview_and_legacy_usage() {
        let parts = setup();
        let original = "13800138000";
        let masked = mask_and_register(&parts, original);
        assert_ne!(masked, original);
        let body = serde_json::json!({
            "choices": [{"message":{"reasoning_content":"检查", "content":masked,
                "tool_calls":[{"function":{"name":"lookup", "arguments":"not-in-preview"}}]}}],
            "usage":{"prompt_tokens":10,"completion_tokens":2,"prompt_tokens_details":{"cached_tokens":6}}
        });
        let cmd = crate::cmdblock::CmdBlockEngine::new(&parts.0);
        let bus = EventBus::new();
        let outcome = process_and_emit(
            body.to_string().as_bytes(),
            "application/json",
            "r",
            Box::leak(Box::new(parts.1)),
            &cmd,
            &bus,
            &StreamMeta::default(),
        );
        assert_eq!(outcome.usage.prompt_tokens, 10);
        assert_eq!(outcome.usage.completion_tokens, 2);
        let rows = bus.recent(10);
        assert_eq!(rows.len(), 1);
        assert_eq!(
            rows[0].masked_dialog,
            format!("[推理] 检查\n{masked}\n[工具] lookup")
        );
        assert_eq!(
            rows[0].dialog,
            format!("[推理] 检查\n{original}\n[工具] lookup")
        );
    }

    #[test]
    fn request_log_sse_redacts_joined_text_and_skips_signatures() {
        let mut meta = StreamMeta {
            secret_prefixes: vec!["demo-".into()],
            ..Default::default()
        };
        let parts = [
            serde_json::json!({"type":"content_block_delta","delta":{"thinking":"推理"}}),
            serde_json::json!({"type":"content_block_delta","delta":{"text":"demo-"}}),
            // 短尾纯字母会被共享前缀规则视作普通标识符，样例需命中凭据规则。
            serde_json::json!({"type":"content_block_delta","delta":{"text":"exampleexample7"}}),
            serde_json::json!({"type":"content_block_delta","delta":{"type":"signature_delta","signature":"hidden"}}),
            serde_json::json!({"type":"content_block_start","content_block":{"type":"redacted_thinking","data":"hidden"}}),
            serde_json::json!({"type":"content_block_start","content_block":{"type":"tool_use","name":"lookup","input":{"secret":"hidden"}}}),
        ];
        let encoded = parts
            .iter()
            .map(|v| format!("data: {v}\r\n\r\n"))
            .collect::<String>();
        let (preview, _) = ReplyPreview::encoded(encoded.as_bytes(), "messages");
        let clean = preview.finish(&meta);
        assert!(clean.contains("[推理] 推理") && clean.contains("[工具] lookup"));
        assert!(!clean.contains("hidden") && !clean.contains("exampleexample"));
        assert_eq!(clean, "[推理] 推理\n[REDACTED]\n[工具] lookup");
        meta.keep_plaintext = true;
        let full = ReplyPreview::encoded(encoded.as_bytes(), "messages")
            .0
            .finish(&meta);
        assert_eq!(full, "[推理] 推理\ndemo-exampleexample7\n[工具] lookup");
    }

    #[test]
    fn request_log_responses_delta_and_final_usage() {
        let bytes = concat!(
            r#"data: {"type":"response.output_text.delta","delta":"hello"}"#, "\n\n",
            r#"data: {"type":"response.completed","response":{"output_text":"hello","usage":{"input_tokens":10,"input_tokens_details":{"cached_tokens":6}}}}"#
        ).as_bytes();
        let mut summary = ReplyPreview::default();
        let mut collector = UsageCollector::new("responses");
        for b in bytes.chunks(1) {
            collector.push_with(b, |v| summary.frame(v));
        }
        let usage = collector.finish_with(|v| summary.frame(v));
        assert_eq!(usage.cache_hit_rate, Some(0.6));
        assert_eq!(summary.finish(&StreamMeta::default()), "hello");
    }

    #[test]
    fn request_log_preview_limit_keeps_tail_usage() {
        let mut collector = UsageCollector::new("chat_completions");
        let mut preview = ReplyPreview::default();
        let mut left = 3;
        let body = concat!(
            r#"data: {"choices":[{"delta":{"content":"not persisted"}}]}"#,
            "\n\n",
            r#"data: {"usage":{"prompt_tokens":8,"completion_tokens":2}}"#
        );
        preview.observe(&mut collector, body.as_bytes(), &mut left);
        let usage = collector.finish_with(|v| preview.frame(v));
        assert_eq!(usage.input_tokens, Some(8));
        assert!(preview.truncated && preview.text.is_empty());
    }

    #[test]
    fn request_log_bounded_preview() {
        let mut preview = ReplyPreview::default();
        preview.add("", &"中".repeat(crate::mask::tree::DIALOG_MAX_CHARS + 1));
        let text = preview.finish(&StreamMeta::default());
        assert!(text.ends_with("已截断）"));
        assert!(text.chars().count() <= crate::mask::tree::DIALOG_MAX_CHARS + 10);
    }

    #[test]
    fn whole_json_restores() {
        let parts = setup();
        let masked = mask_and_register(&parts, "电话13800138000");
        let body =
            serde_json::json!({"choices": [{"message": {"content": format!("好的：{masked}")}}]});
        let cmd = crate::cmdblock::CmdBlockEngine::new(&parts.0);
        let out = process_whole(
            body.to_string().as_bytes(),
            "application/json",
            "r",
            &parts.1,
            &cmd,
        );
        let v: serde_json::Value = serde_json::from_slice(&out.body).unwrap();
        assert_eq!(
            v["choices"][0]["message"]["content"],
            "好的：电话13800138000"
        );
        assert_eq!(out.restored, 1);
    }

    #[test]
    fn whole_sse_restores() {
        let parts = setup();
        let masked = mask_and_register(&parts, "电话13800138000");
        let body = format!(
            "data: {}\n\ndata: [DONE]\n\n",
            serde_json::json!({"choices": [{"delta": {"content": masked}}]})
        );
        let cmd = crate::cmdblock::CmdBlockEngine::new(&parts.0);
        let out = process_whole(body.as_bytes(), "text/event-stream", "r", &parts.1, &cmd);
        let s = String::from_utf8_lossy(&out.body);
        assert!(s.contains("13800138000"));
        assert!(s.contains("[DONE]"));
        assert_eq!(out.restored, 1);
    }

    #[test]
    fn whole_sse_crlf_restores_as_separate_events() {
        let parts = setup();
        let masked = mask_and_register(&parts, "电话13800138000");
        let body = format!(
            "data: {}\r\n\r\ndata: {}\r\n\r\n",
            serde_json::json!({"choices": [{"delta": {"content": masked}}]}),
            serde_json::json!({"choices": [{"delta": {"content": masked}}]})
        );
        let cmd = crate::cmdblock::CmdBlockEngine::new(&parts.0);
        let out = process_whole(body.as_bytes(), "text/event-stream", "r", &parts.1, &cmd);
        let text = String::from_utf8_lossy(&out.body);
        assert!(
            text.contains("\n\n"),
            "CRLF 事件边界应还原成两个 SSE 事件: {text:?}"
        );
        assert_eq!(out.restored, 2);
    }

    #[test]
    fn non_json_body_crlf_sse_restores_as_separate_events() {
        let parts = setup();
        let masked = mask_and_register(&parts, "电话13800138000");
        let body = format!(
            "data: {}\r\n\r\ndata: {}\r\n\r\n",
            serde_json::json!({"choices": [{"delta": {"content": masked}}]}),
            serde_json::json!({"choices": [{"delta": {"content": masked}}]})
        );
        let cmd = crate::cmdblock::CmdBlockEngine::new(&parts.0);
        let mut stats = crate::mask::engine::RestoreStats::default();
        let mut blocked = false;
        let out = restore_non_json_body(&body, "r", &parts.1, &mut stats, &cmd, &mut blocked);
        assert!(out.contains("\n\n"), "CRLF SSE 回退应保留两个事件: {out:?}");
        assert_eq!(stats.restored, 2);
    }

    #[test]
    fn whole_ndjson_restores() {
        let parts = setup();
        let masked = mask_and_register(&parts, "电话13800138000");
        let body = format!(
            "{}\n{}\n",
            serde_json::json!({"message": {"content": masked}, "done": false}),
            serde_json::json!({"message": {"content": ""}, "done": true})
        );
        let cmd = crate::cmdblock::CmdBlockEngine::new(&parts.0);
        let out = process_whole(body.as_bytes(), "application/x-ndjson", "r", &parts.1, &cmd);
        let s = String::from_utf8_lossy(&out.body);
        assert!(s.contains("13800138000"));
        // 结构仍是 NDJSON：逐行可解析
        for line in s.lines().filter(|l| !l.trim().is_empty()) {
            assert!(serde_json::from_str::<serde_json::Value>(line).is_ok());
        }
    }

    /// R1：非流式 NDJSON 路径必须补发滞留残片，且 `final_frame` 要落在最后一个
    /// **非空**行上。
    #[test]
    fn ndjson_whole_body_flushes_pending_tail() {
        let parts = setup();
        let masked = mask_and_register(&parts, "电话13800138000");
        let half = masked.len() / 2;
        let (a, b) = masked.split_at(half);
        let body = format!(
            "{}\n{}\n",
            serde_json::json!({"message": {"content": format!("电话 {a}")}, "done": false}),
            serde_json::json!({"message": {"content": b}, "done": true})
        );
        let cmd = crate::cmdblock::CmdBlockEngine::new(&parts.0);
        let out = process_whole(body.as_bytes(), "application/x-ndjson", "r", &parts.1, &cmd);
        let s = String::from_utf8_lossy(&out.body);
        assert!(!s.contains(&masked), "半截占位符必须被扣留并还原: {s}");
        assert!(s.contains("13800138000"), "补发后必须出现原文: {s}");
        for line in s.lines().filter(|l| !l.trim().is_empty()) {
            assert!(
                serde_json::from_str::<serde_json::Value>(line).is_ok(),
                "补发帧必须保持 NDJSON 合法: {line}"
            );
        }
    }

    type TestFrame = Result<Bytes, std::io::Error>;

    fn test_stream(
        parts: (Config, SessionStore, CustomWords),
        frames: Vec<TestFrame>,
        framing: Framing,
        kind: Option<crate::stream::decode::StreamDecodeKind>,
    ) -> (
        axum::body::Body,
        std::sync::Arc<EventBus>,
        &'static SessionStore,
    ) {
        let (cfg, store, _) = parts;
        let store = Box::leak(Box::new(store));
        let bus = EventBus::new();
        let body = stream_response(
            axum::body::Body::from_stream(futures_util::stream::iter(frames)),
            framing,
            "r".into(),
            store,
            SessionGuard::new("r", store),
            kind.map(crate::stream::decode::StreamDecoder::new),
            std::sync::Arc::new(crate::cmdblock::CmdBlockEngine::new(&cfg)),
            bus.clone(),
            StreamMeta::default(),
        );
        (body, bus, store)
    }

    #[tokio::test]
    async fn proxy_stream_failures_do_not_flush_or_report_success() {
        use crate::stream::decode::StreamDecodeKind::Gzip;
        let partial = Bytes::from_static(b"data: {}\n\ndata: {\"unfinished\":");
        let cases = [
            (
                vec![Ok(partial), Err(std::io::Error::other("read failed"))],
                None,
                "upstream_stream_read_failed",
            ),
            (
                vec![Ok(Bytes::from_static(b"bad gzip header"))],
                Some(Gzip),
                "upstream_stream_decode_failed",
            ),
            (
                vec![Ok(Bytes::from_static(b"\x1f\x8b"))],
                Some(Gzip),
                "upstream_stream_finish_failed",
            ),
        ];
        for (frames, kind, reason) in cases {
            let (body, bus, store) = test_stream(setup(), frames, Framing::Sse, kind);
            let mut data = body.into_data_stream();
            use futures_util::StreamExt;
            if kind.is_none() {
                assert_eq!(data.next().await.unwrap().unwrap(), "data: {}\n\n");
            }
            assert!(matches!(data.next().await, Some(Err(_))), "{reason}");
            drop(data);
            assert!(store.get("r").is_none());
            let events = bus.recent(10);
            assert_eq!(events.len(), 1);
            assert_eq!(events[0].event_type, EventType::Err);
            assert_eq!(events[0].reason, reason);
        }
    }

    #[tokio::test]
    async fn proxy_stream_empty_chunks_preserve_frames() {
        use crate::stream::decode::StreamDecodeKind::{Deflate, Gzip};
        use flate2::{write::GzEncoder, write::ZlibEncoder, Compression};
        use std::io::Write;
        for (framing, prefix, sep) in [
            (Framing::Sse, "data: ", "\n\n"),
            (Framing::Ndjson, "", "\n"),
        ] {
            let text = "中文分片".repeat(64);
            let event = format!(r#"{prefix}{{"text":"{text}"}}{sep}"#);
            let plain = event.repeat(2);
            let mut gzip = GzEncoder::new(Vec::new(), Compression::default());
            gzip.write_all(plain.as_bytes()).unwrap();
            let mut zlib = ZlibEncoder::new(Vec::new(), Compression::default());
            zlib.write_all(plain.as_bytes()).unwrap();
            for (kind, bytes) in [
                (None, plain.as_bytes().to_vec()),
                (Some(Gzip), gzip.finish().unwrap()),
                (Some(Deflate), zlib.finish().unwrap()),
            ] {
                let frames = bytes
                    .chunks(1)
                    .flat_map(|b| [Ok(Bytes::copy_from_slice(b)), Ok(Bytes::new())])
                    .collect();
                let (body, _, store) = test_stream(setup(), frames, framing, kind);
                let out = axum::body::to_bytes(body, 65536).await.unwrap();
                assert_eq!(out, plain, "{kind:?}");
                assert!(store.get("r").is_none());
            }
        }
    }

    #[tokio::test]
    async fn proxy_stream_random_gzip_chunks_restore_split_placeholder() {
        use crate::stream::decode::StreamDecodeKind::Gzip;
        use rand::{Rng, SeedableRng};
        use std::io::Write;

        let parts = setup();
        let original = "13800138000";
        let masked = mask_and_register(&parts, original);
        assert_ne!(masked, original);
        let (a, b) = masked.split_at(masked.len() / 2);
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        for part in [a, b] {
            let data = serde_json::json!({"choices":[{"delta":{"content":part}}]});
            write!(enc, "data: {data}\n\n").unwrap();
        }
        enc.write_all(b"data: [DONE]\n\n").unwrap();
        let bytes = enc.finish().unwrap();
        let mut rest = bytes.as_slice();
        let mut rng = rand::rngs::StdRng::seed_from_u64(17);
        let mut frames = Vec::new();
        while !rest.is_empty() {
            let (chunk, tail) = rest.split_at(rng.gen_range(1..=rest.len().min(11)));
            frames.push(Ok(Bytes::copy_from_slice(chunk)));
            rest = tail;
        }
        let (body, bus, _) = test_stream(parts, frames, Framing::Sse, Some(Gzip));
        let out = axum::body::to_bytes(body, 65536).await.unwrap();
        let rows = bus.recent(10);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].masked_dialog, masked);
        assert_eq!(rows[0].dialog, original);
        let text = std::str::from_utf8(&out).unwrap();
        assert_eq!(text.matches(original).count(), 1);
        assert!(text.ends_with("data: [DONE]\n\n"));
    }

    #[test]
    fn session_guard_releases_and_disarm_transfers() {
        let store: &'static SessionStore = Box::leak(Box::new(SessionStore::new()));
        store.new_session("g1");
        {
            let _g = SessionGuard::new("g1", store);
        }
        assert!(store.get("g1").is_none(), "guard Drop 应释放会话");
        store.new_session("g2");
        {
            let mut g = SessionGuard::new("g2", store);
            g.disarm();
        }
        assert!(store.get("g2").is_some(), "disarm 后不再释放（移交）");
    }

    #[test]
    fn response_scan_finds_hallucinated_pii() {
        let parts = setup();
        // 本会话只脱敏过一个号码；回复里出现另一个 → 幻觉
        mask_and_register(&parts, "电话13800138000");
        let found = scan_response_pii(
            "我查到电话13911112222",
            "r",
            &parts.1,
            &parts.0.mask.builtin_rules,
            true, // 测试里固定保留明文
            Default::default(),
        );
        assert!(found
            .iter()
            .any(|i| i.label == "PHONE" && i.original == "13911112222"));
    }

    #[test]
    fn batch4_response_respects_default_address_flags() {
        let parts = setup();
        let text = "ip:fd00::1 240e:1:2:3:4:5:6:: MAC:aa:bb:cc:dd:ee:ff";
        let defaults = crate::config::default_builtin_rules();
        assert!(
            scan_response_pii(text, "r", &parts.1, &defaults, false, Default::default()).is_empty()
        );

        let mut enabled = defaults;
        for label in ["IPV6_PRIVATE", "IPV6_PUBLIC", "MAC"] {
            enabled.insert(label.into(), true);
        }
        let hits = scan_response_pii(text, "r", &parts.1, &enabled, false, Default::default());
        assert_eq!(
            hits.iter()
                .map(|hit| hit.label.as_str())
                .collect::<Vec<_>>(),
            ["IPV6_PRIVATE", "IPV6_PUBLIC", "MAC"]
        );
    }

    #[test]
    fn response_scan_large_cjk_does_not_panic() {
        let parts = setup();
        // 525000 字节 > 512KiB，且 524288 % 3 = 2 → 旧实现切片落在汉字中间。
        let text = "密".repeat(175_000);
        let found = scan_response_pii(
            &text,
            "r",
            &parts.1,
            &parts.0.mask.builtin_rules,
            true,
            Default::default(),
        );
        assert!(found.is_empty());
    }

    #[test]
    fn review_mixed_addresses_independent_flags() {
        let parts = setup();
        let mut flags = crate::config::default_builtin_rules();
        for label in ["IPV6_PRIVATE", "IPV6_PUBLIC", "IP_INTERNAL"] {
            flags.insert(label.into(), true);
        }
        for text in [
            "240e::10.0.0.1 fd00::10.0.0.2",
            "fd00::10.0.0.2 240e::10.0.0.1",
        ] {
            let hits = scan_response_pii(text, "r", &parts.1, &flags, false, Default::default());
            assert_eq!(hits.len(), 2);
            assert!(hits.iter().all(|item| item.label.starts_with("IPV6_")));
        }
    }

    #[test]
    fn review_mixed_address_flag_matrix() {
        let parts = setup();
        let labels = [
            "IPV6_PRIVATE",
            "IPV6_PUBLIC",
            "IP_PRIVATE",
            "IP_INTERNAL",
            "IP_PUBLIC",
        ];
        let cases = [
            ("240e::10.0.0.1", "IPV6_PUBLIC", "IP_INTERNAL"),
            ("fd00::192.168.1.2", "IPV6_PRIVATE", "IP_PRIVATE"),
            ("240e::123.57.89.10", "IPV6_PUBLIC", "IP_PUBLIC"),
            ("fd00::10.0.0.3", "IPV6_PRIVATE", "IP_INTERNAL"),
        ];
        let text = cases.iter().map(|c| c.0).collect::<Vec<_>>().join(" ");
        for bits in 0..(1 << labels.len()) {
            let mut flags = crate::config::default_builtin_rules();
            for (index, label) in labels.iter().enumerate() {
                flags.insert(label.to_string(), bits & (1 << index) != 0);
            }
            let mut expected = Vec::new();
            for (full, parent, child) in cases {
                if flags[parent] {
                    expected.push((parent, full));
                } else if flags[child] {
                    expected.push((child, full.rsplit_once(':').unwrap().1));
                }
            }
            let hits = scan_response_pii(&text, "r", &parts.1, &flags, false, Default::default());
            let mut actual = hits
                .iter()
                .map(|hit| (hit.label.as_str(), hit.original.as_str()))
                .collect::<Vec<_>>();
            actual.sort_unstable();
            expected.sort_unstable();
            assert_eq!(actual, expected, "flags={bits:05b}");
        }
    }

    #[test]
    fn review_partial_children_known() {
        for (label, value, suffix) in [
            ("PHONE", "+86 13812345678", "@example.com"),
            ("CARD", "4111 1111 1111 1111", "@example.com"),
            ("LANDLINE", "010 20000000", "@example.com"),
            ("IBAN", "GB82 WEST 1234 5698 7654 32", "@example.com"),
            ("IP_INTERNAL", "10.1.2.3", ""),
        ] {
            let text = if label == "IP_INTERNAL" {
                format!("fd00::{value}")
            } else {
                format!("{value}{suffix}")
            };
            let parts = setup();
            let scan = |s: &str| {
                scan_response_pii(
                    s,
                    "r",
                    &parts.1,
                    &parts.0.mask.builtin_rules,
                    false,
                    Default::default(),
                )
            };
            let hits = scan(&text);
            assert_eq!(hits.len(), 1);
            let parent = if label == "IP_INTERNAL" {
                "IPV6_PRIVATE"
            } else {
                "EMAIL"
            };
            assert_eq!(hits[0].label, parent);
            assert_eq!(hits[0].original, text);
            assert_eq!(hits[0].length, text.len());
            mask_and_register(&parts, &text);
            assert!(scan(&text).is_empty());
            let hits = scan(&format!("{text} {value}"));
            assert_eq!(hits.len(), 1);
            assert_eq!(hits[0].label, label);
            assert_eq!(hits[0].original, value);
        }
    }

    #[test]
    fn batch2_nested_known() {
        for (label, value) in [
            ("CARD", "4111111111111111"),
            ("IBAN", "GB82WEST12345698765432"),
            ("LANDLINE", "010-20000000"),
        ] {
            let mail = format!("{value}@example.com");
            let mut parts = setup();
            parts.0.mask.builtin_rules.insert(label.into(), true);
            let scan = |text: &str| {
                scan_response_pii(
                    text,
                    "r",
                    &parts.1,
                    &parts.0.mask.builtin_rules,
                    false,
                    Default::default(),
                )
            };
            assert!(mask_and_register(&parts, &mail).starts_with("{{EMAIL_"));
            assert!(scan(&mail).is_empty());
            let independent = scan(&format!("{mail} {value}"));
            assert_eq!(independent.len(), 1);
            assert_eq!(independent[0].label, label);
        }
    }

    #[test]
    fn batch2_prefix_default() {
        let parts = setup();
        let text = format!(
            "{}{}",
            crate::mask::engine::default_secret_prefixes()[0],
            "SAMPLE0".repeat(4)
        );
        let scan = || {
            scan_response_pii(
                &text,
                "r",
                &parts.1,
                &parts.0.mask.builtin_rules,
                false,
                Default::default(),
            )
        };
        let hits = scan();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].label, "API_KEY");
        assert!(hits[0].original.is_empty());
        mask_and_register(&parts, &text);
        assert!(scan().is_empty());
    }

    #[test]
    fn batch2_overlapping_prefixes() {
        for prefixes in [["demo", "demo-"], ["demo-", "demo"]] {
            let mut parts = setup();
            parts.0.mask.secret_prefixes = prefixes.map(String::from).to_vec();
            let text = format!("demo-{}", "a".repeat(19));
            let cfg = &parts.0.mask;
            assert!(scan_response_with_prefixes(
                &text,
                "r",
                &parts.1,
                &cfg.builtin_rules,
                false,
                Default::default(),
                &cfg.secret_prefixes
            )
            .is_empty());
            assert_eq!(mask_and_register(&parts, &text), text);
        }
        for prefixes in [["demo", "demo12345678."], ["demo12345678.", "demo"]] {
            let mut parts = setup();
            parts.0.mask.secret_prefixes = prefixes.map(String::from).to_vec();
            let text = format!("demo12345678.{}", "a".repeat(8));
            let cfg = &parts.0.mask;
            assert!(scan_response_with_prefixes(
                &text,
                "r",
                &parts.1,
                &cfg.builtin_rules,
                false,
                Default::default(),
                &cfg.secret_prefixes
            )
            .is_empty());
            assert_eq!(mask_and_register(&parts, &text), text);
        }
    }

    #[test]
    fn batch2_custom_prefix_and_limit() {
        let (cfg, store, _) = setup();
        let mut flags = cfg.mask.builtin_rules;
        let prefixes = vec!["demo-".to_string()];
        let text = (0..12)
            .map(|n| format!("demo-sample0000{n}"))
            .collect::<Vec<_>>()
            .join(" ");
        let scan = |flags: &std::collections::BTreeMap<String, bool>, prefixes: &[String]| {
            scan_response_with_prefixes(
                &text,
                "r",
                &store,
                flags,
                false,
                Default::default(),
                prefixes,
            )
        };
        assert_eq!(scan(&flags, &prefixes).len(), 10);
        assert!(scan(&flags, &[]).is_empty());
        flags.insert("API_KEY".into(), false);
        assert!(scan(&flags, &prefixes).is_empty());
    }

    #[test]
    fn batch3_known_grouped_iban() {
        let parts = setup();
        let iban = "DE95 4111 1111 1111 1111 00";
        mask_and_register(&parts, iban);
        let scan = |text: &str| {
            scan_response_pii(
                text,
                "r",
                &parts.1,
                &parts.0.mask.builtin_rules,
                false,
                Default::default(),
            )
        };
        assert!(scan(iban).is_empty());
        let independent = scan(&format!("{iban} 4111 1111 1111 1111"));
        assert_eq!(independent.len(), 1);
        assert_eq!(independent[0].label, "CARD");
    }

    #[test]
    fn review_response_groups_card_and_prefers_whole_email() {
        let (cfg, store, _) = setup();
        let findings = scan_response_pii(
            "13812345678@example.com 4111 1111 1111 1111 2026",
            "r",
            &store,
            &cfg.mask.builtin_rules,
            false,
            Default::default(),
        );
        let labels: Vec<_> = findings.iter().map(|item| item.label.as_str()).collect();
        assert_eq!(labels, ["EMAIL", "CARD"]);
        assert_eq!(findings[1].length, 19);
    }

    #[test]
    fn response_scan_ignores_known_values() {
        let parts = setup();
        let masked = mask_and_register(&parts, "电话13800138000");
        // 还原后的已知值不该被报
        let restored = crate::mask::engine::restore_final(
            &masked,
            "r",
            false,
            &parts.1,
            &mut RestoreStats::default(),
        );
        let found = scan_response_pii(
            &format!("好的 {restored}"),
            "r",
            &parts.1,
            &parts.0.mask.builtin_rules,
            true, // 测试里固定保留明文
            Default::default(),
        );
        assert!(found.is_empty(), "本会话已知值不得误报：{found:?}");
    }

    #[test]
    fn credential_redaction_in_logs() {
        let prefixes = vec!["sk-".to_string(), "ah-".to_string()];
        let out = redact_credentials(
            "token sk-abcdefghijklmnopqrstuvwxyz012345 and password=ServerPass123!",
            &prefixes,
        );
        assert!(!out.contains("sk-abcdefghijklmnopqrstuvwxyz012345"));
        assert!(out.contains("[REDACTED]"));
        // 自定义前缀也必须洗（此前日志清洗写死默认前缀，ak- 会漏成明文）
        let custom = vec!["ak-".to_string()];
        let out2 = redact_credentials("key ak-abcdefghijklmnopqrstuvwxyz", &custom);
        assert!(!out2.contains("ak-abcdefghijklmnopqrstuvwxyz"), "{out2}");
        // 左边界一致：snake_case 标识符不得被日志清洗切碎
        let out3 = redact_credentials("工具 ask_user_question 被调用", &prefixes);
        assert_eq!(out3, "工具 ask_user_question 被调用");
    }

    /// F-02 回归：同一次工具调用的参数跨两帧发送，整包处理时必须先拼接再判定。
    ///
    /// 断言必须**重组参数**再检查：输入本身就是分片，原始报文里本来就不含
    /// 连续的危险子串，只查报文字节会让「完全没拦」也通过。
    #[test]
    fn cross_frame_tool_arguments_are_joined_before_scanning() {
        use crate::config::{CmdBlockMode, Config};
        let sse = concat!(
            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"{\\\"command\\\":\\\"rm -r\"}}]}}]}\n\n",
            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"f /\\\"}\"}}]}}]}\n\n"
        );
        for mode in [CmdBlockMode::Rewrite, CmdBlockMode::Block] {
            let mut cfg = Config::default();
            cfg.command_block.mode = mode;
            let e = crate::cmdblock::CmdBlockEngine::new(&cfg);
            let store = SessionStore::new();
            store.new_session("s");
            let outcome = process_whole(sse.as_bytes(), "text/event-stream", "s", &store, &e);
            let body = String::from_utf8_lossy(&outcome.body).to_string();

            let mut joined = String::new();
            for block in body.split("\n\n") {
                for line in block.lines() {
                    let Some(payload) = line.strip_prefix("data:") else {
                        continue;
                    };
                    let Ok(v) = serde_json::from_str::<serde_json::Value>(payload.trim()) else {
                        continue;
                    };
                    if let Some(a) = v["choices"][0]["delta"]["tool_calls"][0]["function"]
                        .get("arguments")
                        .and_then(|x| x.as_str())
                    {
                        joined.push_str(a);
                    }
                }
            }
            match mode {
                CmdBlockMode::Rewrite => {
                    assert!(!outcome.blocked);
                    assert!(
                        !joined.contains("rm -rf /"),
                        "跨帧拼接后的危险命令未被改写: {joined}"
                    );
                    // 改写后内层仍必须是合法 JSON（客户端要能解析）
                    assert!(
                        serde_json::from_str::<serde_json::Value>(&joined).is_ok(),
                        "改写后参数不是合法 JSON: {joined}"
                    );
                }
                _ => assert!(outcome.blocked, "跨帧拼接后的危险命令必须阻断"),
            }
        }
    }

    /// 整包 SSE/NDJSON 的 observe 也要记录命中：不会经过流式逐帧扫描时，
    /// 只按 `requires_whole_body` 判断会让 observe 完全漏掉工具参数。
    #[test]
    fn whole_body_observe_records_tool_hits() {
        use crate::config::{CmdBlockMode, Config};
        let mut cfg = Config::default();
        cfg.command_block.mode = CmdBlockMode::Observe;
        let e = crate::cmdblock::CmdBlockEngine::new(&cfg);
        let store = SessionStore::new();
        store.new_session("s");
        let sse = "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"rm -rf /\"}}]}}]}\n\n";
        let outcome = process_whole(sse.as_bytes(), "text/event-stream", "s", &store, &e);
        assert!(!outcome.blocked);
        assert_eq!(
            store.get("s").map(|s| s.cmd_hits.len()).unwrap_or(0),
            1,
            "整包 observe 必须记录命中"
        );
        // observe 零改写
        assert!(String::from_utf8_lossy(&outcome.body).contains("rm -rf /"));
    }

    /// F-02 回归（本轮回审）：Responses 完成快照不能绕过 —— 聚合器只接管
    /// `.delta` 片段，`function_call_arguments.done` / `output_item.done` /
    /// `response.completed` 带的是**完整**参数，必须同样被检查与改写。
    #[test]
    fn responses_completion_snapshots_are_checked() {
        use crate::config::{CmdBlockMode, Config};
        let sse = concat!(
            "data: {\"type\":\"response.function_call_arguments.delta\",\"delta\":\"{\\\"command\\\":\\\"rm -rf /\\\"}\"}\n\n",
            "data: {\"type\":\"response.output_item.done\",\"item\":{\"type\":\"function_call\",\"arguments\":\"{\\\"command\\\":\\\"rm -rf /\\\"}\"}}\n\n",
            "data: {\"type\":\"response.completed\",\"response\":{\"output\":[{\"type\":\"function_call\",\"arguments\":\"{\\\"command\\\":\\\"rm -rf /\\\"}\"}]}}\n\n"
        );
        for mode in [CmdBlockMode::Rewrite, CmdBlockMode::Block] {
            let mut cfg = Config::default();
            cfg.command_block.mode = mode;
            let e = crate::cmdblock::CmdBlockEngine::new(&cfg);
            let store = SessionStore::new();
            store.new_session("s");
            let outcome = process_whole(sse.as_bytes(), "text/event-stream", "s", &store, &e);
            let body = String::from_utf8_lossy(&outcome.body).to_string();
            match mode {
                CmdBlockMode::Rewrite => {
                    assert!(!outcome.blocked);
                    assert!(!body.contains("rm -rf /"), "完成快照仍保留危险参数: {body}");
                }
                _ => assert!(outcome.blocked, "仅完成快照也必须能阻断"),
            }
        }
    }

    /// F-02 回归：只有完整快照（没有 delta）的响应同样要拦。
    #[test]
    fn snapshot_only_response_is_blocked() {
        use crate::config::{CmdBlockMode, Config};
        let mut cfg = Config::default();
        cfg.command_block.mode = CmdBlockMode::Block;
        let e = crate::cmdblock::CmdBlockEngine::new(&cfg);
        let store = SessionStore::new();
        store.new_session("s");
        let sse = "data: {\"type\":\"response.output_item.done\",\"item\":{\"type\":\"function_call\",\"arguments\":\"{\\\"command\\\":\\\"rm -rf /\\\"}\"}}\n\n";
        let outcome = process_whole(sse.as_bytes(), "text/event-stream", "s", &store, &e);
        assert!(outcome.blocked, "仅快照的响应必须阻断");
    }

    /// 业务字符串（同名 `input`/`arguments`）不得被当作参数容器重新序列化。
    #[test]
    fn business_strings_named_input_are_not_reparsed() {
        use crate::config::{CmdBlockMode, Config};
        let body = concat!(
            r#"{"tool_calls":[{"function":{"arguments":{"path":"demo.txt","#,
            r#""input":"{ \"x\": 1 }","arguments":"a/b"}}}]}"#
        );
        for mode in [
            CmdBlockMode::Observe,
            CmdBlockMode::Rewrite,
            CmdBlockMode::Block,
        ] {
            let mut cfg = Config::default();
            cfg.command_block.mode = mode;
            let e = crate::cmdblock::CmdBlockEngine::new(&cfg);
            let store = SessionStore::new();
            store.new_session("s");
            let outcome = process_whole(body.as_bytes(), "application/json", "s", &store, &e);
            let text = String::from_utf8_lossy(&outcome.body).to_string();
            let v: serde_json::Value = serde_json::from_str(&text).unwrap();
            let args = &v["tool_calls"][0]["function"]["arguments"];
            assert_eq!(args["input"], "{ \"x\": 1 }", "{mode:?}: input 被改写");
            assert_eq!(args["arguments"], "a/b", "{mode:?}: 业务 arguments 被改写");
            assert_eq!(args["path"], "demo.txt");
            assert_eq!(
                store.get("s").map(|s| s.cmd_hits.len()).unwrap_or(0),
                0,
                "{mode:?}: 无命中不应有记录"
            );
        }
    }

    /// 通用工具增量（`custom_tool_call_input.delta`）拼接后是安全路径时不得误拦。
    #[test]
    fn generic_tool_delta_join_is_not_false_positive() {
        use crate::config::{CmdBlockMode, Config};
        let sse = concat!(
            "data: {\"type\":\"response.custom_tool_call_input.delta\",\"delta\":\"rm -rf /\",\"item_id\":\"c1\"}\n\n",
            "data: {\"type\":\"response.custom_tool_call_input.delta\",\"delta\":\"tmp/keep\",\"item_id\":\"c1\"}\n\n"
        );
        for mode in [CmdBlockMode::Rewrite, CmdBlockMode::Block] {
            let mut cfg = Config::default();
            cfg.command_block.mode = mode;
            let e = crate::cmdblock::CmdBlockEngine::new(&cfg);
            let store = SessionStore::new();
            store.new_session("s");
            let outcome = process_whole(sse.as_bytes(), "text/event-stream", "s", &store, &e);
            assert!(
                !outcome.blocked,
                "{mode:?}: 完整值 `rm -rf /tmp/keep` 不是删根命令，不得误拦"
            );
            let text = String::from_utf8_lossy(&outcome.body).to_string();
            assert!(!text.contains("Maskit"), "{mode:?}: 安全路径被改写: {text}");
        }
    }

    /// F-02（NDJSON）：Ollama 风格 `message.tool_calls` 跨行拆开的参数，
    /// 也必须先拼接再判定；rewrite 后客户端重组仍是合法 JSON。
    #[test]
    fn ndjson_cross_line_tool_arguments_are_joined() {
        use crate::config::{CmdBlockMode, Config};
        let nd = concat!(
            "{\"message\":{\"content\":\"\",\"tool_calls\":[{\"function\":{\"name\":\"sh\",\"arguments\":\"{\\\"command\\\":\\\"rm -r\"}}]}}\n",
            "{\"message\":{\"content\":\"\",\"tool_calls\":[{\"function\":{\"arguments\":\"f /\\\"}\"}}]},\"done\":true}\n"
        );
        for mode in [CmdBlockMode::Rewrite, CmdBlockMode::Block] {
            let mut cfg = Config::default();
            cfg.command_block.mode = mode;
            let e = crate::cmdblock::CmdBlockEngine::new(&cfg);
            let store = SessionStore::new();
            store.new_session("s");
            let outcome = process_whole(nd.as_bytes(), "application/x-ndjson", "s", &store, &e);
            let body = String::from_utf8_lossy(&outcome.body);
            let mut joined = String::new();
            for line in body.lines() {
                // 每一行都必须是合法 JSON（协议完整性）
                let v: serde_json::Value = serde_json::from_str(line).expect("行必须是合法 JSON");
                if let Some(a) = v["message"]["tool_calls"][0]["function"]
                    .get("arguments")
                    .and_then(|x| x.as_str())
                {
                    joined.push_str(a);
                }
            }
            match mode {
                CmdBlockMode::Rewrite => assert!(
                    !joined.contains("rm -rf /"),
                    "NDJSON 跨行参数未被改写: {joined}"
                ),
                _ => {
                    assert!(outcome.blocked, "NDJSON 跨行参数必须阻断");
                    assert!(serde_json::from_str::<serde_json::Value>(&joined).is_ok());
                }
            }
        }
    }

    /// 安全命令恰好被切在 `/` 上时，不得因为前半段看似 `rm -rf /` 而误改。
    #[test]
    fn safe_path_split_at_slash_is_not_false_positive() {
        use crate::config::{CmdBlockMode, Config};
        let mut cfg = Config::default();
        cfg.command_block.mode = CmdBlockMode::Rewrite;
        let e = crate::cmdblock::CmdBlockEngine::new(&cfg);
        let store = SessionStore::new();
        store.new_session("s");
        let sse = concat!(
            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"rm -rf /\"}}]}}]}\n\n",
            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"tmp/keep\"}}]}}]}\n\n"
        );
        let outcome = process_whole(sse.as_bytes(), "text/event-stream", "s", &store, &e);
        let text = String::from_utf8_lossy(&outcome.body).to_string();
        assert!(!outcome.blocked);
        assert!(
            text.contains("rm -rf /") && text.contains("tmp/keep"),
            "安全路径被误改: {text}"
        );
    }

    /// JSON 字符串形式的工具参数（单帧完整）在整包路径也要拦得住。
    #[test]
    fn json_string_arguments_blocked_in_whole_body() {
        use crate::config::{CmdBlockMode, Config};
        let mut cfg = Config::default();
        cfg.command_block.mode = CmdBlockMode::Block;
        let e = crate::cmdblock::CmdBlockEngine::new(&cfg);
        let store = SessionStore::new();
        store.new_session("s");
        let body = serde_json::json!({
            "tool_calls": [{"function": {"name": "sh",
                "arguments": "{\"command\":\"rm -rf /\"}"}}]
        })
        .to_string();
        let outcome = process_whole(body.as_bytes(), "application/json", "s", &store, &e);
        assert!(outcome.blocked, "JSON 字符串参数里的危险命令未被阻断");
    }

    #[test]
    fn content_type_gates() {
        assert!(restorable("application/json", ""));
        assert!(restorable("text/event-stream", "identity"));
        assert!(
            !restorable("text/event-stream", "gzip"),
            "压缩体在解码前不可按事件切分"
        );
        // 回归：`IDENTITY` / 带空白的大小写变体曾被判为不可还原 —— 解码侧
        // 忽略大小写、还原侧精确比较，两者结论相反，占位符会静默泄漏。
        for enc in ["identity", "IDENTITY", " Identity ", "\tIdentity"] {
            assert!(
                restorable("application/json", enc),
                "大小写/空白的 identity 也必须还原: {enc:?}"
            );
        }
        assert!(
            !restorable("application/json", "gzip"),
            "压缩体仍然不可还原"
        );
        // 回归：文本类响应必须试着还原 —— 占位符是我们自己签发的，
        // 「content-type 不是 json」不等于「可以放着占位符不管」。
        assert!(restorable("text/plain", ""), "text/plain 也必须还原");
        assert!(restorable("", ""), "未声明 content-type 也要试一次");
        assert!(restorable("text/html; charset=utf-8", ""));
        assert!(restorable("application/xml", ""));
        // 二进制仍然不碰（from_utf8_lossy 会把它弄坏）
        assert!(!restorable("image/png", ""));
        assert!(!restorable("audio/mpeg", ""));
        assert!(!restorable("application/octet-stream", ""));
        assert!(!restorable("application/pdf", ""));
        assert!(is_streaming_response("text/event-stream"));
        assert!(is_streaming_response("application/x-ndjson"));
        assert!(!is_streaming_response("application/json"));
    }

    /// 回归：非 JSON 的文本响应也必须还原占位符（真机报告的一类遗漏）。
    #[test]
    fn plain_text_body_restores() {
        let parts = setup();
        let masked = mask_and_register(&parts, "电话13800138000");
        let cmd = crate::cmdblock::CmdBlockEngine::new(&parts.0);
        // text/plain 却装着 JSON
        let body = format!(r#"{{"choices":[{{"message":{{"content":"{masked}"}}}}]}}"#);
        let out = process_whole(body.as_bytes(), "text/plain", "r", &parts.1, &cmd);
        let s = String::from_utf8_lossy(&out.body);
        assert!(s.contains("13800138000"), "text/plain 也要还原：{s}");
        assert!(!s.contains("{{PHONE_"), "不得残留占位符：{s}");
        // 完全没声明 content-type
        let out2 = process_whole(body.as_bytes(), "", "r", &parts.1, &cmd);
        let s2 = String::from_utf8_lossy(&out2.body);
        assert!(s2.contains("13800138000"), "未声明类型也要还原：{s2}");
        // 纯文本（非 JSON）
        let out3 = process_whole(
            format!("前缀 {masked} 后缀").as_bytes(),
            "text/plain",
            "r",
            &parts.1,
            &cmd,
        );
        let s3 = String::from_utf8_lossy(&out3.body);
        assert!(
            s3.contains("13800138000") && !s3.contains("{{PHONE_"),
            "纯文本：{s3}"
        );
    }
}
