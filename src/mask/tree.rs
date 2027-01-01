//! JSON 树管线：mask_tree / restore_tree + 保序 JSON + 重复键检测 +
//! 深度上限 + 字节级 splice（保前缀缓存）。
//!
//! 对齐 Python transparent.py 的 `_mask_tree` / `_restore_tree` / `_load_json_pairs`
//! / `_splice_mask` / `mask_body` 语义。

use serde_json::{Map, Value};

use super::engine::{restore_final, MaskCtx, RestoreStats};
use super::exemptions::{
    business_keys, protected_key_names, skip_numeric_keys, skip_subtree_keys, MASK_MAX_DEPTH,
    ROOT_WRAP_KEY,
};
use super::placeholder;
use super::session::SessionStore;

// ---------------------------------------------------------------------------
// 保序 JSON 解析 + 重复键检测
// ---------------------------------------------------------------------------

/// 解析结果：保序 Value + 是否有重复键（对齐 `_load_json_pairs`）。
pub struct ParsedBody {
    pub value: Value,
    pub has_dup_keys: bool,
}

/// 解析 JSON 并检测重复键。
///
/// serde_json 的 `preserve_order` 特性保留键序；重复键取后者（与 Python 一致）。
/// 重复键检测用轻量扫描：逐层检查对象内的重复键名。
pub fn load_json_pairs(text: &str) -> Option<ParsedBody> {
    let value: Value = serde_json::from_str(text).ok()?;
    let has_dup = detect_duplicate_keys(text);
    Some(ParsedBody {
        value,
        has_dup_keys: has_dup,
    })
}

/// 检测 JSON 文本中的重复键（任意层级）。
///
/// 实现：用 serde_json 的 StreamDeserializer 不行（会丢掉重复）。
/// 这里用一个轻量 tokenizer 扫描对象层级与键名集合。
pub fn detect_duplicate_keys(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut stack: Vec<Option<std::collections::HashSet<String>>> = Vec::new();
    let mut i = 0usize;
    let n = bytes.len();
    // 期望键名的位置：对象内、不是值位置
    let mut expecting_key: Vec<bool> = Vec::new();
    while i < n {
        match bytes[i] {
            b'{' => {
                stack.push(Some(std::collections::HashSet::new()));
                expecting_key.push(true);
                i += 1;
            }
            b'[' => {
                stack.push(None);
                expecting_key.push(false);
                i += 1;
            }
            b'}' | b']' => {
                stack.pop();
                expecting_key.pop();
                i += 1;
                // 值结束后：回到「期待逗号或 }」
                if let Some(last) = expecting_key.last_mut() {
                    if *last {
                        // 保持
                    }
                }
            }
            b'"' => {
                // 读字符串
                let (s, ni) = read_json_string(bytes, i);
                i = ni;
                // 判断是键还是值：若当前在对象内且处于期待键的位置，且下一个非空白字符是 ':'
                let mut j = i;
                while j < n && (bytes[j] as char).is_whitespace() {
                    j += 1;
                }
                let is_key = j < n && bytes[j] == b':';
                if is_key {
                    if let Some(Some(set)) = stack.last_mut() {
                        if !set.insert(s) {
                            return true;
                        }
                        // 键读完，进入值位置
                        if let Some(last) = expecting_key.last_mut() {
                            *last = false;
                        }
                    }
                }
            }
            b',' => {
                // 回到期待键（仅对象）
                if let Some(last) = expecting_key.last_mut() {
                    if stack.last().map(|s| s.is_some()).unwrap_or(false) {
                        *last = true;
                    }
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
    false
}

/// 读取一个 JSON 字符串字面量（返回内容 + 结束位置），支持转义。
fn read_json_string(bytes: &[u8], start: usize) -> (String, usize) {
    let mut out = String::new();
    let mut i = start + 1;
    let n = bytes.len();
    while i < n {
        match bytes[i] {
            b'"' => {
                i += 1;
                break;
            }
            b'\\' if i + 1 < n => {
                let esc = bytes[i + 1];
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'b' => out.push('\u{8}'),
                    b'f' => out.push('\u{c}'),
                    b'u' if i + 5 < n => {
                        let hex = std::str::from_utf8(&bytes[i + 2..i + 6]).unwrap_or("");
                        if let Ok(cp) = u32::from_str_radix(hex, 16) {
                            if let Some(c) = char::from_u32(cp) {
                                out.push(c);
                            }
                        }
                        i += 6;
                        continue;
                    }
                    other => out.push(other as char),
                }
                i += 2;
            }
            _ => {
                // 按 UTF-8 边界推进
                let ch_len = utf8_len(bytes[i]);
                if let Ok(s) = std::str::from_utf8(&bytes[i..(i + ch_len).min(n)]) {
                    out.push_str(s);
                }
                i += ch_len;
            }
        }
    }
    (out, i)
}

fn utf8_len(b: u8) -> usize {
    if b < 0x80 {
        1
    } else if b >> 5 == 0b110 {
        2
    } else if b >> 4 == 0b1110 {
        3
    } else {
        4
    }
}

// ---------------------------------------------------------------------------
// mask_tree（对齐 Python `_mask_tree` / `_leaf_exempt`）
// ---------------------------------------------------------------------------

/// 递归脱敏 JSON 树。`flag` 记录是否真的改写过。
pub fn mask_tree(
    obj: &Value,
    ctx: &MaskCtx<'_>,
    key: Option<&str>,
    parent: Option<&str>,
    path: &mut Vec<String>,
    depth: usize,
    changed: &mut bool,
) -> Result<Value, String> {
    if depth > MASK_MAX_DEPTH {
        return Err("json_depth_exceeded".into());
    }
    // 业务区判定：路径里是否出现业务区键（沿用 Python `any(k in _MASK_BUSINESS_KEYS ...)`）
    let in_business = path.iter().any(|k| business_keys().contains(k.as_str()));
    match obj {
        Value::String(s) => {
            // 本请求由 `blob::extract` 注入的 token 必须原样保留：它只含
            // `[a-z0-9-]`，若被无边界自定义词命中，转发前就拼不回原始载荷。
            if ctx.is_blob_token(s) {
                return Ok(obj.clone());
            }
            // JSON 文本字段（工具参数等）：客户端可能把内层 JSON 预先转义成
            // `\uXXXX` 字符串，直接扫原文会漏掉中文自定义词/含引号口令。
            // 解析内层树、按业务区递归脱敏，再紧凑序列化；整串改写登记成
            // splice pair，避免等价校验失败退化为整棵重序列化。
            if key
                .map(|k| super::exemptions::json_str_keys().contains(k))
                .unwrap_or(false)
                && !super::blob::is_skippable_str(s, &ctx.blob)
            {
                if let Ok(inner) = serde_json::from_str::<Value>(s) {
                    let mut inner_path = path.clone();
                    if let Some(k) = key {
                        inner_path.push(k.to_string());
                    }
                    let mut inner_changed = false;
                    let masked_inner = mask_tree(
                        &inner,
                        ctx,
                        key,
                        parent,
                        &mut inner_path,
                        depth + 1,
                        &mut inner_changed,
                    )?;
                    if inner_changed {
                        let serialized = serde_json::to_string(&masked_inner)
                            .map_err(|e| format!("json_args_serialize: {e}"))?;
                        if serialized != *s {
                            ctx.record_splice_pair(s.clone(), serialized.clone());
                            *changed = true;
                            return Ok(Value::String(serialized));
                        }
                    }
                    // 内层没有可脱敏内容：保留原始字节形态
                    return Ok(obj.clone());
                }
            }
            // 路径豁免（协议位置）或值形态豁免（data URI / 大块裸 base64）。
            // 后者是 C 方案的兜底层：解析前外置已移走绝大多数大载荷，这里覆盖
            // 短 data URI、未知形态与响应侧字符串。
            //
            // 注意：形态豁免**优先于业务区**（in_business —— 编码载荷无论落在
            // 工具参数还是普通字段，规则扫描都无收益），这是有意为之的例外。
            if super::exemptions::leaf_exempt(key, parent, in_business)
                || super::exemptions::thinking_string_value_exempt(path)
                || super::blob::is_skippable_str(s, &ctx.blob)
            {
                return Ok(obj.clone());
            }
            let out = ctx.mask(s);
            if &out != s {
                *changed = true;
            }
            Ok(Value::String(out))
        }
        Value::Bool(_) | Value::Null => Ok(obj.clone()),
        Value::Number(n) => {
            // 数值型协议字段豁免；业务区内的数值照常扫描。
            // 注意必须先判断 in_business：业务区内的 seed/index/n 等
            // 同名数值字段是用户数据，不能套协议豁免。
            let exempt_key = !in_business
                && key
                    .map(|k| skip_numeric_keys().contains(k))
                    .unwrap_or(false);
            if exempt_key || super::exemptions::leaf_exempt(key, parent, in_business) {
                return Ok(obj.clone());
            }
            let s = if let Some(i) = n.as_i64() {
                i.to_string()
            } else if let Some(f) = n.as_f64() {
                format!("{f}")
            } else {
                return Ok(obj.clone());
            };
            let out = ctx.mask(&s);
            if out != s {
                *changed = true;
                Ok(Value::String(out))
            } else {
                Ok(obj.clone())
            }
        }
        Value::Array(arr) => {
            let mut out = Vec::with_capacity(arr.len());
            for v in arr {
                // 数组不对应真实 JSON 键：压入空字符串边界标记（空 String 不分配堆内存），
                // 使 reasoning[].effort / reasoning_effort[] 不会匹配顶层协议路径。
                path.push(String::new());
                let masked = mask_tree(v, ctx, key, parent, path, depth + 1, changed);
                path.pop();
                out.push(masked?);
            }
            Ok(Value::Array(out))
        }
        Value::Object(map) => {
            // 协议元数据对象整棵跳过
            if !in_business
                && key
                    .map(|k| skip_subtree_keys().contains(k))
                    .unwrap_or(false)
            {
                return Ok(obj.clone());
            }
            let mut out = Map::new();
            for (k, v) in map {
                // 键名脱敏（结构键白名单与协议顶层/指定容器内思考键之外一律扫描）
                let mut new_key = k.clone();
                if !protected_key_names().contains(k.as_str())
                    && !super::exemptions::thinking_key_name_exempt(k, path)
                {
                    let masked_key = ctx.mask(k);
                    if masked_key != *k {
                        new_key = masked_key;
                        *changed = true;
                    }
                }
                // path 推进用**原键**（业务区判定必须看客户端真实键名）
                // 用可变栈 push/pop，避免每个树节点克隆一份 Vec<String>
                // （长会话每轮上千条消息时，这是最主要的分配来源）。
                path.push(k.clone());
                let masked_v = mask_tree(v, ctx, Some(k), key, path, depth + 1, changed);
                path.pop();
                out.insert(new_key, masked_v?);
            }
            Ok(Value::Object(out))
        }
    }
}

// ---------------------------------------------------------------------------
// restore_tree（对齐 Python `_restore_tree`）
// ---------------------------------------------------------------------------

/// 子树里是否出现 `{`（不透明密文按 base64url 字符集不该有花括号）。
///
/// 用于 `restore_skip_subtree_keys` 的例外判定：密文里出现花括号说明可能混入
/// 了待还原占位符，此时不能整棵跳过，否则占位符会静默下发且统计为 0。
fn value_contains_brace(v: &Value) -> bool {
    match v {
        Value::String(s) => s.contains('{'),
        Value::Array(arr) => arr.iter().any(value_contains_brace),
        Value::Object(map) => map.values().any(value_contains_brace),
        _ => false,
    }
}

/// 统计子树里可识别的 `{{...}}` 占位符数量（含对象键）。
fn count_braced_placeholders(v: &Value) -> usize {
    let rx = crate::mask::placeholder::braced_placeholder_rx();
    match v {
        Value::String(s) => rx.find_iter(s).count(),
        Value::Array(arr) => arr.iter().map(count_braced_placeholders).sum(),
        Value::Object(map) => map
            .iter()
            .map(|(k, v)| rx.find_iter(k).count() + count_braced_placeholders(v))
            .sum(),
        _ => 0,
    }
}

/// 递归还原 JSON 树。返回 (还原后的值, 统计)。
pub fn restore_tree(
    obj: &Value,
    sid: &str,
    store: &SessionStore,
    stats: &mut RestoreStats,
    depth: usize,
) -> Value {
    if depth > super::exemptions::RESTORE_MAX_DEPTH {
        // 子树里的占位符无法在这里还原，但不能只记 1 条：统计要反映
        // 实际静默下发的占位符数量，否则控制台「未还原」严重失真。
        let n = count_braced_placeholders(obj);
        stats.unresolved += n.max(1) as u64;
        return obj.clone();
    }
    match obj {
        Value::String(s) => {
            // JSON 字符串字段（tool 参数）需转义还原
            let escape = false; // 由调用方按 key 判定后传入（见 restore_tree_keyed）
            let out = restore_final(s, sid, escape, store, stats);
            Value::String(out)
        }
        Value::Array(arr) => Value::Array(
            arr.iter()
                .map(|v| restore_tree(v, sid, store, stats, depth + 1))
                .collect(),
        ),
        Value::Object(map) => {
            let mut out = Map::new();
            // 预扫**全部同级键**：还原后的键若与任何一个原键同名，必须让位。
            //
            // 模型可能回显出 `{"{{PHONE_xx}}": 1, "13800138000": 2}` 这种
            // 「占位符键 + 同一原文的字面键」并存的对象；也可能撞上一个含 `_` 的
            // 普通键（如 `user_name`）。单趟插入时，被撞的键无论排在前面还是后面
            // 都会让另一项被 `insert` **静默覆盖**（丢数据）。
            //
            // 早期版本只收集「不含 `_` / `{` 的字面键」，因此 `user_name` 这类键
            // 撞名时仍会丢数据（次序依赖）——改为全量同级键后闭合。
            let sibling_keys: std::collections::HashSet<&str> =
                map.keys().map(String::as_str).collect();
            for (k, v) in map {
                // 不透明字段（provider 加密的推理内容等）整棵跳过：密文里不可能有
                // 本网关占位符，扫描既浪费又会让宽松遍误报未还原（见
                // `restore_skip_subtree_keys` 的说明）。键与值都原样保留
                //（键名还原也一并跳过；协议键不含占位符，无影响）。
                //
                // 例外：值里出现 `{` 时不跳过 —— base64url 不含花括号，出现即
                // 意味着可能混入了待还原占位符，宁可继续正常还原。
                if super::exemptions::restore_skip_subtree_keys().contains(k.as_str())
                    && !value_contains_brace(v)
                {
                    out.insert(k.clone(), v.clone());
                    continue;
                }
                let escape = super::exemptions::json_str_keys().contains(k.as_str());
                let restored = match v {
                    Value::String(s) => Value::String(restore_final(s, sid, escape, store, stats)),
                    other => restore_tree(other, sid, store, stats, depth + 1),
                };
                // 键名同样要还原。
                //
                // 正向 `mask_tree`/`mask_body` 会脱敏键名（`protected_key_names()`
                // 之外一律扫描），因此键位置完全可能被替换成占位符；还原侧早期只
                // 处理值，于是 `{"{{TERM_xxx}}": "v"}` 这类键位占位符**原样下发
                // 且不计入 `unresolved`**（统计上看不见的静默漏）。
                //
                // 判据用「含 `_` 或 `{`」做廉价预筛，与 `restore_final` 内部的早退
                // 同义，只是省一次函数调用；协议键名（`max_tokens` 等）不含占位符
                // 所需的 6 位后缀，不会被误改。
                //
                // 撞名时不覆盖：宁可保留未还原的占位符键（可见、且统计里体现），
                // 也不丢数据。
                //
                // 代价：若撞上的那个同级键自己也是占位符（会被还原成别的名字），
                // 这里会过于谨慎地保留占位符 —— 极罕且仅少还原一个键名，
                // 优于丢数据。
                let new_key = if k.contains('_') || k.contains('{') {
                    let restored_key = restore_final(k, sid, false, store, stats);
                    if restored_key != *k
                        && (out.contains_key(restored_key.as_str())
                            || sibling_keys.contains(restored_key.as_str()))
                    {
                        k.clone()
                    } else {
                        restored_key
                    }
                } else {
                    k.clone()
                };
                out.insert(new_key, restored);
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

// ---------------------------------------------------------------------------
// 字节级 splice（对齐 Python `_splice_mask`，保前缀缓存）
// ---------------------------------------------------------------------------

pub const SPLICE_MAX: usize = 8 << 20;
pub const SPLICE_MAX_FORMS: usize = 256;

/// 在原始字节上就地替换被脱敏的原文（保住客户端排版/转义风格）。
///
/// 调用方**必须**校验 `json.loads(结果) == masked_root`，不过就退回重序列化。
pub fn splice_mask(
    raw: &[u8],
    pairs: &std::collections::HashMap<String, String>,
) -> Option<Vec<u8>> {
    if pairs.is_empty() || raw.is_empty() || raw.len() > SPLICE_MAX {
        return None;
    }
    let mut table: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    let mut seen: std::collections::HashSet<Vec<u8>> = std::collections::HashSet::new();
    for (orig, tok) in pairs {
        if orig.is_empty() || tok.is_empty() || orig == tok {
            continue;
        }
        for ascii_esc in [false, true] {
            let lit = json_string_literal(orig, ascii_esc);
            let repl = json_string_literal(tok, ascii_esc);
            // 纯 ASCII 原文两种转义形态完全相同：去重，否则预算被白白吃半，
            // 约 65 个不同敏感值就会误触发「退回整树重序列化」。
            if lit != repl && seen.insert(lit.clone()) {
                table.push((lit, repl));
            }
        }
    }
    if table.is_empty() {
        return None;
    }
    if table.len() > SPLICE_MAX_FORMS {
        tracing::warn!(
            forms = table.len(),
            "splice form 超过上限，退回整树重序列化（排版/prompt cache 可能变化）"
        );
        return None;
    }
    // 长 form 优先
    table.sort_by_key(|(k, _)| std::cmp::Reverse(k.len()));
    let patterns: Vec<Vec<u8>> = table.iter().map(|(k, _)| k.clone()).collect();
    let ac = aho_corasick::AhoCorasick::builder()
        .match_kind(aho_corasick::MatchKind::LeftmostLongest)
        .build(&patterns)
        .ok()?;
    let mut out = Vec::with_capacity(raw.len() + 64);
    let mut last = 0usize;
    let mut hits = 0usize;
    for m in ac.find_iter(raw) {
        out.extend_from_slice(&raw[last..m.start()]);
        out.extend_from_slice(&table[m.pattern().as_usize()].1);
        last = m.end();
        hits += 1;
    }
    out.extend_from_slice(&raw[last..]);
    if hits == 0 {
        return None;
    }
    Some(out)
}

/// 生成 JSON 字符串内容形态（不含首尾引号，对齐 Python `json.dumps(x)[1:-1]`）。
fn json_string_literal(s: &str, ascii_esc: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\r' => out.extend_from_slice(b"\\r"),
            '\t' => out.extend_from_slice(b"\\t"),
            c if (c as u32) < 0x20 => {
                out.extend_from_slice(format!("\\u{:04x}", c as u32).as_bytes());
            }
            // 代理对（非 BMP）按 Python ensure_ascii 形态输出
            c if ascii_esc && (c as u32) > 0x7f => {
                let cp = c as u32;
                if cp > 0xFFFF {
                    let v = cp - 0x10000;
                    let hi = 0xD800 + (v >> 10);
                    let lo = 0xDC00 + (v & 0x3FF);
                    out.extend_from_slice(format!("\\u{hi:04x}\\u{lo:04x}").as_bytes());
                } else {
                    out.extend_from_slice(format!("\\u{cp:04x}").as_bytes());
                }
            }
            c => {
                let mut buf = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// mask_body（对齐 Python `mask_body`：三级回写策略）
// ---------------------------------------------------------------------------

/// 请求体脱敏结果。
pub struct MaskedBody {
    pub text: String,
    /// 是否真的改写了（零改写时保留原字节 → 保前缀缓存）
    pub changed: bool,
    /// 是否走了整棵重序列化（诊断）
    pub reserialized: bool,
    /// 首个差异字节位置（诊断；-1 = 未算）
    pub first_diff_byte: isize,
    /// body 形态标记（诊断）
    pub body_shape: Option<&'static str>,
}

pub const FIRST_DIFF_MAX: usize = 1 << 20;

/// 请求体脱敏（JSON 感知 + 三级回写）。
pub fn mask_body(raw: &[u8], ctx: &MaskCtx<'_>) -> Result<MaskedBody, String> {
    let text = String::from_utf8_lossy(raw).to_string();
    if text.is_empty() {
        return Ok(MaskedBody {
            text,
            changed: false,
            reserialized: false,
            first_diff_byte: -1,
            body_shape: None,
        });
    }
    let Some(parsed) = load_json_pairs(&text) else {
        // 非 JSON：整段当纯文本
        let out = ctx.mask(&text);
        let changed = out != text;
        ctx.seed_known(&out);
        return Ok(MaskedBody {
            text: out,
            changed,
            reserialized: false,
            first_diff_byte: -1,
            body_shape: None,
        });
    };
    let ParsedBody {
        value,
        has_dup_keys,
    } = parsed;
    let root_is_object = value.is_object();
    let mut body = if root_is_object {
        value.clone()
    } else {
        // 非对象根：包合成根键（发往上游前拆掉）
        let mut m = Map::new();
        m.insert(ROOT_WRAP_KEY.to_string(), value.clone());
        Value::Object(m)
    };

    let mut changed = false;
    let mut renamed = Map::new();
    let mut path: Vec<String> = Vec::new();
    let obj = body.as_object().ok_or("internal: body not object")?;
    for (k, v) in obj {
        let mut new_key = k.clone();
        if k != ROOT_WRAP_KEY
            && !protected_key_names().contains(k.as_str())
            && !super::exemptions::thinking_key_name_exempt(k, &path)
        {
            let mk = ctx.mask(k);
            if mk != *k {
                new_key = mk;
                changed = true;
            }
        }
        // 顶层键也必须进 path：否则 `{"input":{...}}` 这类顶层业务容器的
        // 直接子字段 in_business=false，协议位置豁免会错误生效。
        path.push(k.clone());
        let masked_v = mask_tree(v, ctx, Some(k), None, &mut path, 0, &mut changed);
        path.pop();
        renamed.insert(new_key, masked_v?);
    }
    body = Value::Object(renamed);
    let masked_root = if root_is_object {
        body.clone()
    } else {
        body.get(ROOT_WRAP_KEY).cloned().unwrap_or(Value::Null)
    };

    let body_shape = if !root_is_object {
        Some("non_object_root")
    } else {
        None
    };

    // 零改写：一个字节都不动
    if !changed && !has_dup_keys {
        ctx.seed_known(&text);
        return Ok(MaskedBody {
            text,
            changed: false,
            reserialized: false,
            first_diff_byte: -1,
            body_shape,
        });
    }

    // 1) 首选字节级 splice（重复键禁用：丢掉的键不在替换表里，等价校验会误判通过）
    let mut masked_raw: Option<String> = None;
    if !has_dup_keys {
        if let Some(fwd) = ctx.store.get(&ctx.sid).map(|s| s.fwd.clone()) {
            let mut pairs: std::collections::HashMap<String, String> =
                fwd.into_iter().filter(|(_, t)| !t.is_empty()).collect();
            // JSON 文本字段整串改写（arguments/partial_json）也纳入 splice，
            // 否则等价校验必然失败 → 所有带工具参数的请求退化为整树重序列化。
            pairs.extend(ctx.take_splice_extra());
            if let Some(spliced) = splice_mask(raw, &pairs) {
                // 等价校验
                if let Ok(s) = String::from_utf8(spliced.clone()) {
                    if serde_json::from_str::<Value>(&s).ok().as_ref() == Some(&masked_root) {
                        masked_raw = Some(s);
                    }
                }
            }
        }
    }
    // 2) 退路：整棵重序列化（沿用客户端的 \u 转义策略）
    let reserialized = masked_raw.is_none();
    let out_text = match masked_raw {
        Some(s) => s,
        None => {
            let ascii = raw.windows(2).any(|w| w == b"\\u");
            serialize_compact(&masked_root, ascii)
        }
    };
    ctx.seed_known(&out_text);
    let first_diff = if out_text != text {
        first_diff_byte(text.as_bytes(), out_text.as_bytes())
    } else {
        -1
    };
    Ok(MaskedBody {
        text: out_text,
        changed: true,
        reserialized,
        first_diff_byte: first_diff,
        body_shape,
    })
}

/// 紧凑序列化（`separators=(",", ":")` + 可选 ASCII 转义）。
fn serialize_compact(v: &Value, ascii: bool) -> String {
    let s = serde_json::to_string(v).unwrap_or_default();
    if ascii {
        // 把非 ASCII 转成 \uXXXX（对齐 Python ensure_ascii=True）
        let mut out = String::with_capacity(s.len());
        for c in s.chars() {
            if (c as u32) > 0x7f {
                let cp = c as u32;
                if cp > 0xFFFF {
                    let v2 = cp - 0x10000;
                    out.push_str(&format!(
                        "\\u{:04x}\\u{:04x}",
                        0xD800 + (v2 >> 10),
                        0xDC00 + (v2 & 0x3FF)
                    ));
                } else {
                    out.push_str(&format!("\\u{cp:04x}"));
                }
            } else {
                out.push(c);
            }
        }
        out
    } else {
        s
    }
}

/// 首个差异字节（诊断；超限返回 -1）。
pub fn first_diff_byte(a: &[u8], b: &[u8]) -> isize {
    if a.len() > FIRST_DIFF_MAX || b.len() > FIRST_DIFF_MAX {
        return -1;
    }
    let n = a.len().min(b.len());
    let mut i = 0;
    while i < n && a[i] == b[i] {
        i += 1;
    }
    i as isize
}

/// 从请求体提取 model（对齐 `_extract_model`）。
pub fn extract_model(body: &Value) -> String {
    body.get("model")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string()
}

/// 响应侧 PII 扫描所需的占位符集合（对齐 `_seed_known` 语义的辅助）。
pub fn collect_placeholder_tokens(text: &str) -> Vec<String> {
    placeholder::placeholder_rx()
        .find_iter(text)
        .map(|m| m.as_str().to_string())
        .collect()
}

/// 事件日志 dialog 的长度上限（字符）。
///
/// ring 常驻 2000 条，每条都驻留全文会把内存拉爆；同时历史事件回看也不需要
/// 完整长文。超出部分截断并标注。
pub const DIALOG_MAX_CHARS: usize = 8000;

/// 从 LLM 请求/响应 JSON 中抽取**对话文本**（供事件日志 `dialog` 字段）。
///
/// 不按协议硬编码路径，而是收集常见文本键下的字符串，这样
/// Chat Completions / Responses / Anthropic / NDJSON 都能覆盖，
/// 且上游新增字段时不会静默丢内容。
///
/// 键名命中：`content` / `text` / `input` / `output_text` / `reasoning` 等。
/// 数组与对象递归，深度封顶防环。
pub fn extract_dialog_text(v: &serde_json::Value) -> String {
    fn is_text_key(k: &str) -> bool {
        matches!(
            k,
            "content" | "text" | "input" | "output_text" | "reasoning" | "thinking"
        )
    }
    /// 只在**文本键**下收集字符串；遇到非文本的容器键（messages / choices /
    /// output / delta …）则继续结构下钻。
    fn collect(v: &serde_json::Value, out: &mut String, depth: usize) {
        if depth > 12 || out.chars().count() >= DIALOG_MAX_CHARS {
            return;
        }
        match v {
            serde_json::Value::String(s) => {
                if s.trim().is_empty() {
                    return;
                }
                if !out.is_empty() {
                    out.push('\n');
                }
                out.push_str(s);
            }
            serde_json::Value::Array(a) => {
                for x in a {
                    collect(x, out, depth + 1);
                }
            }
            serde_json::Value::Object(m) => {
                for (k, val) in m {
                    if is_text_key(k) {
                        collect(val, out, depth + 1);
                    } else {
                        // 容器键：只下钻不收集（否则会把 role=user、model=gpt-4 也当正文）
                        descend(val, out, depth + 1);
                    }
                }
            }
            _ => {}
        }
    }
    fn descend(v: &serde_json::Value, out: &mut String, depth: usize) {
        if depth > 12 || out.chars().count() >= DIALOG_MAX_CHARS {
            return;
        }
        match v {
            serde_json::Value::Array(a) => {
                for x in a {
                    descend(x, out, depth + 1);
                }
            }
            serde_json::Value::Object(m) => {
                for (k, val) in m {
                    if is_text_key(k) {
                        collect(val, out, depth + 1);
                    } else {
                        descend(val, out, depth + 1);
                    }
                }
            }
            _ => {}
        }
    }
    let mut out = String::new();
    descend(v, &mut out, 0);
    // 按字符边界截断（避免切碎 UTF-8）
    if out.chars().count() > DIALOG_MAX_CHARS {
        let cut: String = out.chars().take(DIALOG_MAX_CHARS).collect();
        format!("{cut}\n…（已截断，原文更长）")
    } else {
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    fn x(s: &str) -> serde_json::Value {
        serde_json::from_str(s).unwrap()
    }

    #[test]
    fn extract_dialog_chat_request() {
        let v = x(r#"{"model":"gpt-4","messages":[
            {"role":"system","content":"你是一个助手"},
            {"role":"user","content":"我的电话是13800138000"}]}"#);
        let t = extract_dialog_text(&v);
        assert!(
            t.contains("你是一个助手"),
            "应下钻 messages 容器拿到 content：{t}"
        );
        assert!(t.contains("13800138000"));
        assert!(!t.contains("gpt-4"), "model 不是正文，不应收集：{t}");
        assert!(!t.contains("user"), "role 不是正文，不应收集：{t}");
    }

    #[test]
    fn extract_dialog_chat_response() {
        let v = x(r#"{"choices":[{"index":0,"message":{"role":"assistant",
            "content":"已记录13800138000"},"finish_reason":"stop"}]}"#);
        let t = extract_dialog_text(&v);
        assert_eq!(t, "已记录13800138000");
    }

    #[test]
    fn extract_dialog_responses_api() {
        let v =
            x(r#"{"output":[{"content":[{"type":"output_text","text":"来自 Responses API"}]}]}"#);
        assert_eq!(extract_dialog_text(&v), "来自 Responses API");
    }

    #[test]
    fn extract_dialog_anthropic() {
        let v = x(r#"{"content":[{"type":"text","text":"Claude 的回复"},
            {"type":"thinking","thinking":"思考过程"}]}"#);
        let t = extract_dialog_text(&v);
        assert!(t.contains("Claude 的回复"));
        assert!(t.contains("思考过程"), "thinking 也应收集");
    }

    #[test]
    fn extract_dialog_truncates() {
        let long = "啊".repeat(DIALOG_MAX_CHARS + 500);
        let v = serde_json::json!({"messages":[{"content": long}]});
        let t = extract_dialog_text(&v);
        assert!(t.contains("已截断"), "超长必须截断并标注");
        assert!(t.chars().count() <= DIALOG_MAX_CHARS + 20, "截断后长度受限");
    }

    #[test]
    fn extract_dialog_no_text_fields() {
        assert_eq!(
            extract_dialog_text(&x(r#"{"model":"gpt-4","stream":true}"#)),
            ""
        );
    }
    use crate::mask::engine::CustomWords;
    use serde_json::json;

    fn full_rules() -> Config {
        let mut cfg = Config::default();
        for k in crate::config::ALL_BUILTIN_RULES {
            cfg.mask.builtin_rules.insert(k.to_string(), true);
        }
        cfg
    }

    struct Ctx2 {
        cfg: Config,
        store: SessionStore,
        custom: CustomWords,
    }

    impl Ctx2 {
        fn new(words: &[(&str, &str)]) -> Self {
            let mut cfg = full_rules();
            for (w, l) in words {
                cfg.mask.custom_words.insert(w.to_string(), l.to_string());
            }
            let store = SessionStore::new();
            store.new_session("j");
            let custom = CustomWords::build(&cfg);
            Ctx2 { cfg, store, custom }
        }
        fn ctx(&self) -> MaskCtx<'_> {
            MaskCtx::new(&self.cfg, &self.store, "j".into(), &self.custom)
        }
        fn mask_body(&self, raw: &[u8]) -> MaskedBody {
            mask_body(raw, &self.ctx()).unwrap()
        }
    }

    #[test]
    fn thinking_control_strings_survive_custom_words() {
        let c = Ctx2::new(&[
            ("high", "CUSTOM"),
            ("max", "CUSTOM"),
            ("enabled", "CUSTOM"),
            ("effort", "KEYMASK"),
            ("output_config", "KEYMASK"),
            ("budget_tokens", "KEYMASK"),
        ]);
        let chat = c.mask_body(
            r#"{"model":"m","messages":[{"role":"user","content":"用户说 high 和 max"}],"reasoning_effort":"high"}"#
                .as_bytes(),
        );
        let v: serde_json::Value = serde_json::from_slice(&chat.text.into_bytes()).unwrap();
        assert_eq!(v["reasoning_effort"], "high");
        let content = v["messages"][0]["content"].as_str().unwrap();
        assert!(!content.contains("high") && !content.contains("max"));

        let responses = c.mask_body(
            br#"{"input":[{"role":"user","content":"high"}],"reasoning":{"effort":"max"}}"#,
        );
        let v: serde_json::Value = serde_json::from_slice(&responses.text.into_bytes()).unwrap();
        assert_eq!(v["reasoning"]["effort"], "max");

        let anthropic = c.mask_body(
            br#"{"max_tokens":1024,"messages":[{"role":"user","content":"enabled"}],"thinking":{"type":"enabled","budget_tokens":16000},"output_config":{"effort":"max"}}"#,
        );
        let v: serde_json::Value = serde_json::from_slice(&anthropic.text.into_bytes()).unwrap();
        assert_eq!(v["thinking"]["type"], "enabled");
        assert_eq!(v["thinking"]["budget_tokens"], 16000);
        assert_eq!(v["output_config"]["effort"], "max");
        assert!(!v["messages"][0]["content"]
            .as_str()
            .unwrap()
            .contains("enabled"));

        let nested = c.mask_body(
            r#"{"model":"m","metadata":{"reasoning_effort":"max","reasoning":{"effort":"high"}},"output_config":{"effort":"max"}}"#
                .as_bytes(),
        );
        let v: serde_json::Value = serde_json::from_slice(&nested.text.into_bytes()).unwrap();
        assert_eq!(
            v["output_config"]["effort"], "max",
            "protocol keys not renamed"
        );
        let meta_serialized = serde_json::to_string(&v["metadata"]).unwrap();
        assert!(
            !meta_serialized.contains("\"max\"") && !meta_serialized.contains("\"high\""),
            "metadata lookalike strings must still be masked: {meta_serialized}"
        );

        let arrays = c.mask_body(
            r#"{"reasoning":[{"effort":"high"}],"reasoning_effort":["max"],"thinking":{"budget_tokens":16000}}"#.as_bytes(),
        );
        let v: serde_json::Value = serde_json::from_slice(&arrays.text.into_bytes()).unwrap();
        assert_eq!(
            v["thinking"]["budget_tokens"], 16000,
            "budget_tokens key protected"
        );
        let arr_text = serde_json::to_string(&v).unwrap();
        assert!(
            !arr_text.contains("high") && !arr_text.contains("max"),
            "array values still scanned: {arr_text}"
        );
    }

    #[test]
    fn duplicate_key_detection() {
        assert!(detect_duplicate_keys(r#"{"a":"1","a":"2"}"#));
        assert!(!detect_duplicate_keys(r#"{"a":"1","b":"2"}"#));
        assert!(detect_duplicate_keys(r#"{"o":{"x":1,"x":2}}"#));
        assert!(!detect_duplicate_keys(r#"[{"a":1},{"a":2}]"#));
        // 字符串里的 "a": 不算键
        assert!(!detect_duplicate_keys(r#"{"a":"x\": 1"}"#));
    }

    #[test]
    fn load_json_pairs_keeps_order() {
        let p = load_json_pairs(r#"{"z":1,"a":2}"#).unwrap();
        let keys: Vec<&String> = p.value.as_object().unwrap().keys().collect();
        assert_eq!(keys, vec!["z", "a"], "保序");
    }

    #[test]
    fn mask_body_zero_rewrite_byte_identical() {
        let c = Ctx2::new(&[]);
        let raw = r#"{"model":"gpt-4o","messages":[{"role":"user","content":"帮我看看代码"}],"stream":true}"#.as_bytes();
        let out = c.mask_body(raw);
        assert!(!out.changed, "无敏感内容必须零改写");
        assert_eq!(out.text.as_bytes(), raw, "逐字节一致（保前缀缓存）");
    }

    #[test]
    fn mask_body_zero_rewrite_preserves_unicode_escape() {
        let c = Ctx2::new(&[]);
        let raw = br#"{"model":"gpt-4o","messages":[{"role":"user","content":"\u5e2e\u6211"}]}"#;
        let out = c.mask_body(raw);
        assert_eq!(out.text.as_bytes(), raw, "\\u 转义形态原样保留");
    }

    #[test]
    fn mask_body_splice_preserves_layout() {
        let c = Ctx2::new(&[("张三", "NAME")]);
        let raw =
            r#"{"model": "gpt-4o", "messages": [{"role": "user", "content": "我叫张三，请看看"}]}"#
                .as_bytes();
        let out = c.mask_body(raw);
        assert!(out.changed);
        assert!(!out.reserialized, "应走字节级 splice");
        assert!(
            out.text.contains(r#"": ""#),
            "客户端排版（冒号后空格）必须保留"
        );
        assert!(!out.text.contains("张三"), "原文脱敏");
        assert!(out.text.contains("{{NAME_"), "签发占位符");
        // 首个差异位正好在被脱敏的值上
        let anchor = raw
            .windows("张三".len())
            .position(|w| w == "张三".as_bytes())
            .unwrap();
        assert_eq!(
            out.first_diff_byte as usize, anchor,
            "只允许被脱敏的那一段变化"
        );
    }

    #[test]
    fn mask_body_numeric_scalar_masked() {
        let c = Ctx2::new(&[]);
        // 数值型手机号必须脱敏（B2）
        let raw = br#"{"model":"gpt-4o","messages":[{"role":"user","content":"hi"}],"phone":13812345678}"#;
        let out = c.mask_body(raw);
        assert!(out.changed);
        assert!(!out.text.contains("13812345678"), "数值型手机号必须脱敏");
        let v: Value = serde_json::from_str(&out.text).unwrap();
        assert!(v["phone"].is_string(), "脱敏后变占位符字符串");
    }

    #[test]
    fn mask_body_pii_as_key_masked() {
        let c = Ctx2::new(&[]);
        let raw = r#"{"model":"gpt-4o","messages":[{"role":"user","content":"hi"}],"13812345678":"备注"}"#.as_bytes();
        let out = c.mask_body(raw);
        assert!(!out.text.contains("13812345678"), "键名脱敏（B2）");
        let v: Value = serde_json::from_str(&out.text).unwrap();
        assert!(v
            .as_object()
            .unwrap()
            .keys()
            .any(|k| k.contains("{{PHONE_")));
    }

    #[test]
    fn mask_body_duplicate_key_forces_reserialize() {
        let c = Ctx2::new(&[]);
        let raw = br#"{"model":"gpt-4o","messages":[{"role":"user","content":"hi"}],"note":"13812345678","note":"safe"}"#;
        let out = c.mask_body(raw);
        assert!(out.changed);
        assert!(!out.text.contains("13812345678"), "被覆盖的明文不得放行");
    }

    #[test]
    fn mask_body_protocol_fields_untouched() {
        let c = Ctx2::new(&[]);
        let raw = br#"{"model":"gpt-4o","max_tokens":1024,"temperature":0.7,"n":1,"seed":42,"stream":true,"messages":[{"role":"user","content":"hi"}]}"#;
        let out = c.mask_body(raw);
        let v: Value = serde_json::from_str(&out.text).unwrap();
        assert_eq!(v["model"], "gpt-4o");
        assert_eq!(v["max_tokens"], 1024);
        assert_eq!(v["temperature"], 0.7);
        assert_eq!(v["n"], 1);
        assert_eq!(v["seed"], 42);
        assert_eq!(v["messages"][0]["role"], "user");
    }

    #[test]
    fn mask_body_business_zone_scanned() {
        let c = Ctx2::new(&[("张三", "NAME")]);
        let raw = r#"{"messages":[{"role":"user","content":"hi"},{"role":"assistant","tool_calls":[{"id":"call_1","type":"function","function":{"name":"lookup","arguments":"{\"name\":\"张三\",\"phone\":\"13812345678\"}"}}]}]}"#.as_bytes();
        let out = c.mask_body(raw);
        let v: Value = serde_json::from_str(&out.text).unwrap();
        let args = v["messages"][1]["tool_calls"][0]["function"]["arguments"]
            .as_str()
            .unwrap();
        assert!(!args.contains("张三"), "工具参数业务区必须脱敏");
        assert!(!args.contains("13812345678"));
        // 协议字段保留
        assert_eq!(v["messages"][1]["tool_calls"][0]["id"], "call_1");
        assert_eq!(
            v["messages"][1]["tool_calls"][0]["function"]["name"],
            "lookup"
        );
    }

    #[test]
    fn mask_body_cache_control_untouched() {
        let c = Ctx2::new(&[("ephemeral", "TERM")]);
        let raw = r#"{"system":[{"type":"text","text":"我的手机号13812345678","cache_control":{"type":"ephemeral"}}],"messages":[{"role":"user","content":"hi"}]}"#.as_bytes();
        let out = c.mask_body(raw);
        let v: Value = serde_json::from_str(&out.text).unwrap();
        assert_eq!(
            v["system"][0]["cache_control"]["type"], "ephemeral",
            "协议元数据整棵跳过"
        );
        assert!(
            !v["system"][0]["text"]
                .as_str()
                .unwrap()
                .contains("13812345678"),
            "同一块正文照常脱敏"
        );
    }

    #[test]
    fn mask_body_response_format_schema_scanned() {
        let c = Ctx2::new(&[("张三", "NAME")]);
        let raw = r#"{"model":"gpt-4o","messages":[{"role":"user","content":"hi"}],"response_format":{"type":"json_schema","json_schema":{"name":"r","schema":{"type":"object","properties":{"owner":{"enum":["张三"]}}}}}}"#.as_bytes();
        let out = c.mask_body(raw);
        assert!(
            !out.text.contains("张三"),
            "response_format 内业务取值仍须脱敏（反向锁）"
        );
    }

    #[test]
    fn mask_body_non_object_root() {
        let c = Ctx2::new(&[]);
        let raw = r#"[{"role":"user","content":"电话13812345678"}]"#.as_bytes();
        let out = c.mask_body(raw);
        assert!(!out.text.contains("13812345678"), "列表根照常脱敏");
        assert!(!out.text.contains(ROOT_WRAP_KEY), "包装键不得出现在输出");
        let v: Value = serde_json::from_str(&out.text).unwrap();
        assert!(v.is_array(), "输出仍是数组根");
    }

    #[test]
    fn mask_body_deep_json_fails() {
        let c = Ctx2::new(&[]);
        // 构造 30 层嵌套
        let mut node = json!({"v": "机密原文"});
        for _ in 0..30 {
            node = json!({"n": node});
        }
        let body = json!({"messages": [{"role": "user", "content": node}]});
        let raw = serde_json::to_vec(&body).unwrap();
        let r = mask_body(&raw, &c.ctx());
        assert!(r.is_err(), "深度超限必须报错（fail-closed 由调用方 503）");
    }

    #[test]
    fn restore_tree_masks_and_restores() {
        let c = Ctx2::new(&[("张三", "NAME")]);
        let raw =
            r#"{"model":"gpt-4o","messages":[{"role":"user","content":"客户张三"}]}"#.as_bytes();
        let masked = c.mask_body(raw);
        let v: Value = serde_json::from_str(&masked.text).unwrap();
        let mut stats = RestoreStats::default();
        let restored = restore_tree(&v, "j", &c.store, &mut stats, 0);
        assert_eq!(restored["messages"][0]["content"], "客户张三");
        assert!(stats.restored > 0);
    }

    #[test]
    fn restore_tree_escapes_tool_arguments() {
        let c = Ctx2::new(&[]);
        // 手工登记含引号原文
        {
            let taken = crate::mask::session::token_taken();
            let mut s = c.store.get_mut("j").unwrap();
            c.store.remember(&mut s, "张\"三", "TERM", &taken);
        }
        let token = c.store.get("j").unwrap().fwd["张\"三"].clone();
        let args = json!({"name": token}).to_string();
        let v = json!({"tool_calls": [{"function": {"arguments": args}}]});
        let mut stats = RestoreStats::default();
        let restored = restore_tree(&v, "j", &c.store, &mut stats, 0);
        let out_args = restored["tool_calls"][0]["function"]["arguments"]
            .as_str()
            .unwrap();
        let parsed: Value = serde_json::from_str(out_args).unwrap();
        assert_eq!(parsed["name"], "张\"三", "JSON 字符串字段还原必须转义");
    }

    #[test]
    fn splice_survives_many_ascii_values() {
        // 100 个不同 ASCII 敏感值：旧实现每对生成两份相同 form，65 个即超预算。
        let mut pairs = std::collections::HashMap::new();
        let mut body = String::from("{");
        for i in 0..100 {
            let orig = format!("value{i:03}@example.com");
            let tok = format!("{{{{EMAIL_{i:06}}}}}");
            pairs.insert(orig.clone(), tok);
            if i > 0 {
                body.push(',');
            }
            body.push_str(&format!("\"k{i}\":\"{orig}\""));
        }
        body.push('}');
        let out = splice_mask(body.as_bytes(), &pairs).expect("100 个 ASCII 值仍应走 splice");
        let text = String::from_utf8(out).unwrap();
        assert!(!text.contains("value099@example.com"));
        assert!(text.contains("{{EMAIL_000099}}"));
    }

    #[test]
    fn splice_returns_none_when_no_hits() {
        let mut pairs = std::collections::HashMap::new();
        pairs.insert("不存在".to_string(), "{{TERM_bcdfgh}}".to_string());
        assert!(splice_mask(b"{\"a\":1}", &pairs).is_none());
    }

    #[test]
    fn serialize_compact_ascii_matches_python() {
        let v = json!({"content": "张三"});
        let s = serialize_compact(&v, true);
        assert!(s.contains("\\u5f20"), "ensure_ascii=True 形态");
        let s2 = serialize_compact(&v, false);
        assert!(s2.contains("张三"), "ensure_ascii=False 形态");
    }

    #[test]
    fn mask_body_skips_isomorphic_blobs_in_unexempted_fields() {
        // B 的兜底层：即使没走 proxy 的外置（例如短 data URI、或直接调 mask_body），
        // 未豁免字段上的 data URI / 大块裸 base64 也应按值形态跳过；
        // 同一 body 里的文本 PII 仍必须脱敏。
        let c = Ctx2::new(&[]);
        let payload = "Ab1+Zx9/".repeat(2048); // 16KB，多字符类别
        let raw = format!(
            r#"{{"text":"手机 13800138000","attachments":[{{"name":"a.png","url":"data:image/png;base64,{payload}"}}],"blob":"{payload}"}}"#
        );
        let out = c.mask_body(raw.as_bytes());
        let v: Value = serde_json::from_str(&out.text).unwrap();
        assert_eq!(
            v["attachments"][0]["url"],
            format!("data:image/png;base64,{payload}"),
            "data URI 必须原样保留"
        );
        assert_eq!(v["blob"], payload, "大块裸 base64 必须原样保留");
        assert!(
            !out.text.contains("13800138000"),
            "文本 PII 仍必须脱敏: {}",
            out.text
        );
    }

    /// 短 data URI（低于 min_base64_bytes）也必须跳过：data URI 不看长度。
    #[test]
    fn mask_body_skips_short_data_uri() {
        let c = Ctx2::new(&[]);
        let raw = r#"{"attachments":[{"url":"data:image/png;base64,AAAA"}]}"#;
        let out = c.mask_body(raw.as_bytes());
        assert_eq!(out.text.as_bytes(), raw.as_bytes(), "短 data URI 零改写");
    }

    /// 重复键 + blob：`has_dup_keys=true` 会禁用 splice、走整棵重序列化，
    /// token 化后的小 body 在这条路径上仍必须保持结构正确。
    #[test]
    fn mask_body_blob_with_duplicate_keys_roundtrips() {
        let c = Ctx2::new(&[]);
        let p1 = "Ab1+Zx9/".repeat(1024);
        let p2 = "Zx9/Ab1+".repeat(1024);
        let raw =
            format!(r#"{{"a":"data:image/png;base64,{p1}","a":"data:image/png;base64,{p2}"}}"#);
        let out = c.mask_body(raw.as_bytes());
        assert!(out.reserialized, "重复键必须走重序列化");
        let v: Value = serde_json::from_str(&out.text).unwrap();
        assert_eq!(
            v["a"],
            format!("data:image/png;base64,{p2}"),
            "重复键后者覆盖（与 Python 一致），且 blob 原样保留"
        );
    }

    /// 外置 token 不得被无边界自定义词改写（否则 reinject 会失败）。
    #[test]
    fn blob_tokens_are_never_masked() {
        let token = "kmb-deadbeefdeadbeefdeadbeefdeadbeef-000000";
        let mut c = Ctx2::new(&[]);
        c.cfg
            .mask
            .custom_words
            .insert(token.to_string(), "WORD".into());
        c.custom = CustomWords::build(&c.cfg);
        let ctx = MaskCtx::new(&c.cfg, &c.store, "j".into(), &c.custom)
            .with_blob_tokens(vec![token.to_string()]);
        let v = json!({"x": token});
        let mut changed = false;
        let out = mask_tree(&v, &ctx, None, None, &mut Vec::new(), 0, &mut changed).unwrap();
        assert_eq!(out["x"], token, "外置 token 不得被自定义词改写");
        assert!(!changed);
    }
}
