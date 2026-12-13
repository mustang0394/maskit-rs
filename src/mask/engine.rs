//! mask()/restore() 引擎编排：规则链 + 自定义词 + 前缀规则 + 会话登记。
//!
//! 对齐 Python transparent.py `mask()` 的完整语义：
//! 1. 前缀规则（sk-/ah-…）→ API_KEY
//! 2. 自定义词（aho-corasick 单趟，长词优先语义）
//! 3. 内置规则逐条（CONNSTR → EMAIL 豁免区间联动）
//! 4. 占位符防污染（跳过已有 {{…}} 片段）
//! 5. 唯一原文去重替换（dict.fromkeys 语义）
//!
//! restore()：三遍扫描（严格 → 转义 → 宽松）+ per-channel 扣留缓冲。

use once_cell::sync::Lazy;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use super::placeholder;
use super::rules::{self, RULES};
use super::session::SessionStore;
use crate::config::{is_credential_label, BlobMode, Config};
use aho_corasick::AhoCorasick;

// ---------------------------------------------------------------------------
// 还原方向的 DB 兜底查询
// ---------------------------------------------------------------------------

/// 还原方向（token → 原文）的 DB 兜底查询钩子。
///
/// 与签发方向的 `lookup_hook` 对称：内存 `recent_rev` 只是 SQLite 映射表的
/// 缓存，被 LRU 挤掉（`RECENT_MAX = 10000`）或 TTL 过期后，若还原方向不回查
/// DB，就会出现「同一会话前几轮还能还原、后面突然把裸占位符下发给 agent」的
/// 间歇泄漏 —— 而库里其实还留着未过期的映射。
///
/// 只在**内存完全未命中**时调用（低频），失败一律静默返回 `None`。
static REV_LOOKUP_HOOK: Mutex<Option<RevLookupHook>> = Mutex::new(None);
/// 钩子是否已接线：未接线时（嵌入式调用 / 无事件库）不必为每次未命中上锁。
static REV_HOOK_READY: AtomicBool = AtomicBool::new(false);

pub type RevLookupHook =
    std::sync::Arc<dyn Fn(&str) -> Option<(String, String)> + Send + Sync + 'static>;

/// 注入还原方向钩子(`main` 在事件库就绪后调用)。
pub fn set_rev_lookup_hook(hook: RevLookupHook) {
    if let Ok(mut g) = REV_LOOKUP_HOOK.lock() {
        *g = Some(hook);
        REV_HOOK_READY.store(true, Ordering::Release);
    }
}

/// 摘除还原方向钩子（供测试恢复全局状态）。
///
/// 钩子是**进程级**全局单例，而单个测试进程内多个用例如各装自己的钩子、
/// 并行跑就会互相覆盖（实测：`plain_text_...` 的 `LEAKED` 钩子抢到
/// `rev_lookup_falls_back_to_db_hook` 的读路径 → 后者断言失败）。
/// 测试用 `RevHookGuard` 串行化 + 自动恢复。
pub fn clear_rev_lookup_hook() {
    if let Ok(mut g) = REV_LOOKUP_HOOK.lock() {
        *g = None;
        REV_HOOK_READY.store(false, Ordering::Release);
    }
}

/// 测试用：全局 REV 钩子串行锁（跨模块共享）。
///
/// 多个用例会写同一个进程级 `REV_LOOKUP_HOOK`，而 `cargo test` 默认**多线程
/// 并行** —— 不加锁就会互相覆盖。锁放在模块作用域（而非 `mod tests` 内），
/// 是为了让 `stream` 等**其它模块**里「依赖查不到映射」的用例也能持同一把锁：
/// 否则它们会与装 `LEAKED` 钩子的用例并发执行，偶发被误还原（CI flaky）。
#[cfg(test)]
pub(crate) static REV_HOOK_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// 测试用 RAII guard：持锁期间独占全局钩子，Drop 时摘掉钩子并解锁。
///
/// 为什么必须恢复（而不只是加锁）：钩子会**泄露到同进程的其他测试**，
/// 残留的钩子会让无关用例意外还原成功。
#[cfg(test)]
pub(crate) struct RevHookGuard {
    /// 仅为其 Drop 语义而持有（不需读取）。
    _lock: std::sync::MutexGuard<'static, ()>,
}

#[cfg(test)]
impl RevHookGuard {
    pub(crate) fn new() -> Self {
        // 上一个用例若 panic，Mutex 会中毒；这里直接忽略毒标记继续。
        let g = REV_HOOK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        clear_rev_lookup_hook();
        RevHookGuard { _lock: g }
    }
}

#[cfg(test)]
impl Drop for RevHookGuard {
    fn drop(&mut self) {
        clear_rev_lookup_hook();
    }
}

fn rev_db_lookup(token: &str) -> Option<(String, String)> {
    if !REV_HOOK_READY.load(Ordering::Acquire) {
        return None;
    }
    let g = REV_LOOKUP_HOOK.lock().ok()?;
    (g.as_ref()?)(token)
}

/// 还原时取原文：先查内存，未命中且钩子已接线时回查 DB，命中则回填内存。
///
/// `token` 可以是严格/转义/宽松遍给出的**任意形态**，这里统一归一化成
/// `{{LABEL_suffix}}` 再查库（`placeholder_map.token` 存的就是归一化形态）。
fn lookup_with_db(store: &SessionStore, token: &str, sid: &str) -> Option<String> {
    if let Some(orig) = store.lookup(token, sid) {
        return Some(orig);
    }
    let canon = if placeholder::placeholder_rx().is_match(token) {
        token.to_string()
    } else {
        let inner = token.trim_matches(|c| c == '{' || c == '}').trim();
        if inner.is_empty() {
            return None;
        }
        format!("{{{{{inner}}}}}")
    };
    let (orig, label) = rev_db_lookup(&canon)?;
    // 回填内存：后续同一占位符直接命中，不再打扰 DB。
    store.remember_rev(&canon, &orig, &label);
    Some(orig)
}

// ---------------------------------------------------------------------------
// 前缀规则（sk-…）
// ---------------------------------------------------------------------------

/// 前缀正则缓存（前缀集 → 编译产物）。
///
/// 用 RwLock + 快速路径：命中时只读锁（并发无争用）；热路径不重新编译。
static PREFIX_CACHE: Lazy<std::sync::RwLock<(String, Option<regex::Regex>)>> =
    Lazy::new(|| std::sync::RwLock::new((String::new(), None)));

/// 构建前缀规则正则（对齐 `_prefix_secret_regex`：-/_ 等价展开 + 8 位阈值）。
pub fn prefix_regex(secret_prefixes: &[String]) -> Option<regex::Regex> {
    let key = secret_prefixes.join("\u{1}");
    {
        let cache = PREFIX_CACHE.read().unwrap();
        if cache.0 == key {
            return cache.1.clone();
        }
    }
    let mut ordered_prefixes: Vec<&String> =
        secret_prefixes.iter().filter(|p| !p.is_empty()).collect();
    ordered_prefixes.sort_by_key(|p| std::cmp::Reverse(p.chars().count()));
    let mut parts = Vec::new();
    for p in ordered_prefixes {
        let mut pat = String::new();
        for ch in p.chars() {
            match ch {
                '-' | '_' => pat.push_str("[-_]"),
                c => {
                    // 逐字符安全转义
                    for esc in regex::escape(&c.to_string()).chars() {
                        pat.push(esc);
                    }
                }
            }
        }
        parts.push(pat);
    }
    let rx = if parts.is_empty() {
        None
    } else {
        regex::Regex::new(&format!(
            r"(?:{})[A-Za-z0-9][A-Za-z0-9_\-]{{7,}}",
            parts.join("|")
        ))
        .ok()
    };
    {
        let mut cache = PREFIX_CACHE.write().unwrap();
        *cache = (key, rx.clone());
    }
    rx
}

/// 默认前缀（供日志清洗等不持有 Config 的调用点使用）。
pub fn default_secret_prefixes() -> &'static [&'static str] {
    &["sk-", "ah-"]
}

/// 前缀规则命中区间的下游策略（与具体前缀集无关）。
///
/// * 尾部 8-19 位字符且**不含任何数字** → 不命中。
///   理由：真实密钥是随机串，几乎必含数字；而 `sk_learn_utils_loader` /
///   `sk-forecast-model` 这类词首标识符与真钥形状**完全相同**（左边界拦不住），
///   只能靠「是否含数字」区分。代价如实声明：全字母的短密钥（8-19 位，
///   假定随机字母数字则概率约 (52/62)^16 ≈ 6%）会漏检 —— 权衡依据是
///   标识符被整体改写为占位符会直接干扰上游对代码/工具名的理解。
/// * 尾部 ≥ 20 位 → 保持原样（真 OpenAI key 40+，全字母概率可忽略）。
const PREFIX_SHORT_TAIL_MAX: usize = 19;

/// 前缀规则下的「尾部」字符数（尾部 = 前缀之后、受长度阈值约束的那一段）。
/// 返回 None 表示这个 match 不以任何已配置前缀开头（理论上不会发生）。
///
/// 前缀里的 `-` 与 `_` 是等价展开的（见 `prefix_regex`），故比对时二者互通。
fn prefix_tail_len(matched: &str, prefixes: &[String]) -> Option<usize> {
    let chars: Vec<char> = matched.chars().collect();
    let mut shortest_tail: Option<usize> = None;
    for p in prefixes {
        if p.is_empty() {
            continue;
        }
        let pc: Vec<char> = p.chars().collect();
        if pc.len() + 8 > chars.len() || !chars[pc.len()].is_ascii_alphanumeric() {
            continue;
        }
        let hit = pc.iter().zip(chars.iter()).all(|(a, b)| {
            if *a == '-' || *a == '_' {
                *b == '-' || *b == '_'
            } else {
                a == b
            }
        });
        if hit {
            // 选择满足正则尾部条件的最长前缀，避免配置顺序改变短尾过滤。
            let tail = chars.len() - pc.len();
            shortest_tail = Some(shortest_tail.map_or(tail, |len| len.min(tail)));
        }
    }
    shortest_tail
}

/// 前缀规则的命中区间（已过滤左边界、FIDO 类型串与短尾无数字的情形）。
///
/// 左边界 `(?<![A-Za-z0-9_-])` 手工下沉（regex crate 无环视）：前缀必须落在
/// 词首。缺了它，`ask_user_question` / `task_queue_processor` /
/// `risk-based-routing` 这类标识符会被从中间截出 `sk-…`/`sk_…`（`sk-`/`sk_`
/// 等价展开见 `prefix_regex`）。
///
/// **流量脱敏与日志清洗必须共用本函数**：早期日志清洗直接整段 `replace_all`，
/// 于是 `ask_user_question` 在 dialog 里被洗成 `a[REDACTED]`，与脱敏行为不一致。
pub fn prefix_match_spans(
    text: &str,
    rx: &regex::Regex,
    prefixes: &[String],
) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    for m in rx.find_iter(text) {
        if let Some(c) = text[..m.start()].chars().next_back() {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                continue;
            }
        }
        // FIDO 安全密钥类型串交给 SSH_PUBKEY 整段处理
        if text[m.end()..].starts_with("@openssh.com") {
            continue;
        }
        // 短尾且**尾部**全无数字 → 视为标识符（见 `PREFIX_SHORT_TAIL_MAX`）。
        //
        // 只扫尾部而不是整个命中：前缀本身可能含数字（如用户配 `v2-`），
        // 若把前缀也算进去，每条命中都“含数字”，保护会自动失效。
        if let Some(tail) = prefix_tail_len(m.as_str(), prefixes) {
            if tail <= PREFIX_SHORT_TAIL_MAX {
                let s = m.as_str();
                let total = s.chars().count();
                let tail_has_digit = s
                    .chars()
                    .skip(total.saturating_sub(tail))
                    .any(|c| c.is_ascii_digit());
                if !tail_has_digit {
                    continue;
                }
            }
        }
        out.push((m.start(), m.end()));
    }
    out
}

/// 日志清洗：把前缀规则命中替换为 `replacement`。无前缀配置时返回 None。
///
/// 边界语义与 `MaskCtx::mask` 的 step 1 保持一致（共用 `prefix_match_spans`），
/// 避免「流量里没脱敏、日志里被洗掉」的错位。
pub fn redact_prefixes(text: &str, prefixes: &[String], replacement: &str) -> Option<String> {
    let rx = prefix_regex(prefixes)?;
    let spans = prefix_match_spans(text, &rx, prefixes);
    if spans.is_empty() {
        return Some(text.to_string());
    }
    let spans: Vec<(usize, usize, String)> = spans
        .into_iter()
        .map(|(s, e)| (s, e, replacement.to_string()))
        .collect();
    Some(splice_spans(text, &spans))
}

// ---------------------------------------------------------------------------
// 自定义词
// ---------------------------------------------------------------------------

/// 自定义词引擎（词表 → AhoCorasick + label 映射）。
pub struct CustomWords {
    /// 词表（长词优先排序）
    pub words: Vec<(String, String)>, // (word, label)
    /// 小写词 → 词表下标（命中时 O(1) 取原始 key，避免每次线性扫描词表）
    lower_index: std::collections::HashMap<String, usize>,
    pub ac: Option<AhoCorasick>,
    /// 单字词/整词开关（两侧加边界）
    pub single_or_whole: std::collections::HashSet<String>,
    /// 正则词通道（`re:` 前缀词 + 配置级 `custom_regexes`），按来源区分是否受开关约束
    pub regex_words: Vec<RegexWord>,
    pub disabled_labels: std::collections::HashSet<String>,
    pub disabled_words: std::collections::HashMap<String, std::collections::HashSet<String>>,
}

/// 用户自定义正则的隔离通道（D7 第 6 条）。
pub enum CompiledUserRegex {
    Linear(regex::Regex),
    Fancy(fancy_regex::Regex),
}

/// 正则词来源：`CustomWord` 受「启用」开关约束，`CustomRegex`（配置级正则）不受。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegexSource {
    CustomWord,
    CustomRegex,
}

/// 一条已编译的正则词。
///
/// 保留 `raw`（含 `re:` 前缀的完整词）是必需的：开关表里的键是**原始词**，
/// 只存 strip 后的 pattern 就永远匹配不上禁用项 —— 这正是「re: 词取消勾选无效」
/// 的根因之一。
pub struct RegexWord {
    /// 原始词（`re:` 词为完整词含前缀；配置级正则为 `name`）
    pub raw: String,
    /// 去前缀后的 pattern
    pub pattern: String,
    /// 词表里的 raw label（不归一；配置级正则为 `safe_label(name)`）
    pub label: String,
    pub source: RegexSource,
    pub compiled: CompiledUserRegex,
}

/// 开关查表用的键：空 label 与前端一致视为 `TERM`。
///
/// 依赖 `Config::normalized()` 已把开关表里的空串键折成 `TERM`
/// （config.rs `canonicalize_sensitive_switch_keys`）。手工构造 `Config` 直接调
/// `CustomWords::build` 的测试必须先 `normalized()`，否则旧 `""` 键不生效。
fn switch_key(label: &str) -> &str {
    if label.is_empty() {
        "TERM"
    } else {
        label
    }
}

/// 构建期 / 匹配期共用的启用判断。
fn word_enabled_with(
    disabled_labels: &std::collections::HashSet<String>,
    disabled_words: &std::collections::HashMap<String, std::collections::HashSet<String>>,
    word: &str,
    label: &str,
) -> bool {
    let key = switch_key(label);
    if disabled_labels.contains(key) {
        return false;
    }
    if let Some(set) = disabled_words.get(key) {
        if set.contains(word) {
            return false;
        }
    }
    true
}

impl CustomWords {
    pub fn build(cfg: &Config) -> Self {
        // 禁用集合先算出来：**构建期**就把禁用词剔掉，而不是等匹配期 `continue`。
        // 匹配期过滤有两个坑（均已实测）：
        //   1) `re:` 正则词走的是另一条通道，匹配期判断漏掉就永远不生效；
        //   2) AhoCorasick 的 LeftmostLongest 会先消费禁用长词，`continue` 之后
        //      无法回退去匹配同位置的启用短词 —— 禁用 `FooBar` 会让 `Foo` 在
        //      "FooBar" 里彻底失效（禁用词遮挡启用词）。
        // 构建期过滤后，patterns / ac / lower_index / single_or_whole / regex_words
        // 全部来自同一份「启用中的词」，索引天然对齐。
        let disabled_labels: std::collections::HashSet<String> =
            cfg.mask.sensitive_disabled.iter().cloned().collect();
        let disabled_words: std::collections::HashMap<String, std::collections::HashSet<String>> =
            cfg.mask
                .sensitive_word_disabled
                .iter()
                .map(|(label, words)| (label.clone(), words.iter().cloned().collect()))
                .collect();
        let mut words: Vec<(String, String)> = cfg
            .mask
            .custom_words
            .iter()
            .map(|(w, l)| (w.clone(), l.clone()))
            .filter(|(w, _)| !w.is_empty() && w.chars().count() <= 200)
            .filter(|(w, l)| word_enabled_with(&disabled_labels, &disabled_words, w, l))
            .collect();
        // 长词优先
        words.sort_by(|a, b| {
            b.0.chars()
                .count()
                .cmp(&a.0.chars().count())
                .then(a.0.cmp(&b.0))
        });
        let patterns: Vec<String> = words.iter().map(|(w, _)| w.clone()).collect();
        let ac = if patterns.is_empty() {
            None
        } else {
            AhoCorasick::builder()
                .ascii_case_insensitive(true) // IGNORECASE
                // 长词优先（对齐 Python `_custom_words_sorted` 的「同一位置长词先命中」）
                .match_kind(aho_corasick::MatchKind::LeftmostLongest)
                .build(&patterns)
                .ok()
        };
        let mut regex_words = Vec::new();
        for (w, l) in &words {
            if let Some(pat) = w.strip_prefix("re:") {
                let compiled = match regex::Regex::new(pat) {
                    Ok(r) => CompiledUserRegex::Linear(r),
                    Err(_) => match fancy_regex::Regex::new(pat) {
                        Ok(f) => CompiledUserRegex::Fancy(f),
                        Err(_) => continue, // 坏词跳过，不阻断其他词
                    },
                };
                regex_words.push(RegexWord {
                    raw: w.clone(),
                    pattern: pat.to_string(),
                    label: l.clone(),
                    source: RegexSource::CustomWord,
                    compiled,
                });
            }
        }
        // 配置里的自定义正则（{name, pattern}）：与 `re:` 词同一通道，
        // label 取自 name（非法字符经 safe_label 归一）。
        for cr in &cfg.mask.custom_regexes {
            if cr.pattern.trim().is_empty() {
                continue;
            }
            let label = crate::mask::placeholder::safe_label(if cr.name.trim().is_empty() {
                "CUSTOM"
            } else {
                cr.name.trim()
            });
            let compiled = match regex::Regex::new(&cr.pattern) {
                Ok(r) => CompiledUserRegex::Linear(r),
                Err(_) => match fancy_regex::Regex::new(&cr.pattern) {
                    Ok(f) => CompiledUserRegex::Fancy(f),
                    Err(e) => {
                        tracing::warn!(
                            name = %cr.name,
                            pattern = %cr.pattern,
                            error = %e,
                            "自定义正则编译失败，已跳过"
                        );
                        continue;
                    }
                },
            };
            regex_words.push(RegexWord {
                raw: cr.name.clone(),
                pattern: cr.pattern.clone(),
                label,
                source: RegexSource::CustomRegex,
                compiled,
            });
        }
        // 需要加边界的词：① 单字词（防「密」吃掉「密码」）
        //               ② 用户显式开启整词匹配的词（`sensitive_word_whole`）
        // 边界类分档对齐 Python：单字词含 CJK（「密」不应命中「密码」），
        // 整词开关不含 CJK（汉字之间本无词边界，含了等于永��命中）。
        let single_set: std::collections::HashSet<String> = words
            .iter()
            .filter(|(w, _)| w.chars().count() == 1)
            .map(|(w, _)| w.clone())
            .collect();
        let whole_set: std::collections::HashSet<String> = cfg
            .mask
            .sensitive_word_whole
            .iter()
            .map(|s| s.to_lowercase())
            .collect();
        let mut boundary_set = single_set;
        for (w, _) in &words {
            if whole_set.contains(&w.to_lowercase()) {
                boundary_set.insert(w.clone());
            }
        }
        let single_or_whole = boundary_set;
        let mut lower_index = std::collections::HashMap::with_capacity(words.len());
        for (i, (w, _)) in words.iter().enumerate() {
            lower_index.entry(w.to_lowercase()).or_insert(i);
        }
        let this = Self {
            words,
            lower_index,
            ac,
            single_or_whole,
            regex_words,
            disabled_labels,
            disabled_words,
        };
        // 播种自定义词的确定性占位符（对齐 Python `_sync_custom_word_mappings`）：
        // 自定义词原文就在 config.json 里，不存在反推风险；需要跨重启稳定，
        // 否则长任务里历史消息的 {{TERM_xxx}} 还原不回来。
        // 由调用方（AppState）在拿到 store 后调用 register_custom_words，
        // 这里只负责提供 enabled 词表。
        this
    }

    /// 启用中的自定义词（供播种调用）。
    pub fn enabled_words(&self) -> Vec<(String, String)> {
        self.words
            .iter()
            .filter(|(w, l)| self.word_enabled(w, l))
            .cloned()
            .collect()
    }

    /// 在给定会话存储上播种确定性映射。
    pub fn register_words(&self, store: &SessionStore) {
        store.seed_custom_words(&self.enabled_words());
    }

    /// 该词是否启用。
    ///
    /// 单键查表的前提是开关表已规范化（`Config::normalized()` 把空串键折成
    /// `TERM`）；拿手工构造、未 normalized 的 `Config` 调 `build` 的测试必须先
    /// `normalized()`，否则旧的 `""` 键不生效。
    pub fn word_enabled(&self, word: &str, label: &str) -> bool {
        word_enabled_with(&self.disabled_labels, &self.disabled_words, word, label)
    }
}

// ---------------------------------------------------------------------------
// 多模态 blob 策略镜像
// ---------------------------------------------------------------------------

/// 响应侧（`restore_final`）与无 Config 的调用点使用的策略镜像。
///
/// 为什么需要：还原链路（`restore_tree` → `restore_final`）没有 `Config` 参数，
/// 若在 `restore_final` 里硬编码默认策略，`mask.multimodal_blob` 的 `off` /
/// `data_uri` / 自定义阈值在响应侧就完全不生效 —— 与「off 完全退回旧行为」
/// 的文档承诺矛盾。这里用三个原子量与 `ConfigCenter` 同步（热更新即时生效，
/// 热路径零锁）。
static BLOB_ENABLED: AtomicBool = AtomicBool::new(true);
static BLOB_MODE: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(2);
static BLOB_MIN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(8192);

/// 由 `ConfigCenter` 在加载/热更新时调用。
pub fn set_blob_policy(c: &crate::config::MultimodalBlobConfig) {
    BLOB_ENABLED.store(c.enabled, Ordering::Release);
    let mode = match c.mode {
        BlobMode::Off => 0u8,
        BlobMode::DataUri => 1u8,
        BlobMode::Auto => 2u8,
    };
    BLOB_MODE.store(mode, Ordering::Release);
    BLOB_MIN.store(
        c.min_base64_bytes.clamp(1024, 8 * 1024 * 1024) as u64,
        Ordering::Release,
    );
}

/// 当前 blob 策略（原子读取，供响应侧使用）。
pub fn current_blob_policy() -> super::blob::BlobPolicy {
    let mode = match BLOB_MODE.load(Ordering::Acquire) {
        0 => BlobMode::Off,
        1 => BlobMode::DataUri,
        _ => BlobMode::Auto,
    };
    super::blob::BlobPolicy {
        enabled: BLOB_ENABLED.load(Ordering::Acquire),
        mode,
        min_base64_bytes: BLOB_MIN.load(Ordering::Acquire) as usize,
    }
}

// ---------------------------------------------------------------------------
// mask
// ---------------------------------------------------------------------------

/// 一次替换产生的 edit（占位符替换坐标，供响应侧 PII 扫描等使用）。
pub struct Edit {
    pub start: usize,
    pub end: usize,
    pub token: String,
}

/// mask 上下文：一次请求级管线共享。
/// 规则命中后的处置方式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Policy {
    /// 正常脱敏。
    Mask,
    /// 只告警、不改写（原文上行）。
    Warn,
    /// 照常脱敏，但请求最终拒绝转发。
    Block,
    /// 整值白名单命中：不改写、不登记映射。
    Allow,
}

/// 一次请求内的规则动作结果，由 `MaskCtx` 聚合，事件侧取走即可。
#[derive(Debug, Default, Clone)]
pub struct MaskOutcome {
    /// warn 命中次数（按出现次数计，对齐原版 `_hit` 调用次数）。
    pub warned: usize,
    pub warned_labels: std::collections::BTreeSet<String>,
    pub blocked_labels: std::collections::BTreeSet<String>,
}

impl MaskOutcome {
    /// 合并 blob 回退重跑的第二次结果。
    ///
    /// warn 计数取 max 而不是相加：两次跑的是**同一逻辑请求**，Warn 不改写文本，
    /// 直接相加会让同一命中翻倍；blocked/warned 标签取并集（两次都可能命中）。
    pub fn merge_retry(&mut self, other: MaskOutcome) {
        self.warned = self.warned.max(other.warned);
        self.warned_labels.extend(other.warned_labels);
        self.blocked_labels.extend(other.blocked_labels);
    }
}

pub struct MaskCtx<'a> {
    pub cfg: &'a Config,
    pub store: &'a SessionStore,
    pub sid: String,
    pub custom: &'a CustomWords,
    /// 规则三态查表（只含规整后的有效项）。
    rule_actions: std::collections::HashMap<String, Policy>,
    /// 整值白名单（已 trim + lowercase）。
    allow_set: std::collections::HashSet<String>,
    /// 请求级动作结果。
    outcome: Mutex<MaskOutcome>,
    /// 多模态/编码载荷跳过策略（C 方案外置之后的兜底：短 data URI、响应侧等）
    pub blob: super::blob::BlobPolicy,
    /// 本请求由 `blob::extract` 注入的 token 集合。
    ///
    /// `mask_tree` 会**原样跳过**这些字符串：token 只含 `[a-z0-9-]`，若被
    /// 多字符自定义词（无边界匹配）或未来新增规则命中，`reinject` 就找不到
    /// token，会把半成品发给上游。集合由 handler 注入，客户端无法预知
    /// 随机 nonce，因此不存在「伪造 token 绕过扫描」的入口。
    blob_tokens: std::collections::HashSet<String>,
    /// JSON 文本字段（arguments/partial_json）内层脱敏后，整串的
    /// 「原文 → 脱敏后文本」映射。只用于字节级 splice，不进会话映射表
    /// （整串不是敏感值，不能落库为占位符映射）。
    splice_extra: std::sync::Mutex<std::collections::HashMap<String, String>>,
    /// 前缀规则正则：**构造时预编译一次**。
    /// 早期在每个字符串叶子都重算（join 前缀数组 + 取锁 + clone），
    /// 实测 3000 条消息的请求里这一项就占 10ms。
    prefix_rx: Option<regex::Regex>,
}

impl<'a> MaskCtx<'a> {
    pub fn new(
        cfg: &'a Config,
        store: &'a SessionStore,
        sid: String,
        custom: &'a CustomWords,
    ) -> Self {
        let prefix_rx = prefix_regex(&cfg.mask.secret_prefixes);
        let mut rule_actions = std::collections::HashMap::new();
        for (label, action) in &cfg.mask.rule_actions {
            let label = label.trim().to_ascii_uppercase();
            let action = action.trim().to_ascii_lowercase();
            let policy = match action.as_str() {
                "warn" if !is_credential_label(&label) => Policy::Warn,
                "block" => Policy::Block,
                _ => Policy::Mask,
            };
            if policy != Policy::Mask {
                rule_actions.insert(label, policy);
            }
        }
        let allow_set = cfg
            .mask
            .allow_values
            .iter()
            .map(|v| v.trim().to_lowercase())
            .collect();
        Self {
            cfg,
            store,
            sid,
            custom,
            rule_actions,
            allow_set,
            outcome: Mutex::new(MaskOutcome::default()),
            blob: super::blob::BlobPolicy::from_config(&cfg.mask.multimodal_blob),
            blob_tokens: std::collections::HashSet::new(),
            splice_extra: std::sync::Mutex::new(std::collections::HashMap::new()),
            prefix_rx,
        }
    }

    /// 取走本请求累积的规则动作结果（warn/block 计数与标签）。
    pub fn take_outcome(&self) -> MaskOutcome {
        match self.outcome.lock() {
            Ok(mut g) => std::mem::take(&mut *g),
            Err(_) => MaskOutcome::default(),
        }
    }

    /// 命中值的处置判定。allow 优先；warn/block 在此处记账。
    ///
    /// 全默认配置（无三态、无白名单）时直接返回 Mask，零锁零分配。
    fn policy(&self, orig: &str, label: &str) -> Policy {
        if self.rule_actions.is_empty() && self.allow_set.is_empty() {
            return Policy::Mask;
        }
        // 原版教训：空集判断必须在 trim/lowercase 之前（1MB / 9800 命中约 30ms）。
        if !self.allow_set.is_empty() {
            let key = orig.trim().to_lowercase();
            if self.allow_set.contains(&key) {
                return Policy::Allow;
            }
        }
        let Some(action) = self.rule_actions.get(label).copied() else {
            return Policy::Mask;
        };
        match action {
            Policy::Warn => {
                if let Ok(mut o) = self.outcome.lock() {
                    o.warned += 1;
                    o.warned_labels.insert(label.to_string());
                }
                Policy::Warn
            }
            Policy::Block => {
                if let Ok(mut o) = self.outcome.lock() {
                    o.blocked_labels.insert(label.to_string());
                }
                Policy::Block
            }
            _ => Policy::Mask,
        }
    }

    /// 记录 JSON 文本字段内层改写后的整串映射（供 splice 保前缀缓存）。
    pub fn record_splice_pair(&self, orig: String, masked: String) {
        if let Ok(mut m) = self.splice_extra.lock() {
            m.insert(orig, masked);
        }
    }

    /// 取出本请求积累的整串 splice 映射。
    pub fn take_splice_extra(&self) -> std::collections::HashMap<String, String> {
        match self.splice_extra.lock() {
            Ok(mut g) => std::mem::take(&mut *g),
            Err(_) => std::collections::HashMap::new(),
        }
    }

    /// 注入本请求外置的 blob token（防被自定义词/规则改写）。
    pub fn with_blob_tokens<I>(mut self, tokens: I) -> Self
    where
        I: IntoIterator<Item = String>,
    {
        self.blob_tokens = tokens.into_iter().collect();
        self
    }

    /// 是否为外置 token（前缀快速筛选 + 集合精确匹配）。
    pub fn is_blob_token(&self, s: &str) -> bool {
        !self.blob_tokens.is_empty() && s.starts_with("kmb-") && self.blob_tokens.contains(s)
    }

    /// 已在构造期编译好的前缀正则（clone 成本 = Arc 原子加）。
    fn prefix_rx(&self) -> Option<&regex::Regex> {
        self.prefix_rx.as_ref()
    }
}

impl<'a> MaskCtx<'a> {
    /// 纯文本脱敏（对齐 Python mask()）。
    pub fn mask(&self, text: &str) -> String {
        if text.is_empty() {
            return text.to_string();
        }
        // 占用判定用**本实例的** store（与生产一致；测试注入不同 store 时互不干扰）。
        let taken = self.store.token_taken();
        let mut out = text.to_string();
        // 本次 mask 调用命中的原文（用于 last_hits 登记，避免扫全量 fwd）
        let mut hit_acc: std::collections::HashSet<String> = std::collections::HashSet::new();

        // 0. Telegram Bot Token：必须最先整段处理。
        //
        // 为什么不能等到第 3 步：
        //   - 第 1 步前缀规则会先把 secret 里出现的 sk-/ghp_ 片段切成 API_KEY；
        //   - 第 2 步自定义词可能先把 bot_id 换掉，导致 35 位 secret 原样上行；
        //   - 两者都会让本规则再也匹配不到完整 token（block 策略也会失效）。
        // 关闭时零分支：行为与改动前完全一致。
        if rules::rule_enabled("TG_BOT_TOKEN", &self.cfg.mask.builtin_rules) {
            let ph_rx = placeholder::placeholder_rx();
            let mut spans: Vec<(usize, usize, String)> = Vec::new();
            let mut token_of: std::collections::HashMap<String, String> =
                std::collections::HashMap::new();
            // 外层凭据（CONNSTR / SECRET）若严格包含某个 TG token，必须**在这里**
            // 整段处理：让到第 3 步会被第 1 步前缀遍 / 第 2 步自定义词先拆开
            // （占位符会把外层匹配切断，密码前后缀残留、外层 block 不触发）。
            // 收集只做一次（O(规则数 × N)），包含判定走二分，避免 O(T×N)。
            let creds = rules::credential_index(&out, &self.cfg.mask.builtin_rules);
            let mut used_creds: Vec<usize> = Vec::new();
            let mut items: Vec<(usize, usize, &'static str)> = Vec::new();
            for (s, e) in rules::tg_token_spans(&out) {
                match creds.find(s, e) {
                    Some(i) => {
                        if !used_creds.contains(&i) {
                            used_creds.push(i);
                        }
                    }
                    None => items.push((s, e, "TG_BOT_TOKEN")),
                }
            }
            for i in used_creds {
                let c = creds.spans[i];
                items.push((c.start, c.end, c.label));
            }
            items.sort_by_key(|(s, _, _)| *s);
            // 去掉互相重叠的项（splice 要求区间不重叠）：先到者胜。
            let mut kept: Vec<(usize, usize, &'static str)> = Vec::with_capacity(items.len());
            for it in items {
                if kept.last().map(|p| it.0 < p.1).unwrap_or(false) {
                    continue;
                }
                kept.push(it);
            }
            for (s, e, label) in kept {
                let orig = &out[s..e];
                if ph_rx.is_match(orig) {
                    continue;
                }
                // 先策略、后登记：Allow 不登记映射、不计 hit；Block 记 outcome 后照常脱敏。
                match self.policy(orig, label) {
                    Policy::Allow | Policy::Warn => continue,
                    Policy::Block | Policy::Mask => {}
                }
                if !token_of.contains_key(orig) {
                    let token = {
                        if self.store.get(&self.sid).is_none() {
                            self.store.new_session(&self.sid);
                        }
                        let mut session = self.store.get_mut(&self.sid).unwrap();
                        self.store.remember(&mut session, orig, label, &taken);
                        session.fwd.get(orig).cloned().unwrap_or_default()
                    };
                    if token.is_empty() {
                        continue;
                    }
                    token_of.insert(orig.to_string(), token);
                }
                if let Some(tok) = token_of.get(orig) {
                    spans.push((s, e, tok.clone()));
                }
            }
            if !spans.is_empty() {
                hit_acc.extend(token_of.into_keys());
                out = splice_spans(&out, &spans);
            }
        }

        // 1. 前缀规则
        if rules::rule_enabled("API_KEY", &self.cfg.mask.builtin_rules) {
            if let Some(rx) = self.prefix_rx().cloned() {
                let mut spans: Vec<(usize, usize, String)> = Vec::new();
                let mut token_of: std::collections::HashMap<&str, String> =
                    std::collections::HashMap::new();
                let ph_rx = placeholder::placeholder_rx();
                // 命中区间的边界判定（左边界 + FIDO 特例）统一走 `prefix_match_spans`，
                // 与日志清洗共用一套语义，避免两边漂移。
                for (s, e) in prefix_match_spans(&out, &rx, &self.cfg.mask.secret_prefixes) {
                    let slice = &out[s..e];
                    if ph_rx.is_match(slice) {
                        continue;
                    }
                    let orig = slice;
                    match self.policy(orig, "API_KEY") {
                        Policy::Allow | Policy::Warn => continue,
                        Policy::Block | Policy::Mask => {}
                    }
                    if !token_of.contains_key(orig) {
                        let token = {
                            if self.store.get(&self.sid).is_none() {
                                self.store.new_session(&self.sid);
                            }
                            let mut session = self.store.get_mut(&self.sid).unwrap();
                            self.store.remember(&mut session, orig, "API_KEY", &taken);
                            session.fwd.get(orig).cloned().unwrap_or_default()
                        };
                        if token.is_empty() {
                            continue;
                        }
                        token_of.insert(orig, token);
                    }
                    if let Some(tok) = token_of.get(orig) {
                        spans.push((s, e, tok.clone()));
                    }
                }
                if !spans.is_empty() {
                    hit_acc.extend(token_of.into_keys().map(str::to_string));
                    out = splice_spans(&out, &spans);
                }
            }
        }

        // 2. 自定义词（单趟 aho-corasick + 正则词）
        {
            let (masked, custom_hits) = self.mask_custom_words(&out, &taken);
            out = masked;
            hit_acc.extend(custom_hits);
        }

        // 3. 内置规则（顺序敏感：CONNSTR 在 EMAIL 前）
        //
        // 性能：先用 RegexSet 单趟预筛出「有候选匹配的规则」，再逐条精细处理。
        // 逐条 captures_iter 在长会话（每轮上千条小消息）上开销显著。
        // 跨规则豁免集（CONNSTR 否决 → EMAIL 跳过）。
        //
        // 存**匹配到的原文片段**而不是 `(start, end)` 坐标：
        // 每条规则命中后会 `splice_spans` 改写 `out`（占位符长度 ≠ 原文），
        // 于是后继规则的坐标空间已偏移 —— 早期用坐标记录，一旦 CONNSTR 在同
        // 一次调用里既命中了又否决了（先 splice 移位、后用旧坐标比对），
        // 豁免判定就会错位。改用**文本区间重叠判定**（`rules::overlaps`）
        // 后与坐标无关。
        //
        // 性能：被否决的 CONNSTR 上限 512 条、每条都很短；仅 EMAIL 会查它。
        let mut exempt_conn: Vec<String> = Vec::new();
        let candidate: std::collections::HashSet<usize> =
            rules::candidate_rule_indices(&out).into_iter().collect();
        for (rule_idx, rule) in RULES.iter().enumerate() {
            if !candidate.contains(&rule_idx) {
                continue;
            }
            if !rules::rule_enabled(rule.label, &self.cfg.mask.builtin_rules) {
                continue;
            }
            if !rule.may_hit(&out) {
                continue;
            }
            // 占位符防污染（对齐 Python `_mask_excluding_placeholders_ed`）：
            // 本规则不得改写**已有占位符**的片段。此前只靠「占位符字符集恰好
            // 不命中各规则正则」侥幸，新加规则随时可能打破（例如 hex 类匹配会
            // 劈开旧 hex 后缀的占位符）。
            //
            // 用**只前进的惰性游标**：匹配与占位符都按起点升序，游标单调推进即可，
            // 整体 O(匹配数 + 占位符数)。切勿先 collect 成 Vec 再每个匹配线性比对
            // —— 那是 O(m×p)，长会话（600KB / 2.4 万个占位符）会直接超时。
            let ph_hay: &str = if out.contains("{{") { &out } else { "" };
            let mut ph_iter = placeholder::placeholder_rx().find_iter(ph_hay);
            let mut ph_cur: Option<(usize, usize)> = ph_iter.next().map(|m| (m.start(), m.end()));
            // 单趟完成「校验 + 去重 + 定位」：一次 captures_iter 同时拿到
            // 原文集合与替换区间，避免早期实现的「先收集再 replace_unique」
            // 二次全文扫描（长会话下这是主要开销之一）。
            //
            // 去重必须 O(1)：早期用 `Vec::contains(&orig.to_string())` 是 O(n²)
            // 且每次匹配都分配 String（EMAIL 2000 匹配 → 200 万次分配，
            // 实测 297KB 单叶子从 ~5ms 劣化到 231ms）。
            let mut spans: Vec<(usize, usize, String)> = Vec::new();
            // orig → token：首次出现时取（或签发）占位符，**后续每处出现都要替换**
            // （早期版本用 HashSet 去重后 `continue`，导致同一原文的第二处起
            //  完全没被替换 —— 手机号泄漏的回归根因）。
            let mut token_of: std::collections::HashMap<&str, String> =
                std::collections::HashMap::new();
            let mut matched_any = false;
            let nested = rules::NestedFields::collect(
                rule.label,
                &out,
                &self.cfg.mask.builtin_rules,
                rules::CheckOptions {
                    ipv4_skip_net_broadcast: self.cfg.mask.ipv4_skip_net_broadcast,
                },
            );
            for (caps, mut range) in rule.candidates(&out) {
                let m0 = caps.get(0).unwrap();
                // 惰性游标：跳过完全落在当前匹配之前的占位符（两者均升序）
                while let Some((_, pe)) = ph_cur {
                    if pe <= m0.start() {
                        ph_cur = ph_iter.next().map(|m| (m.start(), m.end()));
                    } else {
                        break;
                    }
                }
                if let Some((ps, pe)) = ph_cur {
                    if m0.start() < pe && m0.end() > ps {
                        continue; // 与已有占位符重叠 → 跳过
                    }
                }
                let m = caps.get(rule.value_group).unwrap_or(m0);
                let orig = m.as_str();
                // 边界 Check（D7 下沉的环视）
                if !rule.checks.iter().all(|chk| chk(&out, m0, &caps)) {
                    continue;
                }
                // 语义校验
                if !rules::semantic_check_with(
                    rule.label,
                    orig,
                    &out,
                    m0,
                    &caps,
                    rules::CheckOptions {
                        ipv4_skip_net_broadcast: self.cfg.mask.ipv4_skip_net_broadcast,
                    },
                ) {
                    // CONNSTR 被否决 → 记下「匹配串 + authority 尾部」作为 EMAIL 的
                    // 豁免区（该段不会被替换，后续规则看到的仍是同一段文本）。
                    if rule.exempt_on_reject && exempt_conn.len() < 512 {
                        exempt_conn.push(rules::connstr_exempt_text(&out, m0));
                    }
                    continue;
                }
                // EMAIL 落入被否决 CONNSTR 的 userinfo/authority → 跳过。
                // 只做双向包含；1 字节前后缀相似度会误豁免无关邮箱。
                if rule.avoid_exempt
                    && exempt_conn
                        .iter()
                        .any(|s| s.contains(m0.as_str()) || m0.as_str().contains(s))
                {
                    continue;
                }
                let policy_value = &out[range.clone()];
                match self.policy(policy_value, rule.label) {
                    Policy::Allow | Policy::Warn => continue,
                    Policy::Block | Policy::Mask => {}
                }
                nested.expand(&mut range, |label, span| {
                    self.policy(&out[span.clone()], label);
                });
                let orig = &out[range.clone()];
                // 首次出现时取（或签发）占位符；复用已有映射
                if !token_of.contains_key(orig) {
                    let token = {
                        if self.store.get(&self.sid).is_none() {
                            self.store.new_session(&self.sid);
                        }
                        let mut session = self.store.get_mut(&self.sid).unwrap();
                        let reused = self.store.remember(&mut session, orig, rule.label, &taken);
                        if reused {
                            session.reused_count += 1;
                        }
                        session.fwd.get(orig).cloned().unwrap_or_default()
                    };
                    if token.is_empty() {
                        continue;
                    }
                    token_of.insert(orig, token);
                }
                let token = token_of.get(orig).cloned().unwrap_or_default();
                if token.is_empty() {
                    continue;
                }
                matched_any = true;
                spans.push((range.start, range.end, token));
            }
            if matched_any {
                hit_acc.extend(token_of.into_keys().map(str::to_string));
                out = splice_spans(&out, &spans);
            }
        }

        // 4. 会话登记 last_hits（跨叶子累积）
        //
        // 只登记**本次 mask 调用新签发/命中的原文**，不能扫全量 fwd：
        // 早期实现每次 mask() 都克隆整个 fwd 键集（长会话 fwd 可达数千条），
        // 于是「一个请求几千条消息」变成 O(消息数 × fwd 数) 的平方级开销。
        // 命中集合已由 replace_unique / mask_custom_words 维护在 hit_acc 中。
        if !hit_acc.is_empty() {
            if let Some(mut s) = self.store.get_mut(&self.sid) {
                for orig in hit_acc {
                    let is_new = !s.fwd.contains_key(&orig);
                    s.last_hits.insert(orig.clone());
                    if is_new {
                        s.new_orig.insert(orig);
                    }
                }
            }
        }
        out
    }

    /// 对单条规则的唯一原文批量替换（对齐 `_mask_excluding_placeholders_ed` +
    /// `dict.fromkeys` 去重语义）。
    #[allow(clippy::too_many_arguments)]
    fn replace_unique(
        &self,
        text: &str,
        rx: &regex::Regex,
        value_group: usize,
        unique_origs: &[String],
        label: &str,
        taken: &dyn Fn(&str, &str) -> bool,
    ) -> String {
        use std::collections::HashMap;
        // 建立 orig → token 映射（复用表决定 token）
        let mut repl_map: HashMap<String, String> = HashMap::new();
        {
            if self.store.get(&self.sid).is_none() {
                self.store.new_session(&self.sid);
            }
            let mut session = self.store.get_mut(&self.sid).unwrap();
            for orig in unique_origs {
                if repl_map.contains_key(orig) {
                    continue;
                }
                let reused = self.store.remember(&mut session, orig, label, taken);
                let token = session.fwd.get(orig).cloned().unwrap_or_default();
                if reused {
                    // 记录到 session.suffix_reused 诊断
                }
                if !token.is_empty() {
                    repl_map.insert(orig.clone(), token);
                }
            }
        }
        if repl_map.is_empty() {
            return text.to_string();
        }
        // 单趟替换：跳过已有占位符片段（finditer 顺序，不重叠）
        let mut out = String::with_capacity(text.len() + 64);
        let mut last = 0usize;
        let placeholder_rx = placeholder::placeholder_rx();
        // 占位符区间已按 start 升序；用二分定位，避免 O(命中数 × 占位符数)
        let placeholders: Vec<(usize, usize)> = placeholder_rx
            .find_iter(text)
            .map(|m| (m.start(), m.end()))
            .collect();
        for caps in rx.captures_iter(text) {
            let m0 = caps.get(0).unwrap();
            let m = caps.get(value_group).unwrap_or(m0);
            let orig = m.as_str();
            let Some(token) = repl_map.get(orig) else {
                continue;
            };
            // 跳过落在已有占位符内的命中（二分：找到 start <= m0.start() 的最后一个区间）
            if overlaps_any(&placeholders, m0.start(), m0.end()) {
                continue;
            }
            if m0.start() < last {
                continue; // 重叠（不该发生，防御）
            }
            out.push_str(&text[last..m0.start()]);
            if value_group == 0 {
                out.push_str(token);
            } else {
                // value_group > 0：替换捕获组区间、保留匹配其余文本
                let gs = m0.start() + (m.start() - m0.start());
                let ge = m0.start() + (m.end() - m0.start());
                out.push_str(&text[m0.start()..gs]);
                out.push_str(token);
                out.push_str(&text[ge..m0.end()]);
            }
            last = m0.end();
        }
        out.push_str(&text[last..]);
        out
    }

    /// 自定义词替换。返回 (替换后文本, 本次命中的原文集合)。
    fn mask_custom_words(
        &self,
        text: &str,
        taken: &dyn Fn(&str, &str) -> bool,
    ) -> (String, std::collections::HashSet<String>) {
        let mut out = text.to_string();
        let mut hits: std::collections::HashSet<String> = std::collections::HashSet::new();
        // 2a. aho-corasick 单趟
        if let Some(ac) = &self.custom.ac {
            let placeholder_rx = placeholder::placeholder_rx();
            // 收集所有命中（同位置长词优先：AhoCorasick 最长匹配模式）
            let mut repl: std::collections::HashMap<usize, (usize, String, String)> =
                std::collections::HashMap::new(); // start -> (end, word_key, token)
            let placeholders: Vec<(usize, usize)> = placeholder_rx
                .find_iter(&out)
                .map(|m| (m.start(), m.end()))
                .collect();
            for mat in ac.find_iter(&out) {
                let word = &self.custom.words[mat.pattern().as_usize()].0;
                let label = self.custom.words[mat.pattern().as_usize()].1.clone();
                if !self.custom.word_enabled(word, &label) {
                    continue;
                }
                // 边界词：① 单字词（防「密」吃掉「密码」）
                //         ② 用户开启整词匹配的词（`sensitive_word_whole`，防 Acme 命中 AcmeCorp）
                // 边界类分档对齐 Python：单字词含 CJK；整词开关**不���** CJK
                // （汉字之间本无词边界，纳入就等于永不命中）。
                if self.custom.single_or_whole.contains(word) {
                    let is_single = word.chars().count() == 1;
                    let before = out[..mat.start()].chars().next_back();
                    let after = out[mat.end()..].chars().next();
                    let is_wordish = |c: Option<char>| {
                        c.map(|c| {
                            let ascii = c.is_ascii_alphanumeric() || c == '_';
                            let cjk = is_single && ('\u{4e00}'..='\u{9fff}').contains(&c);
                            ascii || cjk
                        })
                        .unwrap_or(false)
                    };
                    if is_wordish(before) || is_wordish(after) {
                        continue;
                    }
                }
                let (s, e) = (mat.start(), mat.end());
                if overlaps_any(&placeholders, s, e) {
                    continue;
                }
                if let Some((pe, _, _)) = repl.get(&s) {
                    if *pe >= e {
                        continue; // 已有更长命中
                    }
                }
                // 找原文 key（大小写归一 → O(1) 查预建索引）
                let matched = &out[s..e];
                let word_key = self
                    .custom
                    .lower_index
                    .get(&matched.to_lowercase())
                    .map(|&i| self.custom.words[i].0.clone())
                    .unwrap_or_else(|| matched.to_string());
                match self.policy(&word_key, &label) {
                    Policy::Allow | Policy::Warn => continue,
                    Policy::Block | Policy::Mask => {}
                }
                // 登记会话映射
                let token = {
                    if self.store.get(&self.sid).is_none() {
                        self.store.new_session(&self.sid);
                    }
                    let mut session = self.store.get_mut(&self.sid).unwrap();
                    self.store.remember(&mut session, &word_key, &label, taken);
                    session.fwd.get(&word_key).cloned().unwrap_or_default()
                };
                // 与其它三条路径一致：签发失败（空 token）时保留原文，
                // 绝不能把敏感词替换成空串（内容破坏比漏遮更难排查）。
                if token.is_empty() {
                    continue;
                }
                hits.insert(word_key.clone());
                repl.insert(s, (e, word_key, token));
            }
            if !repl.is_empty() {
                let mut new_out = String::with_capacity(out.len() + 32);
                let mut i = 0usize;
                while i < out.len() {
                    if let Some((e, _, token)) = repl.get(&i) {
                        new_out.push_str(token);
                        i = *e;
                    } else {
                        let ch = out[i..].chars().next().unwrap();
                        new_out.push(ch);
                        i += ch.len_utf8();
                    }
                }
                out = new_out;
            }
        }
        // 2b. 正则词（re: 前缀词 + 配置级 custom_regexes）
        for rw in &self.custom.regex_words {
            // 构建期已把禁用词剔出词表；这里再判一次是防御（防止将来有人绕过
            // build 直接构造 CustomWords）。配置级正则没有开关，不受影响。
            if rw.source == RegexSource::CustomWord && !self.custom.word_enabled(&rw.raw, &rw.label)
            {
                continue;
            }
            let label = &rw.label;
            match &rw.compiled {
                CompiledUserRegex::Linear(rx) => {
                    let origs: Vec<String> = rx
                        .find_iter(&out)
                        .filter_map(|m| {
                            let orig = m.as_str().to_string();
                            match self.policy(&orig, label) {
                                Policy::Allow | Policy::Warn => None,
                                Policy::Block | Policy::Mask => Some(orig),
                            }
                        })
                        .collect();
                    if !origs.is_empty() {
                        out = self.replace_unique(&out, rx, 0, &origs, label, taken);
                        hits.extend(origs.iter().cloned());
                    }
                }
                CompiledUserRegex::Fancy(f) => {
                    // fancy 通道：收集带坐标的命中，先过占位符守卫，再按区间替换。
                    // 不能直接 `out.replace`：既会改写已有 `{{…}}` 内部，也会在
                    // 同一原文多处出现时产生二次方开销。
                    let placeholders: Vec<(usize, usize)> = placeholder::placeholder_rx()
                        .find_iter(&out)
                        .map(|m| (m.start(), m.end()))
                        .collect();
                    let mut matches: Vec<(usize, usize, String)> = Vec::new();
                    for m in f.find_iter(&out) {
                        let Ok(mm) = m else { continue };
                        let orig = mm.as_str().to_string();
                        if overlaps_any(&placeholders, mm.start(), mm.end()) {
                            continue;
                        }
                        match self.policy(&orig, label) {
                            Policy::Allow | Policy::Warn => continue,
                            Policy::Block | Policy::Mask => {}
                        }
                        matches.push((mm.start(), mm.end(), orig));
                    }
                    if matches.is_empty() {
                        continue;
                    }
                    let mut token_of: std::collections::HashMap<String, String> =
                        std::collections::HashMap::new();
                    let mut spans: Vec<(usize, usize, String)> = Vec::new();
                    for (s, e, orig) in matches {
                        if !token_of.contains_key(&orig) {
                            if self.store.get(&self.sid).is_none() {
                                self.store.new_session(&self.sid);
                            }
                            let token = {
                                let mut session = self.store.get_mut(&self.sid).unwrap();
                                self.store.remember(&mut session, &orig, label, taken);
                                session.fwd.get(&orig).cloned().unwrap_or_default()
                            };
                            if token.is_empty() {
                                continue;
                            }
                            token_of.insert(orig.clone(), token);
                        }
                        if let Some(token) = token_of.get(&orig) {
                            spans.push((s, e, token.clone()));
                        }
                    }
                    if !spans.is_empty() {
                        hits.extend(token_of.into_keys());
                        out = splice_spans(&out, &spans);
                    }
                }
            }
        }
        (out, hits)
    }

    /// 登记历史遗留占位符进本会话（对齐 `_seed_known`）。
    pub fn seed_known(&self, text: &str) {
        let rx = placeholder::placeholder_rx();
        let now = crate::store::events::now_secs();
        for m in rx.find_iter(text) {
            let token = m.as_str();
            if self.store.get(&self.sid).is_none() {
                self.store.new_session(&self.sid);
            }
            let mut session = self.store.get_mut(&self.sid).unwrap();
            if session.rev.contains_key(token) {
                continue;
            }
            if let Some(rec) = self.store.recent_rev.get(token) {
                if now - rec.ts <= self.store.recent_ttl() as f64 {
                    session.rev.insert(token.to_string(), rec.token.clone());
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// restore
// ---------------------------------------------------------------------------

/// restore 结果统计（供事件记录）。
#[derive(Default, Debug, Clone)]
pub struct RestoreStats {
    pub restored: u64,
    pub unresolved: u64,
    pub degraded: u64,
    pub samples: Vec<String>,
}

impl RestoreStats {
    /// 合并一次子还原的统计（流式逐帧 / 逐事件聚合用）。
    ///
    /// ⚠️ `samples` 必须一起合并：只累加计数的写法会让流式响应永远拿不到
    /// 未还原样本，控制台只能显示「未还原 N 处」却看不到具体字符串 ——
    /// 排查时无法区分真泄漏与幻占位符误报（真机踩过）。
    pub fn merge(&mut self, other: &RestoreStats) {
        self.restored += other.restored;
        self.unresolved += other.unresolved;
        self.degraded += other.degraded;
        for s in &other.samples {
            if self.samples.len() < 5 && !self.samples.contains(s) {
                self.samples.push(s.clone());
            }
        }
    }
}

/// 还原文本（对齐 Python restore() final=True 形态；流式扣留在 M7 stream 模块）。
pub fn restore_final(
    text: &str,
    sid: &str,
    escape: bool,
    store: &SessionStore,
    stats: &mut RestoreStats,
) -> String {
    // 多模态/编码载荷：base64 里不可能有本网关签发的占位符，直接跳过还原。
    // 这同时修掉一个性能坑：base64url 含 `_` 会绕过下面的早退，进三轮正则。
    //
    // 策略来自 `ConfigCenter` 同步的原子镜像（`set_blob_policy`），因此
    // `mode=off` / `data_uri` / 自定义阈值在响应侧同样生效。
    if super::blob::is_skippable_str(text, &current_blob_policy()) {
        return text.to_string();
    }
    if !text.contains('_') && !text.contains('{') {
        return text.to_string();
    }
    // 安全门（对齐 Python `restore()`）：会话不存在 → **原样返回，绝不还原**。
    // 还原路径会穿过会话去查全局复用表 `recent_rev`；放行等于让任意自造 sid
    // 都能借复用表把占位符换回原文。
    //
    // 但必须**如实计数**未还原：否则「页面上满屏未还原」在统计里显示为 0
    // （Python 侧 `_count_orphans_without_session` 就是为这个漏报加的）。
    if store.get(sid).is_none() {
        count_orphans_without_session(text, stats);
        return text.to_string();
    }
    let mut out = text.to_string();

    // 第一遍：容错双花括号（含内部空白/大小写改写）
    let braced = placeholder::braced_placeholder_rx();
    out = restore_pass(&out, braced, sid, escape, store, stats, true);

    // 第二遍：转义形态（只在含反斜杠时跑，降开销）
    if out.contains('\\') {
        let escaped = placeholder::escaped_placeholder_rx();
        out = restore_pass_escaped(&out, escaped, sid, escape, store, stats);
    }

    // 第三遍：宽松形态（剥掉花括号/半残）——只认查得到的 token
    if out.contains('_') {
        let loose = placeholder::loose_placeholder_rx();
        out = restore_pass_loose(&out, loose, sid, escape, store, stats);
    }
    out
}

/// 会话不存在时只统计**双花括号**占位符形态的未还原数（绝不还原、绝不猜原文）。
///
/// 与 Python `_count_orphans_without_session` 同口径：只认带花括号（容错内部
/// 空白）的形态，不把正文里普通的 `LABEL_suffix` 标识符算进来。
fn count_orphans_without_session(text: &str, stats: &mut RestoreStats) {
    for m in placeholder::braced_placeholder_rx().find_iter(text) {
        stats.unresolved += 1;
        if stats.samples.len() < 5 && !stats.samples.contains(&m.as_str().to_string()) {
            stats.samples.push(m.as_str().to_string());
        }
    }
}

/// 按替换区间重建文本（区间按捕获顺序升序且不重叠）。
fn splice_spans(text: &str, spans: &[(usize, usize, String)]) -> String {
    if spans.is_empty() {
        return text.to_string();
    }
    let total: usize = spans.iter().map(|(_, _, t)| t.len()).sum();
    let mut out = String::with_capacity(text.len() + total.min(1024));
    let mut last = 0usize;
    for (s, e, tok) in spans {
        if *s < last {
            continue; // 重叠（防御，正常不发生）
        }
        out.push_str(&text[last..*s]);
        out.push_str(tok);
        last = *e;
    }
    out.push_str(&text[last..]);
    out
}

/// 区间 [start,end) 是否落在任一已排序区间内（二分，O(log n)）。
fn overlaps_any(sorted_spans: &[(usize, usize)], start: usize, end: usize) -> bool {
    if sorted_spans.is_empty() {
        return false;
    }
    // 找最后一个 span.start <= start
    let idx = sorted_spans.partition_point(|(s, _)| *s <= start);
    if idx == 0 {
        return false;
    }
    let (ss, se) = sorted_spans[idx - 1];
    start >= ss && end <= se
}

fn json_escape_str(s: &str) -> String {
    // 与 Python json.dumps(orig, ensure_ascii=False)[1:-1] 等价
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn restore_pass(
    text: &str,
    rx: &regex::Regex,
    sid: &str,
    escape: bool,
    store: &SessionStore,
    stats: &mut RestoreStats,
    _strict: bool,
) -> String {
    let mut out = String::with_capacity(text.len());
    let mut last = 0usize;
    for caps in rx.captures_iter(text) {
        let m0 = caps.get(0).unwrap();
        let label_raw = caps.get(1).map(|g| g.as_str()).unwrap_or("");
        let suffix = caps.get(2).map(|g| g.as_str()).unwrap_or("");
        let canon = placeholder::canonicalize(label_raw, suffix);
        let orig = lookup_with_db(store, &canon, sid);
        out.push_str(&text[last..m0.start()]);
        match orig {
            Some(o) => {
                stats.restored += 1;
                if m0.as_str() != canon {
                    stats.degraded += 1;
                }
                out.push_str(&apply_escape(&o, escape));
            }
            None => {
                stats.unresolved += 1;
                if stats.samples.len() < 5 && !stats.samples.contains(&m0.as_str().to_string()) {
                    stats.samples.push(m0.as_str().to_string());
                }
                out.push_str(m0.as_str());
            }
        }
        last = m0.end();
    }
    out.push_str(&text[last..]);
    out
}

fn restore_pass_escaped(
    text: &str,
    rx: &regex::Regex,
    sid: &str,
    escape: bool,
    store: &SessionStore,
    stats: &mut RestoreStats,
) -> String {
    let mut out = String::with_capacity(text.len());
    let mut last = 0usize;
    for caps in rx.captures_iter(text) {
        let m0 = caps.get(0).unwrap();
        let label_raw = caps.get(1).map(|g| g.as_str()).unwrap_or("");
        let suffix = caps.get(2).map(|g| g.as_str()).unwrap_or("");
        let canon = placeholder::canonicalize(label_raw, suffix);
        let orig = lookup_with_db(store, &canon, sid);
        out.push_str(&text[last..m0.start()]);
        match orig {
            Some(o) => {
                stats.restored += 1;
                stats.degraded += 1;
                out.push_str(&apply_escape(&o, escape));
            }
            None => {
                // 只对真·转义形态计数（含反斜杠）
                if m0.as_str().contains('\\') {
                    stats.unresolved += 1;
                    let sample = m0.as_str().to_string();
                    if stats.samples.len() < 5 && !stats.samples.contains(&sample) {
                        stats.samples.push(sample);
                    }
                }
                out.push_str(m0.as_str());
            }
        }
        last = m0.end();
    }
    out.push_str(&text[last..]);
    out
}

fn restore_pass_loose(
    text: &str,
    rx: &regex::Regex,
    sid: &str,
    escape: bool,
    store: &SessionStore,
    stats: &mut RestoreStats,
) -> String {
    let mut out = String::with_capacity(text.len());
    let mut last = 0usize;
    for caps in rx.captures_iter(text) {
        let m0 = caps.get(0).unwrap();
        let whole = m0.as_str();
        if whole.starts_with("{{") && whole.ends_with("}}") {
            continue; // 第一遍已处理
        }
        let tok_body = caps
            .get(1)
            .or_else(|| caps.get(2))
            .map(|g| g.as_str().trim().to_string())
            .unwrap_or_default();
        let canon = format!("{{{{{}}}}}", tok_body);
        let orig = lookup_with_db(store, &canon, sid);
        // 后缀索引是内存里「本网关签发过这个 token」的旁证（会随 TTL/LRU 淘汰、
        // 重启后依赖 warmup 回填）：裸形态（模型把花括号剥掉）也要能靠它救回
        // 调，否则映射一旦过期就永久还原不回来。早期只在带 `{` 时才查索引。
        let real = if orig.is_none() {
            store.suffix_real_token(&canon)
        } else {
            None
        };
        let orig = orig.or_else(|| real.as_ref().and_then(|r| lookup_with_db(store, r, sid)));
        out.push_str(&text[last..m0.start()]);
        match orig {
            Some(o) => {
                stats.restored += 1;
                stats.degraded += 1;
                out.push_str(&apply_escape(&o, escape));
            }
            None => {
                // 前一字符是反斜杠 → 转义块内部片段，不重复计数
                let prev_backslash = m0.start() > 0 && text[..m0.start()].ends_with('\\');
                // 可信度门槛：只有「确实像本网关占位符」的命中才计入 unresolved。
                //
                // * 带花括号的残缺形态：花括号不在 base64 字母表里，随机
                //   ID / 密文几乎不可能伪造，照常计入；
                // * **裸形态**：必须能在全局后缀索引里查到本进程签发过该 token，
                //   否则就是随机内容被宽松正则误判 —— 真机回归：responses 推理
                //   密文 `encrypted_content` 里的 `I9HB_dbJQZg` 被当成占位符，
                //   一个响应里重复 3 次 → 控制台误报「未还原 3 处」。
                //
                // 取舍：后缀索引随 TTL/LRU 与映射同步淘汰；淘汰之后，真实裸
                // token 的漏还原也不再计数 —— 此时已无法与随机内容区分，宁可
                // 不误报。旧版 Python 签发的 hex6 后缀不进索引
                //（`suffix_indexable` 只收纯辅音），同理只在完整 lookup 命中时可见。
                let credible = whole.starts_with('{')
                    || store.suffix_known(&placeholder::token_suffix(&canon));
                if !prev_backslash && credible {
                    stats.unresolved += 1;
                    if stats.samples.len() < 5 && !stats.samples.contains(&whole.to_string()) {
                        stats.samples.push(whole.to_string());
                    }
                }
                out.push_str(whole);
            }
        }
        last = m0.end();
    }
    out.push_str(&text[last..]);
    out
}

fn apply_escape(orig: &str, escape: bool) -> String {
    if escape {
        json_escape_str(orig)
    } else {
        orig.to_string()
    }
}

// 凭据预览转发（供事件层使用）
pub fn preview(orig: &str, label: &str) -> String {
    if is_credential_label(label) {
        super::validators::cred_preview(orig, label)
    } else {
        super::validators::plain_preview(orig)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::mask::session::token_taken;

    fn test_ctx(custom_words: &[(&str, &str)]) -> (Config, SessionStore, CustomWords) {
        let mut cfg = Config::default();
        // 全部规则打开（对齐 Python setUp）
        for k in crate::config::ALL_BUILTIN_RULES {
            cfg.mask.builtin_rules.insert(k.to_string(), true);
        }
        for (w, l) in custom_words {
            cfg.mask.custom_words.insert(w.to_string(), l.to_string());
        }
        let store = SessionStore::new();
        store.new_session("t");
        let custom = CustomWords::build(&cfg);
        (cfg, store, custom)
    }

    fn mask_with(ctx_parts: &(Config, SessionStore, CustomWords), text: &str) -> String {
        let ctx = MaskCtx::new(&ctx_parts.0, &ctx_parts.1, "t".into(), &ctx_parts.2);
        ctx.mask(text)
    }

    fn restore_with(ctx_parts: &(Config, SessionStore, CustomWords), text: &str) -> String {
        let mut stats = RestoreStats::default();
        restore_final(text, "t", false, &ctx_parts.1, &mut stats)
    }

    #[test]
    fn batch1_default_roundtrip() {
        let mut parts = test_ctx(&[]);
        parts.0.mask.builtin_rules = crate::config::default_builtin_rules();
        for text in [
            "+86138-0000-0000",
            "2223 0031 2200 3222",
            "010-20000000EXT123",
            "o'connor@example.com",
        ] {
            let masked = mask_with(&parts, text);
            assert!(masked.starts_with("{{") && masked.ends_with("}}"));
            assert_eq!(restore_with(&parts, &masked), text);
        }
    }

    #[test]
    fn batch3_roundtrip() {
        let parts = test_ctx(&[]);
        for text in ["GB82 WEST 1234 5698 7654 32", "de89 3704 0044 0532 0130 00", "-----BEGIN PGP PRIVATE KEY BLOCK----- sample text sample text -----END PGP PRIVATE KEY BLOCK-----"] {
            let masked=mask_with(&parts,text);
            assert!(masked.starts_with("{{") && masked.ends_with("}}"));
            assert_eq!(restore_with(&parts,&masked),text);
        }
    }

    #[test]
    fn batch3_grouped_iban_preserves_card_action() {
        let mut parts = test_ctx(&[]);
        parts
            .0
            .mask
            .rule_actions
            .insert("CARD".into(), "block".into());
        let iban = "DE95 4111 1111 1111 1111 00";
        let (masked, outcome) = mask_with_outcome(&parts, iban);
        assert!(masked.starts_with("{{IBAN_") && masked.ends_with("}}"));
        assert!(outcome.blocked_labels.contains("CARD"));
        assert_eq!(restore_with(&parts, &masked), iban);
    }

    #[test]
    fn batch2_long_text_roundtrip() {
        let mut parts = test_ctx(&[]);
        parts
            .0
            .mask
            .rule_actions
            .insert("CARD".into(), "warn".into());
        let text =
            "4111111111111111@example.com MAC:aa:bb:cc:dd:ee:ff ip:fd00::1 结束\n".repeat(2000);
        let (masked, outcome) = mask_with_outcome(&parts, &text);
        assert_eq!(outcome.warned, 2000);
        for tag in ["{{EMAIL_", "{{MAC_", "{{IPV6PRIVATE_"] {
            assert_eq!(masked.matches(tag).count(), 2000);
        }
        assert_eq!(restore_with(&parts, &masked), text);
    }

    #[test]
    fn review_grouped_card_keeps_adjacent_columns() {
        let card = "4111 1111 1111 1111";
        for sep in [" ", "-"] {
            let mut parts = test_ctx(&[]);
            parts.0.mask.builtin_rules = crate::config::default_builtin_rules();
            let card = card.replace(' ', sep);
            let row = format!("卡号：{card}{sep}2026");
            let masked = mask_with(&parts, &row);
            assert!(masked.starts_with("卡号：{{CARD_"));
            assert!(masked.ends_with(&format!("}}}}{sep}2026")));
            assert_eq!(restore_with(&parts, &masked), row);
            let leading = format!("3999{sep}{card}");
            let masked = mask_with(&parts, &leading);
            assert!(masked.starts_with(&format!("3999{sep}{{{{CARD_")));
            assert_eq!(restore_with(&parts, &masked), leading);
            // 两个相交的四组候选均通过校验时，不应留下任一端的数字。
            let ambiguous = format!("4008{sep}{card}");
            let masked = mask_with(&parts, &ambiguous);
            assert!(masked.starts_with("{{CARD_") && masked.ends_with("}}"));
            assert_eq!(restore_with(&parts, &masked), ambiguous);
            let pair = format!("{card}{sep}{card}");
            let masked = mask_with(&parts, &pair);
            assert_eq!(masked.matches("{{CARD_").count(), 2);
            assert_eq!(restore_with(&parts, &masked), pair);
            let invalid = "4111 1111 1111 1112 2026".replace(' ', sep);
            assert_eq!(mask_with(&parts, &invalid), invalid);
        }
    }

    #[test]
    fn review_phone_email_overlap_and_independent_phone() {
        let mut parts = test_ctx(&[]);
        parts.0.mask.builtin_rules = crate::config::default_builtin_rules();
        let text = "13812345678@example.com 13812345678";
        let masked = mask_with(&parts, text);
        assert!(masked.starts_with("{{EMAIL_"));
        assert!(!masked.contains("@example.com"));
        assert_eq!(masked.matches("{{PHONE_").count(), 1);
        assert_eq!(restore_with(&parts, &masked), text);
    }

    #[test]
    fn review_partial_phone_email_overlap() {
        let text = "+86 13812345678@example.com";
        let mut parts = test_ctx(&[]);
        parts
            .0
            .mask
            .rule_actions
            .insert("EMAIL".into(), "block".into());
        let (masked, outcome) = mask_with_outcome(&parts, text);
        assert!(outcome.blocked_labels.contains("EMAIL"));
        assert!(masked.starts_with("{{EMAIL_") && masked.ends_with("}}"));
        assert_eq!(restore_with(&parts, &masked), text);
    }

    #[test]
    fn review_phone_policy_on_email_overlap() {
        let email = "13812345678@example.com";
        for label in ["PHONE", "EMAIL"] {
            let mut parts = test_ctx(&[]);
            parts
                .0
                .mask
                .rule_actions
                .insert(label.into(), "block".into());
            let (masked, outcome) = mask_with_outcome(&parts, email);
            assert!(outcome.blocked_labels.contains(label));
            assert!(masked.starts_with("{{EMAIL_"));
            parts
                .0
                .mask
                .rule_actions
                .insert(label.into(), "warn".into());
            let (masked, outcome) = mask_with_outcome(&parts, email);
            assert_eq!(outcome.warned, 1);
            assert!(outcome.warned_labels.contains(label));
            assert!(outcome.blocked_labels.is_empty());
            if label == "EMAIL" {
                assert!(masked.starts_with("{{PHONE_"));
            } else {
                assert!(masked.starts_with("{{EMAIL_"));
            }
        }
        let mut parts = test_ctx(&[]);
        parts.0.mask.builtin_rules.insert("EMAIL".into(), false);
        assert!(mask_with(&parts, email).starts_with("{{PHONE_"));
    }

    #[test]
    fn mask_phone_and_email() {
        let parts = test_ctx(&[]);
        let masked = mask_with(&parts, "电话13812345678 邮箱test@example.com");
        assert!(!masked.contains("13812345678"));
        assert!(!masked.contains("test@example.com"));
        assert_eq!(masked.matches("{{").count(), 2);
        // 还原
        let restored = restore_with(&parts, &masked);
        assert_eq!(restored, "电话13812345678 邮箱test@example.com");
    }

    #[test]
    fn batch4_default_flags_roundtrip() {
        let mut parts = test_ctx(&[]);
        parts.0.mask.builtin_rules = crate::config::default_builtin_rules();
        let text = "ip:fd00::1 240e:1:2:3:4:5:6:: MAC:aa:bb:cc:dd:ee:ff";
        assert_eq!(mask_with(&parts, text), text);

        for label in ["IPV6_PRIVATE", "IPV6_PUBLIC", "MAC"] {
            parts.0.mask.builtin_rules.insert(label.into(), true);
        }
        let masked = mask_with(&parts, text);
        for token_label in ["{{IPV6PRIVATE_", "{{IPV6PUBLIC_", "{{MAC_"] {
            assert!(
                masked.contains(token_label),
                "未识别标签 {token_label}: {masked}"
            );
        }
        assert_eq!(restore_with(&parts, &masked), text);
    }

    fn mask_with_outcome(
        ctx_parts: &(Config, SessionStore, CustomWords),
        text: &str,
    ) -> (String, MaskOutcome) {
        let ctx = MaskCtx::new(&ctx_parts.0, &ctx_parts.1, "t".into(), &ctx_parts.2);
        let out = ctx.mask(text);
        (out, ctx.take_outcome())
    }

    #[test]
    fn batch2_unmasked_parent_actions() {
        for (label, value) in [
            ("CARD", "4111111111111111"),
            ("IBAN", "GB82WEST12345698765432"),
            ("PHONE", "13812345678"),
        ] {
            let mail = format!("{value}@example.com");
            for parent in ["allow", "warn"] {
                for action in ["block", "warn"] {
                    let mut parts = test_ctx(&[]);
                    if parent == "warn" {
                        parts
                            .0
                            .mask
                            .rule_actions
                            .insert("EMAIL".into(), parent.into());
                    } else {
                        parts.0.mask.allow_values.push(mail.clone());
                    }
                    parts
                        .0
                        .mask
                        .rule_actions
                        .insert(label.into(), action.into());
                    let (masked, outcome) = mask_with_outcome(&parts, &mail);
                    assert_eq!(outcome.blocked_labels.contains(label), action == "block");
                    assert_eq!(
                        outcome.warned,
                        usize::from(parent == "warn") + usize::from(action == "warn")
                    );
                    assert_eq!(masked.contains(value), action == "warn");
                }
            }
        }
    }

    #[test]
    fn batch2_embedded_actions() {
        for (label, value) in [
            ("CARD", "4111111111111111"),
            ("IBAN", "GB82WEST12345698765432"),
            ("LANDLINE", "010-20000000"),
        ] {
            let mail = format!("{value}@example.com");
            for action in ["warn", "block"] {
                let mut parts = test_ctx(&[]);
                parts
                    .0
                    .mask
                    .rule_actions
                    .insert(label.into(), action.into());
                let (masked, outcome) = mask_with_outcome(&parts, &mail);
                assert!(masked.starts_with("{{EMAIL_"));
                assert_eq!(restore_with(&parts, &masked), mail);
                assert_eq!(outcome.blocked_labels.contains(label), action == "block");
                assert_eq!(outcome.warned, if action == "warn" { 1 } else { 0 });
                parts.0.mask.allow_values.push(value.into());
                let (masked, outcome) = mask_with_outcome(&parts, &mail);
                assert!(masked.starts_with("{{EMAIL_"));
                assert!(outcome.blocked_labels.is_empty() && outcome.warned == 0);
                parts.0.mask.allow_values.clear();
                parts.0.mask.builtin_rules.insert(label.into(), false);
                let (_, outcome) = mask_with_outcome(&parts, &mail);
                assert!(outcome.blocked_labels.is_empty() && outcome.warned == 0);
            }
        }
    }

    #[test]
    fn review_partial_email_card_overlap_masks_full_card() {
        let mut parts = test_ctx(&[]);
        parts
            .0
            .mask
            .rule_actions
            .insert("CARD".into(), "block".into());
        let card = "4111 1111 1111 1111";
        let text = format!("{card}@example.com");
        let (masked, outcome) = mask_with_outcome(&parts, &text);
        assert!(!masked.contains("4111"), "card prefix leaked: {masked}");
        assert!(outcome.blocked_labels.contains("CARD"));
        assert_eq!(restore_with(&parts, &masked), text);
    }

    #[test]
    fn review_partial_children_roundtrip() {
        for (label, value) in [
            ("PHONE", "+86 13812345678"),
            ("CARD", "4111 1111 1111 1111"),
            ("LANDLINE", "010 20000000"),
            ("IBAN", "GB82 WEST 1234 5698 7654 32"),
        ] {
            let text = format!("{value}@example.com");
            let mut parts = test_ctx(&[]);
            parts.0.mask.builtin_rules = crate::config::default_builtin_rules();
            parts.0.mask.builtin_rules.insert(label.into(), true);
            for action in ["mask", "warn", "block"] {
                parts
                    .0
                    .mask
                    .rule_actions
                    .insert(label.into(), action.into());
                let (masked, outcome) = mask_with_outcome(&parts, &text);
                assert!(masked.starts_with("{{EMAIL_") && masked.ends_with("}}"));
                assert_eq!(outcome.blocked_labels.contains(label), action == "block");
                assert_eq!(outcome.warned, usize::from(action == "warn"));
                assert_eq!(restore_with(&parts, &masked), text);
            }
        }
    }

    #[test]
    fn review_mixed_address_actions() {
        let mut parts = test_ctx(&[]);
        parts
            .0
            .mask
            .rule_actions
            .insert("IP_INTERNAL".into(), "block".into());
        let text = "fd00::10.1.2.3";
        let (masked, outcome) = mask_with_outcome(&parts, text);
        assert!(masked.starts_with("{{IPV6PRIVATE_") && masked.ends_with("}}"));
        assert!(outcome.blocked_labels.contains("IP_INTERNAL"));
        assert_eq!(restore_with(&parts, &masked), text);
    }

    #[test]
    fn rule_action_warn_keeps_plaintext_and_counts() {
        let mut parts = test_ctx(&[]);
        parts
            .0
            .mask
            .rule_actions
            .insert("PHONE".into(), "warn".into());
        let (out, outcome) = mask_with_outcome(&parts, "电话13812345678");
        assert_eq!(out, "电话13812345678", "warn 不得改写文本");
        assert_eq!(outcome.warned, 1);
        assert!(outcome.warned_labels.contains("PHONE"));
        assert!(outcome.blocked_labels.is_empty());
        // warn-only 不产生映射
        assert!(parts.1.get("t").unwrap().fwd.is_empty());
    }

    #[test]
    fn rule_action_keys_are_normalized_in_engine() {
        let mut parts = test_ctx(&[]);
        parts
            .0
            .mask
            .rule_actions
            .insert(" phone ".into(), " WARN ".into());
        let (out, outcome) = mask_with_outcome(&parts, "电话13812345678");
        assert_eq!(out, "电话13812345678");
        assert!(outcome.warned_labels.contains("PHONE"));
    }

    /// Telegram token 必须整段归 TG：secret 以 sk- 开头时不能被第 1 步前缀遍抢走。
    #[test]
    fn telegram_token_wins_over_secret_prefixes() {
        let parts = test_ctx(&[]);
        let secret = format!("sk-{}", "0".repeat(32)); // 3+32 = 35
        let token = format!("123456789:{secret}");
        let text = format!("token {token} end");
        let masked = mask_with(&parts, &text);
        assert!(masked.contains("{{TGBOTTOKEN_"), "必须归 TG 标签: {masked}");
        assert!(!masked.contains("sk-"), "secret 不得留片段: {masked}");
        assert_eq!(restore_with(&parts, &masked), text);
    }

    /// bot_id 被配成自定义词、且 secret 前缀命中 AA 时，仍必须整段归 TG。
    #[test]
    fn telegram_token_not_split_by_custom_words() {
        let mut parts = test_ctx(&[("123456789", "BOTID")]);
        parts.0.mask.secret_prefixes = vec!["AA".into()];
        parts.0 = parts.0.normalized();
        parts.2 = CustomWords::build(&parts.0);
        let secret = format!("AA{}", "x".repeat(33));
        let token = format!("123456789:{secret}");
        let text = format!("bot {token} end");
        let masked = mask_with(&parts, &text);
        assert!(masked.contains("{{TGBOTTOKEN_"), "必须整段归 TG: {masked}");
        assert!(!masked.contains(&secret), "secret 不得原样上行: {masked}");
        assert_eq!(restore_with(&parts, &masked), text);
    }

    /// 关闭 TG 规则后完全回退：同一文本改由第 1 步前缀遍处理（旧行为）。
    #[test]
    fn telegram_rule_disabled_falls_back_to_prefix_pass() {
        let mut parts = test_ctx(&[]);
        parts
            .0
            .mask
            .builtin_rules
            .insert("TG_BOT_TOKEN".into(), false);
        let secret = format!("sk-{}", "0".repeat(32));
        let token = format!("123456789:{secret}");
        let masked = mask_with(&parts, &format!("token {token} end"));
        assert!(
            !masked.contains("{{TGBOTTOKEN_"),
            "关闭后不得再出 TG 标签: {masked}"
        );
        assert!(
            masked.contains("{{APIKEY_"),
            "应由前缀规则接手（旧行为）: {masked}"
        );
    }

    /// Telegram token 落在连接串密码里时，必须让外层 CONNSTR 整段遮盖：
    /// 否则密码前后缀会残留、CONNSTR 的 block 也不会触发。
    #[test]
    fn telegram_token_inside_connstr_is_fully_covered() {
        let parts = test_ctx(&[]);
        let tg = format!("123456789:AA{}", "x".repeat(33));
        let text = format!("postgres://u:pfx+{tg}+sfx@db.example/app");
        let masked = mask_with(&parts, &text);
        assert!(!masked.contains("pfx+"), "密码前缀不得残留: {masked}");
        assert!(!masked.contains("+sfx"), "密码后缀不得残留: {masked}");
        assert!(!masked.contains("123456789:AA"), "token 不得残留: {masked}");
        assert_eq!(restore_with(&parts, &masked), text, "必须能完整还原");
    }

    /// 同上，但外层配置 block：必须记录 CONNSTR 的 blocked。
    #[test]
    fn telegram_token_inside_connstr_block_records_connstr() {
        let mut parts = test_ctx(&[]);
        parts
            .0
            .mask
            .rule_actions
            .insert("CONNSTR".into(), "block".into());
        let tg = format!("123456789:AA{}", "x".repeat(33));
        let text = format!("postgres://u:pfx+{tg}+sfx@db.example/app");
        let (out, outcome) = mask_with_outcome(&parts, &text);
        assert!(
            outcome.blocked_labels.contains("CONNSTR"),
            "外层 CONNSTR 的 block 必须触发: {:?}",
            outcome.blocked_labels
        );
        assert!(!out.contains("pfx+"), "密码前缀不得残留: {out}");
    }

    /// 键值对凭据（SECRET）严格包含 TG 时同理：整段遮、不残留。
    #[test]
    fn telegram_token_inside_secret_is_fully_covered() {
        let parts = test_ctx(&[]);
        let tg = format!("123456789:AA{}", "x".repeat(33));
        let text = format!("password=pfx+{tg}+sfx");
        let masked = mask_with(&parts, &text);
        assert!(!masked.contains("pfx+"), "密码前缀不得残留: {masked}");
        assert!(!masked.contains("+sfx"), "密码后缀不得残留: {masked}");
        assert!(!masked.contains("123456789:AA"), "token 不得残留: {masked}");
        assert_eq!(restore_with(&parts, &masked), text);
    }

    /// 外层凭据的四种形态：只有前缀、只有后缀、两侧都有、与 token 完全相等。
    #[test]
    fn telegram_token_inside_connstr_edge_shapes() {
        let parts = test_ctx(&[]);
        let tg = format!("123456789:AA{}", "x".repeat(33));
        let cases = [
            format!("postgres://u:pfx+{tg}@db.example/app"), // 只有前缀
            format!("postgres://u:{tg}+sfx@db.example/app"), // 只有后缀
            format!("postgres://u:pfx+{tg}+sfx@db.example/app"), // 两侧都有
            format!("postgres://u:{tg}@db.example/app"),     // 完全相等
        ];
        for text in cases {
            let masked = mask_with(&parts, &text);
            assert!(!masked.contains("pfx+"), "前缀残留: {text} -> {masked}");
            assert!(!masked.contains("+sfx"), "后缀残留: {text} -> {masked}");
            assert!(
                !masked.contains("123456789:AA"),
                "token 残留: {text} -> {masked}"
            );
            assert_eq!(restore_with(&parts, &masked), text, "必须能完整还原");
        }
    }

    /// 同一形态在 SECRET 上再验一遍。
    #[test]
    fn telegram_token_inside_secret_edge_shapes() {
        let parts = test_ctx(&[]);
        let tg = format!("123456789:AA{}", "x".repeat(33));
        for text in [
            format!("password=pfx+{tg}"),
            format!("password={tg}+sfx"),
            format!("password=pfx+{tg}+sfx"),
            format!("password={tg}"),
        ] {
            let masked = mask_with(&parts, &text);
            assert!(!masked.contains("pfx+"), "前缀残留: {masked}");
            assert!(!masked.contains("+sfx"), "后缀残留: {masked}");
            assert!(!masked.contains("123456789:AA"), "token 残留: {masked}");
            assert_eq!(restore_with(&parts, &masked), text);
        }
    }

    /// 外层凭据 + secret 以 sk- 开头：第 1 步前缀遍不得把外层切开。
    #[test]
    fn telegram_token_with_sk_secret_inside_connstr() {
        let mut parts = test_ctx(&[]);
        parts
            .0
            .mask
            .rule_actions
            .insert("CONNSTR".into(), "block".into());
        let tg = format!("123456789:sk-{}", "0".repeat(32));
        let text = format!("postgres://u:pfx+{tg}+sfx@db.example/app");
        let (out, outcome) = mask_with_outcome(&parts, &text);
        assert!(!out.contains("pfx+"), "密码前缀残留: {out}");
        assert!(!out.contains("+sfx"), "密码后缀残留: {out}");
        assert!(!out.contains("sk-"), "secret 残留: {out}");
        assert!(
            outcome.blocked_labels.contains("CONNSTR"),
            "外层 block 必须触发: {:?}",
            outcome.blocked_labels
        );
    }

    /// 外层凭据 + bot_id 被配成自定义词：第 2 步不得把外层切开。
    #[test]
    fn telegram_token_with_custom_word_bot_id_inside_connstr() {
        let mut parts = test_ctx(&[("123456789", "BOTID")]);
        parts.0 = parts.0.normalized();
        parts.2 = CustomWords::build(&parts.0);
        let tg = format!("123456789:AA{}", "x".repeat(33));
        let text = format!("postgres://u:pfx+{tg}+sfx@db.example/app");
        let masked = mask_with(&parts, &text);
        assert!(!masked.contains("pfx+"), "密码前缀残留: {masked}");
        assert!(!masked.contains("+sfx"), "密码后缀残留: {masked}");
        assert!(!masked.contains("BOTID"), "自定义词不得抢先: {masked}");
        assert_eq!(restore_with(&parts, &masked), text);
    }

    /// 多候选性能回归：200 个 token 不得退化成平方级（阈值宽松，只挡量级问题）。
    #[test]
    fn many_telegram_tokens_do_not_degrade() {
        let parts = test_ctx(&[]);
        let tg = format!("123456789:AA{}", "x".repeat(33));
        let mut text = String::new();
        for i in 0..200 {
            text.push_str(&format!("行{i} {tg} 尾部\n"));
        }
        let t0 = std::time::Instant::now();
        let masked = mask_with(&parts, &text);
        let dt = t0.elapsed();
        assert!(masked.matches("{{TGBOTTOKEN_").count() >= 200);
        assert!(dt.as_secs_f64() < 2.0, "200 个候选耗时异常: {dt:?}");
    }

    /// 嵌套场景：CONNSTR 密码里还有 password=...（SECRET 也会命中）。
    /// 必须选**最外层** CONNSTR 整段遮盖，否则 lead;password= 与 ;tail 会残留。
    #[test]
    fn telegram_token_nested_credential_picks_outermost() {
        let mut parts = test_ctx(&[]);
        parts
            .0
            .mask
            .rule_actions
            .insert("CONNSTR".into(), "block".into());
        let tg = format!("123456789:AA{}", "x".repeat(33));
        let text = format!("postgres://u:lead;password=pfx+{tg}+sfx;tail@db.example/app");
        let (out, outcome) = mask_with_outcome(&parts, &text);
        assert!(!out.contains("lead;"), "外层前缀残留: {out}");
        assert!(!out.contains("+sfx;tail"), "外层后缀残留: {out}");
        assert!(!out.contains("123456789:AA"), "token 残留: {out}");
        assert!(
            outcome.blocked_labels.contains("CONNSTR"),
            "必须按最外层 CONNSTR 触发 block: {:?}",
            outcome.blocked_labels
        );
        assert_eq!(restore_with(&parts, &out), text, "必须能完整还原");
    }

    /// 超过固定回看窗口的中间区间：外层 CONNSTR 与 token 之间隔着 17 个 SECRET。
    /// 前缀最大终点索引必须仍然找到最外层容器。
    #[test]
    fn telegram_token_beyond_backscan_window_still_covered() {
        let mut parts = test_ctx(&[]);
        parts
            .0
            .mask
            .rule_actions
            .insert("CONNSTR".into(), "block".into());
        let tg = format!("123456789:AA{}", "x".repeat(33));
        let text = format!(
            "postgres://u:lead;{}pfx+{tg}+sfx@db.example/app",
            "password=abcd12;".repeat(17)
        );
        let (out, outcome) = mask_with_outcome(&parts, &text);
        assert!(!out.contains("lead;"), "外层前缀残留: {out}");
        assert!(!out.contains("+sfx"), "密码后缀残留: {out}");
        assert!(!out.contains("123456789:AA"), "token 残留: {out}");
        assert!(
            outcome.blocked_labels.contains("CONNSTR"),
            "17 个中间区间之后仍须命中 CONNSTR: {:?}",
            outcome.blocked_labels
        );
        assert_eq!(restore_with(&parts, &out), text);
    }

    /// 同起点场景：CONNSTR 的密码组恰好等于 token，SECRET 的值组更长
    /// （含 host/path）——必须选 SECRET，整段遮盖并触发其 block。
    #[test]
    fn telegram_token_same_start_prefers_longer_credential() {
        let mut parts = test_ctx(&[]);
        parts
            .0
            .mask
            .rule_actions
            .insert("SECRET".into(), "block".into());
        let tg = format!("123456789:AA{}", "x".repeat(33));
        let text = format!("postgres://password:{tg}@db.example/app");
        let (out, outcome) = mask_with_outcome(&parts, &text);
        assert!(
            !out.contains("@db.example/app"),
            "更长容器必须整段遮盖: {out}"
        );
        assert!(!out.contains("123456789:AA"), "token 残留: {out}");
        assert!(
            outcome.blocked_labels.contains("SECRET"),
            "SECRET 的 block 必须触发: {:?}",
            outcome.blocked_labels
        );
        assert_eq!(restore_with(&parts, &out), text, "必须能完整还原");
    }

    /// block 三态：TG 仍脱敏，但记录 blocked。
    #[test]
    fn telegram_block_records_label() {
        let mut parts = test_ctx(&[]);
        parts
            .0
            .mask
            .rule_actions
            .insert("TG_BOT_TOKEN".into(), "block".into());
        let secret = format!("AA{}", "x".repeat(33));
        let token = format!("123456789:{secret}");
        let (out, outcome) = mask_with_outcome(&parts, &token);
        assert!(out.contains("{{TGBOTTOKEN_"), "block 仍应脱敏: {out}");
        assert!(outcome.blocked_labels.contains("TG_BOT_TOKEN"));
        assert_eq!(outcome.warned, 0);
    }

    #[test]
    fn rule_action_block_masks_and_records() {
        let mut parts = test_ctx(&[]);
        parts
            .0
            .mask
            .rule_actions
            .insert("PHONE".into(), "block".into());
        let (out, outcome) = mask_with_outcome(&parts, "电话13812345678");
        assert!(out.contains("{{PHONE_"), "block 仍应脱敏: {out}");
        assert!(outcome.blocked_labels.contains("PHONE"));
        assert_eq!(outcome.warned, 0);
    }

    #[test]
    fn allow_values_are_exact_case_insensitive_and_win_over_block() {
        let mut parts = test_ctx(&[]);
        parts
            .0
            .mask
            .rule_actions
            .insert("PHONE".into(), "block".into());
        parts.0.mask.allow_values = vec!["13800138000".into()];
        let (out, outcome) = mask_with_outcome(&parts, "电话13800138000");
        assert_eq!(out, "电话13800138000");
        assert!(outcome.blocked_labels.is_empty(), "allow 必须优先于 block");
        // 更长值不是同一值，仍应命中
        let (out2, _) = mask_with_outcome(&parts, "电话13900139000");
        assert!(
            out2.contains("{{PHONE_"),
            "其它手机号不得被白名单放行: {out2}"
        );
    }

    #[test]
    fn rule_action_block_applies_to_prefix_rule() {
        let mut parts = test_ctx(&[]);
        parts.0.mask.secret_prefixes = vec!["sk-".into()];
        parts
            .0
            .mask
            .rule_actions
            .insert("API_KEY".into(), "block".into());
        let (out, outcome) = mask_with_outcome(&parts, "key sk-Abc123Def456Ghi789");
        assert!(
            out.contains("{{APIKEY_"),
            "前缀规则必须走 block 三态: {out}"
        );
        assert!(outcome.blocked_labels.contains("API_KEY"));
    }

    #[test]
    fn allow_values_apply_to_prefix_rule() {
        let mut parts = test_ctx(&[]);
        parts.0.mask.secret_prefixes = vec!["sk-".into()];
        let key = "sk-Abc123Def456Ghi789";
        parts.0.mask.allow_values = vec![key.to_lowercase()];
        let (out, outcome) = mask_with_outcome(&parts, &format!("key {key}"));
        assert_eq!(out, format!("key {key}"));
        assert_eq!(outcome.warned, 0);
        assert!(outcome.blocked_labels.is_empty());
    }

    #[test]
    fn rule_action_warn_applies_to_custom_words_and_user_regex() {
        let mut parts = test_ctx(&[("Alice", "PHONE"), ("re:EMP-\\d+", "PHONE")]);
        parts
            .0
            .mask
            .rule_actions
            .insert("PHONE".into(), "warn".into());
        let (out, outcome) = mask_with_outcome(&parts, "Alice EMP-123");
        assert_eq!(out, "Alice EMP-123", "自定义词/正则也要尊重 warn");
        assert_eq!(outcome.warned, 2);
        assert!(outcome.warned_labels.contains("PHONE"));
    }

    #[test]
    fn fancy_user_regex_does_not_rewrite_existing_placeholder() {
        let mut parts = test_ctx(&[("re:(?<=_)abcdef", "PHONE")]);
        parts
            .0
            .mask
            .rule_actions
            .insert("PHONE".into(), "warn".into());
        let text = "{{PHONE_abcdef}}";
        let (out, outcome) = mask_with_outcome(&parts, text);
        assert_eq!(out, text, "fancy 正则不得改写已有占位符: {out}");
        assert_eq!(outcome.warned, 0, "占位符内部的命中不应计入 warn");
    }

    #[test]
    fn merge_retry_does_not_double_warn_count() {
        let mut a = MaskOutcome {
            warned: 3,
            warned_labels: std::collections::BTreeSet::from(["PHONE".to_string()]),
            blocked_labels: std::collections::BTreeSet::new(),
        };
        let b = MaskOutcome {
            warned: 3,
            warned_labels: std::collections::BTreeSet::from(["PHONE".to_string()]),
            blocked_labels: std::collections::BTreeSet::from(["CARD".to_string()]),
        };
        a.merge_retry(b);
        assert_eq!(a.warned, 3, "同一逻辑请求重跑不得把 warn 翻倍");
        assert!(a.blocked_labels.contains("CARD"));
    }

    #[test]
    fn mask_custom_words() {
        let parts = test_ctx(&[("张三", "NAME"), ("李四", "NAME")]);
        let masked = mask_with(&parts, "联系人张三和李四");
        assert!(!masked.contains("张三"));
        assert!(!masked.contains("李四"));
        assert_eq!(masked.matches("{{").count(), 2);
        let restored = restore_with(&parts, &masked);
        assert_eq!(restored, "联系人张三和李四");
    }

    #[test]
    fn single_char_word_boundary() {
        let parts = test_ctx(&[("密", "密级"), ("张三", "人名")]);
        let masked = mask_with(&parts, "文件密级是公开，联系人张三");
        assert!(masked.contains("密级"), "「密」不该吃掉「密级」");
        assert!(!masked.contains("张三"));
        // 独立单字仍命中
        let masked2 = mask_with(&parts, "密 与 公开");
        assert!(!masked2.contains("密 与"));
    }

    #[test]
    fn secret_no_nested_placeholder() {
        let parts = test_ctx(&[]);
        let masked = mask_with(&parts, r#"config api_key="sk-abcdefghijklmnop123456""#);
        assert!(!masked.contains("sk-abcdefghijklmnop123456"));
        assert_eq!(
            masked.matches("{{").count(),
            1,
            "只能有一个占位符，不得嵌套"
        );
        let restored = restore_with(&parts, &masked);
        assert!(!restored.contains("{{"));
        assert!(restored.contains("sk-abcdefghijklmnop123456"));
    }

    #[test]
    fn prefix_rules_short_words_not_masked() {
        let parts = test_ctx(&[]);
        let masked = mask_with(&parts, "sk-demo ah-test sk-abc ah-1234");
        assert_eq!(masked, "sk-demo ah-test sk-abc ah-1234");
    }

    /// 前缀规则的左边界回归：`sk-`/`sk_` 只能落在词首。
    ///
    /// 回归：此前正则只有右侧收尾，于是 `ask_user_question`、
    /// `task_queue_processor`、`risk-based-routing` 这类 snake_case /
    /// kebab-case 标识符会被从中间截出 `sk_…`/`sk-…`，命中即打 API_KEY
    /// 占位符 —— 工具名被改写（`a{{APIKEY_xxxxxx}}`），作为对象键还会被改名
    /// 导致上游 400。
    #[test]
    fn prefix_rule_word_boundary_keeps_identifiers() {
        let parts = test_ctx(&[]);
        let text = "调用 ask_user_question 与 task_queue_processor，参数 risk_assessment_report，\
                    文件 disk-usage-summary.md，模型 brisk-walk-plan";
        assert_eq!(
            mask_with(&parts, text),
            text,
            "snake_case / kebab-case 标识符不得被前缀规则切断"
        );
        // 词首的正常形态仍必须命中
        let hit = mask_with(&parts, "key sk-abcdefghijklmnopqrstuvwxyz012345");
        assert!(!hit.contains("sk-abcdefghijklmnopqrstuvwxyz012345"));
        assert!(hit.contains("{{APIKEY_"));
        // 分隔符左邻（引号 / 等号 / 括号 / 行首）照常命中
        for ctxs in [
            r#""sk-abcdefghijklmnop1""#,
            "OPENAI=sk-proj-abcdefghijklmnop",
            "(ah-abcdefghijklmnop1)",
            "sk-abcdefghijklmnop1",
        ] {
            assert!(
                !mask_with(&parts, ctxs).contains("abcdefghijklmnop"),
                "正常形态应命中：{ctxs}"
            );
        }
    }

    /// 前缀规则的「短尾必须有数字」分档（标识符误伤的最后一层防线）。
    ///
    /// 词首的 `sk_`/`sk-` 标识符与真密钥**形状完全相同**，左边界拦不住；
    /// 只能靠「真密钥是随机串、几乎必含数字」区分。
    /// 代价（已接受）：8-19 位的全字母短密钥会漏检。
    #[test]
    fn prefix_rule_short_tail_requires_digit() {
        let parts = test_ctx(&[]);
        // 词首标识符（短尾、无数字）→ 放行
        for ident in [
            "sk_learn_utils_loader",
            "sk-forecast-model",
            "ah_header_parser",
        ] {
            assert_eq!(
                mask_with(&parts, ident),
                ident,
                "短尾无数字的标识符不得当密钥：{ident}"
            );
        }
        // 短尾含数字 → 照常命中（典型真钥形态）
        for key in [
            "sk-1234567890abcdef",
            "ah-key_v2_release",
            "sk-abcdefghijklmnop1",
        ] {
            assert!(
                mask_with(&parts, key).contains("{{APIKEY_"),
                "短尾含数字应命中：{key}"
            );
        }
        // 长尾（≥20）不要求数字 —— 真 OpenAI key 40+ 位，全字母概率可忽略
        let long = "sk-abcdefghijklmnopqrstuvwxyz0123456789ABCD";
        assert!(mask_with(&parts, long).contains("{{APIKEY_"));
        let long_alpha = "sk-abcdefghijklmnopqrstuvwxyzABCDEFGHIJ";
        assert!(
            mask_with(&parts, long_alpha).contains("{{APIKEY_"),
            "长尾全字母仍需命中（不能把长真钥漏掉）"
        );
    }

    /// 含数字的**前缀**不得让「短尾需数字」的保护失效。
    ///
    /// 回归：数字检查若扫整个命中（含前缀），用户配 `v2-` 这类含数字的前缀后，
    /// 每条命中都“含数字”，标识符保护就自动失效了。必须只扫尾部。
    #[test]
    fn prefix_rule_digit_check_ignores_prefix_digits() {
        let mut cfg = Config::default();
        for k in crate::config::ALL_BUILTIN_RULES {
            cfg.mask.builtin_rules.insert(k.to_string(), true);
        }
        cfg.mask.secret_prefixes = vec!["v2-".into()];
        let store = SessionStore::new();
        store.new_session("t");
        let custom = CustomWords::build(&cfg);
        let ctx = MaskCtx::new(&cfg, &store, "t".into(), &custom);
        // 含数字前缀 + 全字母短尾 → 应视为标识符放行
        for ident in ["v2_learn_utils_loader", "v2-forecast-model"] {
            assert_eq!(
                ctx.mask(ident),
                ident,
                "前缀里的数字不得让标识符保护失效：{ident}"
            );
        }
        // 尾部含数字 → 照常命中
        assert!(ctx.mask("v2-key1234567890").contains("{{APIKEY_"));
    }

    #[test]
    fn multi_turn_reuses_token() {
        let parts = test_ctx(&[("张三", "PERSON")]);
        let m1 = mask_with(&parts, "客户张三");
        let t1 = placeholder::placeholder_rx()
            .find(&m1)
            .unwrap()
            .as_str()
            .to_string();
        // 第二轮同原文
        let store = &parts.1;
        store.new_session("t2");
        let ctx2 = MaskCtx::new(&parts.0, store, "t2".into(), &parts.2);
        let m2 = ctx2.mask("客户张三");
        let t2 = placeholder::placeholder_rx()
            .find(&m2)
            .unwrap()
            .as_str()
            .to_string();
        assert_eq!(t1, t2, "多轮对话同一实体同占位符");
    }

    #[test]
    fn connstr_email_avoidance() {
        let parts = test_ctx(&[]);
        // 口令尾@host：EMAIL 不得吃掉口令半截
        let masked = mask_with(&parts, "redis://default:Xk9mQ2zR@prod-db.internal:6379");
        // CONNSTR 密码被脱敏
        assert!(!masked.contains("Xk9mQ2zR"));
        // 不应出现残缺占位（EMAIL 吃一半）
        assert!(!masked.contains("@prod-db.internal:6379}}"));
    }

    /// H3 回归：被否决的 dummy CONNSTR 不得凭 1 字节前后缀相似度，
    /// 把同段文本里完全无关的 `.com` 邮箱一起豁免掉。
    #[test]
    fn dummy_connstr_does_not_exempt_unrelated_email() {
        let parts = test_ctx(&[]);
        let masked = mask_with(&parts, "mysql://user:pass@host 联系 alice@example.com");
        assert!(
            !masked.contains("alice@example.com"),
            "无关邮箱不得被 CONNSTR 豁免漏掉: {masked}"
        );
    }

    #[test]
    fn dummy_connstr_before_semicolon_does_not_exempt_email() {
        let parts = test_ctx(&[]);
        let masked = mask_with(
            &parts,
            "mysql://admin:{password}@localhost;联系ops@corp.com",
        );
        assert!(
            !masked.contains("ops@corp.com"),
            "分号后的邮箱不得被 DSN 豁免吞掉: {masked}"
        );
    }

    #[test]
    fn dummy_connstr_in_json_does_not_exempt_following_email() {
        let parts = test_ctx(&[]);
        let masked = mask_with(
            &parts,
            r#"{"dsn":"mysql://user:pass@host","contact":"alice@example.com"}"#,
        );
        assert!(
            !masked.contains("alice@example.com"),
            "同一行 JSON 里的后续邮箱不得被 DSN 豁免吞掉: {masked}"
        );
    }

    #[test]
    fn restore_escape_in_json_args() {
        let parts = test_ctx(&[]);
        // 手工登记一个含引号的原文
        {
            let taken = token_taken();
            let mut s = parts.1.get_mut("t").unwrap();
            parts.1.remember(&mut s, "张\"三\n李四", "TERM", &taken);
        }
        let token = parts.1.get("t").unwrap().fwd["张\"三\n李四"].clone();
        let args = format!(r#"{{"name": "{token}"}}"#);
        let mut stats = RestoreStats::default();
        let out = restore_final(&args, "t", true, &parts.1, &mut stats);
        // 解析回 JSON
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["name"], "张\"三\n李四");
    }

    #[test]
    fn escaped_placeholder_restore() {
        let parts = test_ctx(&[]);
        {
            let taken = token_taken();
            let mut s = parts.1.get_mut("t").unwrap();
            parts.1.remember(&mut s, "1.2.3.4", "IP_PRIVATE", &taken);
        }
        let token = parts.1.get("t").unwrap().fwd["1.2.3.4"].clone();
        let suffix = placeholder::token_suffix(&token);
        // 构造转义形态 \{\{TERM_sfx\}\}
        let real_escaped = format!("addr \\{{\\{{TERM_{}}}\\}} end", suffix);
        let mut stats = RestoreStats::default();
        let out = restore_final(&real_escaped, "t", false, &parts.1, &mut stats);
        // 未登记 TERM → 原样放行（不猜）
        assert!(out.contains("\\{\\{TERM_"));
    }

    #[test]
    fn loose_placeholder_bare_token() {
        let parts = test_ctx(&[]);
        {
            let taken = token_taken();
            let mut s = parts.1.get_mut("t").unwrap();
            parts.1.remember(&mut s, "secret-value", "SECRET", &taken);
        }
        let token = parts.1.get("t").unwrap().fwd["secret-value"].clone();
        // 模型剥掉花括号：SECRET_b5a53c
        let bare = token.trim_matches(|c| c == '{' || c == '}');
        let mut stats = RestoreStats::default();
        let out = restore_final(bare, "t", false, &parts.1, &mut stats);
        assert_eq!(out, "secret-value");
    }

    /// 流式聚合回归：`RestoreStats::merge` 必须连样本一起合并。
    ///
    /// 修复前 sse.rs 非槽位分支 + response.rs 逐帧汇总只累加计数、不合并
    /// `samples`，于是控制台「未还原 N 处」永远拿不到具体字符串。
    #[test]
    fn merge_accumulates_counts_and_samples() {
        let mut a = RestoreStats {
            restored: 1,
            unresolved: 2,
            degraded: 3,
            samples: vec!["{{TERM_aaaaaa}}".into()],
        };
        let b = RestoreStats {
            restored: 4,
            unresolved: 5,
            degraded: 6,
            samples: vec!["{{TERM_aaaaaa}}".into(), "{{TERM_bbbbbb}}".into()],
        };
        a.merge(&b);
        assert_eq!((a.restored, a.unresolved, a.degraded), (5, 7, 9));
        assert_eq!(
            a.samples,
            vec!["{{TERM_aaaaaa}}".to_string(), "{{TERM_bbbbbb}}".to_string()],
            "样本必须合并且去重"
        );
        // 上限 5（与事件/控制台展示口径一致）：超出部分丢弃，不得无限增长。
        let mut big = RestoreStats::default();
        big.merge(&RestoreStats {
            samples: (0..7).map(|i| format!("{{{{TERM_aaaaa{i}}}}}")).collect(),
            ..Default::default()
        });
        assert_eq!(big.samples.len(), 5, "样本上限必须是 5");
    }

    /// 真机回归：responses 推理密文 `encrypted_content` 里的随机片段会被
    /// 宽松遍的**裸形态**正则命中，但它不是本网关签发的占位符（后缀索引里
    /// 查不到）→ 不得计入 unresolved，也不得进入样本。
    ///
    /// 修复前：该片段在一个响应里重复 3 次 → 控制台误报「未还原 3 处」。
    #[test]
    fn loose_bare_random_base64_fragment_is_not_counted() {
        // 防止其它用例的 DB 钩子残留导致该片段被“还原”。
        let _hook_guard = RevHookGuard::new();
        let parts = test_ctx(&[]);
        // 与真机 `encrypted_content` 同形的合成 base64url（已脱敏，仅保留
        // 误报片段 `I9HB_dbJQZg`）。
        let blob = "ZmFrZS1lbmNyeXB0ZWQtcmVhc29uaW5nLWNvbnRlbnQtZm9yLXRlc3RzAA-BqI9HB_dbJQZgZvUoSY5Yg3tcQT15plVr6j6Palim20yQ9VrKb33Q";
        // 前提：宽松正则确实会命中这个随机片段（这就是误报来源）。
        assert!(
            placeholder::loose_placeholder_rx().is_match("I9HB_dbJQZg"),
            "前提不成立：宽松正则已不再把随机片段当候选"
        );
        let mut stats = RestoreStats::default();
        let out = restore_final(blob, "t", false, &parts.1, &mut stats);
        assert_eq!(out, blob, "密文必须逐字节原样返回");
        assert_eq!(stats.unresolved, 0, "随机片段不得计入未还原");
        assert!(stats.samples.is_empty(), "随机片段不得进入未还原样本");

        // 真机形态：同一段密文在一个响应里重复出现（output_item.added /
        // output_item.done / response.completed 各一次）→ 仍必须是 0。
        let repeated = format!("{blob}\n{blob}\n{blob}");
        let mut stats3 = RestoreStats::default();
        let out3 = restore_final(&repeated, "t", false, &parts.1, &mut stats3);
        assert_eq!(out3, repeated);
        assert_eq!(stats3.unresolved, 0, "重复 3 次也不得累计成 3 处未还原");
        assert!(stats3.samples.is_empty());
    }

    /// 新分支锁定：模型把**大小写改写**后的裸 token 交给 `suffix_real_token`
    /// 救回（lookup 精确匹配会失败，只能靠后缀索引）。
    #[test]
    fn loose_bare_case_rewritten_token_restored_via_suffix_index() {
        let _hook_guard = RevHookGuard::new();
        let parts = test_ctx(&[]);
        {
            let taken = token_taken();
            let mut s = parts.1.get_mut("t").unwrap();
            parts.1.remember(&mut s, "ltdsj", "WORK", &taken);
        }
        let token = parts.1.get("t").unwrap().fwd["ltdsj"].clone();
        let label = placeholder::token_label(&token);
        // 模型「剥花括号 + 后缀大写」：精确 lookup 必然失败。
        let suffix = placeholder::token_suffix(&token).to_uppercase();
        let bare = format!("{label}_{suffix}");
        assert!(
            parts.1.lookup(&format!("{{{{{bare}}}}}"), "t").is_none(),
            "前提：大小写改写后不得精确命中"
        );
        let mut stats = RestoreStats::default();
        let out = restore_final(&bare, "t", false, &parts.1, &mut stats);
        assert_eq!(out, "ltdsj", "后缀索引应把改写形态救回：{bare}");
        assert_eq!(stats.restored, 1);
        assert_eq!(stats.degraded, 1, "改写形态必须计入 degraded");
    }

    /// 可信度门槛的**另一个方向**：后缀索引确认「本网关确实签发过」的裸
    /// token 仍必须如实计入 unresolved，不能被静默。
    ///
    /// 覆盖窗口：映射已清、索引仍在（TTL 未到/LRU 未淘汰）。`prune_recent`
    /// 之后索引与映射同步删除，此时按取舍不再计数（见 `restore_pass_loose`
    /// 里的可信度门槛说明）—— 属于“宁可少报也不误报”的已接受代价。
    #[test]
    fn loose_bare_known_suffix_is_counted_when_mapping_lost() {
        let _hook_guard = RevHookGuard::new();
        let parts = test_ctx(&[]);
        {
            let taken = token_taken();
            let mut s = parts.1.get_mut("t").unwrap();
            parts.1.remember(&mut s, "ltdsj", "WORK", &taken);
        }
        let token = parts.1.get("t").unwrap().fwd["ltdsj"].clone();
        let bare = token.trim_matches(|c| c == '{' || c == '}').to_string();
        // 模拟映射丢失：会话 rev 与全局复用表清空，但后缀索引仍记得签发过。
        {
            let mut s = parts.1.get_mut("t").unwrap();
            s.rev.clear();
        }
        parts.1.recent_rev.clear();
        assert!(
            parts.1.suffix_known(&placeholder::token_suffix(&token)),
            "前提：后缀索引必须仍记得该 token"
        );
        let mut stats = RestoreStats::default();
        let out = restore_final(&bare, "t", false, &parts.1, &mut stats);
        assert_eq!(out, bare, "映射丢失时不得猜原文");
        assert_eq!(stats.unresolved, 1, "本网关签发的裸 token 必须计入未还原");
        assert_eq!(stats.samples, vec![bare]);
    }

    #[test]
    fn hold_partial_placeholder_streaming() {
        // 半截占位符扣留判定（对齐 restore() 的 pending 逻辑）
        let text = "结尾{{NAME_ab";
        let rx = placeholder::partial_rx();
        let m = rx.find(text).unwrap();
        assert_eq!(m.end(), text.len());
        assert!(m.len() <= placeholder::PARTIAL_MAX);
    }

    #[test]
    fn unknown_placeholder_left_alone() {
        let parts = test_ctx(&[]);
        let mut stats = RestoreStats::default();
        let out = restore_final(
            "value {{EMAIL_bcdfgh}} end",
            "t",
            false,
            &parts.1,
            &mut stats,
        );
        assert!(out.contains("{{EMAIL_bcdfgh}}"), "查不到原文原样放行");
        assert_eq!(stats.unresolved, 1);
    }

    /// 回归：`safe_label` 允许 12 字符标签，而 `braced_placeholder_rx` 曾漏掉
    /// label 与 suffix 之间**必需的 `_`**。12 字符标签塞不进去 → 严格遍匹配失败；
    /// 宽松遍又把它当「已处理的完整 `{{…}}`」跳过 → 该占位符永久还原不回来。
    #[test]
    fn twelve_char_label_placeholder_restores() {
        let parts = test_ctx(&[("张三", "CUSTOMERID2024")]);
        let masked = mask_with(&parts, "客户张三");
        assert!(
            masked.contains("{{CUSTOMERID20_"),
            "safe_label 应截到 12 字符：{masked}"
        );
        let restored = restore_with(&parts, &masked);
        assert_eq!(restored, "客户张三", "12 字符标签必须能还原：{masked}");
    }

    /// 回归：模型「转义 + 顺手大写」的形态 `\{\{TERM_BKRHVH\}\}`。
    /// `escaped_placeholder_rx` 缺 `(?i)`（Python 是 `re.IGNORECASE`）时整条匹配不上。
    #[test]
    fn escaped_uppercase_suffix_restores() {
        let parts = test_ctx(&[("张三", "TERM")]);
        let masked = mask_with(&parts, "张三");
        let token = placeholder::placeholder_rx()
            .find(&masked)
            .expect("应有占位符")
            .as_str()
            .to_string();
        let label = placeholder::token_label(&token);
        let suffix = placeholder::token_suffix(&token).to_uppercase();
        let escaped = format!("\\{{\\{{{label}_{suffix}\\}}\\}}");
        let mut stats = RestoreStats::default();
        let out = restore_final(&escaped, "t", false, &parts.1, &mut stats);
        assert_eq!(out, "张三", "escaped={escaped}");
        assert_eq!(stats.restored, 1);
    }

    /// 回归：缺下划线的畸形形态**不是**占位符（Python 同样不认）。
    /// 早期 `braced` 正则少一个 `_`，会把 `{{TERMxxxxxx}}` 误认并还原。
    #[test]
    fn malformed_without_underscore_is_not_restored() {
        let parts = test_ctx(&[("张三", "TERM")]);
        let masked = mask_with(&parts, "张三");
        let malformed = masked.replace('_', "");
        let mut stats = RestoreStats::default();
        let out = restore_final(&malformed, "t", false, &parts.1, &mut stats);
        assert_eq!(out, malformed, "缺下划线不得被还原");
        assert_eq!(stats.restored, 0);
    }

    /// 安全门回归（对齐 Python `test_t7`）：会话不存在 → 绝不借全局复用表还原。
    /// D6/C5：还原方向必须也处理**键名**。
    ///
    /// 正向 `mask_tree`/`mask_body` 会脱敏键名（`protected_key_names()`
    /// 之外一律扫描），于是键位置完全可能是占位符；
    /// 早期 `restore_tree` 只处理值，于是这类占位符原样下发
    /// 且不计入 `unresolved`（统计上看不见）。
    #[test]
    fn restore_tree_restores_key_names() {
        let parts = test_ctx(&[]);
        let masked = mask_with(&parts, "电话13800138000");
        let v: serde_json::Value =
            serde_json::from_str(&format!("{{\"{masked}\": \"ok\"}}")).unwrap();
        let mut stats = RestoreStats::default();
        let out = crate::mask::tree::restore_tree(&v, "t", &parts.1, &mut stats, 0);
        let s = serde_json::to_string(&out).unwrap();
        assert!(s.contains("电话13800138000"), "键位占位符必须还原: {s}");
        assert!(!s.contains("{{"), "不应残留占位符: {s}");
        assert_eq!(stats.restored, 1);
    }

    /// 真机回归：`encrypted_content` 是 provider 加密的推理密文，还原侧对
    /// **不含花括号**的密文整棵跳过 —— 里面的随机片段既不能被改写，也不能被
    /// 计入未还原（一个响应里出现 3 次 → 控制台误报「未还原 3 处」）。
    ///
    /// 反向保险：密文里若出现 `{`（说明可能混入待还原占位符），不得整棵跳过，
    /// 否则占位符会静默下发且统计为 0。
    #[test]
    fn restore_tree_skips_encrypted_content() {
        let parts = test_ctx(&[]);
        // 同一事件里的普通字段仍要还原，证明跳过范围只到不透明字段。
        {
            let mut s = parts.1.get_mut("t").unwrap();
            s.rev.insert("{{TERM_bcdfgh}}".into(), "ltdsj".into());
        }
        let blob = "ZmFrZS1lbmNyeXB0ZWQtcmVhc29uaW5nLWNvbnRlbnQtZm9yLXRlc3RzAA-BqI9HB_dbJQZgZvUoSY5Yg3tcQT15plVr6j6Palim20yQ9VrKb33Q";
        let ev = serde_json::json!({
            "type": "response.output_item.added",
            "output_index": 0,
            "item": {
                "type": "reasoning",
                "id": "rs_04249b60d9c2d0ad016adecdaf5f9081a1",
                "encrypted_content": blob
            },
            "text": "用户: {{TERM_bcdfgh}}"
        });
        let mut stats = RestoreStats::default();
        let out = crate::mask::tree::restore_tree(&ev, "t", &parts.1, &mut stats, 0);
        assert_eq!(
            out["item"]["encrypted_content"], blob,
            "brace-free 密文必须逐字节原样保留"
        );
        assert_eq!(out["text"], "用户: ltdsj", "普通字段仍须还原");
        assert_eq!(stats.restored, 1, "只还原密文之外的那一处");
        assert_eq!(stats.unresolved, 0, "密文里的随机片段不得计入未还原");
        assert!(stats.samples.is_empty());

        // 反向保险：密文里出现 `{` → 不跳过，占位符仍被还原（不静默）。
        let ev2 = serde_json::json!({
            "type": "response.output_item.added",
            "item": { "encrypted_content": "prefix {{TERM_bcdfgh}} suffix" }
        });
        let mut stats2 = RestoreStats::default();
        let out2 = crate::mask::tree::restore_tree(&ev2, "t", &parts.1, &mut stats2, 0);
        assert_eq!(
            out2["item"]["encrypted_content"], "prefix ltdsj suffix",
            "含花括号的不透明字段不得静默跳过"
        );
        assert_eq!(stats2.restored, 1);
    }

    /// 键名还原冲突时**不得静默覆盖丢数据**。
    ///
    /// 若模型回显出 `{"占位符": 1, "原文": 2}` 这种键，直接 `insert`
    /// 会把先写入的那一项吞掉。此时宁可保留占位符键（可见）。
    #[test]
    fn restore_tree_key_conflict_does_not_drop_entries() {
        let parts = test_ctx(&[]);
        let masked = mask_with(&parts, "13800138000");
        let v: serde_json::Value =
            serde_json::from_str(&format!("{{\"{masked}\": 1, \"13800138000\": 2}}")).unwrap();
        let mut stats = RestoreStats::default();
        let out = crate::mask::tree::restore_tree(&v, "t", &parts.1, &mut stats, 0);
        let obj = out.as_object().expect("仍应是对象");
        assert_eq!(obj.len(), 2, "不得静默丢掉键: {obj:?}");
        assert_eq!(obj["13800138000"], 2, "原有同名键必须保留");
    }

    /// 键名还原撞上**同级的普通键**（含 `_`）也不得丢数据。
    ///
    /// 回归：冲突预扫早期只收集不含 `_`/`{` 的字面键，
    /// 于是 `{"占位符": 1, "user_name": 2}` 这种撞名依然依赖键顺序丢数据。
    #[test]
    fn restore_tree_key_conflict_with_underscore_key_is_safe() {
        let parts = test_ctx(&[]);
        // 自定义词：原文 `user_name` 会被脱敏成 `{{TERM_xxx}}`
        let parts = {
            let mut cfg = parts.0;
            cfg.mask
                .custom_words
                .insert("user_name".into(), "TERM".into());
            let store = SessionStore::new();
            store.new_session("t");
            let custom = CustomWords::build(&cfg);
            (cfg, store, custom)
        };
        let masked = mask_with(&parts, "user_name");
        assert_ne!(masked, "user_name", "预置条件：应被脱敏");
        // 占位符键在后，普通键 `user_name` 在前
        let v: serde_json::Value =
            serde_json::from_str(&format!("{{\"user_name\": 2, \"{masked}\": 1}}")).unwrap();
        let mut stats = RestoreStats::default();
        let out = crate::mask::tree::restore_tree(&v, "t", &parts.1, &mut stats, 0);
        let obj = out.as_object().expect("仍应是对象");
        assert_eq!(obj.len(), 2, "不得丢键: {obj:?}");
        assert_eq!(obj["user_name"], 2, "原有普通键必须保留");
    }

    /// 安全不变量：新增的 DB 回查**不得**绕过
    /// 「会话不存在 → 绝不还原」的安全门。
    ///
    /// 否则任意自造 sid 都能借全局反向跡归把占位符换回原文（越权读取）。
    #[test]
    fn rev_db_fallback_does_not_bypass_missing_session_gate() {
        let _hook_guard = RevHookGuard::new();
        let parts = test_ctx(&[]);
        let masked = mask_with(&parts, "13800138000");
        // 钩子已接线且能命中
        let m = masked.clone();
        set_rev_lookup_hook(std::sync::Arc::new(move |token: &str| {
            if token == m {
                Some(("13800138000".to_string(), "PHONE".to_string()))
            } else {
                None
            }
        }));
        // 会话不存在 → 必须原样返回且只计数不还原
        parts.1.drop_session("nope");
        let mut stats = RestoreStats::default();
        assert_eq!(
            restore_final(&masked, "nope", false, &parts.1, &mut stats),
            masked
        );
        assert_eq!(stats.restored, 0, "不得还原");
        assert_eq!(stats.unresolved, 1, "必须如实计数未还原");
    }

    /// 普通文本不得被误当占位符去查库并误还原。
    #[test]
    fn plain_text_is_not_mistaken_for_token_in_db_fallback() {
        let _hook_guard = RevHookGuard::new();
        let parts = test_ctx(&[]);
        // 钩子对任何输入都返回同一原文（模拟狂热的 DB）
        set_rev_lookup_hook(std::sync::Arc::new(|_t: &str| {
            Some(("LEAKED".to_string(), "PHONE".to_string()))
        }));
        let mut stats = RestoreStats::default();
        let out = restore_final(
            "check_user_id and my_var here",
            "t",
            false,
            &parts.1,
            &mut stats,
        );
        assert_eq!(out, "check_user_id and my_var here", "普通标识符不得被改写");
        assert_eq!(stats.restored, 0);
    }

    /// D8：还原方向内存未命中时应回查 DB（与签发方向对称）。
    ///
    /// 回归：`lookup` 早期只查内存（会话 rev → `recent_rev` →
    /// `custom_rev`），LRU 淘汰（`RECENT_MAX`）或 TTL 过期后——库里还有
    /// 未过期的映射——依然查不到，裸占位符会下发给 agent。
    #[test]
    fn rev_lookup_falls_back_to_db_hook() {
        let _hook_guard = RevHookGuard::new();
        let parts = test_ctx(&[]);
        // 只脱敏号码本体：这样 `masked` 就是一个完整的占位符，
        // 便于模拟 DB 返回的‘token → 原文’。
        let masked = mask_with(&parts, "13800138000");
        assert!(masked.starts_with("{{") && masked.ends_with("}}"));
        // 模拟“内存被 LRU 淘殖”：清空两张内存表与会话
        parts.1.recent_rev.clear();
        parts.1.recent_fwd.clear();
        parts.1.drop_session("t");
        parts.1.new_session("t");
        // 未接线钩子：只能未还原
        let mut stats = RestoreStats::default();
        assert_eq!(
            restore_final(&masked, "t", false, &parts.1, &mut stats),
            masked
        );
        assert_eq!(stats.unresolved, 1);
        // 接线钩子（模拟 SQLite 命中）：应还原并回填内存
        let masked_clone = masked.clone();
        set_rev_lookup_hook(std::sync::Arc::new(move |token: &str| {
            if token == masked_clone {
                Some(("13800138000".to_string(), "PHONE".to_string()))
            } else {
                None
            }
        }));
        let mut stats2 = RestoreStats::default();
        assert_eq!(
            restore_final(&masked, "t", false, &parts.1, &mut stats2),
            "13800138000"
        );
        assert_eq!(stats2.restored, 1);
        assert!(
            parts.1.recent_rev.contains_key(&masked),
            "DB 命中后应回填内存，避免每次都查库"
        );
    }

    #[test]
    fn restore_without_session_is_gated() {
        let parts = test_ctx(&[("张三", "TERM")]);
        let masked = mask_with(&parts, "张三");
        let mut ok = RestoreStats::default();
        assert_eq!(
            restore_final(&masked, "t", false, &parts.1, &mut ok),
            "张三"
        );
        // 移除会话：映射仍留在全局 recent_rev 里，但不得再被借出
        parts.1.drop_session("t");
        let mut gated = RestoreStats::default();
        let out = restore_final(&masked, "t", false, &parts.1, &mut gated);
        assert_eq!(out, masked, "无会话必须原样返回");
        assert!(gated.unresolved >= 1, "必须如实计入未还原");
    }

    /// 防污染不变式：已签发的占位符不得被后续规则二次脱敏。
    #[test]
    fn existing_placeholders_are_not_re_masked() {
        let parts = test_ctx(&[("张三", "TERM")]);
        let ctx = MaskCtx::new(&parts.0, &parts.1, "t".into(), &parts.2);
        let once = ctx.mask("张三 13800138000 password=Xk9mQ2zR abcd1234@corp.example.com");
        let twice = ctx.mask(&once);
        assert_eq!(once, twice, "占位符不得被二次脱敏：{once} -> {twice}");
    }
}
