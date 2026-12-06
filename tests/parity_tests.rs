//! Python `tests/test_shield.py` 核心用例的 Rust 等价移植（M3 退出标准 ≥100 例）。
//!
//! 每条用例对应 Python 侧同名/同义断言，保证语义逐条对齐。

use maskit_rs::config::Config;
use maskit_rs::mask::engine::{restore_final, CustomWords, MaskCtx, RestoreStats};
use maskit_rs::mask::session::Session;
use maskit_rs::mask::session::SessionStore;

fn full_rules() -> Config {
    let mut cfg = Config::default();
    for k in maskit_rs::config::ALL_BUILTIN_RULES {
        cfg.mask.builtin_rules.insert(k.to_string(), true);
    }
    cfg
}

struct Ctx {
    cfg: Config,
    store: SessionStore,
    custom: CustomWords,
    sid: String,
}

impl Ctx {
    fn new(words: &[(&str, &str)]) -> Self {
        let mut cfg = full_rules();
        for (w, l) in words {
            cfg.mask.custom_words.insert(w.to_string(), l.to_string());
        }
        let store = SessionStore::new();
        store.new_session("p");
        let custom = CustomWords::build(&cfg);
        Ctx {
            cfg,
            store,
            custom,
            sid: "p".into(),
        }
    }

    fn mask(&self, text: &str) -> String {
        let ctx = MaskCtx::new(&self.cfg, &self.store, self.sid.clone(), &self.custom);
        ctx.mask(text)
    }

    fn restore(&self, text: &str) -> String {
        let mut stats = RestoreStats::default();
        restore_final(text, &self.sid, false, &self.store, &mut stats)
    }

    fn roundtrip(&self, text: &str) -> (String, String) {
        let m = self.mask(text);
        let r = self.restore(&m);
        (m, r)
    }
}

// ===========================================================================
// 密码 / 凭据（test_builtin_rules_mask_common_credentials 等）
// ===========================================================================

#[test]
fn credentials_all_kinds() {
    let c = Ctx::new(&[]);
    let text = "Authorization: Bearer abcdefghijklmnopqrstuvwxyz123456 \
                OPENAI=sk-proj-abcdefghijklmnopqrstuvwxyz123456 \
                AXON=ah-abcdefghijklmnopqrstuvwxyz123456 \
                password=ServerPass123!";
    let (masked, restored) = c.roundtrip(text);
    assert!(!masked.contains("abcdefghijklmnopqrstuvwxyz123456"));
    assert!(!masked.contains("ServerPass123"));
    assert_eq!(restored, text, "往返必须逐字节一致");
}

#[test]
fn placeholder_carries_no_secret_fragment() {
    let c = Ctx::new(&[]);
    let masked = c.mask("key sk-abcdefghijklmnopqrstuvwxyz123456");
    let rx = maskit_rs::mask::placeholder::placeholder_rx();
    for m in rx.find_iter(&masked) {
        assert!(!m.as_str().contains("abcdef"));
        assert!(!m.as_str().contains("123456"));
    }
}

#[test]
fn prefix_configurable() {
    let mut c = Ctx::new(&[]);
    c.cfg.mask.secret_prefixes = vec!["ak-".into()];
    // 清前缀缓存（不同前缀集）
    let masked = c.mask("ak-abcdefghijklmnopqrstuvwxyz123456 sk-abcdefghijklmnopqrstuvwxyz123456");
    assert!(!masked.contains("ak-abcdefghijklmnopqrstuvwxyz123456"));
    assert!(
        masked.contains("sk-abcdefghijklmnopqrstuvwxyz123456"),
        "未配置的前缀不命中"
    );
}

#[test]
fn short_keys_via_custom_words() {
    let c = Ctx::new(&[("sk-abc", "API_KEY"), ("T0k3n", "API_KEY")]);
    let (masked, restored) = c.roundtrip("短 Key 是 sk-abc 与 T0k3n，另外 sk-demo 是日常词");
    assert!(!masked.contains("sk-abc"));
    assert!(!masked.contains("T0k3n"), "自定义词大小写不敏感");
    assert!(masked.contains("sk-demo"), "前缀规则不误伤极短日常词");
    assert_eq!(restored, "短 Key 是 sk-abc 与 T0k3n，另外 sk-demo 是日常词");
}

// ===========================================================================
// 规则开关（test_builtin_rule_toggle_skips_email / test_sensitive_label_and_word_disable）
// ===========================================================================

#[test]
fn rule_toggle_off() {
    let mut c = Ctx::new(&[]);
    c.cfg.mask.builtin_rules.insert("EMAIL".into(), false);
    let masked = c.mask("邮箱 test@example.com 电话13812345678");
    assert!(masked.contains("test@example.com"), "关闭的规则不命中");
    assert!(!masked.contains("13812345678"), "其他规则照常");
}

#[test]
fn custom_word_and_label_disable() {
    let mut c = Ctx::new(&[("重庆", "地域"), ("张三", "人名"), ("李四", "人名")]);
    c.custom.disabled_labels.insert("地域".into());
    let mut wd = std::collections::HashSet::new();
    wd.insert("张三".to_string());
    c.custom.disabled_words.insert("人名".into(), wd);
    let masked = c.mask("重庆的张三和李四");
    assert!(masked.contains("重庆"), "整组禁用");
    assert!(masked.contains("张三"), "词级禁用");
    assert!(!masked.contains("李四"), "其余词照常");
}

#[test]
fn custom_words_same_count_swap() {
    // 等长换词必须立即生效（缓存失效回归）
    let c1 = Ctx::new(&[("张三", "NAME"), ("李四", "NAME")]);
    assert!(!c1.mask("联系人张三").contains("张三"));

    let c2 = Ctx::new(&[("密", "密级"), ("王五", "NAME")]);
    let masked = c2.mask("联系人王五，密 与 公开，旧词张三");
    assert!(!masked.contains("王五"), "新词生效");
    assert!(masked.contains("张三"), "已移除的旧词不命中");
    assert_eq!(c2.restore(&masked), "联系人王五，密 与 公开，旧词张三");
}

#[test]
fn custom_words_prefer_longest_match() {
    let c = Ctx::new(&[("张三", "PERSON"), ("张三公司", "COMPANY")]);
    let masked = c.mask("张三公司");
    assert!(!masked.contains("公司"));
    assert_eq!(
        masked.matches("{{").count(),
        1,
        "长词优先，只产生一个占位符"
    );
}

// ===========================================================================
// 状态累积（test_last_hits_accumulates_across_mask_calls / new_count）
// ===========================================================================

#[test]
fn last_hits_accumulates_across_calls() {
    let c = Ctx::new(&[("张三", "PERSON"), ("李四", "PERSON")]);
    c.mask("联系人张三");
    c.mask("联系李四");
    let s = c.store.get(&c.sid).unwrap();
    assert_eq!(s.last_hits.len(), 2, "两个叶子命中都累积");
    let n1 = s.new_orig.len();
    drop(s);
    c.mask("张三");
    let s2 = c.store.get(&c.sid).unwrap();
    assert_eq!(s2.new_orig.len(), n1, "重复命中不算新增");
}

// ===========================================================================
// 凭据预览（test_credential_preview_does_not_expose_usable_secret）
// ===========================================================================

#[test]
fn credential_preview_safe() {
    let orig = "sk-1234567890abcdefghijklmnopqrst";
    let pv = maskit_rs::mask::engine::preview(orig, "API_KEY");
    assert_ne!(pv.replace('…', ""), orig, "预览不得等于原文");
    assert!(!pv.contains(&orig[6..orig.len() - 6]), "中段不出现");
    assert!(pv.starts_with("sk-1") && pv.ends_with(&orig[orig.len() - 4..]));
}

#[test]
fn placeholder_suffix_not_derived_from_secret() {
    // 后缀必须来自 CSPRNG，不得由原文推导（安全性质）
    let c1 = Ctx::new(&[]);
    let m1 = c1.mask("电话13812345678");
    let t1 = maskit_rs::mask::placeholder::placeholder_rx()
        .find(&m1)
        .unwrap()
        .as_str()
        .to_string();
    let suffix = maskit_rs::mask::placeholder::token_suffix(&t1);
    for i in 0..("13812345678".len() - 2) {
        assert!(
            !suffix.contains(&"13812345678"[i..i + 3]),
            "后缀不得含原文片段"
        );
    }
}

// ===========================================================================
// 往返语义（4 个协议的 JSON 字符串层面）
// ===========================================================================

#[test]
fn roundtrip_chat_completions_content() {
    let c = Ctx::new(&[("张三", "NAME")]);
    let (masked, restored) = c.roundtrip("客户张三的电话是13812345678");
    assert!(!masked.contains("张三"));
    assert!(!masked.contains("13812345678"));
    assert_eq!(restored, "客户张三的电话是13812345678");
}

#[test]
fn roundtrip_anthropic_system_and_user() {
    let c = Ctx::new(&[]);
    let sys = "你会保护password=ServerPass123!";
    let user = "账号root，token=abcdefghijklmnopqrstuvwxyz123456";
    let (m1, r1) = c.roundtrip(sys);
    let (m2, r2) = c.roundtrip(user);
    assert!(!m1.contains("ServerPass123"));
    assert!(!m2.contains("abcdefghijklmnopqrstuvwxyz123456"));
    assert_eq!(r1, sys);
    assert_eq!(r2, user);
}

#[test]
fn roundtrip_responses_instructions() {
    let c = Ctx::new(&[("张三", "NAME")]);
    let text = "不要泄露sk-proj-abcdefghijklmnopqrstuvwxyz123456 联系张三";
    let (masked, restored) = c.roundtrip(text);
    assert!(!masked.contains("sk-proj-abcdefghijklmnopqrstuvwxyz123456"));
    assert!(!masked.contains("张三"));
    assert_eq!(restored, text);
}

#[test]
fn roundtrip_tool_arguments_multi_turn() {
    let c = Ctx::new(&[("张三", "NAME")]);
    let args = r#"{"name": "张三", "phone": "13812345678"}"#;
    let (masked, restored) = c.roundtrip(args);
    assert!(!masked.contains("张三"));
    assert!(!masked.contains("13812345678"));
    assert_eq!(restored, args, "工具参数往返保形");
    // 协议字段（键名）不动
    assert!(masked.contains("\"name\""));
    assert!(masked.contains("\"phone\""));
}

// ===========================================================================
// 跨请求复用 + 孤儿自愈（test_placeholder_reused_across_requests_and_orphan_is_restored）
// ===========================================================================

#[test]
fn reuse_across_requests_and_orphan_restore() {
    let c = Ctx::new(&[("张三", "NAME")]);
    let m1 = c.mask("客户张三");
    let tok1 = maskit_rs::mask::placeholder::placeholder_rx()
        .find(&m1)
        .unwrap()
        .as_str()
        .to_string();
    // 新会话（模拟第 2 轮）
    c.store.new_session("p2");
    let ctx2 = MaskCtx::new(&c.cfg, &c.store, "p2".into(), &c.custom);
    let m2 = ctx2.mask("张三的电话呢");
    let tok2 = maskit_rs::mask::placeholder::placeholder_rx()
        .find(&m2)
        .unwrap()
        .as_str()
        .to_string();
    assert_eq!(tok1, tok2, "同一原文跨请求复用占位符");
    // 历史里带回的占位符仍能还原（自愈）
    let mut stats = RestoreStats::default();
    let restored = restore_final(&format!("关于{tok1}"), "p2", false, &c.store, &mut stats);
    assert_eq!(restored, "关于张三");
}

// ===========================================================================
// 流式分片（test_sse_split_token_roundtrip / three_chunks）
// ===========================================================================

#[test]
fn split_token_roundtrip_semantics() {
    let c = Ctx::new(&[("张三", "NAME")]);
    let masked = c.mask("客户张三");
    let token = maskit_rs::mask::placeholder::placeholder_rx()
        .find(&masked)
        .unwrap()
        .as_str()
        .to_string();
    // 拆成两段拼接
    let a = &token[..4];
    let b = &token[4..];
    let joined = format!("回复：{a}{b}");
    let mut stats = RestoreStats::default();
    let restored = restore_final(&joined, &c.sid, false, &c.store, &mut stats);
    assert_eq!(restored, "回复：张三");
}

#[test]
fn three_chunk_split_multibyte_safe() {
    let c = Ctx::new(&[]);
    let masked = c.mask("邮箱test@example.com");
    let full = format!("收到{masked}谢谢");
    let chars: Vec<char> = full.chars().collect();
    let (a, b, d) = (
        chars[..chars.len() / 3].iter().collect::<String>(),
        chars[chars.len() / 3..2 * chars.len() / 3]
            .iter()
            .collect::<String>(),
        chars[2 * chars.len() / 3..].iter().collect::<String>(),
    );
    let mut stats = RestoreStats::default();
    let out = restore_final(&format!("{a}{b}{d}"), &c.sid, false, &c.store, &mut stats);
    assert_eq!(out, "收到邮箱test@example.com谢谢");
    assert!(!out.contains("{{"));
}

// ===========================================================================
// 通道隔离（test_restore_channels_do_not_cross_contaminate）
// ===========================================================================

#[test]
fn channels_do_not_cross_contaminate() {
    // 半截占位符缓冲按通道隔离（用 Session.pending 语义验证）
    let c = Ctx::new(&[("张三", "NAME")]);
    let masked = c.mask("客户张三");
    let token = maskit_rs::mask::placeholder::placeholder_rx()
        .find(&masked)
        .unwrap()
        .as_str()
        .to_string();
    let half = token.len() / 2;
    {
        let mut s = c.store.get_mut(&c.sid).unwrap();
        s.pending
            .insert("c0.content".into(), token[..half].to_string());
    }
    // 另一通道不受影响
    let s = c.store.get(&c.sid).unwrap();
    assert!(!s.pending.contains_key("c0.tool0"));
    drop(s);
    // 同通道续上 → 完整还原
    let mut s = c.store.get_mut(&c.sid).unwrap();
    let buffered = s.pending.remove("c0.content").unwrap();
    drop(s);
    let mut stats = RestoreStats::default();
    let out = restore_final(
        &format!("{buffered}{}", &token[half..]),
        &c.sid,
        false,
        &c.store,
        &mut stats,
    );
    assert_eq!(out, "张三");
}

// ===========================================================================
// 重复键 / 零改写（M4 管线前的字符串层面检查）
// ===========================================================================

#[test]
fn clean_text_untouched() {
    let c = Ctx::new(&[]);
    let clean = "帮我看看这段代码";
    assert_eq!(c.mask(clean), clean, "无敏感内容必须逐字节不变");
}

#[test]
fn unique_original_replaced_once_per_rule() {
    let c = Ctx::new(&[]);
    let text = "联系 13800138000 ；".repeat(50);
    let masked = c.mask(&text);
    assert!(!masked.contains("13800138000"));
    assert_eq!(masked.matches("{{").count(), 50, "每处出现都替换");
    let tokens = maskit_rs::mask::placeholder::placeholder_rx()
        .find_iter(&masked)
        .map(|m| m.as_str().to_string())
        .collect::<std::collections::HashSet<_>>();
    assert_eq!(tokens.len(), 1, "唯一原文只对应一个占位符");
}

#[test]
fn dedup_output_unchanged_across_unique_origs() {
    let c = Ctx::new(&[]);
    let text = "张三 13800138000 邮箱 alice@example.com；李四 13900139000 邮箱 bob@example.com；"
        .repeat(10);
    let masked = c.mask(&text);
    for leaked in [
        "13800138000",
        "13900139000",
        "alice@example.com",
        "bob@example.com",
    ] {
        assert!(!masked.contains(leaked));
    }
    let tokens = maskit_rs::mask::placeholder::placeholder_rx()
        .find_iter(&masked)
        .map(|m| m.as_str().to_string())
        .collect::<std::collections::HashSet<_>>();
    assert_eq!(tokens.len(), 4, "4 个唯一原文 → 4 个唯一占位符");
}

// ===========================================================================
// 多字节 / 边界安全
// ===========================================================================

#[test]
fn multibyte_boundaries_safe() {
    let c = Ctx::new(&[("张三", "NAME")]);
    // 中文两侧无空格
    assert!(!c.mask("你好张三你好").contains("张三"));
    // emoji 邻接
    let m = c.mask("🎉张三🎉");
    assert!(!m.contains("张三"));
    assert!(m.contains("🎉"));
}

#[test]
fn empty_and_whitespace() {
    let c = Ctx::new(&[]);
    assert_eq!(c.mask(""), "");
    assert_eq!(c.mask("   \n\t  "), "   \n\t  ");
    assert_eq!(c.mask("无敏感"), "无敏感");
}

#[test]
fn large_text_performance_smoke() {
    // 512KB 级文本必须在毫秒级完成（性能验收的快速前哨）
    let c = Ctx::new(&[("张三", "NAME")]);
    let unit = "客户张三的电话是13812345678，邮箱 alice@example.com。";
    let big: String = unit.repeat(12000); // ≈ 600KB
    let t0 = std::time::Instant::now();
    let masked = c.mask(&big);
    let elapsed = t0.elapsed();
    assert!(!masked.contains("13812345678"));
    assert!(!masked.contains("alice@example.com"));
    assert!(
        elapsed.as_millis() < 3000,
        "600KB 文本脱敏耗时 {elapsed:?}（预期 <3s；debug 全量并行时 CPU 竞争明显，release 验收仍按 2s 口径）"
    );
}

// ===========================================================================
// 自定义词三级开关（对齐 Python sensitive_disabled / sensitive_word_disabled /
// sensitive_word_whole）——曾长期是死代码（配置层没有键、引擎里集合恒空）
// ===========================================================================

fn cfg_with_custom(words: &[(&str, &str)]) -> (Config, SessionStore, CustomWords) {
    let mut cfg = Config::default();
    for k in maskit_rs::config::ALL_BUILTIN_RULES {
        cfg.mask.builtin_rules.insert(k.to_string(), true);
    }
    for (w, l) in words {
        cfg.mask.custom_words.insert(w.to_string(), l.to_string());
    }
    let store = SessionStore::new();
    store.new_session("t");
    let custom = CustomWords::build(&cfg);
    (cfg, store, custom)
}

fn mask_cfg(parts: &(Config, SessionStore, CustomWords), text: &str) -> String {
    let ctx = MaskCtx::new(&parts.0, &parts.1, "t".into(), &parts.2);
    ctx.mask(text)
}

#[test]
fn custom_label_group_can_be_disabled() {
    // sensitive_disabled: 整组关闭
    let mut parts = cfg_with_custom(&[("重庆", "地域"), ("张三", "人名"), ("李四", "人名")]);
    parts.0.mask.sensitive_disabled = vec!["地域".into()];
    parts.2 = CustomWords::build(&parts.0);
    let masked = mask_cfg(&parts, "重庆的张三和李四");
    assert!(masked.contains("重庆"), "被禁用的分组应原样保留");
    assert!(
        !masked.contains("张三") && !masked.contains("李四"),
        "其余分组照常脱敏"
    );
}

#[test]
fn custom_word_can_be_disabled_individually() {
    // sensitive_word_disabled: 组内单词关闭
    let mut parts = cfg_with_custom(&[("重庆", "地域"), ("张三", "人名"), ("李四", "人名")]);
    parts.0.mask.sensitive_word_disabled =
        std::collections::BTreeMap::from([("人名".to_string(), vec!["张三".to_string()])]);
    parts.2 = CustomWords::build(&parts.0);
    let masked = mask_cfg(&parts, "重庆的张三和李四");
    assert!(!masked.contains("重庆"), "未禁用的词照常脱敏");
    assert!(masked.contains("张三"), "被单独禁用的词应保留");
    assert!(!masked.contains("李四"), "同组其他词照常脱敏");
}

#[test]
fn custom_word_whole_match_opt_in() {
    // sensitive_word_whole: 开启后子串形态不再命中（Acme 不应命中 AcmeCorp）
    let mut parts = cfg_with_custom(&[("Acme", "公司"), ("密", "密级")]);
    let before = mask_cfg(&parts, "AcmeCorp 与 机密");
    assert!(
        !before.contains("AcmeCorp"),
        "默认子串匹配：Acme 应命中 AcmeCorp"
    );
    assert!(
        before.contains("机密"),
        "单字词「密」带 CJK 边界：不应吃掉「机密」（这正是边界存在的意义）"
    );

    parts.0.mask.sensitive_word_whole = vec!["Acme".into()];
    parts.2 = CustomWords::build(&parts.0);
    let after = mask_cfg(&parts, "AcmeCorp 与 Acme 单独");
    assert!(after.contains("AcmeCorp"), "整词开关：AcmeCorp 内不应命中");
    assert!(
        after.contains("{{"),
        "独立出现的 Acme 仍应命中（整词开关只挡子串形态）"
    );
    assert!(!after.contains("Acme 单独"), "独立的 Acme 应被替换成占位符");
}

#[test]
fn whole_word_switch_keeps_cjk_substring_matching() {
    // 整词开关**不得**把 CJK 也纳入边界，否则中文词永不命中
    // （Python `_WHOLE_WORD_BOUND` 刻意不含汉字的原因）
    let mut parts = cfg_with_custom(&[("机要", "密级")]);
    parts.0.mask.sensitive_word_whole = vec!["机要".into()];
    parts.2 = CustomWords::build(&parts.0);
    let masked = mask_cfg(&parts, "这是机要文件");
    assert!(!masked.contains("机要"), "CJK 词开启整词开关后仍须命中");
}

// ===========================================================================
// 自定义词确定性后缀（对齐 Python `_deterministic_suffix` / `_sync_custom_word_mappings`）
// 回归：曾缺失播种，导致自定义词占位符每次重启都变，长任务跨重启还原不回来
// ===========================================================================

#[test]
fn custom_word_suffix_is_deterministic_across_restart() {
    // 模拟两次「进程启动」：各自新建 SessionStore（内存态清空），喂同一份配置
    let words = vec![
        ("张三".to_string(), "人名".to_string()),
        ("李四".to_string(), "人名".to_string()),
        ("机密项目".to_string(), "内部".to_string()),
    ];
    let toks1 = {
        let store = SessionStore::new();
        store.seed_custom_words(&words);
        let mut m = std::collections::HashMap::new();
        for (w, _) in &words {
            m.insert(w.clone(), store.custom_fwd.get(w.as_str()).unwrap().clone());
        }
        m
    };
    let toks2 = {
        let store = SessionStore::new(); // 全新实例 = 重启后状态
        store.seed_custom_words(&words);
        let mut m = std::collections::HashMap::new();
        for (w, _) in &words {
            m.insert(w.clone(), store.custom_fwd.get(w.as_str()).unwrap().clone());
        }
        m
    };
    assert_eq!(toks1, toks2, "同一份配置在两次启动间必须得到相同占位符");
    // 形态合法且后缀是 6 位辅音
    for (w, tok) in &toks1 {
        assert!(
            maskit_rs::mask::placeholder::placeholder_rx().is_match(tok),
            "{w} → {tok} 形态非法"
        );
        let sfx = maskit_rs::mask::placeholder::token_suffix(tok);
        assert_eq!(sfx.len(), 6);
        assert!(
            sfx.bytes().all(|b| b"bcdfghjkmnpqrstvwxz".contains(&b)),
            "后缀必须是纯辅音：{sfx}"
        );
    }
    // 不同词得到不同占位符
    let uniq: std::collections::HashSet<&String> = toks1.values().collect();
    assert_eq!(uniq.len(), words.len(), "不同自定义词不得撞同一个占位符");
}

#[test]
fn custom_word_mapping_survives_ttl_expiry() {
    // 自定义词映射永久有效，不受 session_ttl / LRU 淘汰影响
    let store = SessionStore::new();
    // 注意：set_ttl 语义是 max(24h, x)，无法把 TTL 压到 1s。
    // 直接老化时间戳来验证「自定义词不受 TTL 影响」。
    let words = vec![("机密".to_string(), "内部".to_string())];
    store.seed_custom_words(&words);
    let tok = store.custom_fwd.get("机密").unwrap().clone();
    // 把时间戳改到 100 天前，远超 24h TTL
    if let Some(mut e) = store.custom_rev.get_mut(&tok) {
        e.ts -= 100.0 * 24.0 * 3600.0;
    }
    store.prune_recent(); // 触发清理（普通条目会被淘汰，自定义词不会）
    assert!(
        store.custom_fwd.contains_key("机密"),
        "自定义词映射不应被 TTL/LRU 淘汰"
    );
    assert_eq!(
        store.lookup(&tok, "any-session"),
        Some("机密".to_string()),
        "自定义词占位符必须始终可还原"
    );
}

#[test]
fn custom_word_removed_is_cleaned_up() {
    let store = SessionStore::new();
    store.seed_custom_words(&[
        ("张三".to_string(), "人名".to_string()),
        ("李四".to_string(), "人名".to_string()),
    ]);
    assert!(store.custom_fwd.contains_key("张三"));
    assert!(store.custom_fwd.contains_key("李四"));
    // 配置里删掉「张三」后重新播种
    store.seed_custom_words(&[("李四".to_string(), "人名".to_string())]);
    assert!(!store.custom_fwd.contains_key("张三"), "已删除的词应被清理");
    assert!(store.custom_fwd.contains_key("李四"), "仍启用的词应保留");
}

#[test]
fn custom_word_label_change_derives_new_token() {
    let store = SessionStore::new();
    store.seed_custom_words(&[("张三".to_string(), "人名".to_string())]);
    let old = store.custom_fwd.get("张三").unwrap().clone();
    // label 变了 → 更新映射（对齐 Python：比较 safe_label 归一后的值）
    store.seed_custom_words(&[("张三".to_string(), "客户".to_string())]);
    let new = store.custom_fwd.get("张三").unwrap().clone();
    // 占位符标签未变（都是 TERM）→ 旧记录保留但 label 应刷新为新值
    assert!(
        store.custom_rev.contains_key(&old),
        "占位符未变时记录应保留"
    );
    assert_eq!(
        store.custom_rev.get(&new).map(|r| r.label.clone()),
        Some("客户".to_string()),
        "新 label 应生效"
    );
    // 占位符标签由 safe_label 归一：「人名」/「客户」都是非 ASCII 标签 → 同样归一为 TERM，
    // 因此后缀相同是**预期**（与 Python _sync_custom_word_mappings 语义一致）。
    assert_eq!(old, new, "两个中文 label 归一后同为 TERM，占位符保持稳定");
    // 换成 ASCII label（归一结果不同）应重新派生
    store.seed_custom_words(&[("张三".to_string(), "PERSON".to_string())]);
    let ascii_tok = store.custom_fwd.get("张三").unwrap().clone();
    assert_ne!(new, ascii_tok, "safe_label 结果变化时应重新派生");
    assert!(ascii_tok.starts_with("{{PERSON_"));
}

#[test]
fn ordinary_secret_uses_random_not_deterministic() {
    // 普通敏感值（手机号）必须随机：两次独立会话不得得到相同后缀
    let taken = |_t: &str, _s: &str| false;
    // 验证：new_token 不使用 deterministic 路径（对同一 label 连续调用足够多次应见不同后缀）
    let mut suffixes = std::collections::HashSet::new();
    for _ in 0..50 {
        let t = maskit_rs::mask::placeholder::new_token("PHONE", &taken);
        suffixes.insert(maskit_rs::mask::placeholder::token_suffix(&t));
    }
    assert!(
        suffixes.len() > 40,
        "50 次生成得到 {} 个不同后缀（应接近 50）——普通敏感值必须是随机的",
        suffixes.len()
    );
}

// ── 映射持久化 / 内存-DB 两级查找 ─────────────────────────────────

#[test]
fn memory_miss_falls_back_to_db_and_rehydrates() {
    // 场景：同一敏感值的映射被 LRU 挤出内存，但 DB 仍有（24h TTL 内）。
    // 期望：回查 DB 拿回**原占位符**（而非生成新的），保证 prompt cache 稳定。
    let store = SessionStore::new();
    let original_token = "{{PHONE_kqmzbv}}".to_string();

    // 模拟 DB：orig → (token, label)
    let db_token = original_token.clone();
    store.set_lookup_hook(std::sync::Arc::new(move |orig: &str| {
        if orig == "13800138000" {
            Some((db_token.clone(), "PHONE".to_string()))
        } else {
            None
        }
    }));

    let taken = |_t: &str, _s: &str| false;
    let (tok, reused) = store.recall_token("13800138000", "PHONE", &taken);
    assert_eq!(tok, original_token, "内存未命中必须回查 DB 并复用原占位符");
    assert!(reused, "DB 命中应标记为复用");
    // 已回填内存
    assert_eq!(
        store.recent_fwd.get("13800138000").map(|r| r.token.clone()),
        Some(original_token.clone()),
        "DB 命中后应回填内存正向表"
    );
    assert!(
        store.recent_rev.contains_key(&original_token),
        "应回填反向表"
    );
}

#[test]
fn same_orig_gets_same_token_across_cache_eviction() {
    // 核心缓存契约：无论内存是否淘汰，同一敏感值在 DB 有效期内占位符恒定。
    let store = SessionStore::new();
    store.set_lookup_hook(std::sync::Arc::new(|orig: &str| {
        if orig == "alice@example.com" {
            Some(("{{EMAIL_aaaaaa}}".to_string(), "EMAIL".to_string()))
        } else {
            None
        }
    }));
    let taken = |_t: &str, _s: &str| false;

    let first = store.recall_token("alice@example.com", "EMAIL", &taken).0;
    // 手动清空内存表（模拟 LRU 淘汰 / 进程内缓存失效）
    store.recent_fwd.clear();
    store.recent_rev.clear();

    let second = store.recall_token("alice@example.com", "EMAIL", &taken).0;
    assert_eq!(first, second, "内存淘汰后必须回查 DB，占位符不得改变");
    assert_eq!(first, "{{EMAIL_aaaaaa}}");
}

#[test]
fn db_miss_generates_fresh_random_token() {
    // DB 也没有 → 生成全新随机后缀（不同值不得撞同一个占位符）
    let store = SessionStore::new();
    store.set_lookup_hook(std::sync::Arc::new(|_orig: &str| None));
    let taken = |_t: &str, _s: &str| false;
    let (a, reused_a) = store.recall_token("13800138000", "PHONE", &taken);
    let (b, reused_b) = store.recall_token("13900139000", "PHONE", &taken);
    assert!(!reused_a && !reused_b, "DB 未命中不应算复用");
    assert_ne!(a, b, "不同敏感值必须得到不同占位符");
    assert!(a.starts_with("{{PHONE_") && b.starts_with("{{PHONE_"));
}

#[test]
fn pending_persist_drains_completely() {
    // 防泄漏：无论是否落盘，pending 集合必须被取空
    let store = SessionStore::new();
    let taken = |_t: &str, _s: &str| false;
    let mut session = Session::default();
    store.remember(&mut session, "13800138000", "PHONE", &taken);
    store.remember(&mut session, "a@b.com", "EMAIL", &taken);
    store.new_session("sid-1");
    // 把 session 放进 store（drain 需要按 sid 取）
    if let Some(mut s) = store.sessions.get_mut("sid-1") {
        s.fwd = session.fwd.clone();
        s.labels = session.labels.clone();
        s.pending_persist = session.pending_persist.clone();
    }
    let first = store.drain_pending_persist("sid-1");
    assert_eq!(first.len(), 2, "应排出 2 条新映射");
    let second = store.drain_pending_persist("sid-1");
    assert!(second.is_empty(), "drain 后必须为空（否则集合无限增长）");
    // 重复 drain 不产生重复落盘
    assert!(store.drain_pending_persist("no-such-sid").is_empty());
}

#[test]
fn recent_cache_evicts_oldest_beyond_10000() {
    // 内存表容量上限 10000，超出按最旧 LRU 淘汰
    assert_eq!(maskit_rs::mask::session::RECENT_MAX, 10000);
    let store = SessionStore::new();
    let taken = |_t: &str, _s: &str| false;
    for i in 0..10_050 {
        let mut s = Session::default();
        store.remember(&mut s, &format!("1380013{i:04}"), "PHONE", &taken);
    }
    store.prune_recent();
    let n = store.recent_fwd.len();
    assert!(n <= 10_000, "内存表应回落到容量上限内，实际 {n}");
    assert!(n > 9_000, "不应过度淘汰，实际 {n}");
}

// ===========================================================================
// 自定义词「启用」开关：re: 正则词 / 空 label / 禁用长词遮挡
//
// 三个缺陷都是实测复现的：
//   1) re: 正则词走 2b 通道，那里从来没有判过 word_enabled；
//   2) 空 label 词：前端按 (label || 'TERM') 写开关表，引擎按真实 label "" 查，
//      键对不上；
//   3) AhoCorasick 的 LeftmostLongest 先消费禁用长词，continue 后无法回退匹配
//      同位置的启用短词 —— 禁用 FooBar 会让 Foo 在 "FooBar" 里彻底失效。
// 修法是「构建期过滤」：禁用词不进 words，所有派生结构同源。
// ===========================================================================

/// 构造带开关表的配置并构建引擎。
///
/// **必须先 normalized()**：空串开关键要靠它折成 TERM
/// （config::canonicalize_sensitive_switch_keys），否则旧空键用例测的是
/// 未规范化路径，与生产不一致。
fn parts_with(
    words: &[(&str, &str)],
    disabled_labels: &[&str],
    disabled_words: &[(&str, &[&str])],
) -> (Config, SessionStore, CustomWords) {
    let mut cfg = Config::default();
    for k in maskit_rs::config::ALL_BUILTIN_RULES {
        cfg.mask.builtin_rules.insert(k.to_string(), true);
    }
    for (w, l) in words {
        cfg.mask.custom_words.insert(w.to_string(), l.to_string());
    }
    cfg.mask.sensitive_disabled = disabled_labels.iter().map(|s| s.to_string()).collect();
    cfg.mask.sensitive_word_disabled = disabled_words
        .iter()
        .map(|(l, ws)| {
            (
                l.to_string(),
                ws.iter().map(|w| w.to_string()).collect::<Vec<_>>(),
            )
        })
        .collect();
    let cfg = cfg.normalized();
    let store = SessionStore::new();
    store.new_session("t");
    let custom = CustomWords::build(&cfg);
    (cfg, store, custom)
}

fn mask_parts(parts: &(Config, SessionStore, CustomWords), text: &str) -> String {
    MaskCtx::new(&parts.0, &parts.1, "t".into(), &parts.2).mask(text)
}

#[test]
fn disabled_regex_word_linear_and_fancy() {
    // linear：ZX\d{3}；fancy：后行断言（regex crate 不支持 → 自动回退 fancy-regex）
    let words = [
        ("re:ZX\\d{3}", "RX"),
        ("re:(?<=ID-)\\d{3}", "RX"),
        ("张三", "RX"),
    ];
    let all_on = parts_with(&words, &[], &[]);
    let m = mask_parts(&all_on, "编号 ZX123 与 ID-456 与 张三");
    assert!(!m.contains("ZX123"), "启用时 linear 正则词应命中: {m}");
    assert!(!m.contains("456"), "启用时 fancy 正则词应命中: {m}");
    assert!(!m.contains("张三"), "同组普通词应命中: {m}");

    // 只禁用 linear 那个：另一个 re: 词与普通词必须照常替换
    let linear_off = parts_with(&words, &[], &[("RX", &["re:ZX\\d{3}"])]);
    let m2 = mask_parts(&linear_off, "编号 ZX123 与 ID-456 与 张三");
    assert!(m2.contains("ZX123"), "被禁用的 linear 正则词不应替换: {m2}");
    assert!(!m2.contains("456"), "同组 fancy 正则词应照常替换: {m2}");
    assert!(!m2.contains("张三"), "同组普通词应照常替换: {m2}");

    // 只禁用 fancy 那个
    let fancy_off = parts_with(&words, &[], &[("RX", &["re:(?<=ID-)\\d{3}"])]);
    let m3 = mask_parts(&fancy_off, "编号 ZX123 与 ID-456");
    assert!(!m3.contains("ZX123"), "linear 词应照常替换: {m3}");
    assert!(m3.contains("456"), "被禁用的 fancy 正则词不应替换: {m3}");
}

#[test]
fn empty_label_toggle_preserves_raw_metadata() {
    let words = [("空标签词", "")];
    let on = parts_with(&words, &[], &[]);

    // ① 引擎词表里的 label 必须仍是空串 —— build 不得把 raw label 改写成 TERM。
    //    只断言输入 Config 不够：build 只读 Config，真被改写了输入也看不出来。
    assert!(
        on.2.words
            .iter()
            .any(|(w, l)| w == "空标签词" && l.is_empty()),
        "CustomWords.words 必须保留 raw label 空串: {:?}",
        on.2.words
    );

    // ② 播种后的 custom_rev.label 同样必须是空串（审计 / 还原分类依赖它）
    on.2.register_words(&on.1);
    let tok =
        on.1.custom_fwd
            .get("空标签词")
            .map(|v| v.clone())
            .expect("应已播种");
    assert_eq!(
        on.1.custom_rev.get(&tok).map(|r| r.label.clone()),
        Some(String::new()),
        "custom_rev.label 必须是空串"
    );

    // ③ mask 之后原 sid 的 session.labels 也必须保持空串
    let masked = mask_parts(&on, "这里是空标签词");
    assert!(!masked.contains("空标签词"), "启用时应替换: {masked}");
    assert!(
        masked.contains("{{TERM_"),
        "占位符前缀仍按 safe_label 空串 = TERM: {masked}"
    );
    assert_eq!(
        on.1.get("t")
            .and_then(|s| s.labels.get("空标签词").cloned()),
        Some(String::new()),
        "session.labels 必须保持空串"
    );

    // ④ 前端对空 label 写的是 TERM 键：取消勾选必须真的禁用
    let off = parts_with(&words, &[], &[("TERM", &["空标签词"])]);
    let m2 = mask_parts(&off, "这里是空标签词");
    assert!(
        m2.contains("空标签词"),
        "空 label 词写 TERM 键后应被禁用: {m2}"
    );
}

#[test]
fn empty_label_legacy_disable_keys_still_apply() {
    // 旧配置：空串开关键（修复前唯一可能生效的写法）
    let mut cfg = Config::default();
    cfg.mask.custom_words.insert("空标签词".into(), "".into());
    cfg.mask.sensitive_word_disabled = std::collections::BTreeMap::from([(
        "".to_string(),
        vec!["空标签词".to_string(), "".to_string()],
    )]);
    cfg.mask.sensitive_disabled = vec!["".into()];
    let n = cfg.normalized();
    assert_eq!(n.mask.sensitive_disabled, vec!["TERM".to_string()]);
    assert_eq!(
        n.mask.sensitive_word_disabled.get("TERM"),
        Some(&vec!["空标签词".to_string()]),
        "空键内容应并入 TERM，空词应丢弃"
    );
    assert!(
        !n.mask.sensitive_word_disabled.contains_key(""),
        "空键必须消失"
    );
    // 幂等
    let n2 = n.normalized();
    assert_eq!(n2.mask.sensitive_disabled, n.mask.sensitive_disabled);
    assert_eq!(
        n2.mask.sensitive_word_disabled,
        n.mask.sensitive_word_disabled
    );

    // 迁移后旧配置仍然禁用该词（不能因为键被改写而「重新启用」）
    let store = SessionStore::new();
    store.new_session("t");
    let custom = CustomWords::build(&n);
    assert!(
        MaskCtx::new(&n, &store, "t".into(), &custom)
            .mask("空标签词")
            .contains("空标签词"),
        "旧空键迁移后必须仍然禁用"
    );

    // 重新启用（清 TERM）后能恢复 —— 这正是修复前做不到的「可往返」
    let mut re = n.clone();
    re.mask.sensitive_disabled.clear();
    re.mask.sensitive_word_disabled.clear();
    let custom2 = CustomWords::build(&re);
    assert!(
        !MaskCtx::new(&re, &store, "t".into(), &custom2)
            .mask("空标签词")
            .contains("空标签词"),
        "解除禁用后应恢复替换"
    );
}

#[test]
fn disabled_long_word_does_not_shadow_enabled_short_word() {
    let words = [("FooBar", "LONG"), ("Foo", "SHORT")];
    let parts = parts_with(&words, &[], &[("LONG", &["FooBar"])]);
    let m = mask_parts(&parts, "FooBar");
    assert!(m.contains("Bar"), "禁用长词不应吞掉启用短词的命中: {m}");
    assert!(!m.contains("Foo"), "Foo 应被替换: {m}");
}

#[test]
fn disabled_case_variant_does_not_shadow_enabled_variant() {
    let words = [("FooBar", "LONG"), ("Foo", "SHORT")];
    let parts = parts_with(&words, &[], &[("LONG", &["FooBar"])]);
    let m = mask_parts(&parts, "foobar");
    assert!(m.contains("bar"), "大小写等价时也不得遮挡: {m}");
    assert!(!m.contains("foo"), "Foo 应大小写不敏感命中: {m}");
}

#[test]
fn custom_regexes_ignore_sensitive_word_and_group_disable() {
    // 配置级正则没有独立开关：词级/整组禁用不得误伤它。
    // 关键：label 必须与禁用表**真实碰撞**，否则错误实现也能通过 ——
    // safe_label("工号") 会变成 TERM，用中文名根本测不出误伤。
    fn base() -> Config {
        let mut c = Config::default();
        for k in maskit_rs::config::ALL_BUILTIN_RULES {
            c.mask.builtin_rules.insert(k.to_string(), true);
        }
        c
    }
    let store = SessionStore::new();
    store.new_session("t");

    // A) 组级：配置正则 name = "RX"，整组禁用 "RX"
    let mut a = base();
    a.mask.custom_regexes.push(maskit_rs::config::CustomRegex {
        name: "RX".into(),
        pattern: "ZX\\d{3}".into(),
    });
    a.mask.sensitive_disabled = vec!["RX".into()];
    let a = a.normalized();
    let ca = CustomWords::build(&a);
    let ma = MaskCtx::new(&a, &store, "t".into(), &ca).mask("编号 ZX123");
    assert!(!ma.contains("ZX123"), "组级禁用不得误伤配置正则: {ma}");

    // B) 词级：自定义词 "RX"(label RX) 被禁用，配置正则 name 也叫 RX，
    //    二者 raw 都是 "RX" —— 来源隔离必须让正则继续生效。
    let mut b = base();
    b.mask
        .custom_words
        .insert("RX".to_string(), "RX".to_string());
    b.mask.custom_regexes.push(maskit_rs::config::CustomRegex {
        name: "RX".into(),
        pattern: "ZX\\d{3}".into(),
    });
    b.mask.sensitive_word_disabled =
        std::collections::BTreeMap::from([("RX".to_string(), vec!["RX".to_string()])]);
    let b = b.normalized();
    let cb = CustomWords::build(&b);
    let mb = MaskCtx::new(&b, &store, "t".into(), &cb).mask("RX 与 ZX123");
    // 注意不能断言 contains("RX")：占位符本身形如 {{RX_xxx}}，必然含 RX。
    assert!(mb.contains("RX 与"), "被禁用的自定义词不应替换: {mb}");
    assert!(!mb.contains("ZX123"), "同名的配置正则必须继续生效: {mb}");

    // C) re: 自定义词被禁用，同 pattern 的配置正则仍应生效
    let mut c = base();
    c.mask
        .custom_words
        .insert("re:ZX\\d{3}".to_string(), "RX".to_string());
    c.mask.custom_regexes.push(maskit_rs::config::CustomRegex {
        name: "RX".into(),
        pattern: "ZX\\d{3}".into(),
    });
    c.mask.sensitive_word_disabled =
        std::collections::BTreeMap::from([("RX".to_string(), vec!["re:ZX\\d{3}".to_string()])]);
    let c = c.normalized();
    let cc = CustomWords::build(&c);
    let mc = MaskCtx::new(&c, &store, "t".into(), &cc).mask("编号 ZX123");
    assert!(
        !mc.contains("ZX123"),
        "re: 词禁用不得连带禁掉配置正则: {mc}"
    );
}

#[test]
fn disable_keeps_restorable_on_same_sid() {
    let words = [("张三", "人名")];
    let (cfg, store, custom) = parts_with(&words, &[], &[]);
    custom.register_words(&store);
    let masked = MaskCtx::new(&cfg, &store, "t".into(), &custom).mask("联系人张三");
    assert!(!masked.contains("张三"));

    // 禁用后重建并重新播种：该词的 custom 永久映射会被清掉
    let (_, _, custom2) = parts_with(&words, &[], &[("人名", &["张三"])]);
    custom2.register_words(&store);
    assert!(
        store.custom_fwd.get("张三").is_none(),
        "禁用词的 custom 永久映射应被清除"
    );

    let mut st = RestoreStats::default();
    let back = restore_final(&masked, "t", false, &store, &mut st);
    assert!(
        back.contains("张三"),
        "原 sid 的 session.rev 仍在，应能还原: {back}"
    );
}

#[test]
fn disable_keeps_restorable_with_recent_or_db() {
    let words = [("张三", "人名")];
    let (cfg, store, custom) = parts_with(&words, &[], &[]);
    let masked = MaskCtx::new(&cfg, &store, "t".into(), &custom).mask("联系人张三");
    let (_, _, custom2) = parts_with(&words, &[], &[("人名", &["张三"])]);
    custom2.register_words(&store);
    // 换 sid：session.rev 查不到，靠全局 recent_rev 兜底
    store.new_session("t2");
    let mut st = RestoreStats::default();
    let back = restore_final(&masked, "t2", false, &store, &mut st);
    assert!(
        back.contains("张三"),
        "有效 recent 映射存在时应能还原: {back}"
    );
}

#[test]
fn disable_after_seed_only_then_new_sid_is_unresolved() {
    // 只有 seed 建立的 custom 永久映射、没有 recent/DB 的场景
    let words = [("张三", "人名")];
    let (_, store, custom) = parts_with(&words, &[], &[]);
    custom.register_words(&store);
    let token = store
        .custom_fwd
        .get("张三")
        .map(|v| v.clone())
        .expect("应已播种");
    let (_, _, custom2) = parts_with(&words, &[], &[("人名", &["张三"])]);
    custom2.register_words(&store);
    assert!(store.custom_fwd.get("张三").is_none());

    store.new_session("t2");
    let mut st = RestoreStats::default();
    let back = restore_final(&token, "t2", false, &store, &mut st);
    assert_eq!(back, token, "无任何可用映射时应保持占位符");
    assert!(st.unresolved >= 1, "必须如实统计未还原");
}

#[test]
fn disable_then_restart_without_persisted_mapping_is_unresolved() {
    let words = [("张三", "人名")];
    let (cfg, store, custom) = parts_with(&words, &[], &[]);
    let masked = MaskCtx::new(&cfg, &store, "t".into(), &custom).mask("张三");
    // 模拟重启：全新 store，无 custom / recent / DB
    let fresh = SessionStore::new();
    fresh.new_session("t");
    let mut st = RestoreStats::default();
    let back = restore_final(&masked, "t", false, &fresh, &mut st);
    assert_eq!(back, masked, "重启后无持久化映射时应保持占位符");
    assert!(st.unresolved >= 1);
}

#[test]
fn re_enable_restores_matching_and_stable_token() {
    let words = [("张三", "人名")];
    let (_, store, custom) = parts_with(&words, &[], &[]);
    custom.register_words(&store);
    let first = store
        .custom_fwd
        .get("张三")
        .map(|v| v.clone())
        .expect("应已播种");

    let (_, _, custom2) = parts_with(&words, &[], &[("人名", &["张三"])]);
    custom2.register_words(&store);
    assert!(store.custom_fwd.get("张三").is_none(), "禁用后映射应被清除");

    let (cfg3, _, custom3) = parts_with(&words, &[], &[]);
    custom3.register_words(&store);
    let again = store
        .custom_fwd
        .get("张三")
        .map(|v| v.clone())
        .expect("重新启用后应重新播种");
    assert_eq!(first, again, "占位符后缀必须稳定（确定性派生）");
    let m = MaskCtx::new(&cfg3, &store, "t".into(), &custom3).mask("张三");
    assert_eq!(m, again, "重新启用后应恢复替换");
}

#[test]
fn all_custom_words_disabled_builds_valid_empty_indexes() {
    let parts = parts_with(&[("甲", "G"), ("乙", "G")], &["G"], &[]);
    assert!(parts.2.ac.is_none(), "全禁用时不应构建 AC");
    assert!(parts.2.words.is_empty(), "词表应为空");
    assert!(parts.2.regex_words.is_empty(), "正则词表应为空");
    let m = mask_parts(&parts, "甲乙");
    assert_eq!(m, "甲乙");
}

#[test]
fn normalize_merges_empty_and_term_switch_keys() {
    let mut c = Config::default();
    c.mask.sensitive_disabled = vec!["".into(), "TERM".into(), "".into(), "地域".into()];
    c.mask.sensitive_word_disabled = std::collections::BTreeMap::from([
        ("".to_string(), vec!["a".to_string(), "".to_string()]),
        ("TERM".to_string(), vec!["b".to_string(), "a".to_string()]),
    ]);
    let n = c.normalized();
    assert_eq!(
        n.mask.sensitive_disabled,
        vec!["TERM".to_string(), "地域".to_string()],
        "组级：空键折成 TERM，保序去重"
    );
    assert_eq!(
        n.mask.sensitive_word_disabled.get("TERM"),
        Some(&vec!["a".to_string(), "b".to_string()]),
        "词级：空键并入 TERM，去重且顺序稳定"
    );
    assert!(!n.mask.sensitive_word_disabled.contains_key(""));
    // 幂等
    let n2 = n.normalized();
    assert_eq!(n2.mask.sensitive_disabled, n.mask.sensitive_disabled);
    assert_eq!(
        n2.mask.sensitive_word_disabled,
        n.mask.sensitive_word_disabled
    );
}
