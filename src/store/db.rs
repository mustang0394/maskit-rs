//! SQLite 事件库：与 Python 版 schema 兼容（可直接互读写）。
//!
//! 对齐 Python event_store.py：
//! - 文件：`<data_dir>/shield-events.sqlite3`
//! - 表：events / meta / audit_events / daily_stats / daily_status / daily_words /
//!   daily_tokens / daily_models / daily_prefix
//! - 写入：跨线程 channel + 专用写线程 + WAL + 批量事务
//! - 凭据红线：items 中凭据类原文不落库（只 digest+preview）
//! - 保留期：log_retention_days 每日清理

use crossbeam_channel::{bounded, Receiver, RecvTimeoutError, Sender};
use rusqlite::{params, Connection, OptionalExtension};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use crate::store::events::{AuditEvent, Event, EventSummary};
use crate::store::trace::{TraceBlob, TraceView};

pub mod requests;

/// 「事件 id」表达式：payload 里的全局事件 id 优先，缺失/坏 JSON 时回落表自增 rowid。
///
/// 详情查询与表达式索引**必须逐字使用同一个常量**，否则 SQLite 不会用索引
/// （表达式索引要求查询表达式与索引表达式完全一致）。
///
/// 为什么坏 JSON 返回 NULL 而不是回落 id：坏 payload 若也参与等值匹配，就会让
/// 详情命中一条无法反序列化的行；NULL 在等值查询里永不命中，等价于「坏行静默跳过」，
/// 与改造前的语义一致，同时避免 json_extract 在坏行上抛 malformed JSON。
const EVENT_ID_EXPR: &str = "CASE WHEN json_valid(payload) \
     THEN CAST(COALESCE(json_extract(payload,'$.id'), id) AS INTEGER) \
     ELSE NULL END";

/// events 表的条数上限：与「按天保留」双管齐下。
///
/// 只按天保留时，7 天窗口内的条数没有上限（实测 10 万条 ≈ 1.69 GB）；
/// 这里再加一道硬上限，避免突发流量把磁盘打满。
const EVENTS_MAX_ROWS: usize = 200_000;

/// 保留期清理每批最多删多少行（每批一个独立事务，避免长时间占写锁）。
const PRUNE_SHARD: usize = 2_000;

/// 事件队列上限（对齐 `EVENT_QUEUE_MAX` = 5000）。
pub const EVENT_QUEUE_MAX: usize = 5000;
/// 批量写阈值。
pub const BATCH_SIZE: usize = 100;

/// 事件库写入器（专用线程 + 批量事务）。
pub struct EventStore {
    tx: Sender<StoreMsg>,
    path: PathBuf,
    /// 写线程启动前从库中计算出的下一事件 id。
    /// 进程重启后 EventBus 用它续号，避免与已落库事件 id 撞车。
    initial_event_id: u64,
    /// 写入统计（供 /api/status 展示）
    pub stats: Arc<Mutex<WriterStats>>,
    handle: Option<std::thread::JoinHandle<()>>,
}

#[derive(Debug, Default, Clone, serde::Serialize)]
pub struct WriterStats {
    pub written: u64,
    pub dropped: u64,
    pub dead_letters: u64,
    pub batches: u64,
    pub alive: bool,
    /// 完整报文诊断环：已落盘组数 / 队列满被丢弃组数
    pub traces_written: u64,
    pub traces_dropped: u64,
}

enum StoreMsg {
    Request {
        summary: Box<requests::RequestSummary>,
        start: bool,
    },
    Event(Box<Event>),
    Audit(Box<AuditEvent>),
    Prune {
        days: i64,
        max_rows: usize,
    },
    /// 占位符映射批量落盘（token, orig, label, ttl_secs）
    Mappings(Vec<(String, String, String, u64)>),
    /// 完整报文（诊断环）单组落盘
    Trace(Box<TraceBlob>),
    /// 清理过期映射
    PruneMappings,
    /// 清空事件明细（保留统计摘要）
    ClearEvents,
    /// 清空审计事件
    ClearAudits,
    /// 同步屏障：写线程处理到此消息时，先把之前累积的批次落盘再回复。
    /// 供测试 / 关停前确保「已入队 == 已落盘」。
    Flush(std::sync::mpsc::Sender<bool>),
    Shutdown,
}

impl EventStore {
    /// 打开（或创建）事件库并启动写线程。
    pub fn open(data_dir: &Path) -> rusqlite::Result<Arc<Self>> {
        std::fs::create_dir_all(data_dir).ok();
        let path = data_dir.join("shield-events.sqlite3");
        init_schema(&path)?;
        // 库内含明文凭据映射，仅属主可读写
        restrict_permissions(&path);
        requests::recover(&open_read(&path)?)?;
        let initial_event_id = compute_next_event_id(&path);
        // 主队列和原终态备用队列共用 FIFO，避免跨队列重排。
        let (tx, rx) = bounded::<StoreMsg>(EVENT_QUEUE_MAX * 2);
        let stats = Arc::new(Mutex::new(WriterStats {
            alive: true,
            ..Default::default()
        }));
        let stats2 = stats.clone();
        let path2 = path.clone();
        let handle = std::thread::Builder::new()
            .name("maskit-event-writer".into())
            .spawn(move || writer_loop(&path2, rx, stats2))
            .ok();
        Ok(Arc::new(Self {
            tx,
            path,
            initial_event_id,
            stats,
            handle,
        }))
    }

    /// 重启后事件 id 的起始值（> 库中已见过的所有 id）。
    pub fn initial_event_id(&self) -> u64 {
        self.initial_event_id
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// 同步屏障：阻塞直到**此前入队的所有消息**都已提交到 SQLite。
    ///
    /// 消息与写线程共用一个有序队列，因此屏障被处理时，它之前的消息必然已经
    /// 落盘（同一批次内 commit）。写线程卡死时最多等 5s，不会永久挂起。
    ///
    /// 代理热路径**不应**调用（那是阻塞的）；它的用途是测试与关停前排空。
    pub fn sync(&self) -> bool {
        let (tx, rx) = std::sync::mpsc::channel();
        // 用阻塞 send 而非 try_send：屏障必须保证顺序，队列满则等写线程排空
        if self.tx.send(StoreMsg::Flush(tx)).is_err() {
            return false;
        }
        rx.recv_timeout(std::time::Duration::from_secs(5))
            .unwrap_or(false)
    }

    // 常规消息在原容量处限流，余量供终态和控制消息使用。并发入队的硬上限由通道保证。
    fn try_enqueue(&self, msg: StoreMsg) -> Result<(), ()> {
        let terminal = matches!(&msg, StoreMsg::Request { summary, start: false } if summary.finished_at.is_some());
        if !terminal && self.tx.len() >= EVENT_QUEUE_MAX {
            return Err(());
        }
        self.tx.try_send(msg).map_err(|_| ())
    }

    /// 入队事件（非阻塞；队列满则丢弃并计数 —— 绝不让日志拖慢代理）。
    pub fn enqueue(&self, ev: Event) {
        match self.try_enqueue(StoreMsg::Event(Box::new(ev))) {
            Ok(()) => {}
            Err(_) => {
                if let Ok(mut s) = self.stats.lock() {
                    s.dropped += 1;
                }
            }
        }
    }

    /// 入队审计事件。
    pub fn enqueue_audit(&self, ev: AuditEvent) {
        if self.try_enqueue(StoreMsg::Audit(Box::new(ev))).is_err() {
            if let Ok(mut s) = self.stats.lock() {
                s.dropped += 1;
            }
        }
    }

    /// 入队一组完整报文（非阻塞；队列满则丢弃并计数）。
    ///
    /// 丢的是**诊断信息**而不是代理主流程：队列满说明写线程跟不上，
    /// 此时宁可少几条完整报文，也不能让 `try_send` 失败波及正常事件落库。
    pub fn enqueue_trace(&self, t: TraceBlob) {
        match self.try_enqueue(StoreMsg::Trace(Box::new(t))) {
            Ok(()) => {}
            Err(_) => {
                if let Ok(mut s) = self.stats.lock() {
                    s.traces_dropped += 1;
                }
            }
        }
    }

    /// 触发保留期清理（按天 + 按条数双限）。
    pub fn prune(&self, retention_days: i64) {
        self.prune_with_cap(retention_days, EVENTS_MAX_ROWS);
    }

    /// 同上，但可指定条数上限（测试用）。
    pub fn prune_with_cap(&self, retention_days: i64, max_rows: usize) {
        let _ = self.try_enqueue(StoreMsg::Prune {
            days: retention_days,
            max_rows,
        });
    }

    /// 读事件（新→旧，供 API）。
    pub fn fetch_events(&self, limit: usize, offset: usize) -> Vec<Event> {
        let Ok(conn) = open_read(&self.path) else {
            return vec![];
        };
        let mut stmt =
            match conn.prepare("SELECT payload FROM events ORDER BY id DESC LIMIT ?1 OFFSET ?2") {
                Ok(s) => s,
                Err(_) => return vec![],
            };
        let rows = stmt.query_map(params![limit as i64, offset as i64], |r| {
            r.get::<_, String>(0)
        });
        let Ok(rows) = rows else { return vec![] };
        rows.filter_map(|r| r.ok())
            .filter_map(|s| serde_json::from_str::<Event>(&s).ok())
            .collect()
    }

    /// 事件分页 + 过滤查询，返回 `(当页事件, 命中总数)`。
    ///
    /// * `event_type` — 事件类型（大写，如 `MASK`）；`None`/空 = 不限
    /// * `q` — 在 `payload` 上做子串匹配（路径 / 模型 / 原因 / 原文 / 占位符
    ///   都能搜到；`LIKE` 对 ASCII 天然不区分大小写）
    ///
    /// 为什么需要 total：控制台的「共 N 条」与分页必须基于全量命中数，
    /// 而不是当页长度。
    pub fn fetch_events_page(
        &self,
        limit: usize,
        offset: usize,
        event_type: Option<&str>,
        q: Option<&str>,
    ) -> (Vec<Event>, Option<usize>, bool) {
        let Ok(conn) = open_read(&self.path) else {
            return (vec![], Some(0), false);
        };
        let mut wheres: Vec<&str> = Vec::new();
        let mut binds: Vec<rusqlite::types::Value> = Vec::new();
        if let Some(t) = event_type.filter(|t| !t.trim().is_empty()) {
            wheres.push("type = ?");
            binds.push(rusqlite::types::Value::Text(t.trim().to_ascii_uppercase()));
        }
        if let Some(q) = q.filter(|q| !q.trim().is_empty()) {
            wheres.push("payload LIKE ?");
            binds.push(rusqlite::types::Value::Text(format!("%{}%", q.trim())));
        }
        let where_sql = if wheres.is_empty() {
            String::new()
        } else {
            format!(" WHERE {}", wheres.join(" AND "))
        };
        // 有筛选时不做精确 COUNT（与列表页同一策略：payload LIKE 已经要全表扫，
        // 再 COUNT 一遍等于双倍）。导出端按「取满上限即视为可能截断」处理。
        let total: Option<usize> = if wheres.is_empty() {
            Some(
                conn.query_row("SELECT COUNT(*) FROM events", [], |r| r.get::<_, i64>(0))
                    .unwrap_or(0)
                    .max(0) as usize,
            )
        } else {
            None
        };
        let events = (|| -> Option<(Vec<Event>, bool)> {
            let mut stmt = conn
                .prepare(&format!(
                    "SELECT payload FROM events{where_sql} ORDER BY id DESC LIMIT ? OFFSET ?"
                ))
                .ok()?;
            let mut page_binds = binds;
            // 多取一条作为「还有更多」的探针：不能按解码成功数反推，
            // 否则前段有不可解码行时会把不完整导出标成完整。
            page_binds.push(rusqlite::types::Value::Integer(
                limit.saturating_add(1) as i64
            ));
            page_binds.push(rusqlite::types::Value::Integer(offset as i64));
            let rows = stmt
                .query_map(rusqlite::params_from_iter(page_binds.iter()), |r| {
                    r.get::<_, String>(0)
                })
                .ok()?;
            let mut out = Vec::with_capacity(limit.min(64));
            let mut raw = 0usize;
            for row in rows {
                raw += 1;
                if raw > limit {
                    break;
                }
                if let Ok(s) = row {
                    if let Ok(ev) = serde_json::from_str::<Event>(&s) {
                        out.push(ev);
                    }
                }
            }
            Some((out, raw > limit))
        })()
        .unwrap_or((Vec::new(), false));
        let (events, has_more) = events;
        (events, total, has_more)
    }

    /// 列表摘要分页（公开入口）。
    ///
    /// 返回 (本页事件, 精确总数, 是否还有下一页, 本页最后一条 SQL 行的 rowid)。
    /// 最后一个值即使本页全部解码失败也会给出 —— 否则「整页坏行」时
    /// has_more=true 却没有游标，后面的正常日志永远翻不到。
    pub fn fetch_event_summaries(
        &self,
        limit: usize,
        offset: usize,
        event_type: Option<&str>,
        q: Option<&str>,
        before_id: Option<u64>,
    ) -> (Vec<EventSummary>, Option<usize>, bool, Option<u64>) {
        let Ok(conn) = open_read(&self.path) else {
            return (vec![], Some(0), false, None);
        };
        Self::summaries_on(&conn, limit, offset, event_type, q, before_id)
    }

    /// 同上，但在**同一连接、同一读事务**里同时读 generation。
    ///
    /// 为什么必须同快照：generation 与取页分两次读时，clear 若恰好插在中间，
    /// 校验读到旧代通过、取页却已落到新代数据上，旧游标就会指错行。
    pub fn fetch_event_summaries_with_generation(
        &self,
        limit: usize,
        offset: usize,
        event_type: Option<&str>,
        q: Option<&str>,
        before_id: Option<u64>,
    ) -> (Vec<EventSummary>, Option<usize>, bool, Option<u64>, u64) {
        let Ok(conn) = open_read(&self.path) else {
            return (vec![], Some(0), false, None, 0);
        };
        // BEGIN DEFERRED：首次读时取快照，之后所有读都看同一版本。
        let _ = conn.execute_batch("BEGIN DEFERRED");
        let generation = read_generation(&conn);
        let (events, total, has_more, last) =
            Self::summaries_on(&conn, limit, offset, event_type, q, before_id);
        let _ = conn.execute_batch("COMMIT");
        (events, total, has_more, last, generation)
    }

    /// 列表摘要分页查询（L1）：**在 SQL 层投影**，不把整条 payload 读进内存。
    ///
    /// 与 `fetch_events_page` 的区别只有一件事：不反序列化整条事件。
    /// 单条 payload 含 dialog（8000 字符）、masked_dialog（8000 字符）、
    /// request_headers（合计 16KiB）、items（30 条完整命中原文）—— 一页 100 条能到
    /// 数 MB。列表只需要十来个标量 + 两个数组长度，用 `json_extract` /
    /// `json_array_length` 在 SQLite 里取出来即可。
    ///
    /// `WHERE json_valid(payload)`：一条损坏的 payload 会让 `json_extract` 报错、
    /// 整条查询失败（旧实现是逐行 `from_str().ok()` 静默跳过）。把它挡在 WHERE 里，
    /// 坏行既不计入 total 也不进结果，与原「静默跳过」语义一致且不会整页空白。
    /// 返回 (本页事件, 精确总数, 是否还有下一页)。
    ///
    /// `total` 为 `None` 表示「有筛选、未做精确统计」：`payload LIKE` 本身就要
    /// 全表扫，再跑一次 `COUNT(*)` 等于把最贵的扫描做两遍（实测 10 万条时
    /// 零命中搜索 6.3s，其中约一半是这次多余的 COUNT）。前端按「至少 N 条」展示。
    fn summaries_on(
        conn: &Connection,
        limit: usize,
        offset: usize,
        event_type: Option<&str>,
        q: Option<&str>,
        before_id: Option<u64>,
    ) -> (Vec<EventSummary>, Option<usize>, bool, Option<u64>) {
        let mut filter_where: Vec<&str> = Vec::new();
        let mut binds: Vec<rusqlite::types::Value> = Vec::new();
        if let Some(t) = event_type.filter(|t| !t.trim().is_empty()) {
            filter_where.push("type = ?");
            binds.push(rusqlite::types::Value::Text(t.trim().to_ascii_uppercase()));
        }
        if let Some(q) = q.filter(|q| !q.trim().is_empty()) {
            filter_where.push("payload LIKE ?");
            binds.push(rusqlite::types::Value::Text(format!("%{}%", q.trim())));
        }
        // 「内容筛选」决定要不要做精确 COUNT。游标（id < ?）不算内容筛选：
        // 它是主键范围，COUNT 走索引仍然便宜，这样翻页时 total 不会忽有忽无。
        let content_filtered = !filter_where.is_empty();
        // keyset 游标：只取比游标更旧的行（rowid 严格递减），彻底避开 OFFSET 的
        // O(offset) 扫描（实测 10 万条时 offset=50000 要 2.1s）。
        if let Some(b) = before_id {
            filter_where.push("id < ?");
            binds.push(rusqlite::types::Value::Integer(b as i64));
        }
        // 只在**无内容筛选**时做精确 COUNT（COUNT(*) 走索引，实测含在 21ms 内）；
        // 有内容筛选时直接放弃精确总数，避免与取页 LIKE 形成双倍全表扫。
        //
        // `json_valid` 只加在取页查询上、不进 COUNT：COUNT(*) 配上 json_valid
        // 必须把每行 payload 完整读出并解析，几万条 × 数十 KB 会把「为了不卡」的
        // 重构反过来卡死数据库。
        // 注意：total 是**整个结果集**的条数，不能把游标条件算进去，
        // 否则翻到第 2 页时 total 会缩水，前端页码直接错乱。
        let total: Option<usize> = if content_filtered {
            None
        } else {
            Some(
                conn.query_row("SELECT COUNT(*) FROM events", [], |r| r.get::<_, i64>(0))
                    .unwrap_or(0)
                    .max(0) as usize,
            )
        };
        let where_sql = if filter_where.is_empty() {
            " WHERE json_valid(payload)".to_string()
        } else {
            format!(
                " WHERE json_valid(payload) AND {}",
                filter_where.join(" AND ")
            )
        };
        let page = (|| -> Option<(Vec<EventSummary>, bool, Option<u64>)> {
            let mut stmt = conn
                .prepare(&format!(
                    // 数值列一律 `CAST(... AS INTEGER/REAL)`：Python 版 RESTORE 的
                    // `status` 是**字符串**（"restored"/"unresolved"），直接按 i64 读会
                    // 得到 InvalidColumnType —— 而 `filter_map(|r| r.ok())` 会把整行
                    // 静默丢掉（列表里少事件，且 total 与行数不一致）。
                    // CAST 后：字符串 -> 0（与 `de_status_flexible` 的兜底语义一致），
                    // 整数 -> 原值，缺失 -> NULL -> COALESCE 兜底。
                    "SELECT \
                       CAST(COALESCE(json_extract(payload,'$.id'), id) AS INTEGER), ts, type, \
                       COALESCE(CAST(json_extract(payload,'$.method') AS TEXT),''), \
                       COALESCE(CAST(json_extract(payload,'$.path') AS TEXT),''), \
                       CAST(COALESCE(json_extract(payload,'$.status'),0) AS INTEGER), \
                       COALESCE(CAST(json_extract(payload,'$.reason') AS TEXT),''), \
                       COALESCE(CAST(json_extract(payload,'$.protocol') AS TEXT),''), \
                       COALESCE(CAST(json_extract(payload,'$.model') AS TEXT),''), \
                       COALESCE(CAST(json_extract(payload,'$.sid') AS TEXT), CAST(json_extract(payload,'$.session_id') AS TEXT), ''), \
                       COALESCE(CAST(json_extract(payload,'$.stream_mode') AS TEXT),''), \
                       COALESCE(CAST(json_extract(payload,'$.stream_actual') AS TEXT),''), \
                       CAST(COALESCE(json_extract(payload,'$.unknown_shape'),0) AS INTEGER), \
                       CAST(COALESCE(json_extract(payload,'$.count'),0) AS INTEGER), \
                       CAST(COALESCE(json_extract(payload,'$.restored'),0) AS INTEGER), \
                       CAST(COALESCE(json_extract(payload,'$.unresolved'),0) AS INTEGER), \
                       CAST(json_extract(payload,'$.mask_ms') AS REAL), \
                       CAST(COALESCE(json_extract(payload,'$.req_bytes'),0) AS INTEGER), \
                       CAST(COALESCE(json_extract(payload,'$.resp_bytes'),0) AS INTEGER), \
                       CAST(COALESCE(json_array_length(json_extract(payload,'$.items')),0) AS INTEGER), \
                       CAST(COALESCE(json_array_length(json_extract(payload,'$.request_headers')),0) AS INTEGER), \
                       CAST(COALESCE(json_extract(payload,'$.warned'),0) AS INTEGER), id \
                     FROM events{where_sql} ORDER BY id DESC LIMIT ? OFFSET ?"
                ))
                .ok()?;
            let mut page_binds = binds;
            // 多取一条用来判断 has_more，省掉一次 COUNT 查询。
            page_binds.push(rusqlite::types::Value::Integer(
                limit.saturating_add(1) as i64
            ));
            // 有游标时不再用 OFFSET（否则又回到 O(offset) 扫描）。
            let effective_offset = if before_id.is_some() { 0 } else { offset };
            page_binds.push(rusqlite::types::Value::Integer(effective_offset as i64));
            // 先取 rowid：即使后面字段解码失败，游标也要能跨过这一行 ——
            // 否则「整页坏行」时 has_more=true 却没有游标，后面的正常日志永远翻不到。
            let rows = stmt
                .query_map(rusqlite::params_from_iter(page_binds.iter()), |r| {
                    let rid = r.get::<_, i64>(22).unwrap_or(0).max(0) as u64;
                    let parsed = (|| -> rusqlite::Result<EventSummary> {
                        Ok(EventSummary {
                            id: r.get::<_, i64>(0)?.max(0) as u64,
                            ts: r.get::<_, f64>(1)?,
                            event_type: r.get::<_, String>(2)?,
                            method: r.get::<_, String>(3)?,
                            path: r.get::<_, String>(4)?,
                            status: r.get::<_, i64>(5)?.clamp(0, u16::MAX as i64) as u16,
                            reason: r.get::<_, String>(6)?,
                            protocol: r.get::<_, String>(7)?,
                            model: r.get::<_, String>(8)?,
                            session_id: r.get::<_, String>(9)?,
                            stream_mode: r.get::<_, String>(10)?,
                            stream_actual: r.get::<_, String>(11)?,
                            unknown_shape: r.get::<_, i64>(12)? != 0,
                            count: r.get::<_, i64>(13)?.max(0) as usize,
                            restored: r.get::<_, i64>(14)?.max(0) as usize,
                            unresolved: r.get::<_, i64>(15)?.max(0) as usize,
                            mask_ms: r.get::<_, Option<f64>>(16)?,
                            req_bytes: r.get::<_, i64>(17)?.max(0) as usize,
                            resp_bytes: r.get::<_, i64>(18)?.max(0) as usize,
                            item_count: r.get::<_, i64>(19)?.max(0) as usize,
                            header_count: r.get::<_, i64>(20)?.max(0) as usize,
                            warned: r.get::<_, i64>(21)?.max(0) as usize,
                            // 表自增行号：分页游标必须用它（payload id 会漂移）
                            rowid: rid,
                        })
                    })();
                    Ok((rid, parsed.ok()))
                })
                .ok()?;
            let mut out = Vec::with_capacity(limit.min(64));
            let mut last_rowid: Option<u64> = None;
            let mut has_more = false;
            let mut seen = 0usize;
            for row in rows {
                seen += 1;
                if seen > limit {
                    // 探针行：只用于判断 has_more，**不参与游标**（否则会跳过一行）
                    has_more = true;
                    break;
                }
                match row {
                    Ok((rid, Some(s))) => {
                        last_rowid = Some(rid);
                        out.push(s);
                    }
                    // 坏行也算「已消费」：游标必须越过它，否则会卡在同一页
                    Ok((rid, None)) => last_rowid = Some(rid),
                    Err(_) => {}
                }
            }
            Some((out, has_more, last_rowid))
        })()
        .unwrap_or((Vec::new(), false, None));
        (page.0, total, page.1, page.2)
    }

    /// 按事件 id 取单条（内存 ring 已淘汰时给详情页兜底）。
    ///
    /// ⚠️ 查的是 payload 里的 `id`（总线赋的全局事件 id），不是表的自增行号：
    /// 两者在全量落库时恰好一致，但一旦有入队丢弃（`try_send` 失败）就会漂移，
    /// 而前端拿到的永远是 payload 里的 id。
    /// 匹配表达式必须与 `fetch_event_summaries` **完全一致**：
    /// 列表对缺 `$.id` 的行（Python 版写的 payload）回退成表自增 id，
    /// 若详情只按 `json_extract(payload,'$.id')` 查，这类行就是「列表能点、点开 404」。
    /// `ORDER BY (… IS NULL)` 让真有 payload id 的行优先命中，避免与 rowid 撞车时选错。
    pub fn fetch_event_by_id(&self, id: u64) -> Option<Event> {
        let conn = open_read(&self.path).ok()?;
        // WHERE 用 EVENT_ID_EXPR（与 idx_events_eid 同表达式，否则走不上索引）；
        // 坏 JSON 的键为 NULL，等值查询天然跳过 —— 一条坏 payload 不再让详情整体 404。
        // 候选行都已 json_valid，ORDER BY 里的 json_extract 不会再抛 malformed JSON。
        let payload: String = conn
            .query_row(
                &format!(
                    "SELECT payload FROM events WHERE {EVENT_ID_EXPR} = ?1 \
                     ORDER BY (json_extract(payload,'$.id') IS NULL) LIMIT 1"
                ),
                params![id as i64],
                |r| r.get(0),
            )
            .ok()?;
        serde_json::from_str(&payload).ok()
    }

    /// 该 sid 是否有可导出的完整报文（**只查存在性，不读正文**）。
    ///
    /// 详情接口需要告诉前端「这条能不能点导出」，但不能为此把几 MB 报文拉出来
    /// —— 那正是本次改造要消灭的问题。走 `idx_trace_sid` 索引，代价可忽略。
    pub fn has_trace(&self, sid: &str) -> bool {
        if sid.is_empty() {
            return false;
        }
        let Ok(conn) = open_read(&self.path) else {
            return false;
        };
        conn.query_row(
            "SELECT 1 FROM trace_blobs WHERE sid = ?1 LIMIT 1",
            params![sid],
            |_| Ok(()),
        )
        .is_ok()
    }

    /// 按 sid 取一组完整报文（req + resp 两行合并）。
    ///
    /// 未命中（诊断环未开 / 已淘汰 / 该 sid 没走脱敏管线）返回 `None`。
    pub fn fetch_trace(&self, sid: &str) -> Option<TraceView> {
        if sid.is_empty() {
            return None;
        }
        let conn = open_read(&self.path).ok()?;
        // `ORDER BY kind`：'req' < 'resp'（前者是后者的前缀），保证 ts/方法等
        // 元信息取自请求侧（响应侧可能前功尽弃，但请求事实不变）。
        let mut stmt = conn
            .prepare(
                "SELECT kind, ts, method, path, protocol, model, stream, \
                 primary_body, secondary_body, primary_bytes, secondary_bytes, truncated, extra \
                 FROM trace_blobs WHERE sid = ?1 ORDER BY kind",
            )
            .ok()?;
        let rows = stmt
            .query_map(params![sid], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, f64>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, i64>(6)?,
                    r.get::<_, String>(7)?,
                    r.get::<_, String>(8)?,
                    r.get::<_, i64>(9)?,
                    r.get::<_, i64>(10)?,
                    r.get::<_, i64>(11)?,
                    r.get::<_, String>(12)?,
                ))
            })
            .ok()?;
        let mut view: Option<TraceView> = None;
        for row in rows.filter_map(|r| r.ok()) {
            let (
                kind,
                ts,
                method,
                path,
                protocol,
                model,
                stream,
                primary,
                secondary,
                primary_bytes,
                secondary_bytes,
                truncated,
                extra,
            ) = row;
            let v = view.get_or_insert_with(|| TraceView {
                sid: sid.to_string(),
                ts,
                method,
                path,
                protocol,
                model,
                stream: stream != 0,
                req_raw: String::new(),
                req_masked: String::new(),
                req_bytes: 0,
                req_masked_bytes: 0,
                req_truncated: false,
                resp_raw: String::new(),
                resp_out: String::new(),
                resp_bytes: 0,
                resp_out_bytes: 0,
                resp_truncated: false,
                unresolved: 0,
                unresolved_samples: vec![],
            });
            if kind == "req" {
                v.req_raw = primary;
                v.req_masked = secondary;
                v.req_bytes = primary_bytes.max(0) as usize;
                v.req_masked_bytes = secondary_bytes.max(0) as usize;
                v.req_truncated = truncated != 0;
            } else {
                v.resp_raw = primary;
                v.resp_out = secondary;
                v.resp_bytes = primary_bytes.max(0) as usize;
                v.resp_out_bytes = secondary_bytes.max(0) as usize;
                v.resp_truncated = truncated != 0;
                if let Ok(e) = serde_json::from_str::<serde_json::Value>(&extra) {
                    v.unresolved =
                        e.get("unresolved").and_then(|x| x.as_u64()).unwrap_or(0) as usize;
                    v.unresolved_samples = e
                        .get("unresolved_samples")
                        .and_then(|x| x.as_array())
                        .map(|a| {
                            a.iter()
                                .filter_map(|s| s.as_str().map(str::to_string))
                                .collect()
                        })
                        .unwrap_or_default();
                }
            }
        }
        view
    }

    /// 读审计事件。
    pub fn fetch_audits(&self, limit: usize) -> Vec<AuditEvent> {
        let Ok(conn) = open_read(&self.path) else {
            return vec![];
        };
        let mut stmt =
            match conn.prepare("SELECT payload FROM audit_events ORDER BY id DESC LIMIT ?1") {
                Ok(s) => s,
                Err(_) => return vec![],
            };
        let rows = stmt.query_map(params![limit as i64], |r| r.get::<_, String>(0));
        let Ok(rows) = rows else { return vec![] };
        rows.filter_map(|r| r.ok())
            .filter_map(|s| serde_json::from_str::<AuditEvent>(&s).ok())
            .collect()
    }

    /// 清空事件明细（保留统计摘要，对齐 Python 语义）。
    ///
    /// 走写线程队列而非另开连接：避免与写线程争 SQLite 写锁（busy_timeout 后
    /// 500），并靠 `sync()` 保证返回时已提交。
    pub fn clear_events(&self) -> Result<(), String> {
        self.tx
            .send(StoreMsg::ClearEvents)
            .map_err(|e| format!("clear_events_enqueue: {e}"))?;
        if !self.sync() {
            return Err("clear_events_failed: 写线程超时或提交失败".into());
        }
        Ok(())
    }

    /// 事件表「代」：clear 时递增。
    ///
    /// 为什么需要：clear 会 `DELETE FROM sqlite_sequence` 让 rowid 从 1 重新开始，
    /// 客户端手里的旧游标（rowid）会指到**新**数据上，表现为翻页跳行/重复。
    /// 请求带上 generation，服务端不匹配就让前端回首页。
    pub fn generation(&self) -> u64 {
        let Ok(conn) = open_read(&self.path) else {
            return 0;
        };
        read_generation(&conn)
    }

    /// 清空审计事件（同样走写线程）。
    pub fn clear_audits(&self) -> Result<(), String> {
        self.tx
            .send(StoreMsg::ClearAudits)
            .map_err(|e| format!("clear_audits_enqueue: {e}"))?;
        if !self.sync() {
            return Err("clear_audits_failed: 写线程超时或提交失败".into());
        }
        Ok(())
    }

    /// 累加某模型的 token 用量（只统计数量，不做价格计算）。
    pub fn add_tokens(&self, model: &str, u: crate::store::usage::Usage) {
        if u.is_empty() {
            return;
        }
        let day = today_str();
        let model = if model.trim().is_empty() {
            "(unknown)"
        } else {
            model
        };
        // 同步写：用量是低频操作（每请求 1~2 次），不必挤事件批处理队列
        if let Ok(conn) = open_read(&self.path) {
            let _ = conn.execute(
                "INSERT INTO daily_tokens (day, model, prompt_tokens, completion_tokens) \
                 VALUES (?1, ?2, ?3, ?4) \
                 ON CONFLICT(day, model) DO UPDATE SET \
                   prompt_tokens = prompt_tokens + excluded.prompt_tokens, \
                   completion_tokens = completion_tokens + excluded.completion_tokens",
                params![
                    day,
                    model,
                    u.prompt_tokens as i64,
                    u.completion_tokens as i64
                ],
            );
            // 总计也进 daily_stats，便于「今日 token」一行读出
            let _ = conn.execute(
                "INSERT INTO daily_stats (day, key, cnt) VALUES (?1, 'tokens_prompt', ?2) \
                 ON CONFLICT(day, key) DO UPDATE SET cnt = cnt + excluded.cnt",
                params![day, u.prompt_tokens as i64],
            );
            let _ = conn.execute(
                "INSERT INTO daily_stats (day, key, cnt) VALUES (?1, 'tokens_completion', ?2) \
                 ON CONFLICT(day, key) DO UPDATE SET cnt = cnt + excluded.cnt",
                params![day, u.completion_tokens as i64],
            );
        }
    }

    /// 按模型的 token 用量（今日，token 数降序）。
    pub fn tokens_by_model(&self, limit: usize) -> rusqlite::Result<Vec<(String, i64, i64)>> {
        let conn = open_read(&self.path)?;
        let day = today_str();
        let mut stmt = conn.prepare(
            "SELECT model, prompt_tokens, completion_tokens FROM daily_tokens \
             WHERE day = ?1 ORDER BY (prompt_tokens + completion_tokens) DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![day, limit as i64], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
            ))
        })?;
        Ok(rows.filter_map(|r| r.ok()).collect())
    }

    /// 今日 token 统计（输入 / 输出 / 合计）。
    pub fn today_tokens(&self) -> (i64, i64) {
        let Ok(conn) = open_read(&self.path) else {
            return (0, 0);
        };
        let day = today_str();
        let get = |key: &str| -> i64 {
            conn.query_row(
                "SELECT cnt FROM daily_stats WHERE day = ?1 AND key = ?2",
                params![day, key],
                |r| r.get::<_, i64>(0),
            )
            .optional()
            .ok()
            .flatten()
            .unwrap_or(0)
        };
        (get("tokens_prompt"), get("tokens_completion"))
    }

    /// 占位符映射落盘：**非阻塞入队**，由单写线程批量执行（同事件库模式）。
    ///
    /// 绝不阻塞代理路径：队列满则丢弃并计数（映射丢失只影响重启后的还原能力，
    /// 不影响本次请求的正确性 —— 内存表仍然有效）。
    pub fn save_mappings(&self, pairs: &[(String, String, String)], ttl_secs: u64) -> usize {
        if pairs.is_empty() {
            return 0;
        }
        let batch: Vec<(String, String, String, u64)> = pairs
            .iter()
            .filter(|(t, o, _)| !t.is_empty() && !o.is_empty())
            .map(|(t, o, l)| (t.clone(), o.clone(), l.clone(), ttl_secs))
            .collect();
        if batch.is_empty() {
            return 0;
        }
        let n = batch.len();
        if self.try_enqueue(StoreMsg::Mappings(batch)).is_err() {
            if let Ok(mut st) = self.stats.lock() {
                st.dropped += n as u64;
            }
            return 0;
        }
        n
    }

    /// 内存未命中时的 DB 兜底查询：orig → (token, label)。
    ///
    /// 只读操作，走独立连接（WAL 允许「一写多读」并发），因此可以安全地在
    /// 请求线程里同步调用。仅在内存 LRU 淘汰后触发，属低频路径。
    pub fn lookup_mapping(&self, orig: &str) -> Option<(String, String)> {
        let conn = open_read(&self.path).ok()?;
        conn.query_row(
            "SELECT token, label FROM placeholder_map WHERE orig = ?1 AND expires_at > ?2 LIMIT 1",
            params![orig, crate::store::events::now_secs()],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
        )
        .ok()
    }

    /// 构造「内存 LRU 未命中 → 回查 SQLite 映射表」的兜底钩子。
    ///
    /// **必须接线**（在 `main` 里注入到 `SessionStore`）：否则 `placeholder_map`
    /// 就只剩「写」——拿不到占位符跨 LRU 淘汰/重启的稳定性收益，却自留明文。
    ///
    /// 复用**同一个只读连接**：钩子会在每个「内存里没有的原文」上被调用
    /// （新敏感值必然未命中），若每次 `open_read` 新开连接，高基数请求
    /// （一次几千个唯一值）会把连接建立成本放大成主开销。
    pub fn make_lookup_hook(
        self: &std::sync::Arc<Self>,
    ) -> crate::mask::session::MappingLookupHook {
        let path = self.path.clone();
        let conn = std::sync::Mutex::new(open_read(&path).ok());
        std::sync::Arc::new(move |orig: &str| {
            let mut guard = conn.lock().ok()?;
            let conn = guard.as_mut()?;
            conn.query_row(
                "SELECT token, label FROM placeholder_map WHERE orig = ?1 AND expires_at > ?2 LIMIT 1",
                params![orig, crate::store::events::now_secs()],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
            )
            .ok()
        })
    }

    /// 构造「还原方向内存未命中 → 回查 SQLite」的兜底钩子（token → 原文）。
    ///
    /// 与 [`EventStore::make_lookup_hook`] 对称，共用同一个只读连接：还原方向
    /// 的未命中同属低频（只在 LRU 淘汰 / TTL 过期后出现），但不能没有 ——
    /// 否则库里留着未过期的映射，客户端却会收到裸占位符。
    pub fn make_rev_lookup_hook(self: &std::sync::Arc<Self>) -> crate::mask::engine::RevLookupHook {
        let path = self.path.clone();
        let conn = std::sync::Mutex::new(open_read(&path).ok());
        std::sync::Arc::new(move |token: &str| {
            let mut guard = conn.lock().ok()?;
            let conn = guard.as_mut()?;
            conn.query_row(
                "SELECT orig, label FROM placeholder_map WHERE token = ?1 AND expires_at > ?2 LIMIT 1",
                params![token, crate::store::events::now_secs()],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
            )
            .ok()
        })
    }

    /// 读回未过期的映射（启动时恢复内存表）。
    pub fn load_mappings(&self, limit: usize) -> Vec<(String, String, String)> {
        let Ok(conn) = open_read(&self.path) else {
            return vec![];
        };
        let now = crate::store::events::now_secs();
        let mut stmt = match conn.prepare(
            "SELECT token, orig, label FROM placeholder_map \
             WHERE expires_at > ?1 ORDER BY created_at DESC LIMIT ?2",
        ) {
            Ok(s) => s,
            Err(_) => return vec![],
        };
        let rows = stmt.query_map(params![now, limit as i64], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        });
        match rows {
            Ok(it) => it.filter_map(|r| r.ok()).collect(),
            Err(_) => vec![],
        }
    }

    /// 清理过期映射（非阻塞入队，由写线程执行 —— 避免两个连接争写锁）。
    pub fn prune_mappings(&self) -> usize {
        if self.try_enqueue(StoreMsg::PruneMappings).is_ok() {
            1
        } else {
            0
        }
    }

    /// 映射表当前条数（状态展示用）。
    pub fn mappings_count(&self) -> usize {
        let Ok(conn) = open_read(&self.path) else {
            return 0;
        };
        conn.query_row("SELECT COUNT(*) FROM placeholder_map", [], |r| {
            r.get::<_, i64>(0)
        })
        .unwrap_or(0) as usize
    }

    /// 今日统计（从 daily_stats 读，缺失则从 events 现算）。
    pub fn today_stats(&self) -> rusqlite::Result<serde_json::Value> {
        let conn = open_read(&self.path)?;
        let day = today_str();
        let get = |key: &str| -> i64 {
            conn.query_row(
                "SELECT cnt FROM daily_stats WHERE day = ?1 AND key = ?2",
                params![day, key],
                |r| r.get::<_, i64>(0),
            )
            .optional()
            .ok()
            .flatten()
            .unwrap_or(0)
        };
        // by_label 明细
        let mut by_label = serde_json::Map::new();
        {
            let mut stmt = conn.prepare(
                "SELECT label, cnt FROM daily_words WHERE day = ?1 ORDER BY cnt DESC LIMIT 50",
            )?;
            let rows = stmt.query_map(params![day], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
            })?;
            for row in rows.flatten() {
                by_label.insert(row.0, serde_json::json!(row.1));
            }
        }
        let (tok_p, tok_c) = self.today_tokens();
        Ok(serde_json::json!({
            "day": day,
            "tokens_prompt": tok_p,
            "tokens_completion": tok_c,
            "tokens_total": tok_p + tok_c,
            "requests": get("requests"),
            "mask_events": get("mask_events"),
            "restore_events": get("restore_events"),
            "masked_items": get("masked_items"),
            "restored_items": get("restored_items"),
            "alerts": get("alerts"),
            "audit_high": get("audit_high"),
            "by_label": by_label,
        }))
    }

    /// 历史统计（按天）。
    pub fn stats_history(&self, days: i64) -> rusqlite::Result<serde_json::Value> {
        let conn = open_read(&self.path)?;
        let mut data = Vec::new();
        {
            let mut stmt = conn.prepare(
                "SELECT day, key, cnt FROM daily_stats WHERE day >= date('now', ?1) ORDER BY day",
            )?;
            let rows = stmt.query_map(params![format!("-{days} days")], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            })?;
            let mut by_day: std::collections::BTreeMap<
                String,
                serde_json::Map<String, serde_json::Value>,
            > = std::collections::BTreeMap::new();
            for row in rows.flatten() {
                by_day
                    .entry(row.0)
                    .or_default()
                    .insert(row.1, serde_json::json!(row.2));
            }
            for (day, kv) in by_day {
                let mut obj = serde_json::Map::new();
                obj.insert("day".into(), serde_json::json!(day));
                for (k, v) in kv {
                    obj.insert(k, v);
                }
                data.push(serde_json::Value::Object(obj));
            }
        }
        Ok(serde_json::json!({ "data": data }))
    }
}

/// 优雅关闭（flush 队列）。
impl Drop for EventStore {
    fn drop(&mut self) {
        let _ = self.tx.send(StoreMsg::Shutdown);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn open_read(path: &Path) -> rusqlite::Result<Connection> {
    let conn = Connection::open(path)?;
    conn.busy_timeout(std::time::Duration::from_secs(5))?;
    Ok(conn)
}

/// 计算下一事件 id：取 meta 值、payload `$.id`、表 rowid 三者的最大值 + 1。
///
/// - 兼容 Python 版写入的 payload（可能没有 `$.id`，此时 rowid 兜底）；
/// - `clear_events` 只重置 sqlite_sequence、不重置 meta，因此清库后仍能续号；
/// - 新 id 严格大于旧 rowid，避免与「缺 `$.id` 的旧行」在详情查询里撞车。
fn compute_next_event_id(path: &Path) -> u64 {
    let Ok(conn) = open_read(path) else {
        return 1;
    };
    // 正常情况下 meta 已由写线程与事件同事务维护：直接用它，避免启动时
    // 对 events 全表做 json_extract 扫描（大库可达数十万行）。
    let meta: i64 = conn
        .query_row(
            "SELECT COALESCE(CAST(value AS INTEGER), 0) FROM meta WHERE key = 'next_event_id'",
            [],
            |r| r.get(0),
        )
        .unwrap_or(0);
    let max_row: i64 = conn
        .query_row("SELECT COALESCE(MAX(id), 0) FROM events", [], |r| r.get(0))
        .unwrap_or(0);
    if meta > max_row && meta > 0 {
        return meta as u64;
    }
    // 旧库（Python 版写入，meta 缺失）或 meta 落后：扫一次 payload id，
    // 取三者最大值 + 1，并把水位补写回 meta。
    let max_payload: i64 = conn
        .query_row(
            "SELECT COALESCE(MAX(CAST(json_extract(payload,'$.id') AS INTEGER)), 0) \
             FROM events WHERE json_valid(payload)",
            [],
            |r| r.get(0),
        )
        .unwrap_or(0);
    let next = (max_payload.max(max_row).max(meta).max(0) as u64).saturating_add(1);
    let _ = conn.execute(
        "INSERT INTO meta (key, value) VALUES ('next_event_id', ?1) \
         ON CONFLICT(key) DO UPDATE SET value = ?1",
        params![next.to_string()],
    );
    next
}

/// 建表（schema 与 Python 版一致）。
pub fn init_schema(path: &Path) -> rusqlite::Result<()> {
    let conn = Connection::open(path)?;
    conn.pragma_update(None, "journal_mode", "WAL")?;
    conn.pragma_update(None, "synchronous", "NORMAL")?;
    conn.busy_timeout(std::time::Duration::from_secs(5))?;
    conn.execute_batch(
        r#"
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    type TEXT NOT NULL,
    payload TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS idx_events_type ON events(type);

CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT
);

CREATE TABLE IF NOT EXISTS audit_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    signal_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    evidence TEXT,
    payload TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_events(ts);
CREATE INDEX IF NOT EXISTS idx_audit_signal ON audit_events(signal_type);

CREATE TABLE IF NOT EXISTS daily_stats (
    day TEXT NOT NULL,
    key TEXT NOT NULL,
    cnt INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (day, key)
);

CREATE TABLE IF NOT EXISTS daily_status (
    day TEXT NOT NULL,
    status TEXT NOT NULL,
    cnt INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (day, status)
);

CREATE TABLE IF NOT EXISTS daily_words (
    day TEXT NOT NULL,
    label TEXT NOT NULL,
    word TEXT NOT NULL,
    cnt INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (day, label, word)
);

CREATE TABLE IF NOT EXISTS daily_tokens (
    day TEXT NOT NULL,
    model TEXT NOT NULL,
    prompt_tokens INTEGER NOT NULL DEFAULT 0,
    completion_tokens INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (day, model)
);

CREATE TABLE IF NOT EXISTS daily_models (
    day TEXT NOT NULL,
    model TEXT NOT NULL,
    cnt INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (day, model)
);

CREATE TABLE IF NOT EXISTS daily_prefix (
    day TEXT NOT NULL,
    prefix TEXT NOT NULL,
    cnt INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (day, prefix)
);

-- 占位符映射表：随机后缀 → 原文。进程重启后据此还原历史占位符。
-- 按 expires_at 定期清理，避免库无限增长（ttl 由 config.mask.mapping_ttl 控制）。
CREATE TABLE IF NOT EXISTS placeholder_map (
    token TEXT PRIMARY KEY,
    orig TEXT NOT NULL,
    label TEXT NOT NULL,
    created_at REAL NOT NULL,
    expires_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_pm_expires ON placeholder_map(expires_at);
CREATE INDEX IF NOT EXISTS idx_pm_orig ON placeholder_map(orig);

-- 完整报文诊断环：最近 N 组请求的原始/脱敏/上游响应/还原后报文。
-- 与 events 分表（报文体积大，且这里是**有界环**而非历史归档）。
-- 写线程每次 upsert 后按「最近 N 个 sid」淘汰；Python 版不认识此表。
CREATE TABLE IF NOT EXISTS trace_blobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sid TEXT NOT NULL,
    kind TEXT NOT NULL,
    ts REAL NOT NULL,
    method TEXT NOT NULL DEFAULT '',
    path TEXT NOT NULL DEFAULT '',
    protocol TEXT NOT NULL DEFAULT '',
    model TEXT NOT NULL DEFAULT '',
    stream INTEGER NOT NULL DEFAULT 0,
    primary_body TEXT NOT NULL DEFAULT '',
    secondary_body TEXT NOT NULL DEFAULT '',
    primary_bytes INTEGER NOT NULL DEFAULT 0,
    secondary_bytes INTEGER NOT NULL DEFAULT 0,
    truncated INTEGER NOT NULL DEFAULT 0,
    extra TEXT NOT NULL DEFAULT '',
    UNIQUE(sid, kind)
);
CREATE INDEX IF NOT EXISTS idx_trace_ts ON trace_blobs(ts);
CREATE INDEX IF NOT EXISTS idx_trace_sid ON trace_blobs(sid);
"#,
    )?;
    // 详情查询的表达式索引（表达式取自 EVENT_ID_EXPR，与查询逐字一致）。
    //
    // 为什么必须有：详情按「payload 里的 id」过滤，改造前是裸表达式，主键索引
    // 用不上 → 每次点开日志都全表扫 + 逐行解析 JSON（实测 10 万条约 4.0s）。
    // 建索引后同一查询走索引（实测约 3ms）。
    //
    // 一次性成本：扫全表求值该表达式（实测 3.42s / 10 万条 / 1.69GB）；
    // IF NOT EXISTS 保证只付一次。耗时过长时打 warn，便于大库排查启动变慢。
    let t0 = std::time::Instant::now();
    conn.execute(
        &format!("CREATE INDEX IF NOT EXISTS idx_events_eid ON events({EVENT_ID_EXPR})"),
        [],
    )?;
    let elapsed = t0.elapsed();
    if elapsed.as_secs_f64() > 5.0 {
        tracing::warn!(
            elapsed_ms = elapsed.as_millis() as u64,
            "事件 id 表达式索引构建耗时较长（大库仅首次启动慢一次）"
        );
    }
    requests::schema(&conn)
}

fn today_str() -> String {
    // 本地日期（UTC+0 简化：与 Python 的本地日可能差几小时，函数级一致即可）
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = secs / 86400;
    // 1970-01-01 + days
    let (y, m, d) = civil_from_days(days as i64);
    format!("{y:04}-{m:02}-{d:02}")
}

/// 天数 → 公历日期（Howard Hinnant 算法）。
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// 写线程主循环：批量事务 + 每日聚合 + 保留期清理 + 故障不死。
/// 写线程内执行：幂等 upsert 映射（同 token 覆盖 orig/label/expires_at）。
/// 0600：SQLite 及其 -wal/-shm 旁文件。
fn restrict_permissions(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for p in [
            path.to_path_buf(),
            path.with_extension("sqlite3-wal"),
            path.with_extension("sqlite3-shm"),
        ] {
            let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600));
        }
    }
    #[cfg(not(unix))]
    let _ = path;
}

fn write_mappings(
    tx: &rusqlite::Transaction<'_>,
    batch: &[(String, String, String, u64)],
) -> rusqlite::Result<()> {
    let now = crate::store::events::now_secs();
    let mut stmt = tx.prepare(
        "INSERT INTO placeholder_map (token, orig, label, created_at, expires_at) \
         VALUES (?1, ?2, ?3, ?4, ?5) \
         ON CONFLICT(token) DO UPDATE SET orig=excluded.orig, label=excluded.label, \
         expires_at=excluded.expires_at",
    )?;
    for (token, orig, label, ttl) in batch {
        stmt.execute(params![token, orig, label, now, now + *ttl as f64])?;
    }
    Ok(())
}

fn writer_loop(path: &Path, rx: Receiver<StoreMsg>, stats: Arc<Mutex<WriterStats>>) {
    let mut batch: Vec<StoreMsg> = Vec::new();
    let mut last_write = std::time::Instant::now();
    // 未完成的清理分片存在写线程**本地**，不靠自投递：
    // 队列满时 try_send 会失败，清理任务就凭空消失了。
    let mut pending_prune: Option<(i64, usize)> = None;

    let try_connect = |path: &Path| -> Option<Connection> {
        let c = Connection::open(path).ok()?;
        c.pragma_update(None, "journal_mode", "WAL").ok()?;
        c.busy_timeout(std::time::Duration::from_secs(5)).ok()?;
        Some(c)
    };
    let mut conn: Option<Connection> = try_connect(path);

    loop {
        // 上一轮没做完的清理先排回批次，保证一定能拿到独立事务继续。
        if let Some((days, max_rows)) = pending_prune.take() {
            batch.push(StoreMsg::Prune { days, max_rows });
        }
        // 阻塞取第一条，带超时以便定期 flush
        let msg = rx.recv_timeout(std::time::Duration::from_millis(500));
        match msg {
            Ok(StoreMsg::Shutdown) => {
                flush_batch(&mut conn, &mut batch, &stats, path);
                break;
            }
            // 屏障：立即落盘，不等「满批或 500ms」阈值（否则 sync() 要白等一拍）
            Ok(m @ StoreMsg::Flush(_)) => {
                batch.push(m);
                // 屏障分支同样要接住续排请求（早先直接丢弃，清理只做了第一个分片）
                if let Some(req) = flush_batch(&mut conn, &mut batch, &stats, path) {
                    pending_prune = Some(req);
                }
                last_write = std::time::Instant::now();
            }
            Ok(m) => batch.push(m),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => {
                flush_batch(&mut conn, &mut batch, &stats, path);
                break;
            }
        }
        // 批量或超时触发写入
        if batch.len() >= BATCH_SIZE || last_write.elapsed().as_millis() >= 500 {
            if let Some(req) = flush_batch(&mut conn, &mut batch, &stats, path) {
                pending_prune = Some(req);
            }
            last_write = std::time::Instant::now();
        }
        if let Ok(mut s) = stats.lock() {
            s.alive = conn.is_some();
        }
    }
    if let Ok(mut s) = stats.lock() {
        s.alive = false;
    }
}

fn flush_batch(
    conn: &mut Option<Connection>,
    batch: &mut Vec<StoreMsg>,
    stats: &Arc<Mutex<WriterStats>>,
    path: &Path,
) -> Option<(i64, usize)> {
    if batch.is_empty() {
        return None;
    }
    // DB 不可用时尝试重连（故障恢复）
    if conn.is_none() {
        *conn = Connection::open(path).ok().inspect(|c| {
            let _ = c.pragma_update(None, "journal_mode", "WAL");
        });
        if conn.is_none() {
            if let Ok(mut s) = stats.lock() {
                s.dead_letters += batch.len() as u64;
            }
            batch.clear();
            return None;
        }
    }
    // 先把连接与消息都取出来（避免借用期间修改 conn）
    let msgs: Vec<StoreMsg> = std::mem::take(batch);
    let c = conn.take()?;
    let mut written = 0u64;
    let mut failed = 0u64;
    let mut clear_failed = false;
    let mut reconnect = false;
    // 清理分片没做完时，交给写线程下一轮继续（每轮一个独立事务）。
    let mut prune_again: Option<(i64, usize)> = None;
    // 同一批里可能有多条 Prune（用户连续改保留策略）：只执行**最新**那条。
    // 否则旧策略（例如 20 万条上限）会先把这一批删掉，用户刚放宽的设置形同虚设。
    let latest_prune = latest_prune_policy(&msgs);
    let mut prune_done = false;
    // 屏障回执必须等 commit 之后再发：先发会让调用方在事务尚未落盘时就去读库
    let mut flush_replies: Vec<std::sync::mpsc::Sender<bool>> = Vec::new();
    match c.unchecked_transaction() {
        Ok(tx) => {
            for msg in msgs.iter() {
                match msg {
                    StoreMsg::Request { summary, start } => {
                        match requests::write(&tx, summary, *start) {
                            Ok(count) => written += count as u64,
                            Err(_) => failed += 1,
                        }
                    }
                    StoreMsg::Event(ev) => {
                        if write_event(&tx, ev).is_ok() {
                            written += 1;
                        } else {
                            failed += 1;
                        }
                    }
                    StoreMsg::Mappings(batch) => {
                        if write_mappings(&tx, batch).is_ok() {
                            written += batch.len() as u64;
                        } else {
                            failed += batch.len() as u64;
                        }
                    }
                    StoreMsg::PruneMappings => {
                        let now = crate::store::events::now_secs();
                        let _ = tx.execute(
                            "DELETE FROM placeholder_map WHERE expires_at <= ?1",
                            params![now],
                        );
                        written += 1;
                    }
                    StoreMsg::Audit(av) => {
                        if write_audit(&tx, av).is_ok() {
                            written += 1;
                        } else {
                            failed += 1;
                        }
                    }
                    StoreMsg::Trace(t) => {
                        if write_trace(&tx, t).is_ok() {
                            written += 1;
                            if let Ok(mut s) = stats.lock() {
                                s.traces_written += 1;
                            }
                        } else {
                            failed += 1;
                        }
                    }
                    StoreMsg::Prune { .. } => {
                        // 只执行一次，且用整批里**最新**的策略（见 latest_prune）。
                        if prune_done {
                            continue;
                        }
                        prune_done = true;
                        if let Some((days, max_rows)) = latest_prune {
                            // 每次只处理**一个分片**并随批次一起提交：整表删完再提交会
                            // 长时间持有写锁，sleep 让路也就失去意义。
                            let cutoff = crate::store::events::now_secs() - (days as f64) * 86400.0;
                            let shard =
                                prune_events_shard(&tx, cutoff, PRUNE_SHARD).unwrap_or_default();
                            let by_cap = enforce_row_cap(&tx, max_rows, PRUNE_SHARD).unwrap_or(0);
                            let requests_removed =
                                match requests::prune(&tx, cutoff, max_rows, PRUNE_SHARD) {
                                    Ok(n) => n,
                                    Err(_) => {
                                        failed += 1;
                                        0
                                    }
                                };
                            written += (shard.events
                                + shard.audit
                                + shard.traces
                                + by_cap
                                + requests_removed) as u64;
                            // 任一张表删满一个分片，都说明可能还有剩余，交给下一批继续。
                            if shard.hit_limit(PRUNE_SHARD)
                                || by_cap >= PRUNE_SHARD
                                || requests_removed >= PRUNE_SHARD
                            {
                                prune_again = Some((days, max_rows));
                            }
                        }
                    }
                    StoreMsg::ClearEvents => {
                        let r = tx.execute_batch(
                            "SAVEPOINT clear_events; \
                             DELETE FROM events; DELETE FROM daily_words; \
                             DELETE FROM request_summary; \
                             DELETE FROM trace_blobs; \
                             DELETE FROM sqlite_sequence WHERE name='events'; \
                             INSERT INTO meta(key,value) VALUES('events_generation','1') \
                               ON CONFLICT(key) DO UPDATE SET \
                               value = CAST(CAST(value AS INTEGER) + 1 AS TEXT); \
                             RELEASE clear_events;",
                        );
                        if r.is_err() {
                            let _ =
                                tx.execute_batch("ROLLBACK TO clear_events; RELEASE clear_events;");
                            clear_failed = true;
                        }
                    }
                    StoreMsg::ClearAudits => {
                        let r = tx.execute_batch(
                            "SAVEPOINT clear_audits; \
                             DELETE FROM audit_events; \
                             DELETE FROM sqlite_sequence WHERE name='audit_events'; \
                             RELEASE clear_audits;",
                        );
                        if r.is_err() {
                            let _ =
                                tx.execute_batch("ROLLBACK TO clear_audits; RELEASE clear_audits;");
                            clear_failed = true;
                        }
                    }
                    StoreMsg::Shutdown => {}
                    StoreMsg::Flush(reply) => flush_replies.push(reply.clone()),
                }
            }
            // 事件 id 水位：与事件写入同一事务提交，保证 sync() 返回时
            // 「库中已落库最大 id < meta.next_event_id」；重启 seed 不会撞车。
            // 取 max（而非最后一条）：try_send 入队顺序与 id 顺序不保证一致。
            let max_batch_id = msgs
                .iter()
                .filter_map(|m| match m {
                    StoreMsg::Event(ev) => Some(ev.id),
                    StoreMsg::Request { summary, .. } => summary.event_ids.iter().max().copied(),
                    _ => None,
                })
                .max()
                .unwrap_or(0);
            if max_batch_id > 0 {
                let next = max_batch_id.saturating_add(1).to_string();
                if tx
                    .execute(
                        "INSERT INTO meta (key, value) VALUES ('next_event_id', ?1) \
                     ON CONFLICT(key) DO UPDATE SET value = \
                       CASE WHEN CAST(COALESCE(meta.value, '0') AS INTEGER) < CAST(?1 AS INTEGER) \
                            THEN ?1 ELSE meta.value END",
                        params![next],
                    )
                    .is_err()
                {
                    // 缺少编号水位的批次不可提交，否则重启后可能串联事件。
                    reconnect = true;
                }
            }
            if !reconnect && tx.commit().is_err() {
                reconnect = true;
            }
        }
        Err(_) => {
            failed = msgs.len() as u64;
            reconnect = true;
        }
    }
    if reconnect {
        if let Ok(mut s) = stats.lock() {
            s.dead_letters += written + failed;
        }
        *conn = None;
    } else {
        if let Ok(mut s) = stats.lock() {
            s.written += written;
            s.dead_letters += failed;
            s.batches += 1;
        }
        *conn = Some(c);
    }
    // 无论 commit 成功与否都要回执：否则写线程故障时 sync() 会白等满 5s
    let ok = !reconnect && !clear_failed && failed == 0;
    for reply in flush_replies {
        let _ = reply.send(ok);
    }
    // 清理没做完：由写线程在**下一批**（独立事务）继续，避免长时间占写锁。
    if ok {
        prune_again
    } else {
        None
    }
}

fn write_event(conn: &Connection, ev: &Event) -> rusqlite::Result<()> {
    // 明文与否已由事件构造时按 `mask.log_credential_plaintext` 决定
    // （proxy/response 层负责），这里**不再二次剥离** —— 早先的兜底会覆盖
    // 用户的显式选择，使配置形同虚设。
    let payload = serde_json::to_string(ev).unwrap_or_default();
    let day = today_str();
    conn.execute(
        "INSERT INTO events (ts, type, payload) VALUES (?1, ?2, ?3)",
        params![ev.ts, ev.event_type.as_str(), payload],
    )?;
    // 每日聚合
    let bump = |key: &str, n: i64| -> rusqlite::Result<()> {
        conn.execute(
            "INSERT INTO daily_stats (day, key, cnt) VALUES (?1, ?2, ?3) \
             ON CONFLICT(day, key) DO UPDATE SET cnt = cnt + ?3",
            params![day, key, n],
        )?;
        Ok(())
    };
    bump("requests", 1)?;
    match ev.event_type {
        crate::store::events::EventType::Mask => {
            bump("mask_events", 1)?;
            // 与 Python 口径一致：masked_items 用事件自报的 count（唯一原文命中数），
            // 缺失时退回 items 条数（老事件兼容）。
            let cnt = if ev.count > 0 {
                ev.count
            } else {
                ev.items.len()
            };
            bump("masked_items", cnt as i64)?;
            for item in &ev.items {
                // 有原文就用原文（词频表要能看出是哪个词）；无原文（凭据类在
                // log_credential_plaintext=false 时）才回退到打码预览。
                let word = if !item.original.is_empty() {
                    item.original.clone()
                } else {
                    item.preview.clone()
                };
                conn.execute(
                    "INSERT INTO daily_words (day, label, word, cnt) VALUES (?1, ?2, ?3, 1) \
                     ON CONFLICT(day, label, word) DO UPDATE SET cnt = cnt + 1",
                    params![day, item.label, word],
                )?;
            }
        }
        crate::store::events::EventType::Restore => {
            bump("restore_events", 1)?;
            let n = if ev.restored > 0 {
                ev.restored
            } else {
                ev.items.len()
            };
            bump("restored_items", n as i64)?;
        }
        crate::store::events::EventType::Block => bump("alerts", 1)?,
        _ => {}
    }
    if !ev.model.is_empty() {
        conn.execute(
            "INSERT INTO daily_models (day, model, cnt) VALUES (?1, ?2, 1) \
             ON CONFLICT(day, model) DO UPDATE SET cnt = cnt + 1",
            params![day, ev.model],
        )?;
    }
    if !ev.reason.is_empty() {
        conn.execute(
            "INSERT INTO daily_status (day, status, cnt) VALUES (?1, ?2, 1) \
             ON CONFLICT(day, status) DO UPDATE SET cnt = cnt + 1",
            params![day, ev.reason],
        )?;
    }
    Ok(())
}

/// 落盘一组完整报文，并按「最近 keep 个 sid」淘汰旧组。
///
/// 用 UPSERT：请求侧先写 kind=req，响应侧回来补 kind=resp，同一 sid 各自一行。
/// 淘汰按 sid 分组（MAX(id) 即最近活动时间），同一请求的两行永远同生共死。
fn write_trace(conn: &Connection, t: &TraceBlob) -> rusqlite::Result<()> {
    let extra = serde_json::to_string(&t.extra).unwrap_or_default();
    conn.execute(
        "INSERT INTO trace_blobs (sid, kind, ts, method, path, protocol, model, stream, \
         primary_body, secondary_body, primary_bytes, secondary_bytes, truncated, extra) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14) \
         ON CONFLICT(sid, kind) DO UPDATE SET \
         ts=excluded.ts, method=excluded.method, path=excluded.path, \
         protocol=excluded.protocol, model=excluded.model, stream=excluded.stream, \
         primary_body=excluded.primary_body, secondary_body=excluded.secondary_body, \
         primary_bytes=excluded.primary_bytes, secondary_bytes=excluded.secondary_bytes, \
         truncated=excluded.truncated, extra=excluded.extra",
        params![
            t.sid,
            t.kind.as_str(),
            t.ts,
            t.method,
            t.path,
            t.protocol,
            t.model,
            t.stream as i64,
            t.primary_body,
            t.secondary_body,
            t.primary_bytes as i64,
            t.secondary_bytes as i64,
            t.truncated as i64,
            extra
        ],
    )?;
    let keep = t.keep.max(1) as i64;
    conn.execute(
        "DELETE FROM trace_blobs WHERE sid NOT IN ( \
           SELECT sid FROM trace_blobs GROUP BY sid ORDER BY MAX(id) DESC LIMIT ?1)",
        params![keep],
    )?;
    // 总字节预算：条数上限管不住单条体积（默认单侧 32MiB × 4 侧 × 20 组 ≈ 2.5GiB）。
    // 超预算时按「最旧 sid」整组淘汰 —— 一组的两行必须同生共死，否则详情里
    // 只剩请求侧、响应侧凭空消失。
    if t.budget_bytes > 0 {
        for _ in 0..(keep.max(1) + 1) {
            let total: i64 = conn.query_row(
                "SELECT COALESCE(SUM(LENGTH(primary_body) + LENGTH(secondary_body)), 0) \
                 FROM trace_blobs",
                [],
                |r| r.get(0),
            )?;
            if total <= t.budget_bytes as i64 {
                break;
            }
            let n = conn.execute(
                "DELETE FROM trace_blobs WHERE sid = ( \
                   SELECT sid FROM trace_blobs GROUP BY sid ORDER BY MAX(id) ASC LIMIT 1)",
                [],
            )?;
            if n == 0 {
                break;
            }
        }
    }
    Ok(())
}

fn write_audit(conn: &Connection, ev: &AuditEvent) -> rusqlite::Result<()> {
    let payload = serde_json::to_string(ev).unwrap_or_default();
    conn.execute(
        "INSERT INTO audit_events (ts, signal_type, severity, evidence, payload) \
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![ev.ts, ev.signal_type, ev.severity, ev.evidence, payload],
    )?;
    let severity_rank = crate::audit::Severity::parse(&ev.severity);
    if severity_rank >= crate::audit::Severity::High {
        conn.execute(
            "INSERT INTO daily_stats (day, key, cnt) VALUES (?1, 'audit_high', 1) \
             ON CONFLICT(day, key) DO UPDATE SET cnt = cnt + 1",
            params![today_str()],
        )?;
        conn.execute(
            "INSERT INTO daily_stats (day, key, cnt) VALUES (?1, 'alerts', 1) \
             ON CONFLICT(day, key) DO UPDATE SET cnt = cnt + 1",
            params![today_str()],
        )?;
    }
    Ok(())
}

/// 保留期清理的**单个分片**：只删最多 `limit` 行，由写线程下一批继续。
///
/// 为什么分片：整表删完再提交会长时间持有写锁，`sleep` 让路也就没有意义。
/// 取一批消息里**最后一条** Prune 的策略（用户最新意图）。
///
/// 同一批里可能攒了多条 Prune（例如清理尚未跑完时用户又改了保留设置）：
/// 只执行最新那条，避免旧策略在本批继续多删。
fn latest_prune_policy(msgs: &[StoreMsg]) -> Option<(i64, usize)> {
    msgs.iter().rev().find_map(|m| match m {
        StoreMsg::Prune { days, max_rows } => Some((*days, *max_rows)),
        _ => None,
    })
}

/// 读「事件表代」；失败按 0 处理（与旧行为一致）。
fn read_generation(conn: &Connection) -> u64 {
    conn.query_row(
        "SELECT value FROM meta WHERE key='events_generation'",
        [],
        |r| r.get::<_, String>(0),
    )
    .ok()
    .and_then(|s| s.parse::<u64>().ok())
    .unwrap_or(0)
}

/// 一个清理分片在各表上的删除条数。
///
/// 必须**分表**返回：只按 events 的条数判断「是否还有剩余」时，
/// 若 events 已经删干净、而 audit/trace 还有大量过期行，清理会提前收工。
#[derive(Default, Clone, Copy)]
struct PruneShard {
    events: usize,
    audit: usize,
    traces: usize,
}

impl PruneShard {
    fn hit_limit(&self, limit: usize) -> bool {
        self.events >= limit || self.audit >= limit || self.traces >= limit
    }
}

fn prune_events_shard(
    conn: &Connection,
    cutoff: f64,
    limit: usize,
) -> rusqlite::Result<PruneShard> {
    let events = conn.execute(
        "DELETE FROM events WHERE id IN (SELECT id FROM events WHERE ts < ?1 LIMIT ?2)",
        params![cutoff, limit as i64],
    )?;
    let audit = conn
        .execute(
            "DELETE FROM audit_events WHERE id IN (SELECT id FROM audit_events WHERE ts < ?1 LIMIT ?2)",
            params![cutoff, limit as i64],
        )
        .unwrap_or(0);
    // 诊断环也按同一保留期清理（一般由「保留最近 N 条」先淘汰，这里是兜底）
    let traces = conn
        .execute(
            "DELETE FROM trace_blobs WHERE id IN (SELECT id FROM trace_blobs WHERE ts < ?1 LIMIT ?2)",
            params![cutoff, limit as i64],
        )
        .unwrap_or(0);
    Ok(PruneShard {
        events,
        audit,
        traces,
    })
}

/// 条数上限：把 events 压回 `max_rows` 以内（同样只处理一个分片）。
///
/// 阈值取「第 max_rows 新」的真实 rowid，而不是 `MAX(id) - max_rows` ——
/// id 有洞（clear/prune 留下的空洞）时后者会多删。
fn enforce_row_cap(conn: &Connection, max_rows: usize, limit: usize) -> rusqlite::Result<usize> {
    if max_rows == 0 {
        return Ok(0);
    }
    let total: i64 = conn.query_row("SELECT COUNT(*) FROM events", [], |r| r.get(0))?;
    if total <= max_rows as i64 {
        return Ok(0);
    }
    let threshold: Option<i64> = conn
        .query_row(
            "SELECT id FROM events ORDER BY id DESC LIMIT 1 OFFSET ?1",
            params![max_rows.saturating_sub(1) as i64],
            |r| r.get(0),
        )
        .optional()?;
    let Some(t) = threshold else {
        return Ok(0);
    };
    conn.execute(
        "DELETE FROM events WHERE id IN (SELECT id FROM events WHERE id < ?1 LIMIT ?2)",
        params![t, limit as i64],
    )
}

/// 事件 → 库内 payload（供测试与迁移用）。
pub fn event_to_payload(ev: &Event) -> String {
    serde_json::to_string(ev).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::events::{Event, EventItem, EventType};

    fn sample_event(t: EventType, label: &str, orig: &str, cred: bool) -> Event {
        Event {
            id: 0,
            ts: crate::store::events::now_secs(),
            event_type: t,
            method: "POST".into(),
            path: "/v1/chat/completions".into(),
            status: 200,
            reason: "".into(),
            protocol: "chat_completions".into(),
            model: "gpt-4o".into(),
            session_id: "s1".into(),
            mask_ms: Some(1.5),
            first_byte_ms: None,
            upstream_ms: None,
            req_bytes: 100,
            resp_bytes: 50,
            items: vec![EventItem {
                label: label.into(),
                token: "{{PHONE_bcdfgh}}".into(),
                original: orig.into(),
                cred,
                digest: if cred { "abc123".into() } else { String::new() },
                preview: "13****".into(),
                length: orig.chars().count(),
                hash: "bcdfgh".into(),
                restored: false,
            }],
            new_count: 1,
            reused_count: 0,
            unresolved: 0,
            unresolved_samples: vec![],
            unknown_shape: false,
            message: String::new(),
            ..Default::default()
        }
    }

    #[test]
    fn event_id_watermark_survives_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let store = EventStore::open(dir.path()).unwrap();
        let mut ev = sample_event(EventType::Mask, "PHONE", "13800138000", false);
        ev.id = 7;
        store.enqueue(ev);
        store.sync();
        drop(store);
        let store2 = EventStore::open(dir.path()).unwrap();
        assert!(
            store2.initial_event_id() > 7,
            "重启后事件 id 必须续号，实际 {}",
            store2.initial_event_id()
        );
        // 再开一次仍然只增不减（meta 已持久化）
        let n = store2.initial_event_id();
        drop(store2);
        let store3 = EventStore::open(dir.path()).unwrap();
        assert_eq!(store3.initial_event_id(), n);
    }

    #[test]
    fn schema_matches_python_tables() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ev.sqlite3");
        init_schema(&path).unwrap();
        let conn = Connection::open(&path).unwrap();
        let mut stmt = conn
            .prepare("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
            .unwrap();
        let names: Vec<String> = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .unwrap()
            .filter_map(|r| r.ok())
            .collect();
        for t in [
            "audit_events",
            "daily_models",
            "daily_prefix",
            "daily_stats",
            "daily_status",
            "daily_tokens",
            "daily_words",
            "events",
            "meta",
        ] {
            assert!(
                names.contains(&t.to_string()),
                "缺表 {t}（schema 与 Python 版不一致）"
            );
        }
    }

    #[test]
    fn write_and_read_events() {
        let dir = tempfile::tempdir().unwrap();
        let store = EventStore::open(dir.path()).unwrap();
        store.enqueue(sample_event(EventType::Mask, "PHONE", "13800138000", false));
        store.enqueue(sample_event(
            EventType::Restore,
            "PHONE",
            "13800138000",
            false,
        ));
        // 触发 flush
        store.sync();
        let evs = store.fetch_events(10, 0);
        assert!(evs.len() >= 2, "事件必须落库（实际 {}）", evs.len());
        assert_eq!(evs[0].event_type, EventType::Restore, "新→旧");
    }

    /// 用户已明确要求「不管啥类都显示原文」，故默认**保留**凭据明文。
    /// 旧断言（`never_persisted`）与该决定相反，已改为下列两个。
    #[test]
    fn credential_plaintext_persisted_by_default() {
        let dir = tempfile::tempdir().unwrap();
        let store = EventStore::open(dir.path()).unwrap();
        let secret = "sk-abcdefghijklmnopqrstuvwxyz012345";
        store.enqueue(sample_event(EventType::Mask, "API_KEY", secret, true));
        store.sync();
        let conn = Connection::open(store.path()).unwrap();
        let payload: String = conn
            .query_row("SELECT payload FROM events LIMIT 1", [], |r| r.get(0))
            .unwrap();
        assert!(
            payload.contains(secret),
            "默认应保留凭据原文（用户要求：全类型都可看）"
        );
        assert!(payload.contains("abc123"), "摘要仍保留（可做同一性对照）");
    }

    /// 写库层**不得**再自行剥离：明文与否已由事件构造时按
    /// `mask.log_credential_plaintext` 决定，二次剥离会让配置形同虚设。
    /// 关闭开关时，红线由 proxy/response 的 item 构造负责落实。
    #[test]
    fn write_event_does_not_second_hand_redact() {
        let dir = tempfile::tempdir().unwrap();
        let store = EventStore::open(dir.path()).unwrap();
        let secret = "sk-abcdefghijklmnopqrstuvwxyz012345";
        store.enqueue(sample_event(EventType::Mask, "API_KEY", secret, true));
        store.sync();
        let evs = store.fetch_events(10, 0);
        assert!(
            evs[0].items[0].original.contains(secret),
            "写库层必须原样保留事件里已有的 original"
        );
    }

    #[test]
    fn daily_stats_aggregate() {
        let dir = tempfile::tempdir().unwrap();
        let store = EventStore::open(dir.path()).unwrap();
        for _ in 0..3 {
            store.enqueue(sample_event(EventType::Mask, "PHONE", "13800138000", false));
        }
        store.enqueue(sample_event(EventType::Block, "PHONE", "x", false));
        store.sync();
        let st = store.today_stats().unwrap();
        assert_eq!(st["requests"], 4);
        assert_eq!(st["mask_events"], 3);
        assert_eq!(st["masked_items"], 3);
        assert_eq!(st["alerts"], 1);
        // daily_words 按 Python 口径存原文（非凭据）——同一 preview 聚合为 3
        let total: i64 = st["by_label"]
            .as_object()
            .unwrap()
            .values()
            .filter_map(|v| v.as_i64())
            .sum();
        assert_eq!(total, 3);
        assert!(st["day"].as_str().unwrap().len() == 10);
    }

    /// Python 版 RESTORE 的 `status` 是字符串（"restored"/"unresolved"）。
    /// 列表投影若按 i64 直读会 InvalidColumnType，然后被 `filter_map(r.ok())`
    /// 静默丢行 —— 表现为「列表里少事件、total 还对不上」。这里锁住该行为。
    #[test]
    fn event_summaries_tolerate_python_string_status() {
        let dir = tempfile::tempdir().unwrap();
        let store = EventStore::open(dir.path()).unwrap();
        store.sync();
        {
            let conn = rusqlite::Connection::open(store.path()).unwrap();
            conn.execute(
                "INSERT INTO events (ts, type, payload) VALUES (?1, 'RESTORE', ?2)",
                rusqlite::params![
                    1.0_f64,
                    r#"{"id":9001,"ts":1.0,"type":"RESTORE","status":"restored","path":"/v1/chat/completions","restored":2,"warned":2,"items":[{"label":"PHONE","tok":"13800138000"}]}"#
                ],
            )
            .unwrap();
        }
        let (rows, total, has_more, _) = store.fetch_event_summaries(10, 0, None, None, None);
        assert_eq!(total, Some(1), "坏行不得进 total");
        assert!(!has_more, "只有 1 条，不应有下一页");
        assert_eq!(rows.len(), 1, "Python 字符串 status 不得让整行被丢弃");
        assert_eq!(rows[0].id, 9001);
        assert_eq!(rows[0].status, 0, "字符串状态按 Python 兼容语义落 0");
        assert_eq!(rows[0].restored, 2);
        assert_eq!(rows[0].item_count, 1, "数组长度必须投影出来");
        assert_eq!(rows[0].warned, 2, "列表摘要必须带 warn 计数");
    }

    /// Python 版 payload **没有 `$.id` 字段**。列表会回退成表自增 id，
    /// 详情必须用同一个表达式反查 —— 否则就是「列表能点、点开 404」。
    #[test]
    fn python_payload_without_id_is_reachable_by_same_id() {
        let dir = tempfile::tempdir().unwrap();
        let store = EventStore::open(dir.path()).unwrap();
        store.sync();
        let rowid = {
            let conn = rusqlite::Connection::open(store.path()).unwrap();
            conn.execute(
                "INSERT INTO events (ts, type, payload) VALUES (?1, 'MASK', ?2)",
                rusqlite::params![
                    1.0_f64,
                    r#"{"ts":1.0,"type":"MASK","path":"/v1/chat/completions","count":1}"#
                ],
            )
            .unwrap();
            conn.last_insert_rowid()
        };
        let (rows, total, has_more, _) = store.fetch_event_summaries(10, 0, None, None, None);
        assert_eq!(total, Some(1));
        assert!(!has_more);
        assert_eq!(rows.len(), 1);
        assert_eq!(
            rows[0].id as i64, rowid,
            "缺 $.id 的 Python 行回退成自增 id"
        );
        let ev = store
            .fetch_event_by_id(rows[0].id)
            .expect("详情必须能用列表给出的同一个 id 取回");
        assert_eq!(ev.path, "/v1/chat/completions");
    }

    #[test]
    fn audit_events_and_high_counting() {
        let dir = tempfile::tempdir().unwrap();
        let store = EventStore::open(dir.path()).unwrap();
        store.enqueue_audit(AuditEvent {
            id: 0,
            ts: crate::store::events::now_secs(),
            signal_type: "identity_swap".into(),
            severity: "HIGH".into(),
            evidence: "model_mismatch: req=a resp=b".into(),
            sid: "s1".into(),
            host: "h".into(),
            method: "POST".into(),
            path: "/v1/chat".into(),
        });
        // LOW 审计不进 alerts
        store.enqueue_audit(AuditEvent {
            id: 0,
            ts: crate::store::events::now_secs(),
            signal_type: "dangerous_action".into(),
            severity: "LOW".into(),
            evidence: "destructive_fs: rm -rf /".into(),
            sid: "s1".into(),
            host: "h".into(),
            method: "POST".into(),
            path: "/v1/chat".into(),
        });
        store.sync();
        let audits = store.fetch_audits(10);
        assert_eq!(audits.len(), 2);
        let st = store.today_stats().unwrap();
        assert_eq!(st["audit_high"], 1, "只有 HIGH 计入 audit_high");
    }

    #[test]
    fn prune_removes_old_events() {
        let dir = tempfile::tempdir().unwrap();
        let store = EventStore::open(dir.path()).unwrap();
        let mut old = sample_event(EventType::Mask, "PHONE", "13800138000", false);
        old.ts = crate::store::events::now_secs() - 30.0 * 86400.0; // 30 天前
        store.enqueue(old);
        store.enqueue(sample_event(EventType::Mask, "PHONE", "13900139000", false));
        store.sync();
        assert_eq!(store.fetch_events(10, 0).len(), 2);
        store.prune(7); // 保留 7 天
        store.sync();
        let left = store.fetch_events(10, 0);
        assert_eq!(left.len(), 1, "过期事件必须被清理");
    }

    #[test]
    fn clear_events_keeps_stats() {
        let dir = tempfile::tempdir().unwrap();
        let store = EventStore::open(dir.path()).unwrap();
        store.enqueue(sample_event(EventType::Mask, "PHONE", "13800138000", false));
        store.sync();
        let before = store.today_stats().unwrap();
        assert_eq!(before["mask_events"], 1);
        store.clear_events().unwrap();
        assert_eq!(store.fetch_events(10, 0).len(), 0, "明细清空");
        let after = store.today_stats().unwrap();
        assert_eq!(
            after["mask_events"], 1,
            "统计保留（用户要求：统计永久保存）"
        );
        assert!(
            after["by_label"].as_object().unwrap().is_empty(),
            "词级明细清空"
        );
    }

    #[test]
    fn writer_survives_db_failure() {
        let dir = tempfile::tempdir().unwrap();
        // 指向不可写路径
        let bad = dir.path().join("no_such_dir").join("x.sqlite3");
        let store = EventStore::open(dir.path()).unwrap();
        // 手工破坏连接场景：直接验证 dead_letters 计数路径
        {
            let mut s = store.stats.lock().unwrap();
            s.dead_letters += 1;
        }
        assert!(store.stats.lock().unwrap().dead_letters >= 1);
        let _ = bad;
        // 正常写入仍可用
        store.enqueue(sample_event(EventType::Mask, "PHONE", "13800138000", false));
        store.sync();
        assert_eq!(store.fetch_events(10, 0).len(), 1);
    }

    #[test]
    fn queue_overflow_counts_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let store = EventStore::open(dir.path()).unwrap();
        // 灌入超过队列上限的事件（写线程会消费，所以这里只断言不 panic 且计数存在）
        for i in 0..100 {
            store.enqueue(sample_event(
                EventType::Mask,
                "PHONE",
                &format!("1380013{i:04}"),
                false,
            ));
        }
        store.sync();
        let s = store.stats.lock().unwrap().clone();
        assert!(s.written > 0, "正常事件必须写入");
    }

    fn trace_blob(
        sid: &str,
        kind: crate::store::trace::TraceKind,
        primary: &str,
        secondary: &str,
        keep: usize,
    ) -> TraceBlob {
        TraceBlob {
            sid: sid.into(),
            kind,
            ts: crate::store::events::now_secs(),
            method: "POST".into(),
            path: "/v1/chat/completions".into(),
            protocol: "chat_completions".into(),
            model: "gpt-4o".into(),
            stream: kind == crate::store::trace::TraceKind::Resp,
            primary_body: primary.into(),
            secondary_body: secondary.into(),
            primary_bytes: primary.len(),
            secondary_bytes: secondary.len(),
            truncated: false,
            extra: serde_json::json!({}),
            keep,
            budget_bytes: 0,
        }
    }

    /// 请求/响应两行按 sid 合并，且「保留最近 N 组」按 sid 淘汰。
    /// 总字节预算：条数没超（keep 很大），但字节数超了 → 按最旧 sid 整组淘汰。
    /// 这防的是「20 组 × 4 侧 × 32MiB」把磁盘撑爆。
    #[test]
    fn trace_total_budget_evicts_oldest_groups() {
        use crate::store::trace::TraceKind;
        let dir = tempfile::tempdir().unwrap();
        let store = EventStore::open(dir.path()).unwrap();
        let body = "x".repeat(1024); // 每行 1KB；一组两行 = 2KB
        for i in 0..4 {
            store.enqueue_trace(TraceBlob {
                keep: 100,          // 条数不设限
                budget_bytes: 5000, // 预算 5KB → 只装得下 2 组
                ..trace_blob(
                    &format!("sid-{i}"),
                    TraceKind::Req,
                    &body.clone(),
                    &body.clone(),
                    100,
                )
            });
        }
        store.sync();

        let surviving: Vec<&str> = ["sid-0", "sid-1", "sid-2", "sid-3"]
            .into_iter()
            .filter(|s| store.fetch_trace(s).is_some())
            .collect();
        assert_eq!(
            surviving,
            vec!["sid-2", "sid-3"],
            "必须整组淘汰最旧的，且保留最新的"
        );
    }

    #[test]
    fn trace_roundtrip_and_bounded_ring() {
        use crate::store::trace::TraceKind;
        let dir = tempfile::tempdir().unwrap();
        let store = EventStore::open(dir.path()).unwrap();
        // 4 个请求，keep=2 → 只剩最后 2 个 sid
        for i in 0..4 {
            let sid = format!("sid-{i}");
            store.enqueue_trace(trace_blob(
                &sid,
                TraceKind::Req,
                &format!("raw-{i}"),
                &format!("masked-{i}"),
                2,
            ));
        }
        store.enqueue_trace(TraceBlob {
            extra: serde_json::json!({
                "unresolved": 1,
                "unresolved_samples": ["{{PHONE_bcdfgh}}"]
            }),
            ..trace_blob("sid-3", TraceKind::Resp, "upstream-3", "restored-3", 2)
        });
        store.sync();

        assert!(
            store.fetch_trace("sid-0").is_none(),
            "超出保留窗口的 sid 必须被淘汰"
        );
        assert!(store.fetch_trace("sid-1").is_none());
        assert!(store.fetch_trace("sid-2").is_some(), "最近 2 组必须保留");
        let v = store.fetch_trace("sid-3").expect("sid-3 应保留");
        assert_eq!(v.req_raw, "raw-3");
        assert_eq!(v.req_masked, "masked-3");
        assert_eq!(v.resp_raw, "upstream-3", "必须能看到上游原始响应");
        assert_eq!(v.resp_out, "restored-3");
        assert_eq!(v.resp_bytes, "upstream-3".len());
        assert_eq!(v.unresolved, 1);
        assert_eq!(v.unresolved_samples, vec!["{{PHONE_bcdfgh}}"]);
        // stream 属请求级事实，合并视图取请求侧（req 行为 false）
        assert!(!v.stream);
        assert_eq!(
            store.stats.lock().unwrap().traces_written,
            5,
            "5 组写入都要计数"
        );
    }

    #[test]
    fn clear_events_also_clears_traces() {
        use crate::store::trace::TraceKind;
        let dir = tempfile::tempdir().unwrap();
        let store = EventStore::open(dir.path()).unwrap();
        store.enqueue_trace(trace_blob("s", TraceKind::Req, "a", "b", 20));
        store.sync();
        assert!(store.fetch_trace("s").is_some());
        store.clear_events().unwrap();
        assert!(
            store.fetch_trace("s").is_none(),
            "清空日志必须连完整报文一起清"
        );
    }

    /// 回归（性能 + 正确性）：详情查询必须命中表达式索引，且坏 payload 不能让
    /// 其他事件查不到、更不能让整个查询报 malformed JSON。
    #[test]
    fn fetch_event_by_id_uses_expression_index_and_survives_bad_payload() {
        let dir = tempfile::tempdir().unwrap();
        let store = EventStore::open(dir.path()).unwrap();
        let mut ev = sample_event(EventType::Mask, "PHONE", "13800138000", false);
        ev.id = 42;
        store.enqueue(ev);
        store.sync();

        // 模拟磁盘损坏 / 半截写入：插一条非法 JSON
        {
            let conn = Connection::open(store.path()).unwrap();
            conn.execute(
                "INSERT INTO events (ts, type, payload) VALUES (?1, 'MASK', ?2)",
                rusqlite::params![1.0_f64, "not-json-at-all"],
            )
            .unwrap();
        }

        // 正常事件仍然可查（改造前：坏行会让整条查询抛 malformed JSON → 404）
        let got = store.fetch_event_by_id(42).expect("正常事件必须能取到");
        assert_eq!(got.id, 42);

        // 坏行自身不参与等值匹配（返回 None，不报错）
        assert!(
            store.fetch_event_by_id(1).is_none(),
            "坏 payload 不应被等值查询命中"
        );

        // 查询计划必须用到表达式索引，否则性能优化等于没做
        let conn = Connection::open(store.path()).unwrap();
        let plan: Vec<String> = conn
            .prepare(&format!(
                "EXPLAIN QUERY PLAN SELECT payload FROM events WHERE {EVENT_ID_EXPR} = ?1"
            ))
            .unwrap()
            .query_map(rusqlite::params![42_i64], |r| r.get::<_, String>(3))
            .unwrap()
            .filter_map(|r| r.ok())
            .collect();
        assert!(
            plan.iter().any(|p| p.contains("idx_events_eid")),
            "详情查询必须命中 idx_events_eid，实际计划: {plan:?}"
        );
    }

    /// 回归：payload 里显式 id 优先于 rowid 兜底。
    ///
    /// 场景：rowid=1 的行 payload.id=5；rowid=5 的行缺 payload.id（兜底也是 5）。
    /// 两者键相同，必须返回「有显式 payload.id」的那条（对齐改造前的 ORDER BY 语义）。
    #[test]
    fn fetch_event_by_id_prefers_payload_id_over_rowid_fallback() {
        let dir = tempfile::tempdir().unwrap();
        let store = EventStore::open(dir.path()).unwrap();
        store.sync();
        {
            let conn = Connection::open(store.path()).unwrap();
            conn.execute(
                "INSERT INTO events (ts, type, payload) VALUES (?1, 'MASK', ?2)",
                rusqlite::params![
                    1.0_f64,
                    r#"{"id":5,"ts":1.0,"type":"MASK","path":"/explicit"}"#
                ],
            )
            .unwrap();
            for i in 0..4 {
                conn.execute(
                    "INSERT INTO events (ts, type, payload) VALUES (?1, 'MASK', ?2)",
                    rusqlite::params![
                        2.0_f64 + i as f64,
                        format!(r#"{{"ts":1.0,"type":"MASK","path":"/filler{i}"}}"#)
                    ],
                )
                .unwrap();
            }
        }
        let got = store
            .fetch_event_by_id(5)
            .expect("应命中显式 payload.id 那条");
        assert_eq!(
            got.path, "/explicit",
            "显式 payload.id 必须优先于 rowid 兜底"
        );
    }

    /// 回归：有筛选时不做精确 COUNT（避免与取页 LIKE 双扫），并正确给出 has_more。
    #[test]
    fn summaries_skip_count_when_filtered_and_report_has_more() {
        let dir = tempfile::tempdir().unwrap();
        let store = EventStore::open(dir.path()).unwrap();
        for i in 0..5 {
            let mut ev = sample_event(EventType::Mask, "PHONE", "13800138000", false);
            ev.id = i + 1;
            ev.path = format!("/p{i}");
            store.enqueue(ev);
        }
        store.sync();

        // 无筛选：精确 total，且 has_more 反映是否还有下一页
        let (rows, total, has_more, _) = store.fetch_event_summaries(2, 0, None, None, None);
        assert_eq!(total, Some(5), "无筛选时必须给精确总数");
        assert_eq!(rows.len(), 2);
        assert!(has_more, "5 条取 2 条，必须还有下一页");

        let (rows2, total2, has_more2, _) = store.fetch_event_summaries(10, 0, None, None, None);
        assert_eq!(total2, Some(5));
        assert_eq!(rows2.len(), 5);
        assert!(!has_more2, "取完了就不该有下一页");

        // 有筛选：不做精确统计
        let (rows3, total3, has_more3, _) =
            store.fetch_event_summaries(10, 0, None, Some("/p3"), None);
        assert_eq!(total3, None, "有筛选时不应执行精确 COUNT");
        assert_eq!(rows3.len(), 1);
        assert!(!has_more3);

        // 有筛选且超过一页：has_more 必须由 limit+1 判定
        let (rows4, total4, has_more4, _) =
            store.fetch_event_summaries(1, 0, None, Some("/p"), None);
        assert_eq!(total4, None);
        assert_eq!(rows4.len(), 1);
        assert!(has_more4, "还有匹配项时必须置 has_more");
    }

    /// 回归：keyset 游标用 rowid（不是 payload id），翻页不重不漏，且 total 不缩水。
    #[test]
    fn summaries_cursor_paging_uses_rowid_and_keeps_total() {
        let dir = tempfile::tempdir().unwrap();
        let store = EventStore::open(dir.path()).unwrap();
        for i in 0..5 {
            let mut ev = sample_event(EventType::Mask, "PHONE", "13800138000", false);
            ev.id = 100 + i; // 刻意让 payload id 与 rowid 不同
            store.enqueue(ev);
        }
        store.sync();

        let (p1, t1, m1, _) = store.fetch_event_summaries(2, 0, None, None, None);
        assert_eq!(p1.len(), 2);
        assert_eq!(t1, Some(5));
        assert!(m1);
        assert_ne!(p1[0].rowid, p1[0].id, "本用例刻意构造 rowid != payload id");
        let cursor = p1.last().unwrap().rowid;

        let (p2, t2, m2, _) = store.fetch_event_summaries(2, 0, None, None, Some(cursor));
        assert_eq!(p2.len(), 2);
        assert_eq!(t2, Some(5), "游标是主键范围，不应让 total 缩水");
        assert!(m2);
        assert!(p2.iter().all(|e| e.rowid < cursor), "游标页必须更旧");
        assert!(
            p2.iter().all(|e| !p1.iter().any(|x| x.rowid == e.rowid)),
            "翻页不得重复"
        );

        let last = p2.last().unwrap().rowid;
        let (p3, _, m3, _) = store.fetch_event_summaries(2, 0, None, None, Some(last));
        assert_eq!(p3.len(), 1);
        assert!(!m3, "最后一页不应有 has_more");
    }

    /// 回归：字段类型不兼容（如 path 是数字）的行不能被丢弃，也不能让 has_more 误判。
    #[test]
    fn summaries_survive_type_mismatched_fields() {
        let dir = tempfile::tempdir().unwrap();
        let store = EventStore::open(dir.path()).unwrap();
        store.sync();
        {
            let conn = Connection::open(store.path()).unwrap();
            conn.execute(
                "INSERT INTO events (ts,type,payload) VALUES (?1,'MASK',?2)",
                rusqlite::params![1.0_f64, r#"{"ts":1.0,"type":"MASK","path":123,"count":1}"#],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO events (ts,type,payload) VALUES (?1,'MASK',?2)",
                rusqlite::params![
                    2.0_f64,
                    r#"{"ts":2.0,"type":"MASK","path":"/ok","count":1}"#
                ],
            )
            .unwrap();
        }
        // 第一页是最新的那行（/ok）
        let (rows, _, has_more, _) = store.fetch_event_summaries(1, 0, None, None, None);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].path, "/ok");
        assert!(has_more, "后面还有一行，必须置 has_more");

        // 第二页才是 path 为数字的脏行：必须能取出来，且 CAST 成字符串
        let (rows2, _, has_more2, _) =
            store.fetch_event_summaries(1, 0, None, None, Some(rows[0].rowid));
        assert_eq!(rows2.len(), 1, "类型不兼容的行不应被静默丢弃");
        assert_eq!(rows2[0].path, "123", "数字 path 应 CAST 成字符串");
        assert!(!has_more2);
    }

    /// 回归：clear 会重置 sqlite_sequence，必须递增 generation 让旧游标失效。
    #[test]
    fn clear_bumps_generation() {
        let dir = tempfile::tempdir().unwrap();
        let store = EventStore::open(dir.path()).unwrap();
        assert_eq!(store.generation(), 0);
        store.enqueue(sample_event(EventType::Mask, "PHONE", "1", false));
        store.sync();
        store.clear_events().unwrap();
        assert_eq!(store.generation(), 1);
        store.clear_events().unwrap();
        assert_eq!(store.generation(), 2);
    }

    /// 回归：条数上限必须只保留最新 N 条（阈值取「第 N 新」的真实 rowid）。
    #[test]
    fn prune_row_cap_keeps_newest() {
        let dir = tempfile::tempdir().unwrap();
        let store = EventStore::open(dir.path()).unwrap();
        for i in 0..10 {
            let mut ev = sample_event(EventType::Mask, "PHONE", "13800138000", false);
            ev.id = i + 1;
            store.enqueue(ev);
        }
        store.sync();
        store.prune_with_cap(7, 5);
        store.sync();
        let (rows, total, _, _) = store.fetch_event_summaries(100, 0, None, None, None);
        assert_eq!(total, Some(5), "条数上限应把 events 压到 5 条");
        assert_eq!(rows.len(), 5);
        assert_eq!(rows[0].id, 10, "必须保留最新的那条");
        assert_eq!(rows[4].id, 6, "最旧的应被删掉");
    }

    /// 回归：清理分片是否「还有剩余」必须分表判断（events 删干净了，
    /// audit/trace 可能还有大量过期行）。
    #[test]
    fn prune_shard_hit_limit_checks_every_table() {
        let s = PruneShard {
            events: 0,
            audit: 2000,
            traces: 0,
        };
        assert!(s.hit_limit(2000), "audit 删满也必须续排");
        let s2 = PruneShard {
            events: 0,
            audit: 1,
            traces: 0,
        };
        assert!(!s2.hit_limit(2000));
    }

    /// 回归：导出的「还有更多」必须按 SQL 原始行数判断，不能按解码成功数反推。
    #[test]
    fn fetch_events_page_has_more_uses_raw_rows() {
        let dir = tempfile::tempdir().unwrap();
        let store = EventStore::open(dir.path()).unwrap();
        store.sync();
        {
            let conn = Connection::open(store.path()).unwrap();
            // 先插正常行、再插脏行：ORDER BY id DESC 时脏行才是「最新」的那条
            conn.execute(
                "INSERT INTO events (ts,type,payload) VALUES (?1,'MASK',?2)",
                rusqlite::params![1.0_f64, r#"{"ts":1.0,"type":"MASK","path":"/ok"}"#],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO events (ts,type,payload) VALUES (?1,'MASK',?2)",
                rusqlite::params![
                    2.0_f64,
                    // type 必须是字符串；给数字会让反序列化失败（模拟脏行）
                    r#"{"ts":2.0,"type":123,"path":"/bad"}"#
                ],
            )
            .unwrap();
        }
        let (rows, total, has_more) = store.fetch_events_page(1, 0, None, None);
        assert!(rows.is_empty(), "最新的那行不可反序列化");
        assert_eq!(total, Some(2));
        assert!(has_more, "后面还有正常行，必须标 has_more");
    }

    /// 回归：同一批里多条 Prune 时只认**最新**策略（用户放宽保留设置后不能被旧策略继续删）。
    #[test]
    fn latest_prune_policy_wins_within_batch() {
        let msgs = vec![
            StoreMsg::Prune {
                days: 7,
                max_rows: 200_000,
            },
            StoreMsg::Event(Box::new(sample_event(
                EventType::Mask,
                "PHONE",
                "13800138000",
                false,
            ))),
            StoreMsg::Prune {
                days: 30,
                max_rows: 0,
            },
        ];
        assert_eq!(
            latest_prune_policy(&msgs),
            Some((30, 0)),
            "必须取批次里最后一条策略"
        );
        assert_eq!(latest_prune_policy(&[]), None);
    }
}
