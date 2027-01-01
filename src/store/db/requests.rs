//! 请求视图。仅持久化小型摘要，原始内容仍由事件表及其保留策略管理。
use super::{open_read, read_generation, EventStore, StoreMsg, EVENT_ID_EXPR};
use crate::store::events::{Event, EventType};
use crate::store::usage::RequestUsage;
use rusqlite::{params, params_from_iter, types::Value, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::json;

#[derive(Default, Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct ThinkingSummary {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub effort: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub budget_tokens: Option<u64>,
}

pub(crate) fn valid_effort_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 24
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

#[derive(Default, Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RequestSummary {
    pub id: u64,
    pub request_id: String,
    pub started_at: f64,
    pub finished_at: Option<f64>,
    pub method: String,
    pub path: String,
    pub model: String,
    pub protocol: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thinking: Option<ThinkingSummary>,
    pub http_status: u16,
    pub state: String,
    pub action: String,
    pub stream: bool,
    pub mask_count: u64,
    pub restore_count: u64,
    pub unresolved_count: u64,
    pub warning_count: u64,
    pub mask_ms: Option<f64>,
    pub first_byte_ms: Option<f64>,
    pub upstream_send_ms: Option<f64>,
    pub upstream_headers_ms: Option<f64>,
    pub duration_ms: Option<f64>,
    pub request_bytes: u64,
    pub response_bytes: u64,
    pub usage: Option<RequestUsage>,
    pub event_ids: Vec<u64>,
}

#[derive(Default, Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RequestFilter {
    pub limit: Option<usize>,
    pub before_id: Option<u64>,
    pub gen: Option<u64>,
    pub q: Option<String>,
    pub state: Option<String>,
    pub model: Option<String>,
    pub protocol: Option<String>,
    pub stream: Option<bool>,
    pub cache: Option<String>,
    pub thinking: Option<String>,
    pub masked: Option<bool>,
    pub unresolved: Option<bool>,
    pub warned: Option<bool>,
    pub from: Option<f64>,
    pub to: Option<f64>,
}

pub(super) fn schema(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS request_summary (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            request_id TEXT NOT NULL UNIQUE,
            started_at REAL NOT NULL,
            state TEXT NOT NULL,
            model TEXT NOT NULL,
            protocol TEXT NOT NULL,
            payload TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_req_time ON request_summary(started_at);
        CREATE INDEX IF NOT EXISTS idx_req_state ON request_summary(state, id);
        CREATE INDEX IF NOT EXISTS idx_req_model ON request_summary(model, id);
        CREATE INDEX IF NOT EXISTS idx_req_protocol ON request_summary(protocol, id);",
    )
}

impl EventStore {
    /// 仅代理入口发一次。后续 processing 快照也必须走 enqueue_request。
    pub fn enqueue_request_start(&self, summary: RequestSummary) {
        self.send_request(summary, true);
    }

    pub fn enqueue_request(&self, summary: RequestSummary) {
        self.send_request(summary, false);
    }

    fn send_request(&self, summary: RequestSummary, start: bool) {
        let msg = StoreMsg::Request {
            summary: Box::new(summary),
            start,
        };
        if self.try_enqueue(msg).is_err() {
            if let Ok(mut stats) = self.stats.lock() {
                stats.dropped += 1;
            }
        }
    }

    pub fn request_page(&self, filter: &RequestFilter) -> Result<serde_json::Value, String> {
        let conn = open_read(&self.path).map_err(|e| e.to_string())?;
        let tx = conn.unchecked_transaction().map_err(|e| e.to_string())?;
        let generation = read_generation(&tx);
        let mismatch = filter.gen.is_some_and(|g| g != generation);
        let limit = filter.limit.unwrap_or(100).clamp(1, 2000);
        let mut rows = if mismatch {
            vec![]
        } else {
            page(&tx, filter, limit)?
        };
        let has_more = rows.len() > limit;
        rows.truncate(limit);
        let next = if has_more {
            rows.last().map(|r| r.id)
        } else {
            None
        };
        Ok(
            json!({"requests":rows, "has_more":has_more, "next_before_id":next,
            "generation":generation, "generation_mismatch":mismatch}),
        )
    }

    pub fn request_detail(
        &self,
        id: u64,
        gen: Option<u64>,
    ) -> Result<Option<(RequestSummary, Vec<Event>)>, String> {
        let conn = open_read(&self.path).map_err(|e| e.to_string())?;
        let tx = conn.unchecked_transaction().map_err(|e| e.to_string())?;
        if gen.is_some_and(|g| g != read_generation(&tx)) {
            return Err("generation_mismatch".into());
        }
        let summary = tx
            .query_row(
                "SELECT id, payload FROM request_summary WHERE id = ?1",
                [id],
                decode,
            )
            .optional()
            .map_err(|e| e.to_string())?;
        let Some(summary) = summary else {
            return Ok(None);
        };
        let mut stmt = tx
            .prepare(&format!(
                "SELECT payload FROM events WHERE {EVENT_ID_EXPR} = ?1
            ORDER BY (json_extract(payload,'$.id') IS NULL) LIMIT 1"
            ))
            .map_err(|e| e.to_string())?;
        let mut events = vec![];
        for &eid in &summary.event_ids {
            let raw = stmt
                .query_row([eid], |r| r.get::<_, String>(0))
                .optional()
                .map_err(|e| e.to_string())?;
            if let Some(mut ev) = raw.and_then(|s| serde_json::from_str::<Event>(&s).ok()) {
                ev.id = eid;
                events.push(ev);
            }
        }
        Ok(Some((summary, events)))
    }
}

fn decode(row: &rusqlite::Row<'_>) -> rusqlite::Result<RequestSummary> {
    let payload: String = row.get(1)?;
    let mut s: RequestSummary = serde_json::from_str(&payload).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(1, rusqlite::types::Type::Text, Box::new(e))
    })?;
    s.id = row.get(0)?;
    Ok(s)
}

/// 主键是稳定的开始顺序。更新不能插入，迟到的收尾不会复活已清空、过期或淘汰的请求。
pub(super) fn write(conn: &Connection, s: &RequestSummary, start: bool) -> rusqlite::Result<usize> {
    if s.request_id.is_empty() {
        return Ok(0);
    }
    let sql = if start {
        "INSERT INTO request_summary(request_id,started_at,state,model,protocol,payload)
         VALUES (?1,?2,?3,?4,?5,?6) ON CONFLICT(request_id) DO NOTHING"
    } else {
        "UPDATE request_summary SET state=?3,model=?4,protocol=?5,payload=?6
         WHERE request_id=?1 AND started_at=?2 AND state IN ('processing','streaming')"
    };
    let payload = serde_json::to_string(s)
        .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;
    conn.prepare_cached(sql)?.execute(params![
        s.request_id,
        s.started_at,
        s.state,
        s.model,
        s.protocol,
        payload
    ])
}

fn page(conn: &Connection, f: &RequestFilter, limit: usize) -> Result<Vec<RequestSummary>, String> {
    let mut sql = String::from("SELECT id,payload FROM request_summary r WHERE 1");
    let mut args: Vec<Value> = Vec::new();
    if let Some(n) = f.before_id {
        sql.push_str(" AND id < ?");
        args.push(Value::Integer(n.min(i64::MAX as u64) as i64));
    }
    for (clause, t) in [
        (" AND started_at >= ?", f.from),
        (" AND started_at <= ?", f.to),
    ] {
        if let Some(t) = t {
            if !t.is_finite() {
                return Err("invalid time".into());
            }
            sql.push_str(clause);
            args.push(Value::Real(t));
        }
    }
    for (column, text) in [
        ("state", &f.state),
        ("model", &f.model),
        ("protocol", &f.protocol),
    ] {
        if let Some(text) = text.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            sql.push_str(&format!(" AND {column} = ?"));
            args.push(Value::Text(text.to_owned()));
        }
    }
    for (key, flag) in [
        ("stream", f.stream),
        ("mask_count", f.masked),
        ("unresolved_count", f.unresolved),
        ("warning_count", f.warned),
    ] {
        if let Some(flag) = flag {
            sql.push_str(&format!(" AND (json_extract(payload,'$.{key}') > 0) = ?"));
            args.push(Value::Integer(flag.into()));
        }
    }
    let cache = match f.cache.as_deref().unwrap_or("") {
        "hit" => " > 0",
        "miss" => " = 0",
        "unknown" => " IS NULL",
        "" => "",
        _ => return Err("invalid cache filter".into()),
    };
    if !cache.is_empty() {
        // 仅在输入和缓存计数通过校验时才保存命中率；输出异常不影响筛选。
        sql.push_str(" AND json_extract(payload,'$.usage.cache_hit_rate')");
        sql.push_str(cache);
    }
    if let Some(raw) = f
        .thinking
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        match raw {
            "未指定" => sql.push_str(
                " AND json_extract(payload, '$.thinking.effort') IS NULL \
                 AND json_extract(payload, '$.thinking.mode') IS NULL \
                 AND json_extract(payload, '$.thinking.budget_tokens') IS NULL",
            ),
            "关闭" => sql.push_str(" AND json_extract(payload, '$.thinking.mode') = 'disabled'"),
            "自适应" => {
                sql.push_str(" AND json_extract(payload, '$.thinking.mode') = 'adaptive'")
            }
            "按预算" => {
                sql.push_str(" AND json_extract(payload, '$.thinking.budget_tokens') IS NOT NULL")
            }
            effort => {
                let normalized = effort.to_ascii_lowercase();
                if !valid_effort_token(&normalized) {
                    return Err("invalid thinking filter".into());
                }
                sql.push_str(" AND json_extract(payload, '$.thinking.effort') = ?");
                args.push(Value::Text(normalized));
            }
        }
    }
    if let Some(q) = f.q.as_deref().map(str::trim).filter(|q| !q.is_empty()) {
        // 仅按需读取关联的事件。EXISTS 使同一请求即使命中多条事件也只返回一次。
        let p = args.len() + 1;
        sql.push_str(&format!(" AND (instr(lower(r.model),lower(?{p})) OR instr(lower(r.request_id),lower(?{p}))
            OR instr(lower(json_extract(r.payload,'$.path')),lower(?{p})) OR EXISTS (
            SELECT 1 FROM json_each(r.payload,'$.event_ids') refs CROSS JOIN (SELECT payload,{EVENT_ID_EXPR} AS eid FROM events) ev
            WHERE ev.eid=refs.value AND (
                instr(lower(json_extract(ev.payload,'$.dialog')),lower(?{p}))
                OR instr(lower(json_extract(ev.payload,'$.masked_dialog')),lower(?{p}))
                OR instr(lower(json_extract(ev.payload,'$.items')),lower(?{p})))))"));
        args.push(Value::Text(q.to_owned()));
    }
    sql.push_str(" ORDER BY id DESC LIMIT ?");
    args.push(Value::Integer((limit + 1) as i64));
    let mut stmt = conn.prepare(&sql).map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map(params_from_iter(args), decode)
        .map_err(|e| e.to_string())?;
    rows.collect::<rusqlite::Result<Vec<_>>>()
        .map_err(|e| e.to_string())
}

pub(super) fn prune(
    conn: &Connection,
    cutoff: f64,
    max_rows: usize,
    limit: usize,
) -> rusqlite::Result<usize> {
    let mut removed = conn.execute(
        "DELETE FROM request_summary WHERE id IN
            (SELECT id FROM request_summary WHERE started_at < ?1 LIMIT ?2)",
        params![cutoff, limit],
    )?;
    if max_rows > 0 {
        removed += conn.execute(
            "DELETE FROM request_summary WHERE id IN (
                 SELECT id FROM request_summary WHERE id < (
                     SELECT id FROM request_summary ORDER BY id DESC LIMIT 1 OFFSET ?1
                 ) LIMIT ?2)",
            params![max_rows - 1, limit],
        )?;
    }
    Ok(removed)
}

/// 首次升级只看最近一段旧事件。标记和回填同事务，避免清空后重启再次导入。
pub(super) fn recover(conn: &Connection) -> rusqlite::Result<()> {
    let tx = conn.unchecked_transaction()?;
    tx.execute(
        "UPDATE request_summary SET state='interrupted',
         payload=json_set(payload,'$.state','interrupted')
         WHERE state IN ('processing','streaming')",
        [],
    )?;
    if tx.execute(
        "INSERT OR IGNORE INTO meta(key,value) VALUES ('request_backfill_v1','1')",
        [],
    )? != 0
    {
        backfill(&tx)?;
    }
    tx.commit()
}

fn backfill(conn: &Connection) -> rusqlite::Result<()> {
    // 旧版 request SID 固定为 16 位十六进制摘要 + 8 位 nonce。会话型 SID 不参与推断。
    let mut stmt = conn.prepare(
        "SELECT payload FROM events WHERE id IN (
             SELECT id FROM events ORDER BY id DESC LIMIT 2000
         ) ORDER BY id",
    )?;
    let mut rows = stmt.query([])?;
    let mut by_sid = std::collections::HashMap::<String, usize>::new();
    let mut summaries = Vec::<RequestSummary>::new();
    let mut ambiguous = std::collections::HashSet::new();
    while let Some(row) = rows.next()? {
        let Ok(raw) = row.get_ref(0)?.as_str() else {
            continue;
        };
        let Ok(e) = serde_json::from_str::<Event>(raw) else {
            continue;
        };
        let sid = &e.session_id;
        if e.id == 0
            || sid.len() != 25
            || !sid.as_bytes().iter().enumerate().all(|(i, c)| {
                if i == 16 {
                    *c == b'-'
                } else {
                    c.is_ascii_hexdigit()
                }
            })
        {
            continue;
        }
        if e.event_type == EventType::Mask {
            if by_sid.insert(sid.clone(), summaries.len()).is_some() {
                ambiguous.insert(sid.clone());
            }
            summaries.push(RequestSummary {
                request_id: format!("legacy-{sid}"),
                started_at: e.ts,
                method: e.method,
                path: e.path,
                model: e.model,
                protocol: e.protocol,
                state: "incomplete".into(),
                action: "MASK".into(),
                stream: e.stream_mode == "stream",
                mask_count: e.count as u64,
                warning_count: e.warned as u64,
                request_bytes: e.req_bytes as u64,
                mask_ms: e.mask_ms,
                event_ids: vec![e.id],
                ..Default::default()
            });
            continue;
        }
        let Some(&index) = by_sid.get(sid) else {
            continue;
        };
        let s = &mut summaries[index];
        if e.ts < s.started_at || e.method != s.method || e.path != s.path || e.model != s.model {
            ambiguous.insert(sid.clone());
            continue;
        }
        match e.event_type {
            EventType::Restore | EventType::Err => {
                if s.finished_at.is_some() {
                    ambiguous.insert(sid.clone());
                    continue;
                }
                s.finished_at = Some(e.ts);
                if !e.stream_mode.is_empty() {
                    s.stream = e.stream_mode == "stream";
                }
                s.http_status = e.status;
                s.state = if e.restore_status == "blocked" {
                    "blocked"
                } else if e.status >= 400 || e.event_type == EventType::Err {
                    "failed"
                } else {
                    "completed"
                }
                .into();
                s.first_byte_ms = e.first_byte_ms;
                s.response_bytes = e.resp_bytes as u64;
                s.restore_count = e.restored as u64;
                s.unresolved_count = e.unresolved as u64;
            }
            EventType::ScanWarn | EventType::CmdHit => s.warning_count += 1,
            _ => continue,
        }
        s.event_ids.push(e.id);
    }
    for s in summaries {
        if !ambiguous.contains(s.request_id.trim_start_matches("legacy-")) {
            write(conn, &s, true)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::events::now_secs;
    fn start(key: &str) -> RequestSummary {
        RequestSummary {
            request_id: key.into(),
            started_at: now_secs(),
            state: "processing".into(),
            model: "demo".into(),
            protocol: "chat_completions".into(),
            ..Default::default()
        }
    }
    #[test]
    fn summary_thinking_optional_backward_compat() {
        let old: RequestSummary = serde_json::from_str(r#"{"request_id":"r-old"}"#).unwrap();
        assert!(old.thinking.is_none());
        let encoded = serde_json::to_value(&old).unwrap();
        assert!(encoded.get("thinking").is_none(), "None thinking omitted");

        let mut s = old;
        s.thinking = Some(ThinkingSummary {
            effort: Some("high".into()),
            ..Default::default()
        });
        let encoded = serde_json::to_value(&s).unwrap();
        assert_eq!(encoded["thinking"]["effort"], "high");
        assert!(encoded["thinking"].get("mode").is_none());
    }

    #[test]
    fn full_queue_keeps_finish_after_start_and_older_barrier() {
        let dir = tempfile::tempdir().unwrap();
        let (tx, rx) = crossbeam_channel::bounded(super::super::EVENT_QUEUE_MAX * 2);
        let db = EventStore {
            tx,
            path: dir.path().join("queue.sqlite3"),
            initial_event_id: 1,
            stats: Default::default(),
            handle: None,
        };
        let (reply, _) = std::sync::mpsc::channel();
        assert!(db.tx.try_send(StoreMsg::Flush(reply)).is_ok());
        for _ in 2..super::super::EVENT_QUEUE_MAX {
            assert!(db.try_enqueue(StoreMsg::PruneMappings).is_ok());
        }
        let mut row = start("queued");
        db.enqueue_request_start(row.clone());
        assert!(db.try_enqueue(StoreMsg::PruneMappings).is_err());
        row.finished_at = Some(now_secs());
        row.state = "completed".into();
        db.enqueue_request(row);
        assert!(matches!(rx.try_recv(), Ok(StoreMsg::Flush(_))));
        let order: Vec<_> = rx
            .try_iter()
            .filter_map(|msg| match msg {
                StoreMsg::Request { start, .. } => Some(start),
                _ => None,
            })
            .collect();
        assert_eq!(order, [true, false]);
    }

    #[test]
    fn missing_event_ids_stay_reserved_after_restart() {
        let dir = tempfile::tempdir().unwrap();
        let db = EventStore::open(dir.path()).unwrap();
        let mut summary = start("missing");
        db.enqueue_request_start(summary.clone());
        summary.event_ids.push(900);
        summary.finished_at = Some(now_secs());
        summary.state = "completed".into();
        db.enqueue_request(summary);
        assert!(db.sync());
        let p = db.request_page(&RequestFilter::default()).unwrap();
        assert_eq!(p["requests"][0]["state"], "completed");
        drop(db);
        let reopened = EventStore::open(dir.path()).unwrap();
        assert!(reopened.initial_event_id() > 900);
    }

    #[test]
    fn large_request_table_keyset_and_filters() {
        let dir = tempfile::tempdir().unwrap();
        let db = EventStore::open(dir.path()).unwrap();
        let conn = Connection::open(db.path()).unwrap();
        conn.execute_batch(r#"WITH RECURSIVE seq(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM seq WHERE n<20000)
            INSERT INTO request_summary(request_id,started_at,state,model,protocol,payload)
            SELECT printf('bulk-%d',n), n, 'completed', 'demo', 'responses',
            json_object('request_id',printf('bulk-%d',n),'started_at',n,'state','completed','model','demo','usage',json_object('cache_hit_rate', CASE WHEN n%2=0 THEN 0.75 ELSE 0 END)) FROM seq;"#).unwrap();
        let mut filter = RequestFilter {
            limit: Some(100),
            model: Some("demo".into()),
            cache: Some("hit".into()),
            ..Default::default()
        };
        let now = std::time::Instant::now();
        let mut expected = 20000;
        loop {
            let p = db.request_page(&filter).unwrap();
            for row in p["requests"].as_array().unwrap() {
                assert_eq!(row["id"], expected);
                expected -= 2;
            }
            if p["has_more"] != true {
                break;
            }
            filter.before_id = Some(p["next_before_id"].as_u64().unwrap());
        }
        assert_eq!(expected, 0);
        eprintln!(
            "20k synthetic rows, 100 filtered pages: {:?}",
            now.elapsed()
        );
    }

    #[test]
    fn request_snapshot_filters_and_cursor() {
        let dir = tempfile::tempdir().unwrap();
        let db = EventStore::open(dir.path()).unwrap();
        let mut first = start("first");
        let mut second = start("second");
        db.enqueue_request_start(first.clone());
        db.enqueue_request_start(second.clone());
        db.enqueue_request_start(start("third"));
        db.enqueue(Event {
            id: 700,
            ts: now_secs(),
            event_type: EventType::Mask,
            dialog: "Synthetic needle".into(),
            ..Default::default()
        });
        second.usage = Some(RequestUsage {
            cache_hit_rate: Some(0.0),
            ..Default::default()
        });
        second.state = "completed".into();
        db.enqueue_request(second);
        first.event_ids.push(700);
        first.mask_count = 1;
        first.stream = true;
        first.state = "completed".into();
        first.usage = Some(RequestUsage {
            cache_hit_rate: Some(0.8),
            invalid: true, // 输出异常，但缓存率已经独立通过校验。
            ..Default::default()
        });
        db.enqueue_request(first);
        assert!(db.sync());
        let mut f = RequestFilter {
            limit: Some(2),
            ..Default::default()
        };
        let p = db.request_page(&f).unwrap();
        assert_eq!(p["requests"][0]["request_id"], "third");
        assert_eq!(p["has_more"], true);
        f.before_id = p["next_before_id"].as_u64();
        let p = db.request_page(&f).unwrap();
        assert_eq!(p["has_more"], false);
        assert_eq!(p["requests"][0]["request_id"], "first");
        let id = p["requests"][0]["id"].as_u64().unwrap();
        let (_, events) = db.request_detail(id, Some(0)).unwrap().unwrap();
        assert_eq!(events[0].id, 700);
        for (cache, name) in [("hit", "first"), ("miss", "second"), ("unknown", "third")] {
            let filter = RequestFilter {
                cache: Some(cache.into()),
                ..Default::default()
            };
            let page = db.request_page(&filter).unwrap();
            assert_eq!(page["requests"].as_array().unwrap().len(), 1);
            assert_eq!(page["requests"][0]["request_id"], name);
        }
        let filter = RequestFilter {
            q: Some("NEEDLE".into()),
            model: Some("demo".into()),
            stream: Some(true),
            masked: Some(true),
            warned: Some(false),
            unresolved: Some(false),
            ..Default::default()
        };
        assert_eq!(db.request_page(&filter).unwrap()["requests"][0]["id"], id);
    }
    #[test]
    fn late_updates_after_clear_and_cap_do_not_resurrect() {
        let dir = tempfile::tempdir().unwrap();
        let db = EventStore::open(dir.path()).unwrap();
        let mut old = start("old");
        db.enqueue_request_start(old.clone());
        db.enqueue_request_start(start("current"));
        db.prune_with_cap(7, 1);
        old.state = "completed".into();
        db.enqueue_request(old.clone());
        assert!(db.sync());
        let p = db.request_page(&RequestFilter::default()).unwrap();
        assert_eq!(p["requests"].as_array().unwrap().len(), 1);
        assert_eq!(p["requests"][0]["request_id"], "current");
        db.clear_events().unwrap();
        db.enqueue_request(old);
        assert!(db.sync());
        let stale = RequestFilter {
            gen: Some(0),
            ..Default::default()
        };
        assert_eq!(
            db.request_page(&stale).unwrap()["generation_mismatch"],
            true
        );
        assert_eq!(
            db.request_detail(1, Some(0)).unwrap_err(),
            "generation_mismatch"
        );
        assert_eq!(
            db.request_page(&RequestFilter::default()).unwrap()["requests"],
            json!([])
        );
    }
    #[test]
    fn legacy_and_interrupted_are_recovered_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("shield-events.sqlite3");
        super::super::init_schema(&path).unwrap();
        let conn = Connection::open(&path).unwrap();
        for (id, event_type) in [(7, EventType::Mask), (8, EventType::Restore)] {
            let ev = Event {
                id,
                ts: now_secs(),
                session_id: "0123456789abcdef-1234abcd".into(),
                stream_mode: if id == 8 {
                    "stream".into()
                } else {
                    String::new()
                },
                event_type,
                ..Default::default()
            };
            super::super::write_event(&conn, &ev).unwrap();
        }
        drop(conn);
        let db = EventStore::open(dir.path()).unwrap();
        db.enqueue_request_start(start("inflight"));
        assert!(db.sync());
        drop(db);
        let db = EventStore::open(dir.path()).unwrap();
        let p = db.request_page(&RequestFilter::default()).unwrap();
        assert_eq!(p["requests"].as_array().unwrap().len(), 2);
        assert_eq!(p["requests"][0]["state"], "interrupted");
        assert_eq!(p["requests"][1]["state"], "completed");
        assert_eq!(p["requests"][1]["stream"], true);
        assert_eq!(p["requests"][1]["event_ids"], json!([7, 8]));
    }
}
