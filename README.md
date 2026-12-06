# Maskit-RS

本地 LLM 敏感信息脱敏网关（Rust 重构版）。单进程、单端口、单上游：Web 控制台、管理 API 与 LLM 反代共用一个监听端口。

相对 Python 版的两个核心变化：

1. **性能**：请求体脱敏 P99 相对 Python 版提升 **40x**（512KB 请求体：90ms vs 3696ms），不再出现「跑满 CPU 卡死」。
2. **形态**：一个端口 + 一个上游（原先是「一端口一上游」的多端口模式），三大协议按请求体自动识别。

---

## 快速开始

```bash
# 构建（需 Rust 1.75+；磁盘紧张时建议 export CARGO_INCREMENTAL=0）
cargo build --release

# 运行（默认监听 127.0.0.1:18701，数据目录 ./data）
./target/release/maskit-rs

# 或指定数据目录
MASKIT_RS_DATA_DIR=/var/lib/maskit-rs ./target/release/maskit-rs
```

启动后：

1. 打开控制台：<http://127.0.0.1:18701/console>
2. 令牌见 `config.json` 的 `panel_token`（首次启动自动生成并打印在日志里）
3. 在「设置」页填入**上游地址**（如 `https://api.your-relay.com`），保存后**立即生效**，无需重启
4. 客户端 `base_url` 指向本机：

   | 客户端 | base_url |
   |--------|----------|
   | OpenAI SDK / Cursor / Codex | `http://127.0.0.1:18701/v1` |
   | Anthropic SDK / Claude Code | `http://127.0.0.1:18701` |

   路径原样转发到上游，鉴权头（`Authorization` / `x-api-key`）透传。

---

## 协议识别与处理策略

请求体形态决定用哪套解析/还原通道（`detect` 模块）：

| 协议 | 判据 |
|------|------|
| **Chat Completions** | 顶层 `messages[]`（含 `role`/`content`），无 `input` |
| **Responses** | 顶层 `input`（string 或数组），无 `messages`；或路径含 `/responses` |
| **Anthropic Messages** | body 含 `anthropic_version`；或路径 `/messages` + `messages[]` + (`system` 或 `max_tokens`) + 首条 role 合法 |
| **Unknown** | 其余全部 |

**是否脱敏不由协议识别决定**（PLAN D6），而由三个事实决定：请求是否落在已配置上游路由、`fail_closed`、body 能否解析。判定矩阵：

| 场景 | `fail_closed=true`（默认） | `fail_closed=false` |
|------|---------------------------|---------------------|
| 上游未配置 | 502 `no_reverse_route` | 同左 |
| GET / HEAD / OPTIONS | 转发 + PASS | 同左 |
| 脱敏暂停 | 转发 + BYPASS | 同左 |
| body 超上限（默认 32MiB） | **413** | 413 |
| 声明非 JSON | **503** `non_json_body` | 转发 + BYPASS |
| JSON 解析失败 | **400** `invalid_json` | 转发 + BYPASS |
| 顶层非对象（数组根） | **整棵脱敏** | 转发 + BYPASS |
| 已路由的未知形态 JSON | **整棵脱敏** + 事件标 `unknown_shape` | 转发 + BYPASS |
| 脱敏过程异常（深度超限等） | **503** | 503 |
| DELETE | 走完整管线（可带 body） | 同左 |

`fail_closed=true` 的含义：**已路由流量绝不放行未脱敏原文上行**。

---

## 功能

- **24 类内置规则**（API Key / 银行卡 / 连接串密码 / 邮箱 / 身份证 / 座机 / 手机号 / **SSH 公钥** / **Telegram Bot Token** 默认开启；PEM·OpenSSH 私钥 / JWT / Token / 云厂商 AK / 内网 IP / **公网 IPv6** / MAC / 车牌 / IBAN / USCC 等可按需开启），逐条对齐 Python 版语义与边界
  - **SSH 公钥**：`ssh-rsa` / `ssh-ed25519` / `ecdsa-sha2-nistp*` / FIDO `sk-*@openssh.com`，命中「类型 + base64 blob」；blob 会按 SSH wire format 解出来核对内部类型串，几乎不可能误报。注释里的邮箱由 EMAIL 规则单独处理
  - **公网 IPv6**：全局单播 `2000::/3`（排除 RFC 3849 文档段 `2001:db8::/32`）。默认**关闭**，与 IPv4 公网 / IPv6 私网保持一致（网络类文档里地址太常见）
  - **Telegram Bot Token**：`<5-16 位数字>:<35 位 [A-Za-z0-9_-]>`；URL 形式 `https://api.telegram.org/bot<token>/getMe` 同样命中。走**第 0 步**整段处理，不会被密钥前缀规则或自定义词切成片段；右边界会排掉 `id:<40 位 sha1>` 这类常见误报。默认**开启**
  - **IPv4 网络号/广播地址**：默认**开启**的 /24 假设过滤 —— 末段 `0`/`255`（如 `10.0.0.0`、`192.168.1.255`）不再脱敏；显式 CIDR（`10.0.0.0/8`）仍脱敏。代价：/23 及更大子网里这类地址可能是合法主机，可在设置页关闭。私网两条规则同时补了「四段 / 0-255」基础校验（`192.168.1.999` 不再误脱敏）
  - SSH **私钥**（`-----BEGIN RSA|OPENSSH … PRIVATE KEY-----` 整块）由 `PRIVATE_KEY` 覆盖，该项默认关闭。覆盖 `RSA`/`EC`/`DSA`/`OPENSSH`/`PGP` 以及 PKCS#8 **加密**私钥 `BEGIN ENCRYPTED PRIVATE KEY`
  - **座机**：国家码可选（`010-62345678` / `(010)62345678` / `+86 010-62345678` 都命中）。仅靠「区号形状 + 本地号首位 2-9」校验，因此 `0301-20240506` 这类「4 位码-8 位号」的日期串会被误脱敏（过度脱敏方向，可还原）
  - **已知误报率（如实声明）**：`CARD`（银行卡）仅靠「位数 + Luhn 校验」判定，而 Luhn 是 1/10 的弱校验 —— 实测 13-19 位、`3-6` 开头的随机数字串有 **~10%** 会通过，即订单号 / 运单号会被误脱敏。这是 Luhn 方案的固有代价（Python 版同样），敏感数字串较多的场景建议**关掉 `CARD`**
  - **EMAIL 不做「保留中文正文」的裁剪（有意为之）**：`我的邮箱是zhangsan@qq.com` 会把邮箱前的中文一段一起遮住。看上去可以只遮邮箱本体、保留正文，但 CJK 前导段究竟是**正文**还是**姓名**（本地部分的一部分）无法区分 —— 一旦把前导 CJK 排除在替换范围外，名称就会残留明文（实测 `我的邮箱是张三2024@qq.com` → `张三` 留在明文）。按「漏检比误报更不能接受」的原则，宁可多遮几个中文字（可完整还原），也不把姓名发给上游
  - **已知取舍：短密钥 vs 标识符**。密钥前缀规则（`sk-`/`ah-` 等，可在控制台配置）对**尾部 8-19 位且不含数字**的串不再脱敏 —— `sk_learn_utils_loader`、`sk-forecast-model` 这类词首标识符与真钥形状完全相同（左边界拦不住），只能靠「真钥是随机串、几乎必含数字」区分。代价：全字母的短密钥（随机字母数字则约 6%）会漏检；尾部 ≥20 位不受影响。`TOKEN`（Bearer）同理要求值含数字或符号。
- **规则三态与值白名单**：每条内置规则可单独设为 `mask`（默认）/ `warn`（只告警、不改写，**原文会发给上游**）/ `block`（照常脱敏但拒绝转发，返回 503 `shield_rule_blocked`）。`allow_values` 是整值、大小写不敏感的白名单，命中的完整值不脱敏（不会豁免其内部子串被其它规则命中）；最多 200 条、单条 256 字符。凭据类标签（API_KEY/TOKEN/SECRET/ACCESS_KEY/JWT/CONNSTR/PRIVATE_KEY/TG_BOT_TOKEN）禁止 `warn`，配置层强制回退 `mask`。
- **自定义敏感词分组**：分组是独立实体（`mask.custom_word_groups` 有序声明 + `mask.custom_words` 的 `{词: 分组}`），可以**只有名字没有词**——先建组、再往组里加词，不必每次重打分组名；支持组内搜索、重命名、整组/逐词启用、整词匹配、批量粘贴；以 `re:` 开头的词按正则处理
- **多轮一致性**：同一原文在 TTL 内复用同一占位符（`session_ttl`，默认 600s）
- **路径感知脱敏**：协议位置字段（`role`/`model`/`id` 等）不动，业务区（工具参数）强制扫描
- **多模态载荷跳过（A + C）**：协议位置（`image_url` / `source.data` / `inline_data.data`）照旧豁免；另外在 JSON 解析**之前**按值形态识别 data URI 与大块裸 base64（默认 ≥8KiB），替换成短 token，脱敏管线只处理小 body，转发前按原始字节拼回。覆盖 `input_audio` / `input_file` / `video_url` 以及自定义、中转字段。实测 1MB base64 的脱敏耗时从 5~10 秒降到百毫秒级。跳过只针对「编码载荷」，同请求里的文本字段照常扫描；事件 `message` 会标注 `blob_skipped=N bytes=M`
- **流式还原**：SSE / NDJSON 逐事件还原，跨 chunk 的半截占位符扣留后拼合
  - 覆盖范围：Chat Completions（`delta.content` / `reasoning_content` / `reasoning` / `reasoning_details[]` / `tool_calls.arguments`）、Anthropic（`text` / `thinking` / `partial_json`）、Responses API（`output_text` / `reasoning_summary_text` / `function_call_arguments`）、Ollama NDJSON（`message.content` / `message.thinking` / 结构化 `tool_calls`）
  - 每个事件里**未被槽位接管的其余文本**也会走一次整树兜底还原 —— 各家中转的字段名远比协议文档多，逐个列举等于打地鼠
  - 响应为文本类（`json` / `text/*` / `xml` / **未声明 content-type**）都会尝试还原；二进制（图片/音频/octet-stream）不动
  - **压缩响应**：gzip/deflate 的 SSE/NDJSON 会边解压边还原（不超过 128MiB 防炸弹上限）；`br`/`zstd` 仍先整包解码再还原（流式增量 API 复杂，见「已知限制」）
  - **压缩请求**：请求体的 gzip / deflate / br / zstd 会先解压再进入脱敏管线，转发时剥掉 `content-encoding`；解压失败、多重编码或未知编码一律 415 拒绝（不透传未经脱敏的压缩体，且不受 `fail_closed` 影响）
  - `content-encoding` 的比较统一按「去空白 + 小写」规范化：`IDENTITY` / ` Identity ` 与 `identity` 等价
- **命令拦截**：observe（只记录，默认）/ rewrite（改写为 no-op 说明）/ block（停止下发）
- **被动审计信号（已接线）**：错误泄露 / 换芯 / 流异常 / 响应投毒（含凭据回流检测）/ 危险动作。`audit.enabled`、`audit.passive`、`audit.signals`、`audit.severity_floor` 均生效；`CMDHIT` 事件会在控制台可见。需主动探针的「工具调用重写」「跨请求污染」不再作为可配置信号提供（无注入点，开启也不会触发）
- **token 用量统计**：按模型统计输入/输出 token（`/api/stats/today`、`/api/stats/models`）。**只统计数量，不做价格/费用计算**
- **事件与统计**：SQLite（事件表与 Python 版同 schema，可互读写；Rust 版另增一张 `placeholder_map` 映射表，见下）、每日聚合、保留期清理
- **控制台**：单文件原生 JS（无构建步骤）。日志/审计/敏感词均为**主从双栏**；日志详情并排对照「原文（客户端发出）」与「发给上游（已脱敏）」（`masked_dialog`），并展示本次请求的**全部请求头**（保序、同名头不合并），支持全文搜索、类型过滤、分页、自动刷新；页面状态写入 URL hash（`/console#logs` 可直达、刷新不丢页）
  - **完整报文（诊断环）**：**只能在详情页点「导出完整报文」下载 `.txt`**，页面不再内联渲染 —— 它最多 4 侧 × 单侧上限（默认 32MiB），一次性塞进 DOM 会把浏览器卡死（这正是 2026-11 那次重构的起因）。导出文件分四节：原始请求 / 发给上游（已脱敏）/ 上游原始响应（占位符原样）/ 返回客户端（还原后），JSON 会自动缩进格式化（SSE 的 `data: {...}` 逐事件美化，超过 8MiB 的节原样输出以免文件过大），可在文件里直接搜索 `/` 对照。这是排查「脱敏了没还原」的关键证据：`dialog` 只是抽取后的对话文本，看不到上游回来的占位符原样。见配置 `full_trace_count`，端点 `GET /console/api/logs/trace/download?id=N`。注意：多模态载荷外置后，「发给上游」一节显示的是 token 形态（`kmb-…`），实际转发时已按原始字节拼回；「原始请求」一节仍是完整原始字节
  - **列表只回摘要**：`GET /api/logs` 不返回 `dialog` / `masked_dialog` / `items[]` / `request_headers` / 报文，只回十来个标量 + `item_count` / `header_count`（SQL 层 `json_extract` 投影，不反序列化整条 payload）。对话文本与请求头由 `GET /api/logs/detail?id=N` 按需返回 —— 列表一页 100 条带上这些字段能到数 MB。
  - **请求头日志**：`events[].request_headers`，为 `[[name, value], …]`（保序 + 保留同名重复头，如多个 `accept`）。头名统一转小写。凭据类（`authorization` / `cookie` / `x-api-key` 等）的值按 `mask.log_credential_plaintext` 决定是否显示为 `***`；导出（`/api/logs/export`，接 `q` / `event_type` 筛选，超过 5000 条回 `X-Maskit-Truncated: true`）**恒剔除**该字段。为防客户端用超大/超多头撑爆事件库，上限为 100 个、单值 2048 字符、合计 16KiB，超限截断并附 `x-shield-truncated` 标记
- **`warn` 是显式例外**：它会让对应类型的原文上行，即使 `fail_closed=true`；只建议用于 PHONE/EMAIL 等非凭据类规则的误报观察。凭据类 `warn` 会被拒绝并回退 `mask`；`allow_values` 同样是用户显式放行，需自行确认值不敏感。
- **凭据明文落盘（按设计）**：脱敏命中的映射表 `placeholder_map` 会无条件记录**所有**分类（含凭据类）的 `占位符 → 原文`，用于进程重启后还原历史对话里的占位符。
  因此「凭据类原文永不落库」**只对 `events` 表成立**（受 `mask.log_credential_plaintext` 控制），不适用于映射表；`config.json` 里的原始敏感词同理。**备份数据目录必须加密。**

---

## 目录结构

```
maskit-rs/
├── PLAN.md              # 设计方案（里程碑、决策记录 D1-D7）
├── PROGRESS.md          # 进度台账（每个里程碑的验证证据）
├── Cargo.toml
├── assets/              # 内嵌 Web 控制台（原生 HTML/CSS/JS，无构建步骤）
└── src/
    ├── main.rs          # 入口：配置加载、后台维护、优雅关闭
    ├── config.rs        # 配置模型/校验/热更新/原子写盘
    ├── detect/          # 三大协议识别
    ├── mask/
    │   ├── engine.rs    # mask()/restore() 编排、规则链、自定义词
    │   ├── rules.rs     # 23 类规则 + 环视下沉校验器（D7）
    │   ├── validators.rs# Luhn/身份证/IBAN/JWT/USCC 等校验器
    │   ├── placeholder.rs # 占位符格式与正则族
    │   ├── session.rs   # 会话映射 + TTL 复用表 + 后缀索引
    │   ├── exemptions.rs# 路径感知豁免表
    │   └── tree.rs      # mask_tree/restore_tree + 字节级 splice
    ├── stream/          # SSE / NDJSON 流式还原
    ├── server/          # axum 路由、反代管线、管理 API、内嵌 UI
    ├── audit/           # 被动审计信号
    ├── cmdblock/        # 命令拦截
    ├── store/           # 内存事件总线 + SQLite 事件库
    └── upstream.rs      # 上游 HTTP 客户端
```

---

## 配置

配置文件：`<数据目录>/config.json`（首次启动自动生成）。主要项：

| 键 | 说明 |
|----|------|
| `server.port` / `server.bind` | 监听端口与地址（默认 `18701` / `127.0.0.1`） |
| `upstream.target` | 唯一上游地址，可带路径前缀（改后热生效） |
| `upstream.extra_headers` | 注入的静态请求头（凭据类头会被拒绝注入） |
| `upstream.connect_timeout_secs` / `read_timeout_secs` | 连接超时 / 等待响应头超时（`0` = 300s 安全上限；SSE body 读取不受影响） |
| `mask.builtin_rules` | 23 类规则开关 |
| `mask.custom_words` | 自定义敏感词 `{词: 分类}`；词以 `re:` 开头时按正则处理 |
| `mask.custom_regexes` | 自定义正则 `[{name, pattern}]`（label 取 name；坏正则跳过并 warn） |
| `mask.custom_word_groups` | 自定义敏感词分组名（**有序**，允许空组；Rust 版新增，Python 版不识别） |
| `mask.sensitive_disabled` | 禁用的词分组（整组关闭） |
| `mask.sensitive_word_disabled` | 词级禁用 `{分组: [词...]}` |
| `mask.sensitive_word_whole` | 整词匹配开关（词两侧加边界；单字词自动带 CJK 边界） |
| `mask.secret_prefixes` | 密钥前缀（默认 `sk-`、`ah-`） |
| `mask.max_body_bytes` | 请求体上限（默认 32MiB，超出返回 413） |
| `mask.multimodal_blob` | 多模态/编码载荷跳过策略，默认 `{"enabled":true,"mode":"auto","min_base64_bytes":8192}`。`mode`：`off`（完全关闭，行为与改动前一致）/ `data_uri`（只跳 `data:...;base64,` 形态；注意它**不看 data URI 里装的是不是文本**，不是「更保守」的档位）/ `auto`（data URI + 大块裸 base64）。解析前把值位置上的 blob 替换成短 token，转发前按原始字节拼回，规则引擎不再扫描它们。真正保守的选项只有 `off`。详见「多模态载荷跳过」 |
| `mask.session_ttl` | 会话槽位 GC 窗口（秒，默认 600）；过期会话由后台维护线程清理，inflight 另有 2h 兜底 |
| `mask.mapping_ttl` | 占位符映射保留期（秒，默认 86400 = 24h）；**内存复用表与 SQLite 同口径**，过期行/内存条目均由后台维护任务清理。设为 `0` 时回落为 24h |
| `fail_closed` | 已路由流量是否绝不放行未脱敏原文（默认 `true`） |
| `stream_response` | SSE/NDJSON 是否逐事件流式还原（默认 `true`；`false` 时整包聚合后还原） |
| `response_scan` | 响应侧 PII 幻觉/泄漏扫描，命中发 `SCANWARN`（默认 `true`） |
| `command_block.mode` | `observe` / `rewrite` / `block` |
| `audit.enabled` / `audit.passive` / `audit.signals` / `audit.severity_floor` | 审计总开关、被动审计开关（`false` = 关闭全部被动信号）、逐信号开关、落库严重度门槛（均生效；**无主动探针**） |
| `panel_token` | 控制台令牌（不限制长度，原样生效；留空自动生成 24 位随机值） |
| `mask.log_credential_plaintext` | **`events` 表**是否保留凭据类**明文原文**（默认 `true`）。为 `false` 时只存 sha256 摘要与打码预览。⚠️ 注意：此项**不影响** `placeholder_map` 映射表——它按设计始终存原文 |
| `full_trace_count` | **完整报文诊断环**保留最近几条（默认 `20`，`0` = 关闭）。存原始请求体 / 脱敏后请求体 / 上游原始响应 / 还原后响应到 `trace_blobs` 表，超出即淘汰。仅当 `mask.log_credential_plaintext=true` 时生效 |
| `full_trace_max_bytes` | 完整报文**单侧**字节上限（默认 **32MiB**，夹在 4KiB–32MiB）。默认值与 `mask.max_body_bytes` 对齐 → **正常请求不截断，导出即完整**。调小后导出文件会标注「存储时截断」+ 原始字节数 |
| `full_trace_total_bytes` | 完整报文**总字节预算**（默认 256MiB，夹在 16MiB–4GiB）。条数上限管不住单条体积（20 组 × 4 侧 × 32MiB 理论可达 2.5GiB），超出后写线程按最旧会话整组淘汰 |

---

## 已知限制

- `br` / `zstd` 压缩的 SSE/NDJSON 仍会先整包解码（gzip/deflate 已流式）；超大压缩流会受 64MiB 压缩体 / 128MiB 解压上限约束。
- 压缩请求解出后的明文超过 `server.max_body_bytes`（默认 32MiB）会返回 413，避免小压缩体解出巨量内容。
- `rewrite` / `block` 模式为了不把半截命令先下发给客户端，会对流式响应强制整包处理（失去逐字流式，但拦截语义正确）。
- `arguments` / `partial_json` 这类「JSON 文本字段」会被解析后按业务区重新脱敏，序列化风格可能变化（保持 JSON 语义不变）。
- 完整报文诊断环的「发给上游」一节显示 blob token 形态，实际转发已按原始字节拼回。

## 安全须知

- 默认只监听 `127.0.0.1`。要让局域网访问，改 `server.bind` 为 `0.0.0.0` 并**务必设置强令牌**。
- 管理 API 有 Bearer 令牌鉴权 + Origin 校验（拒绝跨站写操作）+ 安全响应头。
- 事件日志（`events` 表）按 `mask.log_credential_plaintext` 决定是否保留凭据明文；设为 `false` 后导出与日志明细均不含凭据原文。
- **完整报文诊断环** `trace_blobs` 表存最近 `full_trace_count` 条请求的原始/脱敏/上游响应/还原后报文（含原始敏感明文）。它**同样受 `mask.log_credential_plaintext` 控制**：该开关为 `false` 时整环关闭（不落库）；导出（`/api/logs/export`）不含该表。默认 20 条 × 单侧 32MiB，另有 256MiB 总预算兜底。
- **多模态载荷跳过是有意为之的例外**：data URI / 大块 base64 不做规则扫描（编码后的随机字符几乎不可能被规则命中，扫描它们只会带来秒级延迟）。残余风险如实声明：**把 PII 文本先 base64 再塞进图片字段，本网关不会识别**。真正保守的选项是 `mask.multimodal_blob.mode=off`（完全退回旧行为）；`data_uri` 只是把跳过范围收窄到 data URI 形态，并不区分其中内容。
- 占位符映射表 `placeholder_map`（`<数据目录>/shield-events.sqlite3` 内）**按设计存全部原文（含凭据）**，用于重启后还原历史占位符；按 `mask.mapping_ttl` 过期清理。**数据目录的备份必须加密。**
- 事件库路径：`<数据目录>/shield-events.sqlite3`。备份该文件即可备份历史统计与占位符映射。

---

## 开发与测试

```bash
# 单元 + 集成测试（debug）
cargo test

# 控制台前端：语法检查 + UI 冒烟（用最小 DOM 桩真的执行 app.js 并逐页驱动）
# 两者都会在 node 存在时由 scripts/verify.sh 自动跑
node --check assets/app.js && node scripts/ui-smoke.js

# 性能验收（必须 release + 串行，否则计时无意义）
cargo test --release --test perf_tests -- --test-threads=1 --nocapture

# 静态检查
cargo clippy --all-targets -- -D warnings
```

性能测试会打印本机 CPU 配额（容器 cgroup 可能是 0.6 核），绝对耗时不可跨机比较，**相对 Python 基线的提升倍数**才是有效判据。

磁盘紧张时：`export CARGO_INCREMENTAL=0`，并按需 `cargo clean --profile dev`。

---

## 与 Python 版共存

两者 `events` 表 schema 相同，可读写同一个 `shield-events.sqlite3`（但**不要同时运行**写同一个库）。Rust 版另外会建 `placeholder_map`（占位符映射持久化）与 `trace_blobs`（完整报文诊断环）两张表，Python 版不认识也不使用它们——共存时它们只是多出来的表，不影响 Python 侧读事件。
配置格式不同，Python 版的 `config.json` 不能直接复用；自定义词表/规则开关需要在控制台重新配置，或从旧 `config.json` 手动拷贝 `sensitive` / `sensitive_word_disabled` / `builtin_rules` 三项。

---

## Docker 部署

镜像随 Release 自动推送到 GHCR（多架构：`linux/amd64` + `linux/arm64`）。

```bash
# 拉取运行（把 <版本> 换成 Release 里的版本号，如 v0.1.0）
docker run -d --name maskit-rs \
  -p 127.0.0.1:18701:18701 \
  -v "$(pwd)/data:/data" \
  -e MASKIT_RS_DATA_DIR=/data \
  ghcr.io/<你的账号或组织>/maskit-rs:<版本>
```

镜像基于 **distroless/cc**（非 root、无 shell、无包管理器），只含二进制本体 —— SQLite 已静态链接进二进制，不依赖系统库。首次启动令牌打印在容器日志：

```bash
docker logs maskit-rs 2>&1 | grep token
```

### Docker Compose

```bash
cd maskit-rs
docker compose up -d
# 控制台：http://127.0.0.1:18701/console
```

`docker-compose.yml` 已配好端口、持久化命名卷、日志轮转与 CPU/内存上限，
默认用命名卷 `maskit-data`，**无需任何宿主机目录权限改动即可启动**。
默认是本地构建；要用 GHCR 镜像，把 compose 里 `build` 段换成 `image: ghcr.io/<账号>/maskit-rs:<版本>` 即可（文件末尾有注释示例）。

### 访问地址

| 用途 | 地址 |
|------|------|
| **Web 控制台** | <http://127.0.0.1:18701/console> |
| 根路径 `/` | 上游未配置时显示引导页；已配置时透传给上游 |
| 健康检查 | <http://127.0.0.1:18701/console/api/health> |

> 端口根路径 `/` 走的是反代管线（转发给上游），**控制台不在根路径，而在 `/console`**。

### 部署注意

- 默认只映射到 `127.0.0.1`。要让局域网访问，改成 `18701:18701` 并**务必设置强令牌**。
- 数据目录（`config.json` + `shield-events.sqlite3`）务必挂卷持久化，否则容器重建会丢配置与历史统计。
- 镜像内无 shell，无法 `docker exec` 排障；用 `docker logs` 看运行日志。

---

## 命令行参数

```bash
maskit-rs                  # 启动网关
maskit-rs --version        # 打印版本
maskit-rs --help           # 用法与环境变量
maskit-rs --health-check   # 健康检查（容器 HEALTHCHECK 用，退出码 0/1）
```

| 环境变量 | 说明 |
|----------|------|
| `MASKIT_RS_DATA_DIR` | 数据目录（默认 `./data`） |
| `MASKIT_RS_BIND` | 监听地址（默认取 `config.json` 的 `server.bind`；**容器内必须为 `0.0.0.0`**，否则 `-p` 端口映射接不到） |
| `RUST_LOG` | 日志级别（默认 `info`） |

---

## 从源码构建正式版

```bash
export CARGO_INCREMENTAL=0   # 磁盘紧张时强烈建议
cargo build --release         # 产物：target/release/maskit-rs（约 9.4MB）
cargo test                    # 351 个测试
cargo test --release --test perf_tests -- --test-threads=1   # 性能基准
```

---

## 许可

GNU AGPL-3.0（与 Python 版一致）。
