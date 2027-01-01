/* Maskit-RS 控制台（原生 JS，无构建步骤，整文件一个 IIFE） */
(function () {
  'use strict';

  const API = '/console/api';
  const LS_TOKEN = 'maskit_token';
  const LS_THEME = 'maskit_theme';
  const API_TIMEOUT_MS = 30000;
  let TOKEN = localStorage.getItem(LS_TOKEN) || '';

  /* ==================== 主题 ==================== */
  function applyTheme(theme, persist) {
    document.documentElement.setAttribute('data-theme', theme);
    if (persist !== false) localStorage.setItem(LS_THEME, theme);
    const btn = document.getElementById('themeToggle');
    if (btn) btn.title = theme === 'dark' ? '切换到浅色主题' : '切换到深色主题';
    btn?.setAttribute('aria-label', btn.title);
  }
  /* 无用户选择时跟随系统主题（不固化），有选择则沿用 */
  const savedTheme = localStorage.getItem(LS_THEME);
  applyTheme(savedTheme || (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light'), !!savedTheme);

  /* ==================== 基础工具 ==================== */
  function $(id) { return document.getElementById(id); }
  function esc(v) {
    return String(v == null ? '' : v).replace(/[&<>"']/g, c => ({
      '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
    }[c]));
  }
  function fmtTs(ts) {
    if (!ts) return '—';
    const d = new Date(ts * 1000);
    const p = n => String(n).padStart(2, '0');
    return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
  }
  function fmtBytes(n) {
    if (!n) return '';
    if (n < 1024) return n + 'B';
    if (n < 1024 * 1024) return (n / 1024).toFixed(1) + 'KB';
    return (n / 1024 / 1024).toFixed(1) + 'MB';
  }
  function fmtMs(v) { return v == null ? '' : Number(v).toFixed(1) + 'ms'; }

  let toastTimer = null;
  function toast(msg, kind) {
    if (msg === 'unauthorized') return;
    const el = $('toast');
    el.textContent = msg;
    const cls = kind === true ? ' err' : kind === 'warn' ? ' warn' : '';
    el.className = 'toast' + cls;
    el.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { el.hidden = true; }, kind === true ? 5000 : kind === 'warn' ? 4200 : 3000);
  }

  function fmtNum(v) { return Number(v ?? 0).toLocaleString('zh-CN'); }

  function setServiceStatus(cls, full, short, title) {
    const el = $('topStatus');
    el.className = 'status ' + (cls || '');
    el.querySelector('.status-full').textContent = full;
    el.querySelector('.status-short').textContent = short || full;
    el.title = title || full;
  }

  function setTokenVisible(input, btn, show) {
    input.type = show ? 'text' : 'password';
    btn.textContent = show ? '隐藏' : '显示';
    btn.setAttribute('aria-label', show ? '隐藏令牌' : '显示令牌');
  }

  // 分组快捷导航只滚动页面，不改 URL hash（避免与页面 hash 路由冲突）。
  document.addEventListener('click', ev => {
    const btn = ev.target.closest('.subnav-btn[data-scroll-to]');
    if (!btn) return;
    btn.closest('.subnav')?.querySelectorAll('.subnav-btn').forEach(b => {
      b.classList.toggle('active', b === btn);
    });
    const target = $(btn.dataset.scrollTo);
    const reduce = window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;
    target?.scrollIntoView({ behavior: reduce ? 'auto' : 'smooth', block: 'start' });
  });

  /* ==================== 文本高亮 ==================== */
  // 占位符形态（与引擎一致）：标签 1-12 位 [A-Za-z0-9_]，后缀 6 位辅音或留存 hex6。
  // 另兼容模型把花括号「整理」掉的裸形态（`PHONE_bcdfgh`）—— 还原的宽松遍
  // 就是冲着这种形态去的，日志里也常能看到，标出来才知道哪里是占位符。
  const PH_BRACED = /\{\{[A-Za-z0-9_]{1,12}_[0-9a-zA-Z]{6}\}\}/g;
  const PH_BARE = /(?<![A-Za-z0-9_])[A-Z][A-Z0-9]{1,11}_[0-9a-z]{6}(?![A-Za-z0-9_])/g;

  /**
   * 在**已转义**的文本上标出占位符与指定原文，返回安全 HTML。
   * 先算好所有区间再一次性拼接，避免「替换出的标签又被后续替换命中」。
   */
  function highlight(text, needles) {
    const src = esc(text == null ? '' : text);
    if (!src) return '';
    const marks = [];
    const collect = re => {
      const rx = new RegExp(re.source, 'g');
      let m;
      while ((m = rx.exec(src)) !== null) {
        marks.push({ s: m.index, e: m.index + m[0].length, kind: 'tok' });
        if (m[0].length === 0) rx.lastIndex++;
      }
    };
    collect(PH_BRACED);
    collect(PH_BARE);
    const uniq = [...new Set((needles || []).filter(Boolean))].sort((a, b) => b.length - a.length);
    for (const raw of uniq) {
      const n = esc(raw);
      if (!n) continue;
      let i = 0;
      while ((i = src.indexOf(n, i)) !== -1) {
        const s = i, e = i + n.length;
        if (!marks.some(r => s < r.e && e > r.s)) marks.push({ s, e, kind: 'hit' });
        i = e;
      }
    }
    marks.sort((a, b) => a.s - b.s || b.e - a.e);
    let out = '', pos = 0;
    for (const r of marks) {
      if (r.s < pos) continue;
      out += src.slice(pos, r.s);
      const seg = src.slice(r.s, r.e);
      out += r.kind === 'tok' ? `<span class="tok">${seg}</span>` : `<mark class="hit">${seg}</mark>`;
      pos = r.e;
    }
    return out + src.slice(pos);
  }

  /** 用命中明细把原文还原成「发给上游」的形态（老事件没有 masked_dialog 时兜底）。 */
  function deriveMasked(text, items) {
    let out = String(text || '');
    const pairs = (items || [])
      .filter(it => it.original && (it.tok || it.token))
      .map(it => [it.original, it.tok || it.token])
      .sort((a, b) => b[0].length - a[0].length);
    for (const [orig, tok] of pairs) out = out.split(orig).join(tok);
    return out;
  }

  async function copyFrom(el, btn) {
    try {
      await navigator.clipboard.writeText(el.textContent);
      const old = btn.textContent;
      btn.textContent = '已复制';
      setTimeout(() => { btn.textContent = old; }, 1200);
    } catch { toast('剪贴板不可用', true); }
  }

  /**
   * 带鉴权下载一个文件（blob → `a[download]`）。
   *
   * 为什么不用 `window.open(url)`：管理 API 要 Bearer 令牌，而把令牌塞进 URL
   * 会被浏览器历史 / 代理日志记下来（凭据外泄）。也不能用 `api()` —— 它固定
   * `res.json()`，二进制/文本附件会解析失败。
   */
  async function downloadFile(path, fallbackName, btn) {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 120000);
    const reqToken = TOKEN;
    const old = btn ? btn.textContent : '';
    if (btn) { btn.disabled = true; btn.textContent = '导出中…'; }
    try {
      const res = await fetch(API + path, {
        headers: TOKEN ? { Authorization: 'Bearer ' + TOKEN } : {},
        signal: ctrl.signal,
      });
      if (res.status === 401) {
        if (reqToken === TOKEN) showLogin('令牌无效或已过期，请重新输入');
        return;
      }
      if (!res.ok) {
        let msg = res.status + ' ' + res.statusText;
        try { const j = await res.json(); msg = j.error || msg; } catch (e) {}
        throw new Error(msg);
      }
      const blob = await res.blob();
      const cd = res.headers.get('content-disposition') || '';
      const m = /filename="?([^";]+)"?/.exec(cd);
      const name = (m && m[1]) || fallbackName;
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = name;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 3000);
      // 后端按条数/字节预算截断时会带这个头；不提示的话用户会以为导全了
      if ((res.headers.get('x-maskit-truncated') || '') === 'true') {
        toast('已导出 ' + name + '（已截断：仅最近 5000 条，可用筛选缩小范围）', true);
      } else {
        toast('已导出 ' + name);
      }
    } catch (e) {
      if (e && e.name === 'AbortError') toast('导出超时', true);
      else toast('导出失败：' + e.message, true);
    } finally {
      clearTimeout(timer);
      if (btn) { btn.disabled = false; btn.textContent = old; }
    }
  }

  /** 空状态 HTML。 */
  function emptyBox(text) { return `<div class="d-empty">${esc(text)}</div>`; }

  /* ==================== API ==================== */
  let tokenSaving = false;
  async function api(path, opts) {
    // 必须带超时：上游卡住时，展开日志详情等操作会永久停在「加载中…」
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), API_TIMEOUT_MS);
    const reqToken = TOKEN;
    try {
      const res = await fetch(API + path, Object.assign({
        headers: Object.assign({ 'Content-Type': 'application/json' },
          reqToken ? { Authorization: 'Bearer ' + reqToken } : {}),
        signal: ctrl.signal,
      }, opts || {}));
      if (res.status === 401) {
        const isTokenSavePost = path === '/config' && opts?.method === 'POST';
        // 令牌轮换 POST 尚未返回时，其他带旧令牌的请求收到 401 属正常过渡，不登出当前会话。
        if (reqToken === TOKEN && !(tokenSaving && !isTokenSavePost)) {
          showLogin('令牌无效或已过期，请重新输入');
        }
        throw Object.assign(new Error('unauthorized'), { status: 401 });
      }
      if (!res.ok) {
        let msg = res.status + ' ' + res.statusText;
        try { const j = await res.json(); msg = j.error || msg; } catch (e) {}
        throw Object.assign(new Error(msg), { status: res.status });
      }
      return res.json();
    } catch (e) {
      if (e && e.name === 'AbortError') throw new Error('请求超时（' + (API_TIMEOUT_MS / 1000) + 's）');
      throw e;
    } finally {
      clearTimeout(timer);
    }
  }

  /** 配置补丁：segs 优先（键含 '.' 时点分 path 会被切错）。返回新配置。 */
  async function patch(segs, value) {
    const r = await api('/config/patch', {
      method: 'POST', body: JSON.stringify({ segs, value }),
    });
    return r.config;
  }

  /* ==================== 登录 ==================== */
  function showLogin(errMsg) {
    $('loginScreen').hidden = false;
    $('app').hidden = true;
    settingsDirty = allowDirty = false;
    settingsRevision++;
    settingsBusy = false;
    settingsSaving = false;
    tokenSaving = false;
    settingsLoaded = false;
    syncSettingsControls();
    setTokenVisible($('panelToken'), $('btnToggleToken'), false);
    setTokenVisible($('tokenInput'), $('btnToggleLoginToken'), false);
    setServiceStatus('', '连接中…', '连接中', '请使用访问令牌登录');
    $('saveMsg').textContent = '';
    $('loginError').hidden = !errMsg;
    if (errMsg) $('loginError').textContent = errMsg;
    setTimeout(() => $('tokenInput').focus(), 50);
  }
  function enterApp() {
    $('loginScreen').hidden = true;
    $('app').hidden = false;
    const page = hashPage() || 'dashboard';
    if (page !== 'dashboard') loadDashboard().catch(e => toast(e.message, true));
    switchPage(page);
  }

  $('loginForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const btn = $('loginBtn');
    const input = $('tokenInput');
    TOKEN = input.value.trim();
    if (!TOKEN) { $('loginError').textContent = '请输入令牌'; $('loginError').hidden = false; return; }
    btn.disabled = true;
    btn.textContent = '验证中…';
    try {
      await api('/status');
      localStorage.setItem(LS_TOKEN, TOKEN);
      $('loginError').hidden = true;
      enterApp();
    } catch (e) {
      if (e.message !== 'unauthorized') {
        $('loginError').textContent = e.message;
        $('loginError').hidden = false;
      }
    } finally {
      btn.disabled = false;
      btn.textContent = '进入控制台';
    }
  });

  $('logoutBtn').addEventListener('click', () => {
    TOKEN = ''; localStorage.removeItem(LS_TOKEN);
    $('tokenInput').value = '';
    stopLogAuto();
    showLogin();
  });

  $('themeToggle').addEventListener('click', () => {
    const cur = document.documentElement.getAttribute('data-theme');
    applyTheme(cur === 'dark' ? 'light' : 'dark');
  });
  $('btnToggleLoginToken').addEventListener('click', () => {
    const input = $('tokenInput');
    setTokenVisible(input, $('btnToggleLoginToken'), input.type === 'password');
  });

  /* ==================== 页面切换 ==================== */
  const PAGES = ['dashboard', 'rules', 'logs', 'audit', 'test', 'settings'];
  const loaders = {};
  let currentPage = 'dashboard';

  /** 从 URL hash 取页面名（支持刷新保持当前页 / 直接书签某个页）。 */
  function hashPage() {
    try {
      const h = String((window.location && window.location.hash) || '').replace(/^#\/?/, '');
      return PAGES.includes(h) ? h : '';
    } catch (e) { return ''; }
  }

  function setMenu(open) {
    $('sidebar').classList.toggle('open', open);
    $('navToggle').setAttribute('aria-expanded', String(open));
  }
  $('navToggle').addEventListener('click', () => {
    setMenu($('navToggle').getAttribute('aria-expanded') !== 'true');
  });
  document.addEventListener('click', ev => {
    if ($('navToggle').getAttribute('aria-expanded') !== 'true') return;
    if (!$('sidebar').contains(ev.target)) setMenu(false);
  });
  window.addEventListener('keydown', ev => {
    if (ev.key === 'Escape' && $('navToggle').getAttribute('aria-expanded') === 'true') {
      setMenu(false); $('navToggle').focus();
    }
  });

  function switchPage(name) {
    if (!PAGES.includes(name)) name = 'dashboard';
    currentPage = name;
    setMenu(false);
    $('page-logs').classList.remove('show-detail');
    $('page-audit').classList.remove('show-detail');
    window.scrollTo?.(0, 0);
    document.querySelectorAll('.tab').forEach(t => {
      const on = t.dataset.page === name;
      t.classList.toggle('active', on);
      t.setAttribute('aria-current', on ? 'page' : 'false');
    });
    document.querySelectorAll('.page').forEach(p => p.classList.toggle('active', p.id === 'page-' + name));
    // 刷新/回退后仍停在当前页（用 replaceState，不往历史里堆垃圾条目）
    try {
      if (window.history && window.history.replaceState) {
        window.history.replaceState(null, '', '#' + name);
      }
    } catch (e) { /* file:// 等场景忽略 */ }
    if (name !== 'logs') stopLogAuto();
    if (loaders[name]) loaders[name]().catch(e => toast(e.message, true));
  }
  $('tabs').addEventListener('click', ev => {
    const t = ev.target.closest('.tab');
    if (!t) return;
    const keyboard = ev.detail === 0;
    switchPage(t.dataset.page);
    if (keyboard && window.matchMedia('(max-width: 920px)').matches) {
      const h1 = document.querySelector('#page-' + t.dataset.page + ' h1');
      if (h1) { h1.tabIndex = -1; h1.focus({ preventScroll: true }); }
    }
  });
  window.addEventListener('hashchange', () => {
    const p = hashPage();
    if (p && p !== currentPage) switchPage(p);
  });
  /* ==================== 概览 ==================== */
  let dashboardRequest = 0;
  let todayRequest = 0;
  let dashboardLoading = false;
  function renderTodayStats(today, failed = false) {
    const todayRows = [['今日请求', today?.requests], ['今日告警', today?.alerts], ['今日 token', today?.tokens_total]];
    $('todaySub').textContent = !failed && today ? 'UTC 自然日统计' : 'UTC 自然日统计 · 今日统计暂时获取失败';
    $('todayKpis').innerHTML = todayRows.map(([k, v]) =>
      `<div class="today-kpi"><span>${k}</span><strong>${!failed && today ? fmtNum(v) : '—'}</strong></div>`).join('');
  }
  async function loadDashboard() {
    if (dashboardLoading) return;
    dashboardLoading = true;
    try {
      await runDashboardLoad();
    } finally {
      dashboardLoading = false;
    }
  }
  async function runDashboardLoad() {
    const request = ++dashboardRequest;
    const tReq = ++todayRequest;
    const statusPromise = api('/status');
    const todayPromise = api('/stats/today');
    todayPromise.then(today => {
      if (tReq === todayRequest && today) renderTodayStats(today, false);
    }, () => {
      if (tReq === todayRequest) renderTodayStats(null, true);
    });

    let status;
    try {
      status = await statusPromise;
    } catch (err) {
      if (request !== dashboardRequest) return;
      if (err?.message !== 'unauthorized') {
        $('gateway').className = 'panel gateway issue';
        $('gatewayState').textContent = '无法获取网关状态';
        $('gatewayNote').textContent = '网关状态请求失败，稍后将自动重试。';
        const badge = $('gatewayBadge');
        badge.textContent = '状态未知';
        badge.className = 'status-pill bad';
        setServiceStatus('bad', '连接异常', '异常', '无法连接网关状态接口');
        $('btnPause').hidden = $('btnResume').hidden = true;
      }
      throw err;
    }
    if (request !== dashboardRequest || !status) return;
    const paused = !!status.paused;
    const issue = paused || !status.upstream_target;
    $('gateway').className = 'panel gateway ' + (issue ? 'issue' : 'ready');
    $('gatewayState').textContent = paused ? '脱敏已暂停' : status.upstream_target ? '脱敏已启用' : '尚未配置上游';
    $('gatewayNote').textContent = paused ? '请求将直接透传，敏感信息不会被替换。'
      : status.upstream_target ? '按当前规则处理请求，告警放行的内容将保留原文。' : '请前往设置填写上游目标地址。';
    const gwBadge = $('gatewayBadge');
    gwBadge.textContent = paused ? '纯透传' : status.upstream_target ? '保护中' : '待配置';
    gwBadge.className = 'status-pill ' + (issue ? 'warn' : 'ok');
    $('btnPause').hidden = paused;
    $('btnResume').hidden = !paused;
    $('updatedAt').textContent = '更新于 ' + new Date().toLocaleTimeString('zh-CN', { hour12: false });
    const c = status.counters || {};
    $('statCards').innerHTML = [
      ['请求总数', c.requests, 'pulse', 'accent'], ['已脱敏', c.masked, 'shield', 'ok'], ['已还原', c.restored, 'return', 'accent'],
      ['已阻断', c.blocked, 'stop', 'danger'], ['透传', c.bypassed, 'arrow', 'muted'], ['错误', c.errors, 'alert', 'danger'],
    ].map(([k, v, icon, tone]) =>
      `<div class="card tone-${tone}"><div class="k"><span class="card-icon"><svg class="ico" aria-hidden="true"><use href="#i-${icon}"/></svg></span>${k}</div>
       <div class="v">${fmtNum(v)}</div></div>`).join('');

    const upstream = status.upstream_target || '';
    const statusRows = [
      ['监听', `<span class="mono">${esc((status.bind || '') + ':' + (status.port ?? '—'))}</span>`],
      ['上游', `<div class="upstream-cell">${upstream ? `<span class="mono" title="${esc(upstream)}">${esc(upstream)}</span>` : '<span class="warn-text">未配置</span>'}<button type="button" class="link-btn" data-go-settings>${upstream ? '修改' : '去配置'}</button></div>`],
      ['fail-closed', `<span class="status-pill ${status.fail_closed ? 'ok' : 'warn'}">${status.fail_closed ? '已开启' : '已关闭'}</span>`],
      ['配置版本', `<span class="mono">${esc(status.config_version ?? '—')}</span>`],
      ['活跃会话', `<span class="mono">${esc(fmtNum(status.sessions))}</span>`],
    ];
    $('statusTable').innerHTML = statusRows.map(([k, v]) => `<tr><td>${k}</td><td>${v}</td></tr>`).join('');
    setServiceStatus('ok', '服务在线', '在线', paused ? '服务在线；脱敏当前已暂停' : status.upstream_target ? '服务在线；脱敏保护运行中' : '服务在线；尚未配置上游');
  }
  loaders.dashboard = loadDashboard;
  $('statusTable').addEventListener('click', ev => {
    if (ev.target.closest('[data-go-settings]')) switchPage('settings');
  });

  $('btnPause').addEventListener('click', () => {
    if (!confirm('暂停后，请求将直接透传，可能包含敏感原文。确定暂停脱敏？')) return;
    api('/proxy/pause', { method: 'POST' }).then(() => { toast('已暂停脱敏（纯透传）'); return loadDashboard(); })
       .catch(e => toast(e.message, true));
  });
  $('btnResume').addEventListener('click', () =>
    api('/proxy/resume', { method: 'POST' }).then(() => { toast('已恢复脱敏'); return loadDashboard(); })
       .catch(e => toast(e.message, true)));

  /* ==================== 规则：内置规则 ==================== */
  const RULE_LABELS = {
    API_KEY: 'API Key / 密钥前缀', ACCESS_KEY: '云厂商 AccessKey', CARD: '银行卡（Luhn 校验）',
    CONNSTR: '连接串密码', EMAIL: '邮箱地址', HKID: '港澳通行证', IBAN: 'IBAN 银行账号',
    IDCARD: '身份证（15/18 位）', IP_INTERNAL: '内网 IP（10.x / 172.16-31）',
    IP_PRIVATE: '内网 IP（192.168 / 169.254 / 100.64）', IP_PUBLIC: '公网 IP',
    IPV6_PRIVATE: 'IPv6 私网（fe80:: / fc00::）', IPV6_PUBLIC: '公网 IPv6（2000::/3）',
    JWT: 'JWT 令牌', LANDLINE: '固定电话',
    MAC: 'MAC 地址', PHONE: '手机号', PLATE: '车牌号', PRIVATE_KEY: 'PEM / OpenSSH 私钥',
    SECRET: '键值对凭据（password=…）', SSH_PUBKEY: 'SSH 公钥（rsa / ed25519 / ecdsa）',
    TG_BOT_TOKEN: 'Telegram Bot Token', TOKEN: 'Bearer Token', USCC: '统一社会信用代码',
  };
  // ⚠️ 必须与服务端 default_builtin_rules() 保持一致（控制台「恢复默认」按这个来）
  const RULE_DEFAULT_ON = ['API_KEY', 'CARD', 'CONNSTR', 'EMAIL', 'IDCARD', 'LANDLINE', 'PHONE', 'SSH_PUBKEY', 'TG_BOT_TOKEN'];

  const ruleGroups = [
    ['身份与联系方式', ['EMAIL','IDCARD','HKID','LANDLINE','PHONE','PLATE','USCC']],
    ['凭据与密钥', ['API_KEY','ACCESS_KEY','CONNSTR','JWT','PRIVATE_KEY','SECRET','SSH_PUBKEY','TG_BOT_TOKEN','TOKEN']],
    ['网络地址', ['IP_INTERNAL','IP_PRIVATE','IP_PUBLIC','IPV6_PRIVATE','IPV6_PUBLIC','MAC']],
    ['金融信息', ['CARD','IBAN']],
  ];
  const ruleCache = { rules: {}, actions: {} };
  const rulePending = new Set();
  const ruleErrors = {};
  let ruleBulkBusy = false;
  let rulesLoaded = false;
  let rulesLoadSeq = 0;
  let rulePatchEpoch = 0;
  const ruleFilter = { q: '', state: 'all' };
  const actionLabel = a => a === 'warn' ? '告警（明文上行）' : a === 'block' ? '阻断' : '脱敏';

  let allowDirty = false;
  $('allowValues').addEventListener('input', () => {
    allowDirty = true;
    $('allowSummary').textContent = '白名单有未保存的更改';
  });

  function renderRuleSummary(rules = ruleCache.rules) {
    const keys = Object.keys(rules);
    const n = keys.filter(k => rules[k]).length;
    $('ruleSummary').textContent = `已开启 ${n} / ${keys.length}`;
  }

  function renderBuiltinRules(focusTarget) {
    // 优先保持用户当前实际聚焦的控件（例如后来聚焦到规则 B），只有焦点因本次禁用丢失时才回到 fallback。
    const active = document.activeElement;
    let restoreTarget = focusTarget || null;
    if (active && active !== document.body && $('ruleToggles').contains(active)) {
      if (active.dataset.rule) restoreTarget = { type: 'rule', key: active.dataset.rule };
      else if (active.dataset.action) restoreTarget = { type: 'action', key: active.dataset.action };
      else restoreTarget = null;
    } else if (active && active !== document.body) {
      restoreTarget = null;
    }
    const q = ruleFilter.q.trim().toLowerCase();
    const allKeys = Object.keys(ruleCache.rules).sort();
    const visible = k => {
      const name = (RULE_LABELS[k] || k) + ' ' + k;
      if (q && !name.toLowerCase().includes(q)) return false;
      if (ruleFilter.state === 'on') return !!ruleCache.rules[k];
      if (ruleFilter.state === 'off') return !ruleCache.rules[k];
      return true;
    };

    const ruleRow = k => {
      const name = RULE_LABELS[k] || k;
      const action = ruleCache.actions[k] || 'mask';
      const on = !!ruleCache.rules[k];
      const busy = !rulesLoaded || ruleBulkBusy || rulePending.has(k);
      const actionTitle = on ? `处置方式：${actionLabel(action)}` : '规则已关闭：当前处置作为预设保存，开启后生效';
      return `<div class="rule-item ${on ? 'on' : ''} ${busy ? 'pending' : ''}" title="${esc(name)}（${esc(k)}）" aria-busy="${busy}">
        <label class="rule-main">
          <input type="checkbox" class="rule-switch" data-rule="${esc(k)}" ${on ? 'checked' : ''} ${busy ? 'disabled' : ''} aria-label="启用 ${esc(name)}" />
          <span class="rule-text"><span class="rule-name">${esc(name)}</span><span class="rule-key">${esc(k)}</span></span>
        </label>
        <select class="rule-select ${action === 'warn' ? 'warn' : action === 'block' ? 'block' : ''}"
          data-action="${esc(k)}" aria-label="${esc(name)}处置方式" title="${esc(actionTitle)}" ${busy ? 'disabled' : ''}>
          <option value="mask" ${action === 'mask' ? 'selected' : ''}>脱敏</option>
          <option value="warn" ${action === 'warn' ? 'selected' : ''}>告警</option>
          <option value="block" ${action === 'block' ? 'selected' : ''}>阻断</option>
        </select>
        ${ruleErrors[k] ? `<p class="rule-error" role="alert">${esc(ruleErrors[k])}</p>` : ''}
      </div>`;
    };

    const known = new Set(ruleGroups.flatMap(([, group]) => group));
    const groups = [...ruleGroups, ['其他', allKeys.filter(k => !known.has(k))]];
    const html = groups.map(([title, group]) => {
      const rows = group.filter(k => allKeys.includes(k) && visible(k));
      return rows.length ? `<section class="rule-group"><h3>${title}<span class="hint">(${rows.length})</span></h3><div class="rule-grid">${rows.map(ruleRow).join('')}</div></section>` : '';
    }).join('');
    $('ruleToggles').innerHTML = html || emptyBox('没有符合当前搜索或筛选条件的规则');

    renderRuleSummary();
    const warnCount = Object.values(ruleCache.actions).filter(a => a === 'warn').length;
    $('ruleWarnBanner').hidden = warnCount === 0;
    const bulkBusy = !rulesLoaded || ruleBulkBusy || rulePending.size > 0;
    $('btnRulesAll').disabled = bulkBusy;
    $('btnRulesDefault').disabled = bulkBusy;

    if (restoreTarget) {
      const sel = restoreTarget.type === 'rule' ? `input[data-rule="${CSS.escape(restoreTarget.key)}"]` : `select[data-action="${CSS.escape(restoreTarget.key)}"]`;
      const el = $('ruleToggles').querySelector(sel);
      if (el && !el.disabled) el.focus({ preventScroll: true });
    }
  }

  // 事件委托只注册一次，避免重复 loadRules 累积监听器。
  $('ruleToggles').addEventListener('change', async ev => {
    const cb = ev.target.closest('input[data-rule]');
    const sel = ev.target.closest('select[data-action]');
    if (cb) {
      const key = cb.dataset.rule;
      const next = cb.checked;
      if (ruleBulkBusy || rulePending.has(key)) return;
      const prev = !!ruleCache.rules[key];
      rulePending.add(key);
      delete ruleErrors[key];
      ruleCache.rules[key] = next;
      const focusTarget = { type: 'rule', key };
      renderBuiltinRules(focusTarget);
      let msg = '', err = false;
      try {
        const cfg = await patch(['mask', 'builtin_rules', key], next);
        rulePatchEpoch++;
        const applied = cfg?.mask?.builtin_rules && key in cfg.mask.builtin_rules ? !!cfg.mask.builtin_rules[key] : next;
        ruleCache.rules[key] = applied;
        msg = applied !== next ? `${key} 的开关状态已按服务端结果同步为「${applied ? '开启' : '关闭'}」` : `${RULE_LABELS[key] || key} 已${applied ? '开启' : '关闭'}`;
        err = applied !== next;
      } catch (e) {
        ruleCache.rules[key] = prev;
        if (e.message === 'unauthorized') { msg = 'unauthorized'; err = false; }
        else { ruleErrors[key] = '保存失败：' + e.message; msg = '保存失败：' + e.message; err = true; }
      } finally {
        rulePending.delete(key);
        renderBuiltinRules(focusTarget);
      }
      toast(msg, err);
      return;
    }
    if (sel) {
      const key = sel.dataset.action;
      const action = sel.value;
      if (ruleBulkBusy || rulePending.has(key)) return;
      const prev = ruleCache.actions[key] || 'mask';
      rulePending.add(key);
      delete ruleErrors[key];
      ruleCache.actions[key] = action;
      const focusTarget = { type: 'action', key };
      renderBuiltinRules(focusTarget);
      let msg = '', kind = false;
      try {
        const cfg = await patch(['mask', 'rule_actions', key], action);
        rulePatchEpoch++;
        const returnedActions = cfg?.mask?.rule_actions || {};
        const actual = Object.prototype.hasOwnProperty.call(returnedActions, key) ? (returnedActions[key] || 'mask') : 'mask';
        ruleCache.actions[key] = actual;
        if (actual !== action) {
          msg = `${key} 的处置已由服务端调整为「${actionLabel(actual)}」`;
          kind = 'warn';
        } else {
          msg = `${key} 处置已改为 ${actionLabel(actual)}`;
          kind = actual === 'warn' ? 'warn' : false;
        }
      } catch (e) {
        ruleCache.actions[key] = prev;
        if (e.message === 'unauthorized') { msg = 'unauthorized'; kind = false; }
        else { ruleErrors[key] = '保存失败：' + e.message; msg = '保存失败：' + e.message; kind = true; }
      } finally {
        rulePending.delete(key);
        renderBuiltinRules(focusTarget);
      }
      toast(msg, kind);
    }
  });
  $('ruleToggles').addEventListener('click', ev => {
    if (ev.target.closest('select[data-action]')) ev.stopPropagation();
  });

  $('ruleSearch').addEventListener('input', ev => {
    ruleFilter.q = ev.target.value;
    renderBuiltinRules(false);
  });
  $('ruleStateFilter').addEventListener('click', ev => {
    const btn = ev.target.closest('[data-rule-state]');
    if (!btn) return;
    ruleFilter.state = btn.dataset.ruleState;
    $('ruleStateFilter').querySelectorAll('button').forEach(b => b.setAttribute('aria-pressed', String(b === btn)));
    renderBuiltinRules(false);
  });

  async function loadRules() {
    const seq = ++rulesLoadSeq;
    const epoch = rulePatchEpoch;
    rulesLoaded = false;
    renderBuiltinRules(false);
    const cfg = await api('/config');
    if (seq !== rulesLoadSeq) return;
    // 期间发生过本地 PATCH：该 GET 可能取自旧快照，稍后重新拉取，避免回盖新状态。
    if (epoch !== rulePatchEpoch || rulePending.size || ruleBulkBusy) {
      setTimeout(() => {
        if (seq !== rulesLoadSeq || currentPage !== 'rules') return;
        loadRules().catch(e => toast(e.message, true));
      }, 180);
      return;
    }
    Object.keys(ruleErrors).forEach(k => { delete ruleErrors[k]; });
    ruleCache.rules = Object.assign({}, cfg.mask.builtin_rules || {});
    ruleCache.actions = Object.assign({}, cfg.mask.rule_actions || {});
    rulesLoaded = true;
    renderBuiltinRules(false);
    if (!allowDirty) {
      const vals = cfg.mask.allow_values || [];
      $('allowValues').value = vals.join('\n');
      $('allowSummary').textContent = `已配置 ${vals.length} / 200 条`;
    }
    await loadWords(cfg);
    renderPrefixes(cfg);
  }
  loaders.rules = loadRules;

  $('btnSaveAllow').addEventListener('click', async () => {
    const draft = $('allowValues').value;
    const values = draft.split('\n').map(v => v.trim()).filter(Boolean);
    if (values.length > 200) { toast('白名单最多 200 条', true); return; }
    try {
      const cfg = await patch(['mask', 'allow_values'], values);
      if ($('allowValues').value !== draft) return;
      allowDirty = false;
      $('allowValues').value = (cfg.mask.allow_values || []).join('\n');
      $('allowSummary').textContent = `已配置 ${(cfg.mask.allow_values || []).length} / 200 条`;
      toast('白名单已保存');
    } catch (e) { toast('保存失败：' + e.message, true); }
  });

  async function runBulkRules(next, okText) {
    if (!rulesLoaded || ruleBulkBusy || rulePending.size) return;
    ruleBulkBusy = true;
    renderBuiltinRules(false);
    try {
      const cfg = await patch(['mask', 'builtin_rules'], next);
      ruleCache.rules = Object.assign({}, cfg?.mask?.builtin_rules || next);
      rulePatchEpoch++;
      toast(okText);
    } catch (e) {
      if (e.message !== 'unauthorized') toast(e.message, true);
    } finally {
      ruleBulkBusy = false;
      renderBuiltinRules(false);
    }
  }

  $('btnRulesDefault').addEventListener('click', () => {
    if (!confirm('把所有内置规则恢复为默认开关状态？')) return;
    const next = {};
    Object.keys(ruleCache.rules).forEach(k => { next[k] = RULE_DEFAULT_ON.includes(k); });
    runBulkRules(next, '已恢复默认');
  });

  $('btnRulesAll').addEventListener('click', () => {
    if (!confirm('开启全部内置规则？误报率会上升（车牌 / 公网 IP / 私网 IP 等）。')) return;
    const next = {};
    Object.keys(ruleCache.rules).forEach(k => { next[k] = true; });
    runBulkRules(next, '已开启全部规则');
  });

  /* ==================== 规则：密钥前缀 ==================== */
  function renderPrefixes(cfg) {
    const prefixes = cfg.mask.secret_prefixes || [];
    $('prefixList').innerHTML = prefixes.length
      ? prefixes.map(p => `<span class="chip"><span class="chip-text mono">${esc(p)}</span>
            <button data-del-prefix="${esc(p)}" aria-label="删除前缀 ${esc(p)}" title="删除前缀 ${esc(p)}">×</button></span>`).join('')
      : '<span class="hint">未配置前缀规则</span>';
  }

  $('btnAddPrefix').addEventListener('click', async () => {
    const p = $('newPrefix').value.trim();
    if (!p) return toast('请输入前缀', true);
    try {
      const cfg = await api('/config');
      const list = (cfg.mask.secret_prefixes || []).slice();
      if (list.includes(p)) { toast('该前缀已存在', true); return; }
      list.push(p);
      await patch(['mask', 'secret_prefixes'], list);
      $('newPrefix').value = '';
      toast('已添加前缀 ' + p);
      loadRules();
    } catch (e) { toast(e.message, true); }
  });

  $('newPrefix').addEventListener('keydown', ev => {
    if (ev.key === 'Enter') { ev.preventDefault(); $('btnAddPrefix').click(); }
  });
  $('prefixList').addEventListener('click', async ev => {
    const b = ev.target.closest('button[data-del-prefix]');
    if (!b) return;
    try {
      const cfg = await api('/config');
      const list = (cfg.mask.secret_prefixes || []).filter(x => x !== b.dataset.delPrefix);
      await patch(['mask', 'secret_prefixes'], list);
      toast('已删除前缀 ' + b.dataset.delPrefix);
      loadRules();
    } catch (e) { toast(e.message, true); }
  });

  /* ==================== 规则：自定义敏感词（分组是独立实体） ==================== */
  // 「分组」在配置里是一等公民：`mask.custom_word_groups` 保存**有序**的组名，
  // `mask.custom_words` 保存 {词: 分组}。组可以只有名字没有词（空盒子），
  // 所以「新建分组」能落盘、刷新后还在；加词也只需在当前选中的组里输入，
  // 不必每加一次词就重打一次分组名。
  const cw = { cfg: null, label: null, search: '', onlyDisabled: false, addingGroup: false, renaming: false };

  /** 占位符标签 ASCII 化（与服务端 safe_label 一致：非 [A-Z0-9] 剔除，≤12，空则 TERM）。 */
  function safeLabel(label) {
    const s = String(label || '').toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 12);
    return s || 'TERM';
  }
  /** 多词切分：换行 / 逗号 / 顿号 / 分号 / 空白。 */
  function splitWords(text) {
    return [...new Set(
      String(text || '').split(/[\n\r,，、;；\s]+/).map(s => s.trim()).filter(Boolean)
    )];
  }
  const isAsciiWord = w => /^[\x20-\x7e]+$/.test(w);

  /**
   * 从配置抽出分组模型。
   *
   * 分组顺序 = 已声明的顺序；手工编辑 config.json 加进来的「未声明」分组
   * （词表里有、声明表里没有）追加在后面，保证它们不会凭空消失。
   */
  function wmodel(cfg) {
    const words = cfg.mask.custom_words || {};
    const byGroup = new Map();
    for (const [w, l] of Object.entries(words)) {
      const key = (l || 'TERM');
      if (!byGroup.has(key)) byGroup.set(key, []);
      byGroup.get(key).push(w);
    }
    // 声明表里出现过、或作为 disabled/wordOff 出现过的组名，也要保留展示，
    // 否则「词被删光但组还在声明里」的组会消失，用户没法清掉它。
    const extra = [
      ...(cfg.mask.sensitive_disabled || []),
      ...Object.keys(cfg.mask.sensitive_word_disabled || {}),
    ];
    const declared = (cfg.mask.custom_word_groups || []).slice();
    // 顺序：先按声明顺序，再把「未声明但词表/开关表里出现过」的组补在后面。
    const final = [];
    const push = g => { if (g && !final.includes(g)) final.push(g); };
    for (const raw of declared) push(String(raw || '').trim());
    for (const g of byGroup.keys()) push(g);
    for (const g of extra) push(g);
    return {
      order: final,
      byGroup,
      off: new Set(cfg.mask.sensitive_disabled || []),
      wordOff: cfg.mask.sensitive_word_disabled || {},
      whole: new Set(cfg.mask.sensitive_word_whole || []),
    };
  }

  function wordEnabled(m, label, word) {
    if (m.off.has(label)) return false;
    return !((m.wordOff[label] || []).includes(word));
  }

  /** 当前配置里属于该分组的词（有序）。 */
  function groupWords(cfg, label) {
    const out = [];
    for (const [w, l] of Object.entries(cfg.mask.custom_words || {})) {
      if ((l || 'TERM') === label) out.push(w);
    }
    return out;
  }

  function currentWords(cfg) {
    return Object.assign({}, cfg.mask.custom_words || {});
  }

  /** 把「分组声明 + 词表 + 两个开关表 + 整词表」一次性写回（只发变化的键）。 */
  async function cwSave(next, opt = {}) {
    let cfg = cw.cfg;
    if (next.groups) cfg = await patch(['mask', 'custom_word_groups'], next.groups);
    if (next.words) cfg = await patch(['mask', 'custom_words'], next.words);
    if (opt.sensitive_disabled) cfg = await patch(['mask', 'sensitive_disabled'], opt.sensitive_disabled);
    if (opt.wordOff) cfg = await patch(['mask', 'sensitive_word_disabled'], opt.wordOff);
    if (opt.whole) cfg = await patch(['mask', 'sensitive_word_whole'], opt.whole);
    cw.cfg = cfg;
    renderWords();
    return cfg;
  }

  function renderWords() {
    const cfg = cw.cfg;
    if (!cfg) return;
    const m = wmodel(cfg);
    const groups = m.order;

    if (!groups.length) cw.label = null;
    else if (!groups.includes(cw.label)) cw.label = groups[0];

    // ---- 左侧：分组导航 ----
    const nav = groups.map(g => {
      const ws = groupWords(cfg, g);
      const off = m.off.has(g);
      const disabledN = ws.filter(w => !wordEnabled(m, g, w)).length;
      return `<button class="nav-item ${g === cw.label ? 'active' : ''} ${off ? 'off' : ''}"
                data-cw-group-pick="${esc(g)}" title="${esc(g)}">
          <span class="nav-dot"></span>
          <span class="nav-name">${esc(g)}</span>
          <span class="nav-count">${ws.length}</span>
          ${disabledN ? `<span class="hint mono">${disabledN}关</span>` : ''}
        </button>`;
    }).join('');

    const addForm = cw.addingGroup
      ? `<div class="nav-form">
           <input data-cw-newgroup-input placeholder="新分组名，如 PERSON" autocomplete="off" />
           <div class="nav-form-actions">
             <button class="btn btn-sm btn-primary" data-cw-newgroup-ok>创建</button>
             <button class="btn btn-sm" data-cw-newgroup-cancel>取消</button>
           </div>
         </div>`
      : `<button class="nav-item nav-add" data-cw-newgroup>＋ 新建分组</button>`;

    $('cwNav').innerHTML = (groups.length ? nav : '') + addForm
      + (groups.length ? '' : `<div class="cw-empty hint">还没有分组<br>点上面「新建分组」开始</div>`);

    // ---- 右侧：当前分组 ----
    const label = cw.label;
    if (!label) {
      $('cwMain').innerHTML = emptyBox('先在左侧新建一个分组');
      return;
    }
    const all = groupWords(cfg, label).sort((a, b) => a.localeCompare(b));
    const q = cw.search.trim().toLowerCase();
    const rows = all.filter(w => {
      if (q && !w.toLowerCase().includes(q)) return false;
      if (cw.onlyDisabled && wordEnabled(m, label, w)) return false;
      return true;
    });
    const groupOff = m.off.has(label);
    const isDeclared = (cfg.mask.custom_word_groups || []).includes(label);
    const labelMismatch = safeLabel(label) !== label;

    $('cwMain').innerHTML = `
      <div class="cw-head">
        <div class="cw-title">
          ${cw.renaming
            ? `<input data-cw-rename-input value="${esc(label)}" aria-label="分组名" />
                 <button class="btn btn-sm btn-primary" data-cw-rename-ok>保存</button>
                 <button class="btn btn-sm" data-cw-rename-cancel>取消</button>`
            : `<b>${esc(label)}</b>
               <span class="hint mono">{{${esc(safeLabel(label))}_xxxxxx}}</span>
               <span class="hint">${all.length} 词${all.length !== rows.length ? `（显示 ${rows.length}）` : ''}</span>
               <button class="btn btn-sm" data-cw-rename>重命名</button>
               ${labelMismatch
                 ? `<span class="cw-note" title="占位符标签只保留 A-Z0-9（最多 12 位），中文等字符会被剔除">⚠ 分组名含非 ASCII，占位符前缀用 ${esc(safeLabel(label))}</span>`
                 : ''}
               ${isDeclared ? '' : '<span class="hint" title="该分组只存在于词表里（如手工编辑过 config.json），保存改动后会被登记进声明表">（未登记）</span>'}
               `}
        </div>
        <div class="cw-head-actions panel-actions">
          <label class="switch-inline" title="关闭后该分组下所有词都不再命中">
            <input type="checkbox" data-cw-group="${esc(label)}" ${groupOff ? '' : 'checked'} /> 整组启用
          </label>
          <button class="btn btn-sm" data-cw-bulk="on">全部启用</button>
          <button class="btn btn-sm" data-cw-bulk="off">全部停用</button>
          <button class="btn btn-sm btn-warn" data-cw-delgroup="${esc(label)}">删除分组</button>
        </div>
      </div>
      ${groupOff ? `<div class="note warn">该分组已被「整组停用」—— 下面的逐词开关暂时不生效。</div>` : ''}

      <div class="cw-addbox">
        <div class="cw-addbox-title">向「${esc(label)}」添加敏感词</div>
        <textarea data-cw-addwords rows="2" spellcheck="false"
          aria-label="添加敏感词到 ${esc(label)}" placeholder="每行一个词（也支持逗号 / 顿号 / 空格分隔）。以 re: 开头则按正则处理。"></textarea>
        <div class="cw-addbox-actions">
          <button class="btn btn-primary btn-sm" data-cw-addok>添加到「${esc(label)}」</button>
          <span class="hint" data-cw-addhint></span>
        </div>
      </div>

      <div class="cw-bar">
        <input class="cw-search" data-cw-search aria-label="在该分组内搜索敏感词" placeholder="在该分组内搜索…" value="${esc(cw.search)}" />
        <label class="switch-inline">
          <input type="checkbox" data-cw-onlydisabled ${cw.onlyDisabled ? 'checked' : ''} /> 仅显示已停用
        </label>
      </div>
      ${rows.length ? `<table class="cmp cw-table"><thead><tr>
          <th>词</th><th>占位符</th><th title="整词匹配：词两侧加边界，防 Acme 命中 AcmeCorp；仅对 ASCII 词有效">整词</th>
          <th>启用</th><th></th>
        </tr></thead><tbody>${rows.map(w => {
          const on = wordEnabled(m, label, w);
          const singleChar = [...w].length === 1;
          const wholeApplicable = isAsciiWord(w) && !singleChar;
          const wholeCell = !wholeApplicable
            ? `<span class="hint" title="${singleChar ? '单字词自动加边界' : '整词匹配仅对 ASCII 词有效'}">—</span>`
            : `<input type="checkbox" data-cw-whole="${esc(w)}" aria-label="整词匹配：${esc(w)}" ${m.whole.has(w) ? 'checked' : ''} />`;
          return `<tr>
            <td class="cw-word">${esc(w)}</td>
            <td class="mono cmp-tok">{{${esc(safeLabel(label))}_xxxxxx}}</td>
            <td>${wholeCell}</td>
            <td><input type="checkbox" data-cw-word="${esc(w)}" aria-label="启用敏感词：${esc(w)}" ${on ? 'checked' : ''} /></td>
            <td><button class="btn btn-sm btn-icon" data-cw-del="${esc(w)}" aria-label="删除敏感词：${esc(w)}" title="删除 ${esc(w)}">✕</button></td>
          </tr>`;
        }).join('')}</tbody></table>`
        : `<div class="cw-empty">${all.length ? '没有符合筛选条件的词' : '该分组下还没有词 —— 用上面的输入框添加'}</div>`}
    `;
  }

  async function loadWords(cfg) {
    cw.cfg = cfg || await api('/config');
    cw.addingGroup = false;
    cw.renaming = false;
    renderWords();
  }

  /* ---- 左侧：新建 / 选择 / 重命名分组 ---- */
  $('cwNav').addEventListener('click', async ev => {
    const t = ev.target;
    try {
      if (t.closest('[data-cw-newgroup]')) {
        cw.addingGroup = true; cw.renaming = false;
        renderWords();
        const inp = $('cwNav').querySelector('[data-cw-newgroup-input]');
        if (inp) inp.focus();
        return;
      }
      if (t.closest('[data-cw-newgroup-cancel]')) { cw.addingGroup = false; renderWords(); return; }
      if (t.closest('[data-cw-newgroup-ok]')) {
        const inp = $('cwNav').querySelector('[data-cw-newgroup-input]');
        const name = (inp ? inp.value : '').trim();
        if (!name) { toast('请输入分组名', true); return; }
        const groups = (cw.cfg.mask.custom_word_groups || []).slice();
        if (groups.includes(name) || groupWords(cw.cfg, name).length) {
          toast('分组「' + name + '」已存在', true);
          cw.label = name; cw.addingGroup = false; renderWords();
          return;
        }
        await cwSave({ groups: [...groups, name] });
        cw.label = name; cw.addingGroup = false;
        renderWords();
        toast('已创建分组「' + name + '」，现在往里加词');
        return;
      }
      const pick = t.closest('[data-cw-group-pick]');
      if (pick) {
        cw.label = pick.dataset.cwGroupPick;
        cw.search = ''; cw.onlyDisabled = false; cw.renaming = false;
        renderWords();
      }
    } catch (e) { toast('保存失败：' + e.message, true); }
  });

  $('cwNav').addEventListener('keydown', ev => {
    if (ev.target.matches('[data-cw-newgroup-input]') && ev.key === 'Enter') {
      ev.preventDefault();
      const btn = $('cwNav').querySelector('[data-cw-newgroup-ok]');
      if (btn) btn.click();
    }
  });

  /* ---- 右侧：交互（事件委托） ---- */
  $('cwMain').addEventListener('click', async ev => {
    const t = ev.target;
    const cfg = cw.cfg;
    if (!cfg) return;
    const m = wmodel(cfg);
    const label = cw.label;
    try {
      // 重命名分组
      if (t.closest('[data-cw-rename]')) { cw.renaming = true; renderWords(); return; }
      if (t.closest('[data-cw-rename-cancel]')) { cw.renaming = false; renderWords(); return; }
      if (t.closest('[data-cw-rename-ok]')) {
        const inp = $('cwMain').querySelector('[data-cw-rename-input]');
        const name = (inp ? inp.value : '').trim();
        if (!name) { toast('分组名不能为空', true); return; }
        if (name === label) { cw.renaming = false; renderWords(); return; }
        if ((cfg.mask.custom_word_groups || []).includes(name) || groupWords(cfg, name).length) {
          toast('分组「' + name + '」已存在', true);
          return;
        }
        // 词表跟着改标签；停用表跟着搬；整词表按词走不用动
        const words = currentWords(cfg);
        for (const w of groupWords(cfg, label)) words[w] = name;
        const wordOff = JSON.parse(JSON.stringify(m.wordOff));
        if (wordOff[label]) { wordOff[name] = wordOff[label]; delete wordOff[label]; }
        const groups = (cfg.mask.custom_word_groups || []).map(g => (g === label ? name : g));
        await cwSave({ groups, words }, {
          sensitive_disabled: [...m.off].map(g => (g === label ? name : g)),
          wordOff,
        });
        cw.label = name;
        cw.renaming = false;
        renderWords();
        toast(`分组已重命名为「${name}」（占位符前缀随之变化）`);
        return;
      }

      // 添加词（当前分组，无需再填分组名）
      if (t.closest('[data-cw-addok]')) {
        const box = $('cwMain').querySelector('[data-cw-addwords]');
        const list = splitWords(box ? box.value : '');
        if (!list.length) { toast('请输入至少一个敏感词', true); return; }
        if (list.some(w => w.length > 200)) { toast('单个敏感词不能超过 200 字符', true); return; }
        const words = currentWords(cfg);
        let moved = 0, added = 0;
        for (const w of list) {
          if (Object.prototype.hasOwnProperty.call(words, w)) {
            if (words[w] !== label) { words[w] = label; moved++; }
          } else { words[w] = label; added++; }
        }
        // 顺手把该分组登记进声明表（手工建的组也能被固化下来）
        const groups = (cfg.mask.custom_word_groups || []).includes(label)
          ? undefined
          : [...(cfg.mask.custom_word_groups || []), label];
        await cwSave(groups ? { groups, words } : { words });
        if (box) box.value = '';
        const parts = [];
        if (added) parts.push(`新增 ${added} 个`);
        if (moved) parts.push(`${moved} 个从别的分组移过来`);
        toast(`已加入「${label}」${parts.length ? '（' + parts.join('，') + '）' : ''}`);
        return;
      }

      // 删除单个词
      const del = t.closest('[data-cw-del]');
      if (del) {
        const w = del.dataset.cwDel;
        const words = currentWords(cfg);
        delete words[w];
        const wordOff = JSON.parse(JSON.stringify(m.wordOff));
        for (const g of Object.keys(wordOff)) {
          wordOff[g] = wordOff[g].filter(x => x !== w);
          if (!wordOff[g].length) delete wordOff[g];
        }
        await cwSave({ words }, {
          wordOff,
          whole: [...m.whole].filter(x => x !== w),
        });
        toast('已删除「' + w + '」');
        return;
      }

      // 删除分组（连同它的词与声明）
      const delg = t.closest('[data-cw-delgroup]');
      if (delg) {
        const g = delg.dataset.cwDelgroup;
        const n = groupWords(cfg, g).length;
        if (!confirm(`删除分组「${g}」${n ? `及其 ${n} 个词` : ''}？`)) return;
        const words = currentWords(cfg);
        for (const w of groupWords(cfg, g)) delete words[w];
        const wordOff = Object.assign({}, m.wordOff);
        delete wordOff[g];
        await cwSave(
          { groups: (cfg.mask.custom_word_groups || []).filter(x => x !== g), words },
          {
            sensitive_disabled: [...m.off].filter(x => x !== g),
            wordOff,
            whole: [...m.whole].filter(w => groupWords(cfg, g).includes(w) === false),
          },
        );
        if (cw.label === g) cw.label = null;
        renderWords();
        toast(`已删除分组「${g}」`);
        return;
      }

      // 全部启用 / 全部停用（当前分组）
      const bulk = t.closest('[data-cw-bulk]');
      if (bulk) {
        const ws = groupWords(cfg, label);
        if (bulk.dataset.cwBulk === 'on') {
          const wordOff = Object.assign({}, m.wordOff);
          delete wordOff[label];
          await cwSave({}, { sensitive_disabled: [...m.off].filter(g => g !== label), wordOff });
        } else {
          const wordOff = Object.assign({}, m.wordOff);
          wordOff[label] = ws.slice();
          await cwSave({}, { wordOff });
        }
        toast(`「${label}」已${bulk.dataset.cwBulk === 'on' ? '全部启用' : '全部停用'}`);
      }
    } catch (e) { toast('保存失败：' + e.message, true); }
  });

  $('cwMain').addEventListener('change', async ev => {
    const t = ev.target;
    const cfg = cw.cfg;
    if (!cfg) return;
    const m = wmodel(cfg);
    try {
      if (t.matches('[data-cw-group]')) {
        const g = t.dataset.cwGroup;
        const off = new Set(m.off);
        if (t.checked) off.delete(g); else off.add(g);
        await cwSave({}, { sensitive_disabled: [...off] });
        toast(`「${g}」已${t.checked ? '启用' : '停用'}`);
        return;
      }
      if (t.matches('[data-cw-word]')) {
        const w = t.dataset.cwWord;
        const g = cw.label;
        const wordOff = JSON.parse(JSON.stringify(m.wordOff));
        const set = new Set(wordOff[g] || []);
        if (t.checked) set.delete(w); else set.add(w);
        if (set.size) wordOff[g] = [...set]; else delete wordOff[g];
        await cwSave({}, { wordOff });
        return;
      }
      if (t.matches('[data-cw-whole]')) {
        const w = t.dataset.cwWhole;
        const whole = new Set(m.whole);
        if (t.checked) whole.add(w); else whole.delete(w);
        await cwSave({}, { whole: [...whole] });
        return;
      }
      if (t.matches('[data-cw-onlydisabled]')) {
        cw.onlyDisabled = t.checked;
        renderWords();
      }
    } catch (e) { toast('保存失败：' + e.message, true); }
  });

  $('cwMain').addEventListener('input', ev => {
    const t = ev.target;
    if (t.matches('[data-cw-addwords]')) {
      const n = splitWords(t.value).length;
      const box = $('cwMain').querySelector('[data-cw-addhint]');
      if (box) {
        const dup = splitWords(t.value).filter(w =>
          Object.prototype.hasOwnProperty.call(cw.cfg.mask.custom_words || {}, w)).length;
        box.textContent = n
          ? `${n} 个词${dup ? `（${dup} 个已存在，会改到本分组）` : ''}`
          : '';
      }
      return;
    }
    if (t.matches('[data-cw-search]')) {
      cw.search = t.value;
      const pos = t.selectionStart;
      renderWords();
      const el = $('cwMain').querySelector('[data-cw-search]');
      if (el) { el.focus(); try { el.setSelectionRange(pos, pos); } catch (e) {} }
    }
  });

  $('cwMain').addEventListener('keydown', ev => {
    const t = ev.target;
    if (t.matches('[data-cw-rename-input]') && ev.key === 'Enter') {
      ev.preventDefault();
      const btn = $('cwMain').querySelector('[data-cw-rename-ok]');
      if (btn) btn.click();
      return;
    }
    // 添加框里 Ctrl/Cmd+Enter 直接提交（多行粘贴时不用去够按钮）
    if (t.matches('[data-cw-addwords]') && (ev.metaKey || ev.ctrlKey) && ev.key === 'Enter') {
      ev.preventDefault();
      const btn = $('cwMain').querySelector('[data-cw-addok]');
      if (btn) btn.click();
    }
  });

  /* ==================== 日志（主从双栏） ==================== */
  const log = {
    requests: true, section: 'overview',
    type: '', q: '', limit: 100,
    total: null, totalExact: true, hasMore: false,
    // keyset 分页：cursor = 本页的 before_id（首页为 null）；stack 存上一页的 cursor；
    // page 只用于展示。rowid 游标与 payload id 不是一回事，别混用。
    cursor: null, nextCursor: null, stack: [], page: 1,
    gen: null, pendingCount: 0, dbCount: 0,
    // 并发保护：reqId 只允许最新一次请求提交状态；loading 期间禁用翻页。
    reqId: 0, loading: false,
    rows: [], sel: null, auto: false, timer: null,
  };

  // 定时器的「停表」与「UI 状态」必须分开。
  //
  // 回归：`startLogAuto` 早期直接调了 `stopLogAuto()`，而后者会把 checkbox
  // 置为未勾选 —— 于是点击「自动刷新」的流程是：浏览器先勾上 → change 事件
  // → startLogAuto → stopLogAuto → **当场又被取消勾选**。表现就是
  // 「这个 checkbox 怎么点都勾不上」（而定时器其实已经跑起来了，状态与 UI 不一致）。
  // 窄屏单独展示详情，返回时恢复用户的滚动位置和键盘焦点。
  const compactView = matchMedia('(max-width: 920px)');
  const listOffsets = {};
  function viewDetail(key, open) {
    const page = $(key === 'log' ? 'page-logs' : 'page-audit');
    if (!compactView.matches) return;
    if (open) listOffsets[key] = window.scrollY;
    page.classList.toggle('show-detail', open);
    if (open) {
      $(key + 'Back').focus({ preventScroll: true });
      window.scrollTo(0, 0);
    } else {
      $(key + 'List').querySelector('.active')?.focus({ preventScroll: true });
      window.scrollTo(0, listOffsets[key] || 0);
    }
  }
  for (const key of ['log', 'audit']) {
    $(key + 'Back').addEventListener('click', () => viewDetail(key, false));
  }

  function clearLogTimer() {
    if (log.timer) { clearInterval(log.timer); log.timer = null; }
    log.auto = false;
  }
  function stopLogAuto() {
    clearLogTimer();
    const cb = $('logAuto');
    if (cb) cb.checked = false;
    renderLogMeta();
  }
  function startLogAuto() {
    clearLogTimer(); // 只停旧表，不动 UI
    log.auto = true;
    const cb = $('logAuto');
    if (cb) cb.checked = true; // 与内部状态对齐（也兼顾程序内部调用本函数的情况）
    renderLogMeta();
    log.timer = setInterval(() => {
      if (currentPage !== 'logs') { stopLogAuto(); return; }
      // 后台标签页不刷新：省掉一次无意义的列表请求
      if (typeof document !== 'undefined' && document.hidden) return;
      // 搜索期间暂停自动刷新：带 LIKE 的查询本身就要全表扫，5s 一刷等于持续打满。
      if (log.q.trim()) return;
      // 请求还在飞就别叠加（慢查询时会越积越多）
      if (log.loading) return;
      // 保持当前页与选中项（旧实现强制 offset=0，翻页/读详情时会被拽回第一页）
      loadLogs({ detail: false }).catch(() => {});
    }, 10000);
  }

  // 页脚文案要与 log.auto **同步**：自动刷新开关一变就要重绘，
  // 否则关掉后页脚还写着「自动刷新中」（UI 与状态不一致，与上一个回归同类）。
  function renderLogMeta() {
    const page = log.page;
    let txt;
    if (log.total == null) {
      // 有筛选：后端不做精确 COUNT（省一次全表扫），只给下界。
      txt = log.dbCount
        ? `第 ${page} 页 · 本页 ${log.dbCount} 条`
        : `第 ${page} 页 · 无更多结果`;
    } else {
      const pages = Math.max(1, Math.ceil(log.total / log.limit));
      txt = `共 ${log.total} 条 · 第 ${page}/${pages} 页`;
    }
    $('logMeta').textContent = txt
      + (log.pendingCount ? ` · 未落盘 ${log.pendingCount} 条` : '')
      + (log.auto ? (log.q.trim() ? ' · 搜索时暂停刷新' : ' · 自动刷新中') : '');
  }

  const requestStates = { processing: '处理中', streaming: '响应中', completed: '已完成', failed: '失败',
    interrupted: '已中断', blocked: '已阻断', incomplete: '不完整' };
  const pendingRequest = r => r.state === 'processing' || r.state === 'streaming';
  const tokens = n => Number.isFinite(n) ? n.toLocaleString('zh-CN') : '—';
  const compactTokens = n => n >= 1000 ? (n / 1000).toFixed(1) + 'K' : tokens(n);
  const latency = n => n == null ? '—' : n >= 1000 ? (n / 1000).toFixed(2) + 's' : fmtMs(n);

  function requestStatus(r) {
    const bad = r.http_status >= 400 || ['failed', 'interrupted', 'blocked'].includes(r.state);
    const tone = bad ? 'error' : pendingRequest(r) ? 'pending' : r.state === 'completed' ? 'ok' : '';
    const code = r.http_status ? esc(r.http_status) + ' ' : '';
    return `<span class="req-status ${tone}">${code}${esc(requestStates[r.state] || r.state)}</span>`;
  }

  function cacheStats(r) {
    const u = r.usage || {};
    const pack = (label, shortLabel, tone, note = '', title = '') => ({
      label, shortLabel, tone, note, title: title || `缓存命中率：${label}${note ? `（${note}）` : ''}`,
    });
    if (u.incomplete) return pack('采集不完整', '—', 'muted', '', '缓存命中率：采集不完整');
    const input = u.input_tokens, read = u.cache_read_tokens, write = u.cache_write_tokens;
    const output = u.output_tokens, miss = u.cache_miss_tokens, total = u.total_tokens;
    const rate = u.cache_hit_rate ?? (input > 0 && read != null ? read / input : null);
    const bad = note => pack('数据异常', '异常', 'warn', note, `缓存命中率数据异常：${note}`);
    if ([input, read, write, miss].some(n => n != null && (!Number.isFinite(n) || n < 0))
        || (rate != null && (!Number.isFinite(rate) || rate < 0 || rate > 1))) {
      return bad('输入或缓存计数超出有效范围');
    }
    if (input != null && ((read ?? 0) + (write ?? 0) > input || miss > input
        || (read != null && miss != null && read + miss !== input))) {
      return bad('缓存明细与输入 Token 数不一致');
    }
    let note = '';
    if (input != null && output != null && total != null && input + output !== total) {
      note = '输入与输出之和不等于总用量';
    } else if (output != null && u.reasoning_tokens > output) {
      note = '推理 Token 数超过输出';
    } else if (u.invalid) {
      note = '上游用量字段无效或相互冲突';
    }
    // 后端单独验证缓存率；不可用异常的原始计数自行推算。
    if (u.invalid && u.cache_hit_rate == null) return bad(note);
    if (input === 0) return pack('不适用', '—', 'muted', note, '缓存命中率：不适用（输入 Token 为 0）');
    if (rate == null) {
      if (pendingRequest(r)) return pack('等待响应', '—', 'muted', note, '缓存命中率：等待上游响应');
      if (r.state === 'incomplete' || r.request_id?.startsWith('legacy-')) {
        return pack('未采集', '—', 'muted', note, '缓存命中率：未采集（旧数据或无缓存记录）');
      }
      const label = total != null && input == null && output == null ? '明细未提供' : '未提供';
      return pack(label, '—', 'muted', note, `缓存命中率：${label}（上游未提供缓存明细）`);
    }
    const pct = (rate * 100).toFixed(1) + '%';
    return { rate, label: pct, shortLabel: pct, tone: 'accent', note, title: `缓存命中率：${pct}（上游缓存读取 Token ÷ 总输入 Token）` };
  }

  function thinkingSummary(r) {
    const t = r && r.thinking;
    if (!t || typeof t !== 'object') return null;
    const mode = typeof t.mode === 'string' ? t.mode : '';
    const effort = typeof t.effort === 'string' && t.effort ? t.effort : '';
    const budget = Number.isFinite(t.budget_tokens) ? t.budget_tokens : null;
    if (!effort && !mode && budget == null) return null;
    const finish = (info, extraParts = []) => {
      const extraText = extraParts.join(' · ');
      return {
        ...info,
        extraText,
        title: `${info.title}${extraText ? ` · 附带参数：${extraText}` : ''}`,
      };
    };
    if (mode === 'disabled') {
      const extras = [effort ? `effort=${effort}` : '', budget != null ? `预算 ${tokens(budget)}` : ''].filter(Boolean);
      return finish({ chip: '思考 关闭', label: '关闭（disabled）', source: 'thinking.type', title: '思考模式：关闭（thinking.type = disabled）' }, extras);
    }
    if (effort) {
      const adaptive = mode === 'adaptive';
      const source = r.protocol === 'responses' ? 'reasoning.effort' : r.protocol === 'anthropic' ? 'output_config.effort' : 'reasoning_effort';
      return finish({
        chip: `思考 ${effort}`,
        label: adaptive ? `${effort} · 自适应` : effort,
        source,
        title: `思考等级：${effort}${adaptive ? '（自适应模式）' : ''} · 来源 ${source}`,
      }, budget != null ? [`预算 ${tokens(budget)}`] : []);
    }
    if (mode === 'adaptive') {
      return finish({ chip: '思考 自适应', label: '自适应（adaptive）', source: 'thinking.type', title: '思考模式：自适应（未指定具体等级）' },
        budget != null ? [`预算 ${tokens(budget)}`] : []);
    }
    if (budget != null) {
      return finish({ chip: `思考预算 ${compactTokens(budget)}`, label: `预算 ${tokens(budget)} tokens`, source: 'budget_tokens', title: `思考预算：${tokens(budget)} tokens（来自 budget_tokens 或 thinking_budget）` });
    }
    if (mode === 'enabled') {
      return finish({ chip: '思考 开启', label: '已开启（enabled）', source: 'thinking.type', title: '思考模式：开启（thinking.type = enabled）' });
    }
    return finish({ chip: `思考 ${mode}`, label: mode, source: 'thinking.type', title: `思考模式：${mode}` });
  }

  function requestRowHtml(r) {
    const u = r.usage || {};
    const stats = cacheStats(r);
    const think = thinkingSummary(r);
    const facts = [r.action === 'MASK' ? `脱敏 ${tokens(r.mask_count)} · 还原 ${tokens(r.restore_count)}` : esc(r.action),
      r.stream ? '流式' : '', r.unresolved_count ? `未还原 ${tokens(r.unresolved_count)}` : '',
      r.warning_count ? `告警 ${tokens(r.warning_count)}` : ''].filter(Boolean);
    const cacheCls = stats.tone === 'muted' ? ' is-muted' : stats.tone === 'warn' ? ' is-warn' : '';
    return `<button class="lrow ${r.id === log.sel ? 'active' : ''}" data-log-id="${esc(r.id)}" aria-current="${r.id === log.sel}">
      <span class="lrow-top">${requestStatus(r)}<span class="lrow-model">${esc(r.model || r.protocol)}</span>
        <span class="lrow-time">${fmtTs(r.started_at).slice(5)}</span></span>
      <span class="lrow-path">${esc(r.method)} ${esc(r.path)}</span>
      <span class="req-numbers"><span>↑ ${compactTokens(u.input_tokens)}</span><span>↓ ${compactTokens(u.output_tokens)}</span>
        <span class="req-cache${cacheCls}" title="${esc(stats.title)}">缓存 ${esc(stats.shortLabel)}</span><span>${latency(r.duration_ms)}</span></span>
      <span class="req-meta-line">${think ? `<span class="thinking-chip" title="${esc(think.title)}" aria-label="${esc(think.title)}">${esc(think.chip)}</span>` : ''}<span class="req-facts ${r.warning_count || r.unresolved_count ? 'lrow-flag' : ''}">${facts.join(' · ')}</span></span>
    </button>`;
  }

  function usageHtml(r) {
    const u = r.usage || {};
    const stats = cacheStats(r);
    const think = thinkingSummary(r);
    const read = u.cache_read_tokens, write = u.cache_write_tokens, input = u.input_tokens;
    const legend = [];
    let bar = '';
    if (stats.rate != null && input > 0 && read != null) {
      const remainder = input - read - (write ?? 0);
      const segments = [['read', '缓存读取', read], ['write', '缓存写入', write],
        ['rest', write == null ? '未命中' : '其他输入', remainder]];
      for (const [key, label, count] of segments) {
        if (count == null) continue;
        bar += `<i class="${key}" style="width:${count / input * 100}%"></i>`;
        legend.push(`<span><i class="${key}"></i>${label} ${tokens(count)}</span>`);
      }
    } else {
      if (read != null) legend.push(`<span>缓存读取 ${tokens(read)}</span>`);
      if (write != null) legend.push(`<span>缓存写入 ${tokens(write)}</span>`);
      if (u.cache_miss_tokens != null) legend.push(`<span>未命中 ${tokens(u.cache_miss_tokens)}</span>`);
    }
    return `<div class="req-usage">
      <div class="req-totals"><div>Token 用量<strong>${tokens(u.total_tokens)}</strong></div>
        <div title="${esc(stats.rate != null ? '上游缓存读取 Token ÷ 总输入 Token' : stats.title)}">缓存命中率<strong class="req-cache ${stats.tone === 'muted' ? 'is-text-muted' : stats.tone === 'warn' ? 'is-text-warn' : ''}">${stats.label}</strong></div>
      </div>
      ${bar ? `<div class="cache-bar" aria-hidden="true">${bar}</div>` : ''}
      ${stats.note ? `<div class="req-legend warn-text">${esc(stats.note)}</div>` : ''}
      <div class="req-legend">${legend.join('')}</div>
      <div class="req-legend"><span>输入 ${tokens(input)}</span><span>输出 ${tokens(u.output_tokens)}</span>
        <span>推理 Token ${tokens(u.reasoning_tokens)}</span></div>
      <div class="req-think-row">
        <span class="req-think-label">思考设置</span>
        <strong class="thinking-chip ${think ? '' : 'is-muted'}" title="${esc(think ? think.title : '未传思考参数，跟随模型 / 上游默认')}">${esc(think ? think.label : '未指定')}</strong>
        <span class="think-source hint">${think ? `来源 <code>${esc(think.source)}</code>${think.extraText ? ` · 另含 ${esc(think.extraText)}` : ''}` : '跟随模型 / 上游默认'}</span>
      </div>
    </div>`;
  }

  function logRowHtml(e) {
    const t = String(e.type || '');
    // 列表只拿摘要字段：没有 dialog / items / request_headers，
    // 所以这里用 item_count / header_count 代替原来的 .length。
    const meta = [];
    const flags = [];
    if (e.count) meta.push(`脱敏 ${e.count}`);
    if (e.restored) meta.push(`还原 ${e.restored}`);
    if (e.unresolved) flags.push(`未还原 ${e.unresolved}`);
    if (e.warned) flags.push(`告警放行 ${e.warned}`);
    if (e.item_count) meta.push(`明细 ${e.item_count}`);
    if (e.header_count) meta.push(`头 ${e.header_count}`);
    if (e.status >= 400) flags.push(`HTTP ${e.status}`);
    if (e.unknown_shape) flags.push('未知形态');
    if (e.stream_mode) {
      const actual = e.stream_actual || 'whole';
      if (actual !== e.stream_mode) flags.push(`流式不符(${e.stream_mode}→${actual})`);
      else meta.push(esc(e.stream_mode));
    }
    if (e.reason) meta.unshift(esc(e.reason));
    return `<button class="lrow ${log.sel === e.id ? 'active' : ''}" data-log-id="${e.id}"
              aria-current="${log.sel === e.id ? 'true' : 'false'}">
        <span class="lrow-top">
          <span class="badge ${esc(t)}">${esc(t)}</span>
          <span class="lrow-model">${esc(e.model || e.protocol || '')}</span>
          <span class="lrow-time">${esc(fmtTs(e.ts).slice(5))}</span>
        </span>
        <span class="lrow-path">${esc(e.method || '')} ${esc(e.path || '')}</span>
        ${flags.length ? `<span class="lrow-flag">${esc(flags.join(' · '))}</span>` : ''}
        <span class="lrow-line2">
          <span>${meta.join(' · ') || '—'}</span>
          ${e.mask_ms != null ? `<span class="lrow-ms">脱敏 ${esc(fmtMs(e.mask_ms))}</span>` : ''}
          <span class="lrow-id">#${esc(e.id)}</span>
        </span>
      </button>`;
  }

  /**
   * 详情卡片：sticky 头部 + 指标 chips + 折叠分区。
   *
   * 完整报文**不在页面内联渲染**：它最多 4 侧 × 1MiB，一次性塞进 DOM 会让
   * 浏览器卡死（这正是本轮重构要解决的问题）。这里只根据 `trace_available`
   * 决定是否显示「导出完整报文」按钮，正文走 /logs/trace/download 下载。
   */
  function dialogHtml(e, paired = false) {
    const response = e.type === 'RESTORE';
    const items = e.items || [];
    const needles = items.map(it => it.original).filter(Boolean);
    const parts = [];
    const orig = e.dialog || '';
    const up = e.masked_dialog || '';
    const title = response ? '响应报文' : paired ? '请求报文' : '对话对照';
    const column = (name, text, hits, tone) => `<div class="cmp2-col">
      <div class="cmp2-head"><span class="cmp2-title cmp2-title-${tone}">${name}</span></div>
      <pre class="cmp2-pre">${text ? highlight(text, hits) : '未采集'}</pre></div>`;
    if (up || paired || response) {
      const columns = response
        ? column('上游返回', up, [], 'up') + column('返回客户端（还原后）', orig, needles, 'back')
        : column('原文（客户端发出）', orig, needles, 'orig') + column('发给上游（已脱敏）', up, [], 'up');
      parts.push(`<details class="d-sec" open><summary>${title}</summary>
        <div class="d-sec-body"><div class="cmp2">${columns}</div></div></details>`);
    } else if (orig) {
      // 老事件没有 masked_dialog：按命中明细推算，并如实标注
      const derived = deriveMasked(orig, items);
      const title = e.type === 'MASK' ? '原文（客户端发出）' : '正文';
      if (derived !== orig) {
        parts.push(`<details class="d-sec" open>
          <summary>对话正文<span class="pill">发给上游按命中明细推算</span></summary>
          <div class="d-sec-body"><div class="cmp2">
            <div class="cmp2-col">
              <div class="cmp2-head"><span class="cmp2-title cmp2-title-orig">${esc(title)}</span></div>
              <pre class="cmp2-pre">${highlight(orig, needles)}</pre>
            </div>
            <div class="cmp2-col">
              <div class="cmp2-head"><span class="cmp2-title cmp2-title-up">发给上游（按命中明细推算）</span></div>
              <pre class="cmp2-pre">${highlight(derived, [])}</pre>
            </div>
          </div></div>
        </details>`);
      } else {
        parts.push(`<details class="d-sec" open>
          <summary>${esc(title)}</summary>
          <div class="d-sec-body"><pre class="cmp2-pre">${highlight(orig, needles)}</pre></div>
        </details>`);
      }
    }
    // 摘要被截断时如实说明：上面只是摘要，完整字节要导出
    const cutMark = '已截断';
    if (orig.indexOf(cutMark) >= 0 || up.indexOf(cutMark) >= 0) {
      parts.push('<div class="d-note hint">上方为对话摘要（抽取对话文本后超过上限即截断）；'
        + '完整字节请用下方「导出完整报文」。</div>');
    }
    return parts.join('');
  }

  function itemHtml(items, title) {
    const parts = [];
    // ── 命中明细 ──
    if (items.length) {
      const rows = items.map(it => {
        const src = it.original
          ? esc(it.original)
          : (it.preview
              ? `<span class="item-redacted hint" title="凭据类不存明文，只留打码预览与 sha256 摘要">${esc(it.preview)}</span>`
              : '<span class="hint">—</span>');
        const meta = [
          it.restored ? '已还原' : '',
          it.length ? esc(it.length) + ' 位' : '',
          it.digest ? 'sha256:' + esc(String(it.digest).slice(0, 12)) : '',
        ].filter(Boolean).join(' · ');
        return `<tr>
          <td class="mono">${it.cred ? '🔒 ' : ''}${esc(it.label)}</td>
          <td class="mono cmp-orig">${src}</td>
          <td class="mono cmp-tok">${esc(it.tok || it.token || '—')}</td>
          <td class="mono hint">${meta || '—'}</td>
        </tr>`;
      }).join('');
      parts.push(`<details class="d-sec" open>
        <summary>${title}<span class="pill">${items.length}</span></summary>
        <div class="d-sec-body">
          <table class="cmp cmp-items"><thead><tr>
            <th>类型</th><th>原文</th><th>占位符</th><th>长度 / 摘要</th>
          </tr></thead><tbody>${rows}</tbody></table>
        </div>
      </details>`);
    }
    return parts.join('');
  }

  function headersHtml(headers) {
    const parts = [];
    // ── 请求头（默认折叠：内容长且多数时候用不到）──
    if (headers.length) {
      const credNames = ['authorization', 'proxy-authorization', 'cookie',
        'x-api-key', 'api-key', 'apikey', 'x-goog-api-key', 'x-auth-token',
        'x-access-token', 'x-token', 'x-session-token', 'private-token',
        'x-gitlab-token', 'x-github-token', 'x-amz-security-token',
        'x-amz-credential', 'x-client-secret', 'client-secret'];
      const rows = headers.map(([k, v]) => {
        const name = String(k || '');
        const val = String(v == null ? '' : v);
        const isCred = credNames.includes(name.toLowerCase());
        const masked = val === '***';
        const cls = masked ? 'hdr-val hdr-redacted' : (isCred ? 'hdr-val hdr-cred' : 'hdr-val');
        return `<tr>
          <td class="mono hdr-name">${isCred ? '🔒 ' : ''}${esc(name)}</td>
          <td class="mono ${cls}">${esc(val) || '<span class="hint">—</span>'}</td>
        </tr>`;
      }).join('');
      const truncated = headers.some(([k]) => String(k).toLowerCase() === 'x-shield-truncated');
      parts.push(`<details class="d-sec">
        <summary>请求头<span class="pill">${headers.length}</span></summary>
        <div class="d-sec-body">
          <table class="cmp cmp-items hdr-table"><thead><tr>
            <th>Header</th><th>值</th>
          </tr></thead><tbody>${rows}</tbody></table>
          ${truncated
            ? '<div class="note warn">请求头过多/过长，已截断（仅展示前一部分）</div>'
            : '<div class="hint">凭据类头的值受 <code>mask.log_credential_plaintext</code> 控制；关闭时显示 <code>***</code>。</div>'}
        </div>
      </details>`);
    }
    return parts.join('');
  }

  const sections = { overview: '概览', request: '请求', response: '响应', hits: '命中明细', timeline: '时间线' };
  function requestDetailHtml(data) {
    const r = data.request;
    const events = data.events || [];
    const req = events.find(e => e.type === 'MASK');
    const resp = events.find(e => e.type === 'RESTORE');
    const headers = events.find(e => e.request_headers?.length)?.request_headers || [];
    const metrics = [['总耗时', latency(r.duration_ms)], ['首字节', latency(r.first_byte_ms)],
      ['脱敏耗时', latency(r.mask_ms)], ['请求体', fmtBytes(r.request_bytes) || '—'],
      ['响应体', fmtBytes(r.response_bytes) || '—']];
    if (r.stream && r.state === 'completed' && r.first_byte_ms != null && r.duration_ms > r.first_byte_ms && r.usage?.output_tokens > 0 && !r.usage.invalid) {
      const rate = 1000 * r.usage.output_tokens / (r.duration_ms - r.first_byte_ms);
      metrics.push(['输出速度', `${rate.toFixed(1)} t/s`]);
    }
    const notes = events.filter(e => ['BLOCK', 'ERR', 'SCANWARN', 'CMDHIT'].includes(e.type))
      .map(e => e.message || e.reason || e.type);
    if (r.unresolved_count) notes.push(`未还原 ${r.unresolved_count} 项`);
    if (r.warning_count) notes.push(`告警 ${r.warning_count} 项`);
    if (r.event_ids?.length > events.length) notes.push(events.length ? '部分事件已过期或未落盘' : '仅保留摘要，事件已过期或未落盘');
    if (req?.warned_labels?.length) notes.push(`告警放行（原文已发给上游）：${req.warned_labels.join('、')}`);
    if (resp?.unresolved_samples?.length) notes.push(`未还原占位符：${resp.unresolved_samples.join('、')}`);
    const tabs = Object.entries(sections).map(([key, label]) =>
      `<button data-section="${key}" aria-pressed="${log.section === key}">${label}</button>`).join('');
    const panel = (key, content) => `<div data-panel="${key}" ${log.section === key ? '' : 'hidden'}>${content}</div>`;
    const request = req ? dialogHtml(req, true) : emptyBox('未记录请求正文');
    const response = resp ? dialogHtml(resp, true) : emptyBox(pendingRequest(r) ? '等待上游响应…' : '未记录响应正文');
    const mapping = req && (req.new_count || req.reused_count)
      ? `<p class="d-note hint">新增映射 ${tokens(req.new_count ?? 0)} 个 · 复用 ${tokens(req.reused_count ?? 0)} 次</p>`
      : '';
    const hits = events.filter(e => e.items?.length).map(e => itemHtml(e.items, esc(e.type) + ' · 命中明细')).join('');
    const entries = events.map(e => ({ at: e.ts, label: `${e.type} ${e.message || e.reason || ''}` }));
    for (const [ms, label] of [[r.upstream_send_ms, '发往上游'], [r.upstream_headers_ms, '收到上游响应头'], [r.first_byte_ms, '网关首块输出']]) {
      if (Number.isFinite(ms) && !r.request_id?.startsWith('legacy-')) entries.push({ at: r.started_at + ms / 1000, label });
    }
    entries.sort((a, b) => a.at - b.at);
    entries.unshift({at: r.started_at, label: '请求开始'});
    if (r.finished_at) entries.push({at: r.finished_at, label: '请求结束'});
    const timeline = entries.map(({ at, label }) => {
      const ms = Math.max(0, (at - r.started_at) * 1000);
      return `<li><time title="${esc(fmtTs(at))}">+${latency(ms)}</time>${esc(label)}</li>`;
    }).join('');
    const alertCount = Number(r.warning_count || 0) + Number(r.unresolved_count || 0);
    const overviewCards = [
      ['处理动作', r.action || '—', false],
      ['脱敏次数', tokens(r.mask_count), false],
      ['还原次数', tokens(r.restore_count), false],
      ['告警 / 未还原', `${fmtNum(r.warning_count)} / ${fmtNum(r.unresolved_count)}`, alertCount > 0],
    ];
    const overview = `<div class="req-overview">
      <div class="overview-grid">${overviewCards.map(([k, v, alert]) =>
        `<div class="overview-item ${alert ? 'alert' : ''}"><span>${k}</span><strong>${esc(v)}</strong></div>`).join('')}</div>
      <div class="overview-actions">
        <button type="button" class="btn btn-sm" data-jump-section="request">查看请求报文</button>
        <button type="button" class="btn btn-sm" data-jump-section="response">查看响应报文</button>
        <button type="button" class="btn btn-sm" data-jump-section="hits">查看命中明细</button>
      </div>
    </div>`;
    return `<header class="d-head">
      <div class="d-head-main">${requestStatus(r)} <span class="d-method">${esc(r.method)}</span>
        <span class="d-path">${esc(r.path)}</span></div>
      <div class="d-head-sub">${[r.model, r.protocol, r.stream ? '流式' : '非流式', fmtTs(r.started_at)].filter(Boolean).map(esc).join(' · ')}</div>
    </header>
    ${notes.length ? `<div class="d-note"><div class="note warn">${notes.map(esc).join(' · ')}</div></div>` : ''}
    <div class="req-metrics">${metrics.map(([k, v]) => `<div>${k}<b>${esc(v)}</b></div>`).join('')}</div>
    ${usageHtml(r)}
    <div class="req-caption"><span>报文、命中与映射详情见下方分区</span>
      <button class="btn btn-sm" data-copy-request title="${esc(r.request_id)}">复制请求 ID</button>
      <span class="mono" data-request-id hidden>${esc(r.request_id)}</span></div>
    <div class="segments req-sections" role="group" aria-label="请求详情分区">${tabs}</div>
    ${panel('overview', overview)}
    ${panel('request', request + headersHtml(headers))}
    ${panel('response', response)}
    ${panel('hits', mapping + (hits || emptyBox('没有命中明细')))}
    ${panel('timeline', `<ol class="req-timeline">${timeline}</ol><p class="d-note hint">相对请求开始的时间。流式输出速度按输出 Token 数除以首块输出至结束的时长计算。</p>`)}
    <div class="d-actions">${data.trace_event_id != null
      ? `<button class="btn btn-sm" data-trace-id="${esc(data.trace_event_id)}">导出完整报文</button>`
      : '<span class="hint">当前没有可下载的完整报文</span>'}</div>`;
  }

  function logDetailHtml(e) {
    const type = String(e.type || '');
    const items = e.items || [];
    const headers = e.request_headers || [];
    const parts = [];

    const statusCls = e.status >= 400 ? 'bad' : '';
    parts.push(`<header class="d-head">
      <div class="d-head-main">
        <span class="badge ${esc(type)}">${esc(type)}</span>
        <span class="d-method">${esc(e.method || '')}</span>
        <span class="d-path mono">${esc(e.path || '')}</span>
        ${e.status ? `<span class="d-status ${statusCls}">${esc(e.status)}</span>` : ''}
      </div>
      <div class="d-head-sub">${esc(fmtTs(e.ts))}${e.protocol ? ' · ' + esc(e.protocol) : ''}${e.model ? ' · ' + esc(e.model) : ''}</div>
    </header>`);

    if ((e.warned_labels || []).length) {
      parts.push(`<div class="d-note"><div class="note warn">按 <code>warn</code> 放行（原文已发给上游）：<span class="mono">${e.warned_labels.map(esc).join('、')}</span></div></div>`);
    }
    if ((e.unresolved_samples || []).length) {
      parts.push(`<div class="d-note"><div class="note warn">未还原占位符：<span class="mono">${e.unresolved_samples.map(esc).join('、')}</span></div></div>`);
    }
    if (e.message || e.reason) {
      parts.push(`<div class="d-note"><div class="note warn">${esc(e.message || e.reason)}</div></div>`);
    }
    if (e.unknown_shape) parts.push('<div class="d-note"><div class="note warn">未知形态</div></div>');
    if (e.stream_mode && (e.stream_actual || 'whole') !== e.stream_mode) {
      parts.push(`<div class="d-note"><div class="note warn">流式不符：${esc(e.stream_mode)} → ${esc(e.stream_actual || 'whole')}</div></div>`);
    }

    // 指标 chips：原来是一组散碎的 label/value 网格，读不出重点
    const chips = [];
    const addChip = (label, val, cls) => chips.push(
      `<span class="d-chip ${cls || ''}"><b>${esc(val)}</b>${esc(label)}</span>`);
    if (e.mask_ms != null) addChip(' 脱敏耗时', fmtMs(e.mask_ms));
    if (e.first_byte_ms != null) addChip(' 首字节', fmtMs(e.first_byte_ms));
    if (e.upstream_ms != null) addChip(' 上游', fmtMs(e.upstream_ms));
    if (e.req_bytes) addChip(' 请求体', fmtBytes(e.req_bytes));
    if (e.resp_bytes) addChip(' 响应体', fmtBytes(e.resp_bytes));
    if (e.count) addChip(' 命中', e.count);
    if (e.restored) addChip(' 还原', e.restored);
    if (e.new_count || e.reused_count) addChip(' 新增/复用', (e.new_count || 0) + ' / ' + (e.reused_count || 0));
    if (e.unresolved) addChip(' 未还原', e.unresolved, 'warn');
    if (e.warned) addChip(' 告警放行', e.warned, 'warn');
    // sid 是标签在前（值在前读起来像一堆哈希）
    if (e.sid) chips.push(`<span class="d-chip">sid <b>${esc(e.sid)}</b></span>`);
    if (chips.length) parts.push(`<div class="d-chips">${chips.join('')}</div>`);

    parts.push(dialogHtml(e), itemHtml(items, '命中明细'), headersHtml(headers));

    // ── 完整报文：只能导出，不内联 ──
    parts.push(`<div class="d-actions">
      ${e.trace_available
        ? `<button class="btn btn-sm btn-primary" data-trace-id="${esc(e.id)}">导出完整报文</button>
           <span class="hint">原始请求 / 脱敏请求 / 上游原始响应 / 还原后响应，导出为 .txt</span>`
        : e.trace_enabled === false
          ? '<span class="hint">完整报文诊断环未启用：需要 <code>full_trace_count &gt; 0</code> 且 <code>mask.log_credential_plaintext=true</code>。</span>'
          : `<span class="hint">该请求不在完整报文保留窗口内（仅保留最近 ${esc(e.trace_keep_count || 0)} 条），或未走脱敏管线。</span>`}
    </div>`);
    return parts.join('');
  }

  const requestFields = ['state', 'model', 'protocol', 'stream', 'cache', 'thinking', 'masked', 'unresolved', 'warned', 'from', 'to'];
  const requestField = key => $('request' + key[0].toUpperCase() + key.slice(1));
  function requestParams(query = log.q) {
    const params = [];
    if (query.trim()) params.push('q=' + encodeURIComponent(query.trim()));
    for (const key of requestFields) {
      let value = requestField(key).value.trim();
      if (!value) continue;
      if (key === 'from' || key === 'to') value = Math.floor(new Date(value).getTime() / 1000);
      params.push(key + '=' + encodeURIComponent(value));
    }
    return params.join('&');
  }
  function syncRequestFilterBadge() {
    const n = requestFields.slice(1).filter(k => requestField(k).value.trim()).length;
    $('requestFilterCount').hidden = n === 0;
    $('requestFilterCount').textContent = String(n);
    $('requestMore').title = n ? `已启用 ${n} 项高级筛选` : '展开高级筛选';
  }
  function resetLogs() {
    clearTimeout(logSearchTimer);
    log.q = $('logSearch').value;
    log.sel = null; log.cursor = null; log.stack = []; log.page = 1; log.reqId++;
    log.hasMore = false; log.nextCursor = null;
    detailRequest++;
    $('logList').innerHTML = emptyBox('加载中…');
    $('logDetail').innerHTML = '';
    $('logMeta').textContent = '';
    $('page-logs').classList.remove('show-detail');
    syncRequestFilterBadge();
    return loadLogs({ target: { cursor: null, page: 1, stack: [] } }).catch(e => {
      $('logList').innerHTML = emptyBox('加载失败，请刷新重试');
      toast(e.message, true);
    });
  }
  function switchLogView(requests) {
    log.requests = requests; log.gen = null;
    $('logPageTitle').textContent = requests ? '请求日志' : '事件日志';
    $('logPageSub').textContent = requests
      ? '按请求查看脱敏、还原与缓存用量，或切换到单条事件。'
      : '按单条脱敏、还原、阻断或透传事件检查处理结果。';
    $('requestMode').setAttribute('aria-pressed', String(requests));
    $('eventMode').setAttribute('aria-pressed', String(!requests));
    $('requestState').hidden = $('requestMore').hidden = !requests;
    $('requestFilters').hidden = true;
    $('requestMore').closest('.panel-flush')?.classList.remove('filters-open');
    $('requestMore').setAttribute('aria-expanded', 'false');
    $('logType').hidden = requests;
    $('logSearch').placeholder = requests ? '搜索请求' : '搜索 路径 / 模型 / 原文 / 占位符';
    $('logList').setAttribute('aria-label', requests ? '请求列表' : '事件列表');
    return resetLogs();
  }
  $('requestMode').addEventListener('click', () => switchLogView(true));
  $('eventMode').addEventListener('click', () => switchLogView(false));
  $('requestMore').addEventListener('click', () => {
    const panel = $('requestFilters');
    panel.hidden = !panel.hidden;
    $('requestMore').closest('.panel-flush')?.classList.toggle('filters-open', !panel.hidden);
    $('requestMore').setAttribute('aria-expanded', String(!panel.hidden));
  });
  requestFields.forEach(k => requestField(k).addEventListener('change', resetLogs));
  $('requestReset').addEventListener('click', () => {
    requestFields.forEach(k => { requestField(k).value = ''; });
    $('logSearch').value = '';
    resetLogs();
  });

  async function loadLogs(opts) {
    opts = opts || {};
    // 目标分页态：只在请求成功后提交，失败/竞态都不会把游标栈搞乱。
    const target = opts.target || { cursor: log.cursor, page: log.page, stack: log.stack };
    const q = log.q.trim();
    const params = log.requests ? requestParams() : '';
    const url = log.requests
      ? `/requests?limit=${log.limit}`
        + (target.cursor == null ? '' : `&before_id=${target.cursor}`)
        + (log.gen != null ? `&gen=${log.gen}` : '')
        + (params ? '&' + params : '')
      : `/logs?limit=${log.limit}`
        + (target.cursor == null ? '&offset=0' : `&before_id=${target.cursor}`)
        + (log.gen != null ? `&gen=${log.gen}` : '')
        + (log.type ? `&event_type=${encodeURIComponent(log.type)}` : '')
        + (q ? `&q=${encodeURIComponent(q)}` : '');
    const my = ++log.reqId;
    log.loading = true;
    $('logPrev').disabled = true;
    $('logNext').disabled = true;
    let data;
    try {
      data = await api(url);
    } catch (e) {
      if (my !== log.reqId) return;
      if (log.requests && e.status === 503) {
        toast('请求视图暂不可用，已切换至事件视图');
        return switchLogView(false);
      }
      throw e;
    } finally {
      if (my === log.reqId) {
        log.loading = false;
        $('logPrev').disabled = log.stack.length === 0;
        $('logNext').disabled = !log.hasMore || log.nextCursor == null;
      }
    }
    // 已有更新的请求（连续点击 / 搜索变更）：丢弃这次响应，别覆盖新状态。
    if (my !== log.reqId || !data) return;
    // 期间发生过「清空」：rowid 已从 1 重来，旧游标会指到新数据，回首页重来一次。
    if (data.generation_mismatch) {
      log.gen = data.generation;
      log.sel = null;
      detailRequest++;
      $('logDetail').innerHTML = '';
      $('logList').innerHTML = '';
      $('page-logs').classList.remove('show-detail');
      // 必须显式重置 target：否则会拿着失效游标再请求一次，甚至在同一空页上打转。
      if (opts.resetRetried) return;
      log.hasMore = false; log.nextCursor = null;
      return loadLogs({
        ...opts, resetRetried: true,
        target: { cursor: null, page: 1, stack: [] },
      });
    }
    log.cursor = target.cursor;
    log.page = target.page;
    log.stack = target.stack;
    log.gen = data.generation;
    // 未落盘事件（内存 ring）单独返回：只做首屏 overlay，不参与分页与游标，
    // 否则 pending 占满一页时游标会指向被挤掉的 DB 行，翻页直接丢数据。
    const pageRows = (log.requests ? data.requests : data.events) || [];
    const pending = log.requests ? [] : data.pending || [];
    log.pendingCount = pending.length;
    log.dbCount = pageRows.length;
    log.rows = pending.concat(pageRows);
    // total 为 null = 有筛选、后端没做精确 COUNT（省掉与取页 LIKE 重复的全表扫）。
    log.total = data.total == null ? null : data.total;
    log.totalExact = data.total_exact !== false && log.total != null;
    log.hasMore = !!data.has_more;
    log.nextCursor = data.next_before_id == null ? null : data.next_before_id;
    // 整页空且**确实到底**才回首页；若 has_more=true（整页都是坏行），
    // 必须靠 nextCursor 继续往后翻，否则后面的正常日志永远看不到。
    if (pageRows.length === 0 && !data.has_more && log.cursor != null) {
      if (opts.resetRetried) return;
      return loadLogs({
        ...opts, resetRetried: true,
        target: { cursor: null, page: 1, stack: [] },
      });
    }

    const prevSel = log.sel;
    const keep = log.rows.some(e => e.id === log.sel);
    if (!keep) log.sel = log.rows.length ? log.rows[0].id : null;
    const list = $('logList');
    const focused = list.contains?.(document.activeElement);
    $('logList').innerHTML = log.rows.length
      ? log.rows.map(log.requests ? requestRowHtml : logRowHtml).join('')
      : emptyBox(log.requests ? '没有符合条件的请求' : '没有符合条件的事件');
    if (focused) list.querySelector('.active')?.focus({ preventScroll: true });
    if (opts.target) list.scrollTop = 0;

    renderLogMeta();
    $('logPrev').disabled = log.stack.length === 0;
    $('logNext').disabled = !log.hasMore || log.nextCursor == null;

    if (log.sel == null) {
      $('logDetail').innerHTML = emptyBox('没有可显示的详情');
      $('page-logs').classList.remove('show-detail');
      return;
    }
    if (compactView.matches && !$('page-logs').classList.contains('show-detail')) return;
    if (compactView.matches && opts.detail === false && !keep) {
      viewDetail('log', false);
      return;
    }
    // 处理中的请求允许轮询详情，已完成且摘要不变时避免重取正文。
    const selected = log.rows.find(e => e.id === log.sel);
    if (opts.detail === false && keep && (!log.requests || (!pendingRequest(selected)
        && renderedSummary === JSON.stringify(selected)))) return;
    await showLogDetail(log.sel, keep);
  }
  loaders.logs = loadLogs;

  let detailRequest = 0;
  let renderedSummary = null;
  async function showLogDetail(id, refresh = false) {
    const request = ++detailRequest;
    const box = $('logDetail');
    if (!refresh) {
      renderedSummary = null;
      log.section = 'overview';
      $('logDetail').scrollTop = 0;
      $('logDetail').innerHTML = '<div class="skeleton">'
        + '<div class="sk-line w60"></div><div class="sk-line w80"></div>'
        + '<div class="sk-line w40"></div></div>';
    }
    try {
      const d = await api(log.requests ? `/requests/detail?id=${encodeURIComponent(id)}&gen=${log.gen}`
        : '/logs/detail?id=' + encodeURIComponent(id));
      if (request !== detailRequest || log.sel !== id || !d) return;
      if (log.requests && d.generation_mismatch) {
        log.gen = d.generation;
        log.sel = null;
        box.innerHTML = emptyBox('记录已更新，请刷新列表');
        return;
      }
      const card = log.requests ? requestDetailHtml(d) : logDetailHtml(d.event || d);
      const state = new Map();
      if (refresh) {
        box.querySelectorAll('details').forEach(el => state.set(el.querySelector('summary').firstChild.textContent, el.open));
      }
      const offsets = refresh ? Array.from(box.querySelectorAll('pre'), el => el.scrollTop) : [];
      const top = box.scrollTop;
      const focus = box.contains?.(document.activeElement) ? document.activeElement.dataset.section : null;
      box.innerHTML = `<div class="d-card">${card}</div>`;
      box.querySelectorAll('details').forEach(el => {
        const title = el.querySelector('summary').firstChild.textContent;
        if (state.has(title)) el.open = state.get(title);
      });
      box.querySelectorAll('pre').forEach((el, i) => { el.scrollTop = offsets[i] || 0; });
      if (focus) box.querySelector(`[data-section="${focus}"]`)?.focus({ preventScroll: true });
      box.scrollTop = top;
      renderedSummary = log.requests ? JSON.stringify(d.request) : null;
    } catch (e) {
      if (request !== detailRequest || log.sel !== id) return;
      if (log.requests && (e.status === 404 || e.status === 409)) {
        log.sel = null;
        box.innerHTML = emptyBox('记录已失效，请刷新列表');
        return;
      }
      if (refresh && box.querySelector('.d-card')) { toast('详情更新失败：' + e.message, true); return; }
      $('logDetail').innerHTML = `<div class="note warn">详情加载失败：${esc(e.message)}</div>`;
    }
  }

  $('logList').addEventListener('click', ev => {
    const row = ev.target.closest('.lrow');
    if (!row) return;
    const id = Number(row.dataset.logId);
    viewDetail('log', true);
    log.sel = id;
    document.querySelectorAll('#logList .lrow').forEach(el => {
      const on = Number(el.dataset.logId) === id;
      el.classList.toggle('active', on);
      el.setAttribute('aria-current', on ? 'true' : 'false');
    });
    showLogDetail(id);
  });
  // 详情里的「导出完整报文」按钮（详情为重绘 innerHTML，用委托避免重绑）
  $('logDetail').addEventListener('click', ev => {
    const box = $('logDetail');
    if (ev.target.closest('[data-copy-request]')) return copyFrom(box.querySelector('[data-request-id]'), ev.target);
    const tab = ev.target.closest('[data-section]');
    const jump = ev.target.closest('[data-jump-section]');
    if (tab || jump) {
      log.section = tab ? tab.dataset.section : jump.dataset.jumpSection;
      box.querySelectorAll('[data-section]').forEach(el => el.setAttribute('aria-pressed', String(el.dataset.section === log.section)));
      box.querySelectorAll('[data-panel]').forEach(el => { el.hidden = log.section !== el.dataset.panel; });
      return;
    }
    const btn = ev.target.closest('[data-trace-id]');
    if (!btn || btn.disabled) return;
    const id = btn.dataset.traceId;
    // 该文件含脱敏前的原始字节（可能含凭据/PII 明文），下载前明确告知
    if (!confirm('完整报文含原始字节（可能包含凭据 / PII 明文），请勿外发或贴进公开 issue。\n\n确定下载？')) return;
    downloadFile('/logs/trace/download?id=' + encodeURIComponent(id),
      'maskit-trace-' + id + '.txt', btn);
  });
  $('logType').addEventListener('change', () => {
    log.type = $('logType').value;
    resetLogs();
  });
  let logSearchTimer = null;
  $('logSearch').addEventListener('input', () => {
    clearTimeout(logSearchTimer);
    logSearchTimer = setTimeout(resetLogs, 250);
  });
  $('logLimit').addEventListener('change', () => {
    // 上限 200：后端允许 2000，但一次渲染 2000 行 DOM 会明显卡顿。
    log.limit = Math.min(200, Math.max(1, Number($('logLimit').value) || 100));
    resetLogs();
  });
  $('logAuto').addEventListener('change', ev => {
    if (ev.target.checked) { startLogAuto(); toast('已开启自动刷新（10s，搜索时暂停）'); }
    else { stopLogAuto(); toast('已关闭自动刷新'); }
  });
  $('logRefresh').addEventListener('click', () => loadLogs().catch(e => toast(e.message, true)));
  $('logPrev').addEventListener('click', () => {
    if (log.loading || !log.stack.length) return;
    const stack = log.stack.slice(0, -1);
    const cursor = log.stack[log.stack.length - 1];
    log.sel = null;
    loadLogs({ target: { cursor, page: Math.max(1, log.page - 1), stack } })
      .catch(e => toast(e.message, true));
  });
  $('logNext').addEventListener('click', () => {
    if (log.loading || !log.hasMore || log.nextCursor == null) return;
    const target = {
      cursor: log.nextCursor,
      page: log.page + 1,
      stack: [...log.stack, log.cursor], // 首页压入 null，回退即回首页
    };
    log.sel = null;
    loadLogs({ target }).catch(e => toast(e.message, true));
  });
  // 导出：按**当前筛选**导出（旧实现忽略筛选、且超过 2000 条静默截断）
  $('logExport').addEventListener('click', ev => {
    const q = $('logSearch').value.trim();
    if (log.requests) {
      const params = requestParams(q);
      return downloadFile('/requests/export' + (params ? '?' + params : ''), 'maskit-requests.json', ev.currentTarget);
    }
    const params = [];
    if (log.type) params.push('event_type=' + encodeURIComponent(log.type));
    if (q) params.push('q=' + encodeURIComponent(q));
    const path = '/logs/export' + (params.length ? '?' + params.join('&') : '');
    downloadFile(path, 'maskit-logs.json', ev.currentTarget);
  });
  $('logClear').addEventListener('click', () => {
    if (!confirm('清空全部请求及事件日志？此操作不受筛选条件限制，统计摘要保留。')) return;
    api('/logs/clear', { method: 'POST' }).then(() => {
      toast('已清空');
      return resetLogs();
    }).catch(e => toast(e.message, true));
  });

  /* ==================== 审计（主从双栏） ==================== */
  const audit = { sev: '', q: '', rows: [], sel: null };

  compactView.addEventListener?.('change', () => {
    if (!compactView.matches && currentPage === 'logs' && log.sel != null) showLogDetail(log.sel);
  });

  function auditRowHtml(a) {
    return `<button class="lrow ${audit.sel === a.id ? 'active' : ''}" data-audit-id="${a.id}"
              aria-current="${audit.sel === a.id ? 'true' : 'false'}">
        <span class="lrow-top">
          <span class="lrow-time">${esc(fmtTs(a.ts))}</span>
          <span class="sev sev-${esc(a.severity)}">${esc(a.severity)}</span>
        </span>
        <span class="lrow-sub"><span class="lrow-path">${esc(a.signal_type)}</span></span>
        <span class="lrow-evidence">${esc(a.evidence || '')}</span>
      </button>`;
  }

  function auditDetailHtml(a) {
    // 与日志详情共用同一套卡片语言：sticky 头部 + 指标 chips + 折叠分区
    const chips = [];
    const addChip = (label, val) => val && chips.push(
      `<span class="d-chip"><b>${esc(val)}</b>${esc(label)}</span>`);
    addChip(' 时间', fmtTs(a.ts));
    addChip(' 主机', a.host || '');
    addChip(' 会话', a.sid || '');
    return `<header class="d-head">
        <div class="d-head-main">
          <span class="sev sev-${esc(a.severity)}">${esc(a.severity)}</span>
          <span class="mono d-path">${esc(a.signal_type)}</span>
          ${a.method || a.path
            ? `<span class="d-method">${esc(a.method || '')} ${esc(a.path || '')}</span>`
            : ''}
        </div>
      </header>
      ${chips.length ? `<div class="d-chips">${chips.join('')}</div>` : ''}
      <details class="d-sec" open>
        <summary>证据</summary>
        <div class="d-sec-body"><pre class="cmp2-pre">${highlight(a.evidence || '—', [])}</pre></div>
      </details>`;
  }

  async function loadAudit() {
    const data = await api('/audit/events?limit=500');
    audit.rows = data.events || [];
    renderAudit();
  }
  loaders.audit = loadAudit;

  function renderAudit() {
    const q = audit.q.trim().toLowerCase();
    const rows = audit.rows.filter(a => {
      if (audit.sev && a.severity !== audit.sev) return false;
      if (q) {
        const hay = `${a.signal_type} ${a.evidence || ''} ${a.path || ''} ${a.host || ''}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
    if (!rows.some(a => a.id === audit.sel)) {
      $('page-audit').classList.remove('show-detail');
      audit.sel = rows[0]?.id ?? null;
    }
    $('auditList').innerHTML = rows.length
      ? rows.map(auditRowHtml).join('')
      : emptyBox(audit.rows.length ? '没有符合筛选条件的审计' : '暂无审计事件');
    $('auditMeta').textContent = audit.rows.length
      ? `已加载最近 ${audit.rows.length} 条${rows.length !== audit.rows.length ? ` · 命中 ${rows.length}` : ''}`
      : '';
    if (!rows.length) { $('auditDetail').innerHTML = emptyBox('没有可显示的详情'); return; }
    const cur = rows.find(a => a.id === audit.sel) || audit.rows.find(a => a.id === audit.sel);
    if (cur) $('auditDetail').innerHTML = auditDetailHtml(cur);
  }

  $('auditList').addEventListener('click', ev => {
    const row = ev.target.closest('.lrow');
    if (!row) return;
    audit.sel = Number(row.dataset.auditId);
    $('auditList').querySelectorAll('.lrow').forEach(el => {
      const on = Number(el.dataset.auditId) === audit.sel;
      el.classList.toggle('active', on);
      el.setAttribute('aria-current', String(on));
    });
    const cur = audit.rows.find(a => a.id === audit.sel);
    if (cur) $('auditDetail').innerHTML = auditDetailHtml(cur);
    $('auditDetail').scrollTop = 0;
    viewDetail('audit', true);
  });
  $('auditSev').addEventListener('change', () => {
    audit.sev = $('auditSev').value;
    audit.sel = null;
    renderAudit();
  });
  let auditSearchTimer = null;
  $('auditSearch').addEventListener('input', () => {
    clearTimeout(auditSearchTimer);
    auditSearchTimer = setTimeout(() => {
      audit.q = $('auditSearch').value;
      renderAudit();
    }, 200);
  });
  $('auditRefresh').addEventListener('click', () => loadAudit().catch(e => toast(e.message, true)));
  $('auditClear').addEventListener('click', () => {
    if (!confirm('清空审计事件？')) return;
    api('/audit/clear', { method: 'POST' }).then(() => {
      toast('已清空'); audit.sel = null; return loadAudit();
    }).catch(e => toast(e.message, true));
  });

  /* ==================== 脱敏测试 ==================== */
  const TEST_PRESETS = {
    basic: '我是张三，手机 13800138000，邮箱 zhangsan@example.com，身份证 110101199003078675。',
    cred: '数据库连接 postgres://admin:Sup3rSecret@10.0.0.5:5432/prod\nAPI Key: sk-abcdefghijklmnopqrstuvwxyz012345',
    custom: '请确认 ACME 项目的交付时间，以及第二大股东的意见。',
    mixed: '你好，我是李四。电话 13900139000，公司内网 192.168.1.100，' +
           '工号 E12345，密钥 sk-abcdefghijklmnopqrstuvwxyz012345，邮箱 li@example.com。',
  };

  let testRevision = 0;
  function invalidateTest() {
    testRevision++;
    $('testResult').hidden = true;
  }
  $('page-test').addEventListener('input', invalidateTest);
  async function runMaskTest() {
    if ($('btnRunTest').disabled) return;
    invalidateTest();
    const revision = testRevision;
    const text = $('testInput').value;
    if (!text.trim()) return toast('请输入待测文本', true);
    const body = {
      text,
      mode: $('testMode').value,
      protocol: $('testProtocol').value,
      model: $('testModel').value.trim() || 'gpt-4o',
    };
    const btn = $('btnRunTest');
    btn.disabled = true;
    btn.textContent = '测试中…';
    try {
      const r = await api('/mask/test', { method: 'POST', body: JSON.stringify(body) });
      if (testRevision !== revision) return;
      const items = r.items || [];
      const needles = items.map(it => it.original).filter(Boolean);
      $('testMasked').innerHTML = highlight(r.masked, []);
      $('testRestored').innerHTML = highlight(r.restored, needles);
      $('testSummary').textContent =
        `命中 ${r.count} 项 · ${r.elapsed_ms}ms · 临时映射已销毁（未落库）`;
      $('testItems').innerHTML = items.length
        ? items.map(it => `<tr>
            <td class="mono">${it.cred ? '🔒 ' : ''}${esc(it.label)}</td>
            <td class="mono cmp-orig">${esc(it.original || it.preview || '—')}</td>
            <td class="mono cmp-tok">${esc(it.tok || it.token || '—')}</td>
            <td class="mono hint">${it.length != null ? esc(it.length) + ' 位' : '—'}</td>
          </tr>`).join('')
        : '<tr><td colspan="4" class="empty">未命中任何规则</td></tr>';
      $('testItemsWrap').hidden = !items.length;
      $('testResult').hidden = false;
      if (currentPage === 'test') $('testResult').scrollIntoView?.({ block: 'nearest' });
    } catch (e) {
      toast('测试失败：' + e.message, true);
    } finally {
      btn.disabled = false;
      btn.textContent = '运行测试';
    }
  }
  loaders.test = async () => {};

  $('btnRunTest').addEventListener('click', runMaskTest);
  $('testInput').addEventListener('keydown', ev => {
    if ((ev.metaKey || ev.ctrlKey) && ev.key === 'Enter') { ev.preventDefault(); runMaskTest(); }
  });
  document.querySelectorAll('[data-preset]').forEach(b => b.addEventListener('click', () => {
    if ($('btnRunTest').disabled) return;
    $('testInput').value = TEST_PRESETS[b.dataset.preset] || '';
    runMaskTest();
  }));
  $('btnCopyMasked').addEventListener('click', () => copyFrom($('testMasked'), $('btnCopyMasked')));
  $('btnCopyRestored').addEventListener('click', () => copyFrom($('testRestored'), $('btnCopyRestored')));

  /* ==================== 设置 ==================== */
  let settingsDirty = false;
  let settingsRevision = 0;
  let settingsBusy = false;
  let settingsSaving = false;
  let settingsLoaded = false;

  function syncSettingsControls() {
    const controls = document.querySelectorAll('#page-settings input, #page-settings select, #page-settings button');
    controls.forEach(el => {
      if (el.id !== 'retrySettings') el.disabled = settingsBusy || !settingsLoaded;
    });
    // 只有重试按钮在加载失败后仍可用。
    $('retrySettings').disabled = settingsBusy;
    const btnSave = $('btnSave');
    btnSave.disabled = settingsBusy || !settingsLoaded || !settingsDirty;
    btnSave.textContent = settingsSaving ? '保存中…' : '保存配置';
    $('btnDiscardSettings').hidden = !settingsDirty || settingsBusy || !settingsLoaded;
    $('settingsSaveBar').classList.toggle('is-sticky', settingsDirty || settingsSaving);
    $('saveMsg').classList.toggle('dirty', settingsDirty);
  }

  function markSettingsDirty() {
    if (!settingsLoaded || settingsBusy) return;
    settingsRevision++;
    settingsDirty = true;
    $('saveMsg').textContent = '有未保存的更改';
    syncSettingsControls();
  }
  $('page-settings').addEventListener('input', markSettingsDirty);
  window.addEventListener('beforeunload', ev => {
    if (settingsDirty || allowDirty) { ev.preventDefault(); ev.returnValue = true; }
  });

  async function loadSettings(force = false) {
    if (settingsDirty && !force) { syncSettingsControls(); return; }
    const revision = ++settingsRevision;
    settingsLoaded = false;
    settingsBusy = true;
    settingsSaving = false;
    syncSettingsControls();
    $('retrySettings').hidden = true;
    $('saveMsg').textContent = '正在加载配置…';
    try {
      const cfg = await api('/config');
      if (revision !== settingsRevision || !cfg) return;
      fillSettings(cfg);
      settingsLoaded = true;
      settingsDirty = false;
      $('saveMsg').textContent = force ? '已放弃未保存的更改' : '';
    } catch (err) {
      if (revision !== settingsRevision) return;
      if (err?.message === 'unauthorized') throw err;
      $('retrySettings').hidden = false;
      $('saveMsg').textContent = '配置加载失败，请点击重新加载';
      throw err;
    } finally {
      if (revision === settingsRevision) {
        settingsBusy = false;
        syncSettingsControls();
      }
    }
  }
  $('retrySettings').addEventListener('click', () => loadSettings(true).catch(e => toast(e.message, true)));
  $('btnDiscardSettings').addEventListener('click', () => {
    loadSettings(true).then(() => toast('已放弃未保存的更改')).catch(e => toast(e.message, true));
  });

  function fillSettings(cfg) {
    $('upstreamTarget').value = cfg.upstream.target || '';
    $('serverPort').value = cfg.server.port;
    $('serverBind').value = cfg.server.bind;
    $('failClosed').checked = !!cfg.fail_closed;
    $('responseScan').checked = !!cfg.response_scan;
    $('streamResponse').checked = !!cfg.stream_response;
    $('cmdMode').value = cfg.command_block.mode || 'observe';
    $('ipv4SkipNetBroadcast').checked = cfg.mask.ipv4_skip_net_broadcast !== false;
    $('retentionDays').value = cfg.log_retention_days;
    $('logMaxRows').value = cfg.log_max_rows == null ? 200000 : cfg.log_max_rows;
    $('traceCount').value = cfg.full_trace_count == null ? 20 : cfg.full_trace_count;
    $('traceMaxMb').value = Math.max(1, Math.round((cfg.full_trace_max_bytes || 33554432) / (1024 * 1024)));
    $('traceTotalMb').value = Math.round((cfg.full_trace_total_bytes || 268435456) / (1024 * 1024));
    $('panelToken').value = cfg.panel_token || '';
    syncSettingsControls();
  }
  loaders.settings = loadSettings;

  $('btnSave').addEventListener('click', async () => {
    if (settingsBusy || !settingsLoaded || !settingsDirty) return;
    const draft = {
      upstreamTarget: $('upstreamTarget').value.trim(),
      serverPort: $('serverPort').value,
      serverBind: $('serverBind').value.trim(),
      failClosed: $('failClosed').checked,
      responseScan: $('responseScan').checked,
      streamResponse: $('streamResponse').checked,
      cmdMode: $('cmdMode').value,
      ipv4SkipNetBroadcast: $('ipv4SkipNetBroadcast').checked,
      retentionDays: $('retentionDays').value,
      logMaxRows: $('logMaxRows').value,
      traceCount: $('traceCount').value,
      traceMaxMb: $('traceMaxMb').value,
      traceTotalMb: $('traceTotalMb').value,
      newTok: $('panelToken').value.trim(),
    };
    const retentionDays = Number(draft.retentionDays);
    if (!Number.isInteger(retentionDays) || retentionDays < 1) {
      toast('日志保留天数须为 ≥ 1 的整数（0 会按当前时间清理历史日志）', true);
      $('retentionDays').focus();
      return;
    }
    const revision = ++settingsRevision;
    settingsBusy = true;
    settingsSaving = true;
    syncSettingsControls();
    $('saveMsg').textContent = '正在保存配置…';
    try {
      const cfg = await api('/config');
      if (revision !== settingsRevision || !cfg) return;
      const oldToken = cfg.panel_token || '';
      cfg.upstream.target = draft.upstreamTarget;
      cfg.server.port = parseInt(draft.serverPort, 10) || cfg.server.port;
      cfg.server.bind = draft.serverBind || cfg.server.bind;
      cfg.fail_closed = draft.failClosed;
      cfg.response_scan = draft.responseScan;
      cfg.stream_response = draft.streamResponse;
      cfg.command_block.mode = draft.cmdMode;
      cfg.mask.ipv4_skip_net_broadcast = !!draft.ipv4SkipNetBroadcast;
      cfg.log_retention_days = retentionDays;
      cfg.log_max_rows = Math.max(0, parseInt(draft.logMaxRows, 10) || 0);
      cfg.full_trace_count = Math.max(0, parseInt(draft.traceCount, 10) || 0);
      const traceMaxMb = parseInt(draft.traceMaxMb, 10);
      if (traceMaxMb > 0) cfg.full_trace_max_bytes = traceMaxMb * 1024 * 1024;
      const traceTotalMb = parseInt(draft.traceTotalMb, 10);
      if (traceTotalMb > 0) cfg.full_trace_total_bytes = traceTotalMb * 1024 * 1024;
      const tokenChanged = !!draft.newTok && draft.newTok !== oldToken;
      if (tokenChanged) {
        cfg.panel_token = draft.newTok;
        tokenSaving = true;
      }

      const r = await api('/config', { method: 'POST', body: JSON.stringify(cfg) });
      if (revision !== settingsRevision || !r) return;
      if (tokenChanged) {
        TOKEN = draft.newTok;
        localStorage.setItem(LS_TOKEN, TOKEN);
      }
      const w = (r.warnings || []);
      const suffix = w.length ? '（' + w.join('；') + '）' : tokenChanged ? '，新访问令牌已生效' : '';
      toast('已保存' + suffix, w.length > 0);
      settingsDirty = false;
      $('saveMsg').textContent = '已保存 ' + new Date().toLocaleTimeString('zh-CN', { hour12: false });
    } catch (e) {
      if (e.message !== 'unauthorized') {
        $('saveMsg').textContent = '保存失败：' + e.message;
        toast('保存失败：' + e.message, true);
      }
    } finally {
      tokenSaving = false;
      if (revision === settingsRevision) {
        settingsBusy = false;
        settingsSaving = false;
        syncSettingsControls();
      }
    }
  });

  $('btnRotateToken').addEventListener('click', () => {
    const CH = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789';
    const a = new Uint8Array(24);
    crypto.getRandomValues(a);
    $('panelToken').value = Array.from(a).map(b => CH[b % CH.length]).join('');
    markSettingsDirty();
    toast('已生成新令牌，记得点「保存配置」');
  });

  // 令牌默认遮蔽显示（防肩窥 / 投屏泄露），需要复制时再点「显示」
  $('btnToggleToken').addEventListener('click', () => {
    const el = $('panelToken');
    setTokenVisible(el, $('btnToggleToken'), el.type === 'password');
  });

  /* ==================== 启动 ==================== */
  if (TOKEN) {
    api('/status').then(() => {
      enterApp();
    }).catch(() => showLogin());
  } else {
    showLogin();
  }
  setInterval(() => {
    if (!TOKEN || currentPage !== 'dashboard') return;
    if (document.hidden) return; // 页面不可见时不轮询，省掉无谓请求
    loadDashboard().catch(() => {});
  }, 6000);
})();
