/**
 * renderer.js —— 截流 PacketSpy 0.4
 * 单页融合：HTTP(S) 会话 + 网卡报文上下分栏、共用详情；
 * 域名关联过滤、断点改包弹窗、右键菜单、外观设置、wpcap 状态。
 */
'use strict';

const $ = (id) => document.getElementById(id);
const Domain = window.DomainUtil || null;

const DEFAULT_APP = {
  theme: 'system', accent: 'system', fontSize: 13,
  density: 'comfortable', autoScroll: true, httpRatio: 55
};

const state = {
  settings: {},
  appearance: { ...DEFAULT_APP },
  engine: null,
  cert: null,
  proxyRunning: false,
  sniffRunning: false,
  httpPaused: false, // 仅暂停 HTTP(S) 读取/记录/拦截，代理仍转发
  topmost: false,
  compact: false,
  systemAccent: null,
  detailOpen: false,
  detailKind: 'http',
  detailTab: 'overview',
  bodyHex: false,
  selectedSession: null,
  selectedPacket: null,
  sessions: new Map(),
  packets: new Map(),
  packetBuffer: [],
  pending: new Map(),
  // 已结束拦截的裁决痕迹：sessionId -> {kind: modify|forward|drop|timeout|close}
  verdicts: new Map(),
  // 暂停断点前的请求/响应开关，用于“恢复拦截”还原。
  preBreak: null,
  editingId: null,
  editingStage: null,
  filterTimer: null,
  listTimer: null,
  packetTimer: null,
  detailTimer: null,
  appSaveTimer: null
};

const RENDER_SESSION_LIMIT = 1000;
const RENDER_PACKET_LIMIT = 800;

// ------------------------------------------------------------ 工具
function escapeHtml(v) {
  return String(v == null ? '' : v)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}
function fmtSize(n) {
  n = Number(n) || 0;
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(2)} MB`;
}
function fmtMs(n) {
  if (n == null || isNaN(n)) return '—';
  if (n < 1000) return `${Math.round(n)} ms`;
  return `${(n / 1000).toFixed(2)} s`;
}
function fmtTime(iso) {
  if (!iso) return '';
  const d = new Date(iso);
  if (isNaN(d)) return '';
  const p = (x, l = 2) => String(x).padStart(l, '0');
  return `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}.${p(d.getMilliseconds(), 3)}`;
}
function methodClass(m) {
  m = (m || '').toUpperCase();
  if (m === 'GET') return 'm-get';
  if (m === 'POST') return 'm-post';
  if (m === 'PUT' || m === 'PATCH') return 'm-put';
  if (m === 'DELETE') return 'm-delete';
  return 'm-other';
}
function statusClass(code) {
  if (!code) return 's-0';
  if (code < 300) return 's-2';
  if (code < 400) return 's-3';
  if (code < 500) return 's-4';
  return 's-5';
}
function shortMime(t) {
  if (!t) return '';
  return String(t).split(';')[0].split('/').pop().slice(0, 18);
}
function addrPort(ip, port) {
  if (!ip) return '—';
  return port ? `${ip}:${port}` : ip;
}
function hexView(hex) {
  if (!hex) return '<span class="placeholder">（无内容）</span>';
  const bytes = hex.match(/.{2}/g) || [];
  const lines = [];
  for (let i = 0; i < bytes.length; i += 16) {
    const chunk = bytes.slice(i, i + 16);
    const off = i.toString(16).padStart(8, '0');
    const hx = chunk.join(' ').padEnd(48, ' ');
    const ascii = chunk.map((h) => {
      const c = parseInt(h, 16);
      return c >= 32 && c < 127 ? String.fromCharCode(c) : '.';
    }).join('');
    lines.push(`${off}  ${hx}  ${ascii}`);
  }
  return escapeHtml(lines.join('\n'));
}
function setLog(text) { if (text) $('logLine').textContent = text; }

/** Map 按插入顺序淘汰最旧条目，避免长时间抓包时渲染进程内存无限增长。 */
function pruneMap(map, max) {
  if (map.size <= max) return;
  let remove = map.size - max;
  for (const key of map.keys()) {
    if (remove-- <= 0) break;
    map.delete(key);
  }
}

// ------------------------------------------------------------ 导航
document.querySelectorAll('.nav-item').forEach((btn) => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.nav-item').forEach((b) => b.classList.toggle('active', b === btn));
    const page = btn.dataset.page;
    $('pageCapture').hidden = page !== 'capture';
    $('pageSettings').hidden = page !== 'settings';
  });
});

// ------------------------------------------------------------ 设置页标签
function switchSettingsTab(name) {
  document.querySelectorAll('[data-set-tab]').forEach((b) => {
    b.classList.toggle('active', b.dataset.setTab === name);
  });
  document.querySelectorAll('[data-set-panel]').forEach((p) => {
    p.hidden = p.dataset.setPanel !== name;
  });
}
document.querySelectorAll('[data-set-tab]').forEach((btn) => {
  btn.addEventListener('click', () => switchSettingsTab(btn.dataset.setTab));
});

// ------------------------------------------------------------ 外观设置
function applyRatio(pct) {
  const top = Math.min(80, Math.max(25, Number(pct) || 55));
  const split = $('listSplit');
  if (split) {
    split.style.setProperty('--http-flex', (top / 100).toFixed(3));
    split.style.setProperty('--pkt-flex', ((100 - top) / 100).toFixed(3));
  }
  $('setHttpRatio').value = top;
  $('setRatioVal').textContent = `${top}%`;
}

function systemPrefersDark() {
  try { return window.matchMedia('(prefers-color-scheme: dark)').matches; }
  catch { return true; }
}

function applyAppearance(a) {
  state.appearance = { ...DEFAULT_APP, ...(a || {}) };
  const app = state.appearance;
  const root = document.documentElement;

  // 主题：system 时解析为当前系统明暗。
  const themeMode = app.theme === 'light' || app.theme === 'dark'
    ? app.theme
    : (systemPrefersDark() ? 'dark' : 'light');
  root.dataset.theme = themeMode;

  // 强调色：system 时使用主进程读取的 Windows 系统强调色（inline 覆盖变量）。
  if (app.accent === 'system') {
    root.dataset.accent = 'custom';
    let hex = String(state.systemAccent || '').trim();
    if (/^#[0-9a-fA-F]{8}$/.test(hex)) hex = hex.slice(0, 7); // 兼容带 alpha 的 #AARRGGBB
    if (/^#[0-9a-fA-F]{6}$/.test(hex)) {
      root.style.setProperty('--accent', hex);
      // 派生一个同色系辅助色，避免渐变第二色仍是固定紫色。
      root.style.setProperty('--accent-2', `color-mix(in srgb, ${hex} 62%, #6ea8ff)`);
    } else {
      root.style.removeProperty('--accent');
      root.style.removeProperty('--accent-2');
    }
  } else {
    root.dataset.accent = app.accent;
    root.style.removeProperty('--accent');
    root.style.removeProperty('--accent-2');
  }

  document.body.classList.toggle('density-compact', app.density === 'compact');
  // Chromium 页面缩放，作为字号档位（Electron 即 Chromium）。
  document.body.style.zoom = (Number(app.fontSize) / 13).toFixed(3);

  $('setTheme').value = ['system', 'light', 'dark'].includes(app.theme) ? app.theme : 'system';
  $('setAccent').value = ['system', 'blue', 'violet', 'green'].includes(app.accent) ? app.accent : 'system';
  $('setDensity').value = app.density;
  $('setFontSize').value = app.fontSize;
  $('setFontVal').textContent = `${app.fontSize}px`;
  $('setAutoScroll').checked = app.autoScroll !== false;
  applyRatio(app.httpRatio);
}

// 系统明暗变化时，若用户选择“跟随系统”则实时切换。
try {
  window.matchMedia('(prefers-color-scheme: dark)').addEventListener('change', () => {
    if (state.appearance.theme === 'system') applyAppearance(state.appearance);
  });
} catch { /* 旧内核忽略 */ }

function scheduleSaveAppearance() {
  clearTimeout(state.appSaveTimer);
  state.appSaveTimer = setTimeout(() => {
    window.api.saveSettings({ appearance: { ...state.appearance } });
  }, 300);
}

function readAppearanceFromControls() {
  state.appearance.theme = $('setTheme').value;
  state.appearance.accent = $('setAccent').value;
  state.appearance.density = $('setDensity').value;
  state.appearance.fontSize = Number($('setFontSize').value);
  state.appearance.autoScroll = $('setAutoScroll').checked;
  state.appearance.httpRatio = Number($('setHttpRatio').value);
  applyAppearance(state.appearance);
  scheduleSaveAppearance();
}

['setTheme', 'setAccent', 'setDensity', 'setFontSize', 'setHttpRatio', 'setAutoScroll'].forEach((id) => {
  $(id).addEventListener('input', readAppearanceFromControls);
  $(id).addEventListener('change', readAppearanceFromControls);
});

// 拖拽分隔条调整上下高度
(function setupSplitter() {
  const bar = $('hSplitter');
  const split = $('listSplit');
  let dragging = false;
  bar.addEventListener('mousedown', (e) => {
    dragging = true;
    bar.classList.add('drag');
    document.body.classList.add('resizing-v');
    e.preventDefault();
  });
  window.addEventListener('mousemove', (e) => {
    if (!dragging) return;
    const rect = split.getBoundingClientRect();
    const pct = ((e.clientY - rect.top) / rect.height) * 100;
    applyRatio(Math.min(80, Math.max(25, pct)));
  });
  window.addEventListener('mouseup', () => {
    if (!dragging) return;
    dragging = false;
    bar.classList.remove('drag');
    document.body.classList.remove('resizing-v');
    state.appearance.httpRatio = Number($('setHttpRatio').value);
    scheduleSaveAppearance();
  });
})();

// ------------------------------------------------------------ 域名过滤
function currentFilter() { return $('filter').value.trim(); }
function sessionVisible(s) {
  const q = currentFilter();
  if (!q) return true;
  if (Domain && typeof Domain.sessionMatches === 'function') return Domain.sessionMatches(s, q);
  const hay = `${s.host || ''} ${s.url || ''} ${s.referer || ''}`.toLowerCase();
  return hay.includes(q.toLowerCase());
}

// ------------------------------------------------------------ HTTP 列表
function scheduleListRender() {
  if (state.listTimer) return;
  state.listTimer = setTimeout(() => { state.listTimer = null; renderSessionList(); }, 120);
}

// 会话行的拦截状态徽章：进行中的挂起最醒目；结束后保留裁决痕迹。
function interceptBadge(s) {
  const p = state.pending.get(s.id);
  if (p) {
    const text = p.stage === 'response' ? '响应挂起' : '请求挂起';
    return `<span class="row-badge hold" title="该会话正被断点挂起，可在右侧拦截条或右键修改/放行/丢弃"><i class="badge-dot"></i>${text}</span>`;
  }
  let kind = state.verdicts.get(s.id)?.kind;
  if (!kind && s.state === 'dropped') kind = 'drop';
  if (!kind && s.state === 'canceled') kind = 'close';
  const map = {
    modify: ['已修改放行', 'mod'],
    forward: ['已放行', 'fwd'],
    drop: ['已丢弃', 'drop'],
    timeout: ['超时放行', 'timeout'],
    close: ['客户端断开', 'close']
  };
  const m = map[kind];
  return m ? `<span class="row-badge ${m[1]}">${m[0]}</span>` : '';
}

function renderSessionList() {
  const tbody = $('sessionRows');
  const panel = $('httpPanel');
  const atBottom = panel.scrollHeight - panel.scrollTop - panel.clientHeight < 40;
  const keepScroll = panel.scrollTop;

  const all = [...state.sessions.values()].sort((a, b) => (a.seq || 0) - (b.seq || 0));
  const filtered = all.filter(sessionVisible);
  const shown = filtered.slice(-RENDER_SESSION_LIMIT);
  $('cntHttp').textContent = all.length;

  if (!shown.length) {
    tbody.innerHTML = `<tr class="empty-row"><td colspan="9">${
      all.length ? '没有匹配该域名 / 关键字的会话' : '暂无会话 —— 点左上角“开始捕获”，并将系统代理指向本机'
    }</td></tr>`;
  } else {
    tbody.innerHTML = shown.map((s) => {
      const pending = state.pending.has(s.id) ? ' pending' : '';
      const selected = state.selectedSession === s.id ? ' selected' : '';
      const badge = interceptBadge(s);
      return `<tr data-id="${escapeHtml(s.id)}" class="${pending}${selected}">
        <td class="size-cell">${s.seq ?? ''}</td>
        <td><span class="method ${methodClass(s.method)}">${escapeHtml(s.method || '')}</span></td>
        <td title="${escapeHtml(s.host)}">${escapeHtml(s.host || '')}</td>
        <td class="path-cell" title="${escapeHtml(s.path || s.url)}">${escapeHtml((s.path || s.url || '').slice(0, 120))}</td>
        <td class="status ${statusClass(s.statusCode)}">${s.statusCode ? escapeHtml(s.statusCode) : '…'}${badge}</td>
        <td>${escapeHtml(shortMime(s.resType))}</td>
        <td class="size-cell">${fmtSize(s.sizeReq)}</td>
        <td class="size-cell">${fmtSize(s.sizeRes)}</td>
        <td class="time-cell">${fmtMs(s.durationMs)}</td>
      </tr>`;
    }).join('');
  }

  if (state.appearance.autoScroll !== false && atBottom) panel.scrollTop = panel.scrollHeight;
  else panel.scrollTop = keepScroll;

  let up = 0, down = 0;
  all.forEach((s) => { up += Number(s.sizeReq) || 0; down += Number(s.sizeRes) || 0; });
  $('statCount').textContent = `会话 ${all.length}`;
  $('statTraffic').textContent = `↑ ${fmtSize(up)} · ↓ ${fmtSize(down)}`;
  $('statPending').textContent = `待拦截 ${state.pending.size}`;
}

$('sessionRows').addEventListener('click', (e) => {
  const tr = e.target.closest('tr[data-id]');
  if (tr) selectSession(tr.dataset.id);
});
// 双击被挂起的会话直接打开编辑窗口（手动入口之一）。
$('sessionRows').addEventListener('dblclick', (e) => {
  const tr = e.target.closest('tr[data-id]');
  if (tr && state.pending.has(tr.dataset.id)) openEditor(tr.dataset.id);
});

function openFirstPending() {
  const id = state.pending.keys().next().value;
  if (!id) return;
  selectSession(id).then(() => openEditor(id));
}

function showHttpTabs() {
  state.detailKind = 'http';
  $('detailTabs').hidden = false;
  $('packetTabs').hidden = true;
}
function showPacketTabs() {
  state.detailKind = 'packet';
  $('detailTabs').hidden = true;
  $('packetTabs').hidden = false;
}

// ------------------------------------------------------------ 抓包来源标签（代理 / 网卡）
const HTTP_EMPTY_DETAIL = '<div class="placeholder">选择左侧 HTTP 会话查看解密后的请求与响应<br>拦截中的请求可双击或右键“修改并放行”在 IDE 中打开</div>';
const PACKET_EMPTY_DETAIL = '<div class="placeholder">选择左侧网卡报文查看十六进制转储<br>网卡层为被动镜像；HTTPS 明文改包请使用代理抓包的断点</div>';

function setCaptureSource(src) {
  const source = src === 'packet' ? 'packet' : 'http';
  document.body.dataset.source = source;
  document.querySelectorAll('#sourceTabs .source-tab').forEach((b) => {
    b.classList.toggle('active', b.dataset.source === source);
  });

  // 小窗模式下列表与详情是互斥页面，切来源只换列表，不主动跳进详情。
  if (document.body.classList.contains('compact-mode')) return;

  if (source === 'http') {
    if (state.selectedSession) {
      selectSession(state.selectedSession);
    } else {
      showHttpTabs();
      $('detailBody').innerHTML = HTTP_EMPTY_DETAIL;
    }
  } else if (state.selectedPacket) {
    selectPacket(state.selectedPacket);
  } else {
    showPacketTabs();
    $('detailBody').innerHTML = PACKET_EMPTY_DETAIL;
  }
}

$('sourceTabs').addEventListener('click', (e) => {
  const btn = e.target.closest('.source-tab');
  if (btn) setCaptureSource(btn.dataset.source);
});

async function selectSession(id) {
  state.selectedSession = id;
  state.selectedPacket = null;
  state.bodyHex = false;
  setDetailOpen(true);
  $('detailBackTitle').textContent = 'HTTP 会话详情';
  showHttpTabs();
  renderSessionList();
  const detail = await window.api.getSession(id);
  if (state.selectedSession !== id || !detail) return;
  renderDetail(detail);
}

function headersKv(headers) {
  if (!headers || !headers.length) return '<div class="placeholder">（无头部）</div>';
  return `<table class="kv-table"><tbody>${headers.map((h) => `
    <tr><td class="k">${escapeHtml(h.name)}</td><td class="v">${escapeHtml(h.value)}</td></tr>`).join('')}
  </tbody></table>`;
}

function bodyBlock(d, which) {
  const isReq = which === 'req';
  const text = isReq ? d.reqBodyText : d.resBodyText;
  const hex = isReq ? d.reqBodyHex : d.resBodyHex;
  const label = isReq ? '请求体' : '响应体';
  const hexMode = state.bodyHex;
  return `
    <div class="body-toolbar">
      <button class="mini-btn ${!hexMode ? 'active' : ''}" data-hex="0">文本</button>
      <button class="mini-btn ${hexMode ? 'active' : ''}" data-hex="1">HEX</button>
      <span class="hint">${escapeHtml(label)} · ${fmtSize(isReq ? d.sizeReq : d.sizeRes)}</span>
    </div>
    <pre class="body-view">${hexMode ? hexView(hex) : escapeHtml(text || '（无文本内容，可能为二进制或空体）')}</pre>`;
}

function renderDetail(d) {
  // 拦截工具条由 renderInterceptQueue() 按整个挂起队列统一渲染，
  // 不再随当前选中会话显示/隐藏，避免切换会话时队列条消失。
  const tab = state.detailTab;
  let html = '';
  if (tab === 'overview') {
    html = `<div class="meta-grid">
      <div class="meta-item"><div class="k">请求方法</div><div class="v">${escapeHtml(d.method)}</div></div>
      <div class="meta-item"><div class="k">状态码</div><div class="v status ${statusClass(d.statusCode)}">${d.statusCode || '—'} ${escapeHtml(d.statusMessage || '')}</div></div>
      <div class="meta-item"><div class="k">域名</div><div class="v">${escapeHtml(d.host)}</div></div>
      <div class="meta-item"><div class="k">协议</div><div class="v">${escapeHtml(d.scheme || 'http')}${d.encrypted ? ' / TLS' : ''}</div></div>
      <div class="meta-item"><div class="k">路径</div><div class="v">${escapeHtml(d.path || '')}</div></div>
      <div class="meta-item"><div class="k">耗时</div><div class="v">${fmtMs(d.durationMs)}</div></div>
      <div class="meta-item"><div class="k">请求大小</div><div class="v">${fmtSize(d.sizeReq)}</div></div>
      <div class="meta-item"><div class="k">响应大小</div><div class="v">${fmtSize(d.sizeRes)}</div></div>
      <div class="meta-item" style="grid-column:1/-1"><div class="k">完整 URL</div><div class="v">${escapeHtml(d.url)}</div></div>
      <div class="meta-item" style="grid-column:1/-1"><div class="k">来源 Referer</div><div class="v">${escapeHtml(d.referer || '—')}</div></div>
      ${d.error ? `<div class="meta-item" style="grid-column:1/-1"><div class="k">错误</div><div class="v" style="color:var(--red)">${escapeHtml(d.error)}</div></div>` : ''}
    </div>`;
  } else if (tab === 'reqHeaders') html = headersKv(d.reqHeaders);
  else if (tab === 'resHeaders') html = headersKv(d.resHeaders);
  else if (tab === 'reqBody') html = bodyBlock(d, 'req');
  else if (tab === 'resBody') html = bodyBlock(d, 'res');

  $('detailBody').innerHTML = html;
}

$('detailTabs').addEventListener('click', (e) => {
  const btn = e.target.closest('.tab[data-tab]');
  if (!btn) return;
  state.detailTab = btn.dataset.tab;
  document.querySelectorAll('#detailTabs .tab').forEach((b) => b.classList.toggle('active', b === btn));
  if (state.selectedSession) window.api.getSession(state.selectedSession).then((d) => d && renderDetail(d));
});
$('detailBody').addEventListener('click', (e) => {
  const hx = e.target.closest('.mini-btn[data-hex]');
  if (!hx || !state.selectedSession) return;
  state.bodyHex = hx.dataset.hex === '1';
  window.api.getSession(state.selectedSession).then((d) => d && renderDetail(d));
});
// 底部“待拦截 N”也可点击，打开最早挂起的会话。
$('statPending').style.cursor = 'pointer';
$('statPending').title = '点击打开最早被挂起的请求';
$('statPending').addEventListener('click', openFirstPending);

// ------------------------------------------------------------ 拦截弹窗
function headersToText(headers) {
  return (headers || []).map((h) => `${h.name}: ${h.value}`).join('\n');
}
function parseHeaders(text) {
  return String(text || '').split(/\r?\n/).map((line) => {
    const i = line.indexOf(':');
    if (i <= 0) return null;
    const name = line.slice(0, i).trim();
    const value = line.slice(i + 1).trim();
    return name ? { name, value } : null;
  }).filter(Boolean);
}

// v1.0.0：旧的内嵌修改弹窗已被独立 IDE 窗口取代。所有手动入口（双击、右键
// “修改并放行”、重新编辑按钮、待处理计数）都打开分离的 IDE 窗口；拦截事件
// 本身仍不自动弹窗，由用户自行打开。
function openEditor(id) {
  if (!id) return;
  try {
    if (window.api && typeof window.api.openIde === 'function') {
      window.api.openIde(id);
    }
  } catch (e) {
    try { setLog(`打开 IDE 编辑器失败：${e.message || e}`); } catch { /* 忽略 */ }
  }
}
function closeEditorOnly() {
  $('editorModal').hidden = true;
  state.editingId = null;
  state.editingStage = null;
}
function pendingLabel(id, p) {
  const d = (p && p.snapshot) || {};
  const stage = p && p.stage === 'response' ? '响应' : '请求';
  const host = d.host || '';
  const path = (d.path || d.url || '').slice(0, 46);
  return `${stage} · ${d.method || ''} ${host}${path}`.trim();
}

/** 当前拦截工具条 / 弹窗正在操作的挂起会话 id。 */
function currentPendingId() {
  const q = $('interceptQueue');
  if (q && q.value && state.pending.has(q.value)) return q.value;
  if (state.editingId && state.pending.has(state.editingId)) return state.editingId;
  return state.pending.keys().next().value || null;
}

/** 渲染底部拦截工具条与队列下拉；只要还有挂起包就保持显示。 */
function renderInterceptQueue() {
  const bar = $('interceptBar');
  const sel = $('interceptQueue');
  if (!bar || !sel) return;
  const ids = [...state.pending.keys()];

  if (!ids.length) {
    bar.hidden = true;
    sel.innerHTML = '';
    return;
  }

  let preferred = state.editingId
    || (state.pending.has(state.selectedSession) ? state.selectedSession : null)
    || sel.value
    || ids[0];
  if (!state.pending.has(preferred)) preferred = ids[0];

  sel.innerHTML = ids.map((id) => {
    const p = state.pending.get(id);
    return `<option value="${escapeHtml(id)}"${id === preferred ? ' selected' : ''}>${escapeHtml(pendingLabel(id, p))}</option>`;
  }).join('');

  const p = state.pending.get(preferred);
  $('interceptTitle').textContent = p && p.stage === 'response'
    ? '响应已挂起，可修改后放行'
    : '请求已挂起，可修改后放行';
  bar.hidden = false;
}

/** 统一裁决：通知主进程、更新本地队列与详情；编辑器/右键/工具条共用。 */
async function decide(id, decision) {
  if (!id || !state.pending.has(id)) {
    if (state.editingId === id) closeEditorOnly();
    return;
  }
  try {
    await window.api.resolveIntercept(id, decision);
  } catch (e) {
    setLog(`裁决失败：${e.message || e}`);
    return;
  }
  let kind = 'forward';
  if (decision && decision.action === 'drop') kind = 'drop';
  else if (decision && (decision.request || decision.response)) kind = 'modify';
  state.verdicts.set(id, { kind, at: Date.now() });
  state.pending.delete(id);
  if (state.editingId === id) closeEditorOnly();
  renderSessionList();
  renderInterceptQueue();
  if (state.selectedSession === id) {
    const d = await window.api.getSession(id);
    if (d) renderDetail(d);
  }
}

async function resolveEditor(action) {
  const id = state.editingId;
  const stage = state.editingStage;
  if (!id) { $('editorModal').hidden = true; return; }

  if (action === 'drop') {
    await decide(id, { action: 'drop' });
    return;
  }
  if (action === 'passthrough') {
    await decide(id, { action: 'forward' });
    return;
  }

  const headers = parseHeaders($('editorHeaders').value);
  const body = $('editorBody').value;
  const decision = { action: 'forward' };
  if (stage === 'request') decision.request = { headers, body };
  else {
    decision.response = { statusCode: Number($('editorStatus').value) || undefined, headers, body };
  }
  await decide(id, decision);
}

/** 断点是否处于开启状态（请求/响应任一）。 */
function breakArmed() {
  return !!( $('bpReq').checked || $('bpRes').checked );
}

/** 同步主界面“暂停/恢复拦截”按钮的文案与样式。 */
function updateBreakToggle() {
  const btn = $('btnBreakToggle');
  const armed = breakArmed();
  if (btn) {
    btn.textContent = armed ? '⏸ 暂停拦截' : '▶ 恢复拦截';
    btn.classList.toggle('warn', armed);
    btn.classList.toggle('primary', !armed);
    btn.title = armed
      ? '只暂停新的拦截：代理与抓包继续运行，已挂起的包仍可修改、放行或丢弃'
      : '重新开启断点（恢复暂停前的请求/响应选项）';
  }
  if (typeof updateChannels === 'function') updateChannels();
}

/** 统一持久化请求/响应断点开关并刷新 UI。 */
async function applyBreak(req, res, logMsg) {
  $('bpReq').checked = !!req;
  $('bpRes').checked = !!res;
  try {
    state.settings = await window.api.saveSettings({
      breakOnRequest: !!req,
      breakOnResponse: !!res
    });
  } catch (e) {
    setLog(`断点设置保存失败：${e.message || e}`);
  }
  updateBreakToggle();
  if (logMsg) setLog(logMsg);
}

/** 只关闭新断点，不停止代理主体；已挂起的包仍保留在队列中可裁决。 */
async function pauseNewBreaks() {
  if (breakArmed()) {
    state.preBreak = { req: $('bpReq').checked, res: $('bpRes').checked };
  }
  await applyBreak(false, false,
    '已暂停新的拦截：代理与抓包继续运行，队列中已挂起的包仍可修改、放行或丢弃。');
}

/** 恢复断点：优先还原暂停前的请求/响应选择，没有记录时默认开请求断点。 */
async function resumeBreaks() {
  let req = true, res = false;
  const pre = state.preBreak;
  if (pre && (pre.req || pre.res)) { req = !!pre.req; res = !!pre.res; }
  await applyBreak(req, res,
    currentFilter()
      ? `已恢复拦截：仅拦截与“${currentFilter()}”关联的${req && res ? '请求/响应' : req ? '请求' : '响应'}。`
      : `已恢复拦截：${req && res ? '请求与响应' : req ? '请求' : '响应'}断点开启，过滤为空时拦截全部。`);
}

async function toggleBreakFromToolbar() {
  if (breakArmed()) await pauseNewBreaks();
  else await resumeBreaks();
}

// ------------------------------------------------------------ 分通道独立开关
// 同步主界面与设置页中所有 data-ch 按钮（两组共用同一状态）。
function updateChannels() {
  const breakOn = breakArmed();
  // 每一路：on=工作中(绿)；paused=可点恢复(橙)；idle=前置未启动(灰)。
  const defs = {
    http: {
      on: state.proxyRunning && !state.httpPaused,
      paused: state.proxyRunning && state.httpPaused,
      idle: !state.proxyRunning,
      onText: 'HTTP 读取中',
      pausedText: 'HTTP 已暂停 · 点击恢复',
      idleText: 'HTTP 未启动'
    },
    pkt: {
      on: state.sniffRunning,
      paused: !state.sniffRunning,
      idle: false,
      onText: '网卡读取中',
      pausedText: '网卡已停止 · 点击启动',
      idleText: '网卡已停止 · 点击启动'
    },
    break: {
      on: breakOn,
      paused: !breakOn,
      idle: false,
      onText: '拦截开启中',
      pausedText: '拦截已暂停 · 点击恢复',
      idleText: '拦截已暂停 · 点击恢复'
    }
  };
  const shortName = { http: 'HTTP', pkt: '网卡', break: '拦截' };
  document.querySelectorAll('[data-ch]').forEach((btn) => {
    const d = defs[btn.dataset.ch];
    if (!d) return;
    btn.classList.toggle('is-on', !!d.on);
    btn.classList.toggle('is-paused', !!d.paused);
    btn.classList.toggle('is-idle', !!d.idle);
    if (state.compact) {
      const name = shortName[btn.dataset.ch] || '';
      btn.textContent = d.on ? `${name} · 开` : (d.idle && btn.dataset.ch === 'http' ? `${name} · 关` : `${name} · 停`);
    } else {
      btn.textContent = d.on ? d.onText : (d.idle ? d.idleText : d.pausedText);
    }
    btn.disabled = false; // 允许点击后给出引导，而不是灰掉让用户找不到原因
  });
}

async function toggleHttpPaused() {
  if (!state.proxyRunning) {
    setLog('HTTP 代理尚未启动：点“开始捕获”后即可单独暂停 HTTP 读取。');
    return;
  }
  const next = !state.httpPaused;
  try {
    const r = await window.api.setHttpPaused(next);
    if (r && r.ok) {
      state.httpPaused = !!r.paused;
      updateChannels();
      setLog(state.httpPaused
        ? 'HTTP(S) 读取已暂停：代理继续转发、系统代理保留，不再记录新会话或触发新拦截；已挂起的包仍可裁决。'
        : 'HTTP(S) 读取已恢复。');
    }
  } catch (e) {
    setLog(`切换 HTTP 读取失败：${e.message || e}`);
  }
}

async function togglePacketCapture() {
  try {
    if (state.sniffRunning) {
      await window.api.snifferStop();
      state.sniffRunning = false;
      setLog('网卡报文读取已单独暂停，HTTP 代理与网卡拦截不受影响。');
    } else {
      const iface = $('ifaceSelect').value;
      if (!iface) {
        setLog('请先在网卡下拉框选择要采集的网卡（或“全部网卡”）。');
        return;
      }
      const sr = await window.api.snifferStart(iface);
      state.sniffRunning = !!(sr && sr.running);
      if (!state.sniffRunning) {
        setLog((sr && sr.message) || '网卡采集未能启动，请确认已安装 Npcap。');
      } else {
        setLog('网卡报文读取已恢复。');
      }
    }
  } catch (e) {
    setLog(`切换网卡读取失败：${e.message || e}`);
  }
  updateCaptureUi();
  updateChannels();
}

// 事件委托：主工具条与设置页的通道按钮共用。
document.addEventListener('click', (e) => {
  const btn = e.target.closest('[data-ch]');
  if (!btn) return;
  if (btn.dataset.ch === 'http') toggleHttpPaused();
  else if (btn.dataset.ch === 'pkt') togglePacketCapture();
  else if (btn.dataset.ch === 'break') toggleBreakFromToolbar();
});

// ------------------------------------------------------------ 小窗主从切换
function setDetailOpen(open) {
  state.detailOpen = !!open;
  document.body.classList.toggle('detail-open', state.detailOpen);
}

$('btnBackList').addEventListener('click', () => setDetailOpen(false));
$('btnAdvToggle').addEventListener('click', () => {
  document.body.classList.toggle('compact-adv');
});

// ------------------------------------------------------------ 置顶 / 小窗
function applyWindowPrefs(patch) {
  if (!patch) return;
  if (Object.prototype.hasOwnProperty.call(patch, 'alwaysOnTop')) {
    state.topmost = !!patch.alwaysOnTop;
    const cb = $('setTopmost');
    if (cb) cb.checked = state.topmost;
    const b = $('btnTopmost');
    if (b) {
      b.classList.toggle('active', state.topmost);
      b.innerHTML = state.topmost
        ? '<span class="btn-ico">📌</span><span class="btn-label">已置顶</span>'
        : '<span class="btn-ico">📌</span><span class="btn-label">置顶</span>';
    }
  }
  if (Object.prototype.hasOwnProperty.call(patch, 'compactMode')) {
    state.compact = !!patch.compactMode;
    document.body.classList.toggle('compact-mode', state.compact);
    const cb = $('setCompact');
    if (cb) cb.checked = state.compact;
    const b = $('btnMini');
    if (b) {
      b.classList.toggle('active', state.compact);
      b.innerHTML = state.compact
        ? '<span class="btn-ico">🗗</span><span class="btn-label">退出小窗</span>'
        : '<span class="btn-ico">🗗</span><span class="btn-label">小窗</span>';
    }
    if (typeof updateChannels === 'function') updateChannels();
  }
}

async function toggleTopmost() {
  const r = await window.api.setAlwaysOnTop(!state.topmost);
  if (r && r.ok) applyWindowPrefs({ alwaysOnTop: r.alwaysOnTop });
}

async function toggleCompact() {
  const r = await window.api.setCompact(!state.compact);
  if (r && r.ok) applyWindowPrefs({ compactMode: r.compact });
}

$('btnTopmost').addEventListener('click', toggleTopmost);
$('btnMini').addEventListener('click', toggleCompact);
$('setTopmost').addEventListener('change', () => {
  window.api.setAlwaysOnTop($('setTopmost').checked)
    .then((r) => { if (r && r.ok) applyWindowPrefs({ alwaysOnTop: r.alwaysOnTop }); });
});
$('setCompact').addEventListener('change', () => {
  window.api.setCompact($('setCompact').checked)
    .then((r) => { if (r && r.ok) applyWindowPrefs({ compactMode: r.compact }); });
});

// 兼容弹窗内按钮命名。
const pauseInterception = pauseNewBreaks;

$('btnEditSend').addEventListener('click', () => resolveEditor('send'));
$('btnEditPassthrough').addEventListener('click', () => resolveEditor('passthrough'));
$('btnEditDrop').addEventListener('click', () => resolveEditor('drop'));
$('btnEditPause').addEventListener('click', pauseInterception);
$('btnEditClose').addEventListener('click', closeEditorOnly);

// 切换拦截队列下拉只改变主窗口选中项，不自动弹出 IDE；用户通过“修改”按钮、
// 双击会话行或右键菜单显式打开编辑器。
$('btnReopenEditor').addEventListener('click', () => {
  const id = currentPendingId();
  if (id) openEditor(id);
});
$('btnBarForward').addEventListener('click', () => {
  const id = currentPendingId();
  if (id) decide(id, { action: 'forward' });
});
$('btnBarDrop').addEventListener('click', () => {
  const id = currentPendingId();
  if (id) decide(id, { action: 'drop' });
});
$('btnBreakToggle').addEventListener('click', toggleBreakFromToolbar);

window.api.onIntercept((data) => {
  // 不自动弹出改包窗口：仅在列表高亮、进入拦截队列，由用户自行点开。
  state.verdicts.delete(data.sessionId);
  state.pending.set(data.sessionId, {
    stage: data.stage,
    snapshot: data.snapshot,
    expiresAt: data.expiresAt || 0
  });
  renderSessionList();
  renderInterceptQueue();
  if (state.selectedSession === data.sessionId && state.detailKind === 'http') {
    renderDetail(data.snapshot);
  }
});

// 超时自动放行 / 客户端断开 / 已裁决后，主进程通知清除挂起标记。
window.api.onInterceptDone((data) => {
  if (!data) return;
  // user 裁决由 decide() 记录“修改/放行/丢弃”；这里只补超时与客户端断开。
  if (data.reason === 'timeout') {
    if (!state.verdicts.has(data.sessionId)) state.verdicts.set(data.sessionId, { kind: 'timeout', at: Date.now() });
  } else if (data.reason === 'client-close') {
    if (!state.verdicts.has(data.sessionId)) state.verdicts.set(data.sessionId, { kind: 'close', at: Date.now() });
  }
  if (state.pending.has(data.sessionId)) state.pending.delete(data.sessionId);
  renderSessionList();
  renderInterceptQueue();
  if (state.selectedSession === data.sessionId && state.detailKind === 'http') {
    window.api.getSession(data.sessionId).then((d) => {
      if (d && state.selectedSession === data.sessionId && state.detailKind === 'http') renderDetail(d);
    });
  }
});

// ------------------------------------------------------------ 右键菜单
const ctx = $('ctxMenu');
function showCtx(x, y, items) {
  ctx.innerHTML = items.map((it, i) => it.sep
    ? '<div class="ctx-sep"></div>'
    : `<button class="ctx-item" data-i="${i}"><span class="ci-ico">${it.ico || ''}</span>${escapeHtml(it.label)}</button>`
  ).join('');
  ctx.hidden = false;
  const r = ctx.getBoundingClientRect();
  ctx.style.left = `${Math.min(x, window.innerWidth - r.width - 8)}px`;
  ctx.style.top = `${Math.min(y, window.innerHeight - r.height - 8)}px`;
  ctx._items = items;
}
function hideCtx() { ctx.hidden = true; }
ctx.addEventListener('click', (e) => {
  const btn = e.target.closest('.ctx-item');
  if (!btn) return;
  const it = ctx._items[Number(btn.dataset.i)];
  hideCtx();
  if (it && typeof it.run === 'function') it.run();
});
document.addEventListener('click', (e) => { if (!ctx.contains(e.target)) hideCtx(); });
document.addEventListener('scroll', hideCtx, true);
document.addEventListener('keydown', (e) => { if (e.key === 'Escape') hideCtx(); });

function toCurl(d) {
  let c = `curl -X ${d.method || 'GET'} '${d.url || ''}'`;
  (d.reqHeaders || []).forEach((h) => {
    if (/^(content-length|host|connection)$/i.test(h.name)) return;
    c += ` \\\n  -H '${h.name}: ${String(h.value).replace(/'/g, "'\\''")}'`;
  });
  if (d.reqBodyText && !/^(GET|HEAD)$/i.test(d.method || '')) {
    c += ` \\\n  --data-raw '${d.reqBodyText.replace(/'/g, "'\\''")}'`;
  }
  return c;
}

$('sessionRows').addEventListener('contextmenu', async (e) => {
  const tr = e.target.closest('tr[data-id]');
  if (!tr) return;
  e.preventDefault();
  const id = tr.dataset.id;
  selectSession(id);
  const d = await window.api.getSession(id);
  if (!d) return;

  const pending = state.pending.get(id);
  const items = [];
  if (pending) {
    items.push(
      { ico: '✏', label: pending.stage === 'response' ? '修改响应并放行…' : '修改请求并放行…', run: () => openEditor(id) },
      { ico: '⇥', label: '原样放行', run: () => decide(id, { action: 'forward' }) },
      { ico: '✕', label: '丢弃', run: () => decide(id, { action: 'drop' }) },
      { sep: true }
    );
  }
  items.push(
    { ico: '⧉', label: '复制完整 URL', run: () => window.api.copyText(d.url) },
    { ico: '⌨', label: '复制为 cURL', run: () => window.api.copyText(toCurl(d)) },
    { ico: '⇩', label: '复制响应体', run: () => window.api.copyText(d.resBodyText || '') },
    { sep: true },
    { ico: '⇧', label: '复制请求头', run: () => window.api.copyText(headersToText(d.reqHeaders)) },
    { ico: '⇩', label: '复制响应头', run: () => window.api.copyText(headersToText(d.resHeaders)) }
  );
  showCtx(e.clientX, e.clientY, items);
});

// ------------------------------------------------------------ 网卡列表
function schedulePacketFlush() {
  if (state.packetTimer) return;
  state.packetTimer = setTimeout(flushPackets, 150);
}
function flushPackets() {
  state.packetTimer = null;
  if (state.packetBuffer.length) {
    state.packetBuffer.forEach((p) => state.packets.set(p.id, p));
    state.packetBuffer = [];
  }
  pruneMap(state.packets, 4000);
  const all = [...state.packets.values()].sort((a, b) => (a.seq || 0) - (b.seq || 0));
  const shown = all.slice(-RENDER_PACKET_LIMIT);
  $('cntPkt').textContent = all.length;
  $('statPackets').textContent = `报文 ${all.length}`;

  const panel = $('sniffPanel');
  const atBottom = panel.scrollHeight - panel.scrollTop - panel.clientHeight < 40;
  const keep = panel.scrollTop;

  $('packetRows').innerHTML = shown.map((p) => `
    <tr data-id="${escapeHtml(p.id)}" class="${state.selectedPacket === p.id ? 'selected' : ''}">
      <td class="size-cell">${p.seq ?? ''}</td>
      <td class="time-cell">${fmtTime(p.time)}</td>
      <td>${escapeHtml(p.protocol || '')}</td>
      <td class="path-cell">${escapeHtml(addrPort(p.src, p.srcPort))}</td>
      <td class="path-cell">${escapeHtml(addrPort(p.dst, p.dstPort))}</td>
      <td class="size-cell">${p.length ?? ''}</td>
      <td class="size-cell">${escapeHtml(p.flags || '')}</td>
    </tr>`).join('');

  if (state.appearance.autoScroll !== false && atBottom) panel.scrollTop = panel.scrollHeight;
  else panel.scrollTop = keep;
}

$('packetRows').addEventListener('click', (e) => {
  const tr = e.target.closest('tr[data-id]');
  if (tr) selectPacket(tr.dataset.id);
});

async function selectPacket(id) {
  state.selectedPacket = id;
  state.selectedSession = null;
  setDetailOpen(true);
  $('detailBackTitle').textContent = '网卡报文详情';
  showPacketTabs();
  flushPackets();
  const p = await window.api.snifferDetail(id);
  if (!p) return;
  $('detailBody').innerHTML = `
    <div class="meta-grid" style="margin-bottom:14px">
      <div class="meta-item"><div class="k">协议</div><div class="v">${escapeHtml(p.protocol)}</div></div>
      <div class="meta-item"><div class="k">时间</div><div class="v">${escapeHtml(p.time)}</div></div>
      <div class="meta-item"><div class="k">源</div><div class="v">${escapeHtml(addrPort(p.src, p.srcPort))}</div></div>
      <div class="meta-item"><div class="k">目的</div><div class="v">${escapeHtml(addrPort(p.dst, p.dstPort))}</div></div>
      <div class="meta-item"><div class="k">长度</div><div class="v">${p.length} 字节（载荷 ${p.payloadLen || 0}）</div></div>
      <div class="meta-item"><div class="k">标志</div><div class="v">${escapeHtml(p.flags || '—')}</div></div>
    </div>
    <div class="body-toolbar"><span class="hint">十六进制转储</span></div>
    <pre class="body-view">${hexView(p.hex)}</pre>
    <p class="note" style="margin-top:12px">网卡层为 Npcap 被动镜像监听，仅用于查看，不能直接丢弃或改写实时帧；实时阻断/改包将由独立的网络层拦截引擎提供。TLS 载荷为加密字节，HTTP(S) 明文的拦截与修改请点选上方会话操作。</p>`;
}

$('packetRows').addEventListener('contextmenu', async (e) => {
  const tr = e.target.closest('tr[data-id]');
  if (!tr) return;
  e.preventDefault();
  const id = tr.dataset.id;
  selectPacket(id);
  const p = await window.api.snifferDetail(id);
  if (!p) return;
  showCtx(e.clientX, e.clientY, [
    { ico: '⇥', label: '复制源地址', run: () => window.api.copyText(addrPort(p.src, p.srcPort)) },
    { ico: '⇥', label: '复制目的地址', run: () => window.api.copyText(addrPort(p.dst, p.dstPort)) },
    { ico: '⌨', label: '复制四元组', run: () => window.api.copyText(`${addrPort(p.src, p.srcPort)} -> ${addrPort(p.dst, p.dstPort)} ${p.protocol}`) },
    { sep: true },
    { ico: '⬢', label: '复制 HEX', run: () => window.api.copyText(p.hex || '') }
  ]);
});

function ingestPackets(list) {
  if (!Array.isArray(list)) return;
  for (const p of list) {
    if (p && p.id != null) state.packetBuffer.push(p);
  }
  if (state.packetBuffer.length > 2000) state.packetBuffer.splice(0, state.packetBuffer.length - 2000);
  schedulePacketFlush();
}
window.api.onSnifferPacket((p) => ingestPackets([p]));
window.api.onSnifferPackets((arr) => ingestPackets(arr));
window.api.onSnifferLog((t) => setLog(t));

// ------------------------------------------------------------ 清空
async function clearHttp() {
  state.sessions.clear();
  state.verdicts.clear();
  state.selectedSession = null;
  setDetailOpen(false);
  await window.api.clearSessions();
  showHttpTabs();
  $('detailBody').innerHTML = '<div class="placeholder">选择会话查看解密后的请求与响应</div>';
  renderSessionList();
}
async function clearPkt() {
  state.packets.clear();
  state.packetBuffer = [];
  state.selectedPacket = null;
  setDetailOpen(false);
  await window.api.snifferClear();
  showPacketTabs();
  $('detailBody').innerHTML = '<div class="placeholder">选择报文查看十六进制转储</div>';
  flushPackets();
}
$('clearHttp').addEventListener('click', clearHttp);
$('clearPkt').addEventListener('click', clearPkt);
$('clear').addEventListener('click', async () => { await clearHttp(); await clearPkt(); });

// ------------------------------------------------------------ 统一捕获开关
function updateCaptureUi() {
  const on = state.proxyRunning || state.sniffRunning;
  const btn = $('toggleCapture');
  btn.classList.toggle('start', !on);
  btn.classList.toggle('stop', on);
  $('captureLabel').textContent = on ? '停止捕获' : '开始捕获';

  $('sideProxyDot').className = `dot ${state.proxyRunning ? (state.httpPaused ? 'warn' : 'ok') : ''}`;
  $('sideProxyText').textContent = !state.proxyRunning
    ? '代理未启动'
    : state.httpPaused
      ? `代理转发中（读取已暂停）:${state.settings.port || 8888}`
      : `代理运行中 :${state.settings.port || 8888}`;
  $('sidePktDot').className = `dot ${state.sniffRunning ? 'ok' : ''}`;
  $('sidePktText').textContent = state.sniffRunning ? '网卡捕获中' : '网卡未启动';
  if (typeof updateChannels === 'function') updateChannels();
}

async function refreshEngine() {
  const eng = await window.api.engineStatus();
  state.engine = eng;
  const ready = !!(eng && (eng.captureReady ?? eng.dumpcapReady));
  const wpcapOk = !!(eng && eng.wpcapReady);

  $('npcapState').className = `pill ${ready ? 'ok' : 'warn'}`;
  $('npcapState').textContent = ready ? (wpcapOk ? 'wpcap 可用' : 'dumpcap 可用') : '采集未就绪';
  $('npcapSvc').textContent = eng && (eng.serviceInstalled || eng.npcapService) ? 'npcap 服务已安装' : '未检测到 npcap 服务';
  $('npcapWpcap').textContent = wpcapOk
    ? `可用 · ${String(eng.wpcapVersion || '').split(',')[0]}`
    : '不可用（未找到 wpcap.dll）';
  $('npcapDumpcap').textContent = (eng && eng.dumpcap) || '未找到（可选后备，可手动指定）';

  $('snifferHint').textContent = ready
    ? (wpcapOk ? 'wpcap 直连就绪，随主开关启动' : 'dumpcap 就绪，随主开关启动')
    : '未就绪：可安装 Npcap 或指定 dumpcap；不影响代理抓包';
  return eng;
}

async function loadInterfaces() {
  try {
    const r = await window.api.snifferInterfaces();
    const list = Array.isArray(r) ? r : (r.interfaces || r.list || []);
    const sel = $('ifaceSelect');
    const cur = sel.value;
    sel.innerHTML = list.length
      ? list.map((it) => {
          const name = typeof it === 'string' ? it : (it.name || it.device || '');
          const desc = typeof it === 'string' ? it : (it.description || it.friendlyName || name);
          const value = typeof it === 'object' && it.index != null ? it.index : name;
          return `<option value="${escapeHtml(String(value))}">${escapeHtml(desc)}</option>`;
        }).join('')
      : '<option value="">未发现网卡 / 需安装 Npcap</option>';
    if (cur) sel.value = cur;
  } catch { /* 忽略 */ }
}

$('toggleCapture').addEventListener('click', async () => {
  // 启动网卡/写系统代理可能耗时数秒，期间忽略重复点击，避免 start/stop 交错把连接打乱。
  if (state.busy) return;
  state.busy = true;
  const btn = $('toggleCapture');
  btn.disabled = true;
  try {
    if (state.proxyRunning || state.sniffRunning) await stopAll();
    else await startAll();
  } finally {
    state.busy = false;
    btn.disabled = false;
    updateCaptureUi();
  }
});

async function startAll() {
  setLog('正在启动代理与网卡采集…');
  const port = Number($('port').value) || 8888;
  state.settings = await window.api.saveSettings({
    port,
    autoSystemProxy: $('autoProxy').checked,
    breakOnRequest: $('bpReq').checked,
    breakOnResponse: $('bpRes').checked,
    breakFilter: currentFilter()
  });

  state.httpPaused = false; // 重新开始捕获时恢复 HTTP 读取（主进程 start 也会复位）
  try {
    const r = await window.api.startProxy(port);
    state.proxyRunning = !!(r && r.running);
    if (r && r.paused) state.httpPaused = !!r.paused;
    if (r && r.error) setLog(`代理启动失败：${r.error}（端口可能被占用）`);
    else setLog(state.proxyRunning ? `MITM 代理已在 127.0.0.1:${port} 启动` : '代理启动失败');
  } catch (e) {
    setLog(`代理启动异常：${e.message || e}`);
  }

  try {
    const eng = await refreshEngine();
    const ready = !!(eng && (eng.captureReady ?? eng.dumpcapReady));
    if (ready) {
      const iface = $('ifaceSelect').value;
      if (iface) {
        const sr = await window.api.snifferStart(iface);
        state.sniffRunning = !!(sr && sr.running);
        const label = $('ifaceSelect').selectedOptions[0]?.text || iface;
        setLog(state.sniffRunning ? `网卡采集已启动：${label}` : '网卡采集未启动（可能需要管理员权限或 Npcap 权限）');
      } else {
        setLog('未选择网卡，本次仅代理抓包');
      }
    } else {
      setLog('Npcap/wpcap 未就绪，本次仅代理抓取 HTTP(S)；可在“设置 → Npcap”配置');
    }
  } catch (e) {
    setLog(`网卡采集异常：${e.message || e}`);
  }
  updateCaptureUi();
}

async function stopAll() {
  try { await window.api.stopProxy(); } catch { /* 忽略 */ }
  try { await window.api.snifferStop(); } catch { /* 忽略 */ }
  state.proxyRunning = false;
  state.sniffRunning = false;
  state.httpPaused = false;
  updateCaptureUi();
  setLog('捕获已停止，系统代理已还原，网卡句柄已释放');
}

// 过滤：本地关联显示 + 同步断点域名
$('filter').addEventListener('input', () => {
  renderSessionList();
  clearTimeout(state.filterTimer);
  const q = currentFilter();
  state.filterTimer = setTimeout(() => window.api.saveSettings({ breakFilter: q }), 300);
});
['bpReq', 'bpRes', 'autoProxy'].forEach((id) => {
  $(id).addEventListener('change', () => {
    window.api.saveSettings({
      breakOnRequest: $('bpReq').checked,
      breakOnResponse: $('bpRes').checked,
      autoSystemProxy: $('autoProxy').checked
    });
    if (id === 'bpReq' || id === 'bpRes') {
      updateBreakToggle();
      if (!$('bpReq').checked && !$('bpRes').checked) {
        setLog('断点已暂停：代理与抓包继续运行，已挂起的包仍可在拦截队列中修改、放行或丢弃。');
      } else if (!currentFilter()) {
        setLog('断点已开启且未填域名：将拦截全部 HTTP(S) 会话；处理不过来可点“暂停新拦截”，已挂起的包仍可裁决。');
      } else {
        setLog(`断点已开启：仅拦截与“${currentFilter()}”关联的请求/响应。`);
      }
    }
  });
});
$('port').addEventListener('change', () => {
  window.api.saveSettings({ port: Number($('port').value) || 8888 });
});

// ------------------------------------------------------------ 证书
function certDate(x) {
  if (!x) return '';
  const d = new Date(x);
  return isNaN(d) ? String(x) : d.toLocaleDateString('zh-CN');
}
function certText(c) {
  if (!c) return '未检测';
  const d = c.details || {};
  if (typeof d === 'string') return d;
  return [
    `主题：${d.subject || 'CN=PacketSpy Root CA'}`,
    `颁发者：${d.issuer || d.subject || ''}`,
    `指纹(SHA1)：${d.fingerprintSha1 || d.thumbprint || ''}`,
    `序列号：${d.serialNumber || d.serial || ''}`,
    (d.notBefore || d.notAfter) ? `有效期：${certDate(d.notBefore)} ~ ${certDate(d.notAfter)}` : ''
  ].filter(Boolean).join('\n');
}
function renderCert(c) {
  state.cert = c;
  const trusted = !!(c && c.trusted);
  $('certBanner').hidden = trusted;
  $('setCertPill').className = `pill ${trusted ? 'ok' : 'warn'}`;
  $('setCertPill').textContent = trusted ? '已信任' : '未信任';
  $('setCertInfo').textContent = certText(c);
  $('sideCertDot').className = `dot ${trusted ? 'ok' : 'warn'}`;
  $('sideCertText').textContent = trusted ? '证书已信任' : '证书未信任';
}
async function recheckCert() { renderCert(await window.api.certStatus()); }
$('certInstall').addEventListener('click', async () => {
  const r = await window.api.installCert();
  if (r && r.message) setLog(r.message);
});
$('certRecheck').addEventListener('click', recheckCert);
$('certFolder').addEventListener('click', () => window.api.openCertFolder());
$('setCertInstall').addEventListener('click', () => window.api.installCert());
$('setCertRecheck').addEventListener('click', recheckCert);
$('setCertManual').addEventListener('click', () => window.api.openCertInstaller());
$('setCertFolder').addEventListener('click', () => window.api.openCertFolder());

// ------------------------------------------------------------ 代理设置
async function refreshSys() {
  try {
    const s = await window.api.systemProxyStatus();
    const enabled = !!(s && (s.managed || s.proxyEnable));
    $('setSysState').innerHTML = enabled ? '<span class="v ok">已设置为本机代理</span>' : '<span class="v">未启用 / 已还原</span>';
    $('setSysServer').textContent = (s && s.proxyServer) || '—';
    if (s && s.defaultBypass) $('setBypass').textContent = s.defaultBypass;
  } catch { /* 忽略 */ }
}
$('btnProxySave').addEventListener('click', async () => {
  const port = Number($('setPort').value) || 8888;
  state.settings = await window.api.saveSettings({
    port,
    autoSystemProxy: $('setAutoProxy').checked,
    captureAll: $('setCaptureAll').checked
  });
  $('port').value = port;
  $('autoProxy').checked = $('setAutoProxy').checked;
  if (state.proxyRunning) {
    await window.api.stopProxy();
    const r = await window.api.startProxy(port);
    state.proxyRunning = !!(r && r.running);
    updateCaptureUi();
  }
  refreshSys();
  setLog('代理设置已保存');
});
$('btnProxyRestore').addEventListener('click', async () => {
  const r = await window.api.restoreSystemProxy();
  refreshSys();
  const rr = r && r.restoreResult;
  if (rr && rr.restored === false) {
    if (rr.reason === 'external-managed') {
      setLog('当前系统代理由其他代理软件管理，未覆盖；开始捕获时 PacketSpy 会临时接管并在停止后还原。');
    } else {
      setLog('没有发现 PacketSpy 代理残留或可还原的备份，系统代理无需还原。');
    }
  } else if (rr && rr.restored) {
    if (rr.source === 'safe-clean') setLog('已清理 PacketSpy 残留代理地址并关闭系统代理。');
    else if (rr.source === 'original') setLog('已按最近一次记录的原始配置还原系统代理。');
    else setLog('系统代理已还原。');
  } else {
    setLog('系统代理已还原');
  }
});
$('btnProxyRefresh').addEventListener('click', refreshSys);

// ------------------------------------------------------------ Npcap
$('setNpcapDownload').addEventListener('click', () => window.api.engineDownload());
$('btnNpcapDownload').addEventListener('click', () => window.api.engineDownload());
async function pickNpcap() {
  const r = await window.api.pickNpcap();
  if (r && r.message) setLog(r.message);
}
$('setNpcapPick').addEventListener('click', pickNpcap);
$('btnNpcapPick').addEventListener('click', pickNpcap);
async function pickDumpcap() {
  const r = await window.api.pickDumpcap();
  if (r && r.ok) {
    setLog(`已指定 dumpcap：${r.path}`);
    await refreshEngine();
    await loadInterfaces();
  }
}
$('setDumpcapPick').addEventListener('click', pickDumpcap);
$('btnDumpcapPick').addEventListener('click', pickDumpcap);
$('btnEngineRefresh').addEventListener('click', async () => { await refreshEngine(); await refreshNpcap(); await loadInterfaces(); });

// ------------------------------------------------------------ 更新中心（应用 + Npcap）
const updUi = { info: null, file: null, busy: false, snoozed: false };
const npUi = { info: null, file: null, busy: false, snoozed: false };

function fmtSize(bytes) {
  const n = Number(bytes) || 0;
  if (n >= 1024 * 1024) return `${(n / 1024 / 1024).toFixed(1)} MB`;
  if (n >= 1024) return `${(n / 1024).toFixed(0)} KB`;
  return `${n} B`;
}

function setBusy(btn, busy, busyText) {
  if (!btn) return;
  if (busy) {
    if (!btn.dataset.origin) btn.dataset.origin = btn.textContent;
    btn.disabled = true;
    if (busyText) btn.textContent = busyText;
  } else {
    btn.disabled = false;
    if (btn.dataset.origin) btn.textContent = btn.dataset.origin;
  }
}

function showProgress(ids, show) {
  ids.wrap.forEach((id) => { const el = $(id); if (el) el.hidden = !show; });
}
function paintProgress(barIds, textIds, p) {
  const pct = (p && typeof p.percent === 'number') ? p.percent : 0;
  barIds.forEach((id) => { const el = $(id); if (el) el.style.width = `${pct}%`; });

  let label;
  if (p && p.phase === 'verify') {
    label = '正在校验安装包完整性…';
  } else if (p && p.message && p.phase !== 'data') {
    // 连接 / 断线续传 / 换线路 / 校验等状态提示
    label = p.message;
  } else {
    label = p && p.total
      ? `${pct}% · ${fmtSize(p.received)} / ${fmtSize(p.total)}`
      : `${pct}%`;
    if (p && p.sourceLabel) label += ` · ${p.sourceLabel}`;
  }
  textIds.forEach((id) => { const el = $(id); if (el) el.textContent = label; });
}

/* ---------------- 应用自更新 ---------------- */

function renderAppUpdate(info, manual) {
  updUi.info = info || null;
  const cur = (info && info.current) || state.appVersion || '';
  if (cur) $('updCurrent').textContent = `v${cur}`;

  if (!info || info.reachable === false) {
    $('updState').className = 'pill warn';
    $('updState').textContent = '检查失败（网络）';
    $('updLatest').textContent = '未知';
    if (manual) setLog('更新检查失败：GitHub 直连与加速镜像均不可达，请检查网络或代理后重试。');
    return;
  }

  $('updLatest').textContent = info.latest ? `v${info.latest}` : '暂无 Release';
  const has = !!info.hasUpdate;
  const skipped = !!info.skipped;

  $('btnUpdRelease').hidden = !info.htmlUrl;
  $('btnUpdDownload2').hidden = !(has && info.asset);

  if (has && !skipped) {
    $('updState').className = 'pill warn';
    const size = info.asset ? ` · 安装包 ${fmtSize(info.asset.size)}` : '';
    const notes = String(info.notes || '').replace(/[#*`>-]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 140);
    $('appUpdateBanner').hidden = updUi.snoozed;
    $('btnUpdDownload').hidden = false;
    $('btnUpdInstall').hidden = true;
    $('appUpdateProgWrap').hidden = true;
    $('setUpdProgWrap').hidden = true;

    if (info.revision) {
      // 版本号相同但安装指纹与最新发布不一致：同版本补丁 / 重新打包。
      const diffText = info.manifestDiffCount
        ? `${info.manifestDiffCount} 个程序文件与官方最新清单不一致`
        : '安装文件哈希与官方清单不一致';
      $('updState').textContent = '发现同版本修订包';
      $('appUpdateTitle').textContent = `v${info.latest} 修订更新`;
      $('appUpdateSub').textContent = `版本号相同，但${diffText}，通常是同一版本推送了补丁或重新打包，建议重新下载覆盖安装。${size}`;
      $('updNotes').textContent = `当前版本号虽为 v${info.latest}，但安装指纹与官方最新发布不一致（可能在同一版本上发布了补丁）。可下载后静默覆盖安装，也可稍后处理。`;
      $('btnUpdDownload').textContent = '重新下载并安装';
      $('btnUpdDownload2').textContent = '重新下载并安装';
    } else {
      $('updState').textContent = `可更新到 v${info.latest}`;
      $('appUpdateTitle').textContent = `发现新版本 v${info.latest}`;
      $('appUpdateSub').textContent = `${notes || '点击下载并静默安装。'}${size}`;
      $('updNotes').textContent = notes || '发现新版本，可下载后静默安装，也可跳过或稍后提醒。';
      $('btnUpdDownload').textContent = '下载并安装';
      $('btnUpdDownload2').textContent = '下载并安装';
    }
  } else if (has && skipped) {
    $('updState').className = 'pill';
    $('updState').textContent = `已跳过 v${info.latest}`;
    $('appUpdateBanner').hidden = true;
    $('updNotes').textContent = `已设置为跳过 v${info.latest}；如需更新可点“检查更新”后手动下载。`;
  } else {
    $('updState').className = 'pill ok';
    $('updState').textContent = '已是最新';
    $('appUpdateBanner').hidden = true;
    $('updNotes').textContent = '当前已是 GitHub 上的最新正式版本。';
    if (manual) setLog('当前已是最新版本。');
  }
}

async function checkAppUpdate(manual) {
  setBusy($('btnUpdCheck'), true, '检查中…');
  try {
    // 手动检查时强制返回，即使用户之前跳过了该版本。
    const info = await window.api.checkAppUpdate(!!manual);
    renderAppUpdate(info, manual);
  } catch (e) {
    renderAppUpdate({ reachable: false }, manual);
  } finally {
    setBusy($('btnUpdCheck'), false);
  }
}

async function downloadAppUpdate() {
  if (updUi.busy) return;
  if (!updUi.info || !updUi.info.asset) {
    if (updUi.info && updUi.info.htmlUrl) window.api.openReleasePage(updUi.info.htmlUrl);
    return;
  }
  updUi.busy = true;
  updUi.file = null;
  $('btnUpdDownload').hidden = true;
  $('btnUpdDownload2').hidden = true;
  $('appUpdateProgWrap').hidden = false;
  $('setUpdProgWrap').hidden = false;
  paintProgress(['appUpdateBar', 'setUpdBar'], ['appUpdatePct', 'setUpdPct'], { percent: 0, phase: 'connect', message: '正在选择最快下载线路…' });
  setLog('开始下载新版本安装包（镜像 / 官方多线路，断线自动续传）…');
  const r = await window.api.downloadAppUpdate(updUi.info);
  updUi.busy = false;
  if (r && r.ok) {
    updUi.file = r.path;
    paintProgress(['appUpdateBar', 'setUpdBar'], ['appUpdatePct', 'setUpdPct'], { percent: 100 });
    $('btnUpdInstall').hidden = false;
    $('btnUpdInstall2').hidden = false;
    $('appUpdateSub').textContent = '下载完成，点“立即静默安装”后程序会自动关闭并完成升级（系统代理会先还原）。';
    setLog(`更新包已下载：${r.path}`);
  } else {
    $('appUpdateProgWrap').hidden = true;
    $('setUpdProgWrap').hidden = true;
    $('btnUpdDownload').hidden = false;
    $('btnUpdDownload2').hidden = false;
    setLog(`更新下载失败：${(r && r.message) || '未知错误'}`);
  }
}

async function installAppUpdate() {
  if (!updUi.file) return;
  setBusy($('btnUpdInstall'), true, '正在退出并安装…');
  setBusy($('btnUpdInstall2'), true, '正在退出并安装…');
  const r = await window.api.installAppUpdate(updUi.file);
  if (r && r.ok) {
    setLog('正在静默安装更新，程序即将关闭…');
  } else {
    setBusy($('btnUpdInstall'), false);
    setBusy($('btnUpdInstall2'), false);
    setLog(`安装失败：${(r && r.message) || '未知错误'}`);
  }
}

$('btnUpdCheck').addEventListener('click', () => checkAppUpdate(true));
$('btnUpdDownload').addEventListener('click', downloadAppUpdate);
$('btnUpdDownload2').addEventListener('click', downloadAppUpdate);
$('btnUpdInstall').addEventListener('click', installAppUpdate);
$('btnUpdInstall2').addEventListener('click', installAppUpdate);
$('btnUpdNotes').addEventListener('click', () => updUi.info && window.api.openReleasePage(updUi.info.htmlUrl));
$('btnUpdRelease').addEventListener('click', () => updUi.info && window.api.openReleasePage(updUi.info.htmlUrl));
$('btnUpdLater').addEventListener('click', () => { updUi.snoozed = true; $('appUpdateBanner').hidden = true; });
$('btnUpdSkip').addEventListener('click', async () => {
  const v = updUi.info && updUi.info.latest;
  if (v) await window.api.skipAppVersion(v);
  $('appUpdateBanner').hidden = true;
  $('updState').className = 'pill';
  $('updState').textContent = `已跳过 v${v || ''}`;
  setLog(`已跳过版本 v${v || ''}，可在“关于与更新”中手动检查。`);
});
if (window.api.onUpdateProgress) {
  window.api.onUpdateProgress((p) => paintProgress(['appUpdateBar', 'setUpdBar'], ['appUpdatePct', 'setUpdPct'], p));
}

/* ---------------- Npcap 检测 / 下载 / 安装 ---------------- */

function renderNpcap(info) {
  npUi.info = info || null;
  if (!info) return;

  $('npcapVersion').textContent = info.version
    ? `v${info.version}${info.versionSource === 'file' ? '（文件版本）' : ''}`
    : (info.installed ? '已安装（版本未知）' : '未检测到');
  $('npcapLatest').textContent = info.latest ? `v${info.latest}` : (info.reachable ? '未解析到' : '检测失败');

  const needInstall = !info.installed || !info.captureReady;
  const canUpdate = !!info.updateAvailable;
  const autoBtn = $('setNpcapAuto');

  if (needInstall) {
    autoBtn.hidden = false;
    autoBtn.textContent = info.latest ? `下载 Npcap v${info.latest}` : '下载 Npcap 安装包';
    $('npcapUpdateHint').textContent = '未检测到可用的 Npcap/wpcap 采集能力。可自动下载官方图形安装器，安装时请勾选 “Install Npcap in WinPcap API-compatible Mode”；在此之前 HTTP(S) 代理抓包仍可正常使用。';
  } else if (canUpdate) {
    autoBtn.hidden = false;
    autoBtn.textContent = `更新到 Npcap v${info.latest}`;
    $('npcapUpdateHint').textContent = `当前 v${info.version}，官网最新 v${info.latest}，建议更新。更新不会影响系统代理与已捕获数据。`;
  } else {
    autoBtn.hidden = true;
    $('npcapUpdateHint').textContent = info.latest
      ? `已是检测到的最新版本（v${info.latest}）。如网卡枚举异常，可重新运行安装包并勾选 WinPcap 兼容模式。`
      : '已检测到采集能力；未能联网核对最新版本，可打开官网确认。安装时请勾选 WinPcap API 兼容模式。';
  }

  // 顶部横幅：缺失或可更新，且未跳过/本次未推迟。
  let showBanner = false;
  if (!npUi.snoozed && !info.skipped) {
    if (needInstall) {
      $('npcapBannerTitle').textContent = '未检测到 Npcap 采集引擎';
      $('npcapBannerSub').textContent = '网卡流量捕获需要 Npcap。可自动下载官方图形安装器并由你完成安装；HTTP(S) 代理解密不受影响。';
      $('btnNpDownload').hidden = false;
      $('btnNpInstall').hidden = true;
      $('npcapProgWrap').hidden = true;
      showBanner = true;
    } else if (canUpdate) {
      $('npcapBannerTitle').textContent = `Npcap 有新版本 v${info.latest}`;
      $('npcapBannerSub').textContent = `当前 v${info.version}，可下载官方安装包并覆盖更新。`;
      $('btnNpDownload').hidden = false;
      $('btnNpInstall').hidden = true;
      $('npcapProgWrap').hidden = true;
      showBanner = true;
    }
  }
  $('npcapBanner').hidden = !showBanner;
}

async function refreshNpcap() {
  try {
    const info = await window.api.npcapCheck();
    renderNpcap(info);
    return info;
  } catch (e) {
    setLog(`Npcap 版本检测失败：${e.message || e}`);
    return null;
  }
}

async function npcapAutoAction() {
  // 已下载：同一按钮变为“启动安装向导”。
  if (npUi.file) {
    const r = await window.api.npcapLaunch(npUi.file);
    setLog((r && r.message) || (r && r.ok ? '已启动安装向导。' : '启动安装向导失败。'));
    if (r && r.ok) {
      $('npcapBanner').hidden = true;
      npUi.snoozed = true;
    }
    return;
  }
  if (npUi.busy) return;
  npUi.busy = true;
  $('btnNpDownload').hidden = true;
  $('setNpcapAuto').disabled = true;
  $('npcapProgWrap').hidden = false;
  $('setNpcapProgWrap').hidden = false;
  paintProgress(['npcapBar', 'setNpcapBar'], ['npcapPct', 'setNpcapPct'], { percent: 0 });
  setLog('正在从 npcap.com 下载官方安装包…');
  const r = await window.api.npcapDownload();
  npUi.busy = false;
  $('setNpcapAuto').disabled = false;
  if (r && r.ok) {
    npUi.file = r.path;
    paintProgress(['npcapBar', 'setNpcapBar'], ['npcapPct', 'setNpcapPct'], { percent: 100 });
    $('btnNpInstall').hidden = false;
    $('btnNpInstall').textContent = '启动安装向导';
    $('setNpcapAuto').textContent = '启动安装向导';
    $('npcapBannerSub').textContent = '下载完成，点“启动安装向导”，在 UAC 与图形界面中完成安装（建议勾选 WinPcap 兼容模式）。';
    setLog(`Npcap 安装包已下载：${r.path}`);
    // 直接拉起图形向导，用户仍需在 UAC/向导中确认。
    const lr = await window.api.npcapLaunch(r.path);
    if (lr && lr.message) setLog(lr.message);
  } else {
    $('npcapProgWrap').hidden = true;
    $('setNpcapProgWrap').hidden = true;
    $('btnNpDownload').hidden = false;
    if (r && r.code === 'no-url' && r.pageUrl) {
      window.api.npcapOpenPage();
    }
    setLog(`Npcap 下载失败：${(r && r.message) || '未知错误'}，已为你打开官网。`);
  }
}

$('btnNpDownload').addEventListener('click', npcapAutoAction);
$('btnNpInstall').addEventListener('click', npcapAutoAction);
$('setNpcapAuto').addEventListener('click', npcapAutoAction);
$('setNpcapCheck').addEventListener('click', async () => {
  setBusy($('setNpcapCheck'), true, '检测中…');
  await refreshNpcap();
  setBusy($('setNpcapCheck'), false);
});
$('btnNpPage').addEventListener('click', () => window.api.npcapOpenPage());
$('btnNpLater').addEventListener('click', () => { npUi.snoozed = true; $('npcapBanner').hidden = true; });
if (window.api.onNpcapProgress) {
  window.api.onNpcapProgress((p) => paintProgress(['npcapBar', 'setNpcapBar'], ['npcapPct', 'setNpcapPct'], p));
}

$('setOpenData').addEventListener('click', () => window.api.openCertFolder());

// ------------------------------------------------------------ 会话事件
window.api.onSession((s) => {
  state.sessions.set(s.id, s);
  pruneMap(state.sessions, 2400);
  scheduleListRender();
  if (state.selectedSession === s.id && state.detailKind === 'http' && !state.editingId) {
    clearTimeout(state.detailTimer);
    state.detailTimer = setTimeout(async () => {
      const d = await window.api.getSession(s.id);
      if (d && state.selectedSession === s.id && !state.editingId && state.detailKind === 'http') renderDetail(d);
    }, 200);
  }
});
window.api.onLog((t) => setLog(t));

// ------------------------------------------------------------ 启动
// ------------------------------------------------- WinDivert 网卡阻断
const wdState = {
  rules: [],
  running: false,
  elevated: false,
  available: true,
  filter: '',
  stats: null,
  dns: [],
  dnsLearn: false,
  blockDomains: [],
  dnsHijack: [],
  httpRules: []
};

function wdRuleLabel(r) {
  const dir = r.direction === 'in' ? '入站' : r.direction === 'both' ? '双向' : '出站';
  const proto = (r.proto || 'any').toUpperCase();
  const target = r.host || '*';
  const port = r.port ? `:${r.port}` : '';
  return `${dir} · ${proto} · ${target}${port}`;
}

function normalizeDomain(s) {
  return String(s || '').trim().toLowerCase()
    .replace(/^[a-z]+:\/\//, '')
    .replace(/[/?#].*$/, '')
    .replace(/:\d+$/, '')
    .replace(/^\.+|\.+$/g, '');
}

function utf8Bytes(s) {
  try { return new TextEncoder().encode(String(s)).length; } catch { return String(s).length; }
}

function renderWdRules() {
  const box = $('wdRuleList');
  if (!box) return;
  if (!wdState.rules.length) {
    box.innerHTML = '<div class="hint" style="padding:8px 2px">还没有规则。例如：出站 TCP 到某 IP/域名的 443 端口。</div>';
    return;
  }
  box.innerHTML = wdState.rules.map((r, i) => `
    <div class="wd-rule-row">
      <span class="wd-rule-text">${escapeHtml(wdRuleLabel(r))}</span>
      <button class="mini-btn" data-wd-del="${i}">删除</button>
    </div>`).join('');
}

function renderWdBlockDomains() {
  const box = $('wdBlockList');
  if (!box) return;
  box.innerHTML = wdState.blockDomains.length
    ? wdState.blockDomains.map((d, i) => `
      <span class="wd-chip">${escapeHtml(d)}<button class="wd-chip-x" data-block-del="${i}" title="删除">×</button></span>`).join('')
    : '<span class="hint">未配置域名阻断。</span>';
}

function renderWdHijack() {
  const box = $('wdHijackList');
  if (!box) return;
  box.innerHTML = wdState.dnsHijack.length
    ? wdState.dnsHijack.map((h, i) => `
      <span class="wd-chip">${escapeHtml(h.domain)} → ${escapeHtml(h.ip)}
        <button class="wd-chip-x" data-hijack-del="${i}" title="删除">×</button></span>`).join('')
    : '<span class="hint">未配置 DNS 劫持（hosts 式指向）。</span>';
}

function renderWdHttp() {
  const box = $('wdHttpList');
  if (!box) return;
  if (!wdState.httpRules.length) {
    box.innerHTML = '<span class="hint">未配置 HTTP 等长替换。</span>';
    return;
  }
  box.innerHTML = wdState.httpRules.map((h, i) => `
    <span class="wd-chip ${h.enabled === false ? 'off' : ''}">
      ${escapeHtml(h.name || `:${h.port || 80}`)}
      <code>${escapeHtml(h.find)}</code>→<code>${escapeHtml(h.replace)}</code>
      <button class="wd-chip-x" data-http-del="${i}" title="删除">×</button>
    </span>`).join('');
}

function renderWdDns() {
  const box = $('wdDnsList');
  if (!box) return;
  if (!wdState.dns.length) {
    box.innerHTML = '<span class="hint">暂无学习记录。开启“实时学习”并产生 DNS 访问后显示。</span>';
    return;
  }
  const shown = wdState.dns.slice(0, 200);
  box.innerHTML = shown.map((d) => `
    <div class="wd-dns-row">
      <span class="wd-dns-name">${escapeHtml(d.domain)}</span>
      <span class="wd-dns-ips">${(d.ips || []).map((ip) => `<code>${escapeHtml(ip)}</code>`).join(' ')}</span>
    </div>`).join('')
    + (wdState.dns.length > shown.length ? `<div class="hint">仅显示前 ${shown.length} 条，共 ${wdState.dns.length} 个域名。</div>` : '');
}

function renderWdStats() {
  const box = $('wdStats');
  if (!box) return;
  const s = wdState.stats;
  if (!wdState.running || !s) { box.innerHTML = ''; return; }
  const items = [
    ['接收', s.recv || 0],
    ['回注', s.reinject || 0],
    ['丢弃', s.dropped || 0],
    ['DNS 阻断', s.dnsBlocked || 0],
    ['DNS 劫持', s.dnsHijacked || 0],
    ['DNS 学习', s.dnsLearned || 0],
    ['HTTP 替换', s.httpReplaced || 0]
  ];
  box.innerHTML = items.map(([k, v]) => `<span class="wd-stat"><b>${v}</b>${k}</span>`).join('');
}

function renderWd() {
  const admin = $('wdAdminPill');
  const run = $('wdRunPill');
  if (admin) {
    admin.textContent = wdState.elevated ? '管理员权限' : '需要管理员';
    admin.className = `pill ${wdState.elevated ? 'ok' : 'warn'}`;
  }
  if (run) {
    run.textContent = wdState.running ? '网卡引擎运行中' : '未运行';
    run.className = `pill ${wdState.running ? 'danger' : 'ok'}`;
  }
  const start = $('btnWdStart');
  const stop = $('btnWdStop');
  const elev = $('btnWdElevate');
  if (start) start.hidden = wdState.running || !wdState.elevated;
  if (stop) stop.hidden = !wdState.running;
  if (elev) elev.hidden = wdState.elevated || wdState.running;
  const fp = $('wdFilterPreview');
  if (fp) fp.textContent = wdState.running && wdState.filter ? `过滤器：${wdState.filter}` : '';
  const learn = $('wdDnsLearn');
  if (learn && document.activeElement !== learn) learn.checked = !!wdState.dnsLearn;
  renderWdRules();
  renderWdBlockDomains();
  renderWdHijack();
  renderWdHttp();
  renderWdDns();
  renderWdStats();
}

async function refreshWd() {
  try {
    const s = await window.api.wdStatus();
    wdState.elevated = !!s.elevated;
    wdState.available = s.available !== false;
    wdState.running = !!s.running;
    wdState.filter = s.filter || '';
    wdState.stats = s.stats || null;
    wdState.dns = Array.isArray(s.dns) ? s.dns : [];
    wdState.dnsLearn = !!s.dnsLearn;
    wdState.blockDomains = Array.isArray(s.blockDomains) ? s.blockDomains : [];
    wdState.dnsHijack = Array.isArray(s.dnsHijack) ? s.dnsHijack : [];
    wdState.httpRules = Array.isArray(s.httpRules) ? s.httpRules : [];
    if (!wdState.rules.length && Array.isArray(s.savedRules)) wdState.rules = s.savedRules;
    renderWd();
    if (!wdState.available) setWdMsg('未找到 WinDivert 运行文件，请重新安装最新版安装包。');
  } catch (e) {
    setWdMsg(`状态获取失败：${e.message || e}`);
  }
}

function setWdMsg(t) {
  const el = $('wdMsg');
  if (el) el.textContent = t || '';
}

function openWdModal() {
  $('wdModal').hidden = false;
  setWdMsg('');
  refreshWd();
}

$('btnWd').addEventListener('click', openWdModal);
$('btnWdClose').addEventListener('click', () => { $('wdModal').hidden = true; });
$('wdModal').addEventListener('click', (e) => { if (e.target === $('wdModal')) $('wdModal').hidden = true; });

// ---- IP/端口阻断规则 ----
$('btnWdAdd').addEventListener('click', () => {
  const host = $('wdHost').value.trim();
  const portRaw = $('wdPort').value.trim();
  const port = portRaw ? Number(portRaw) : null;
  if (!host && !port) { setWdMsg('请至少填写目标地址或端口，避免添加会断开全部网络的宽规则。'); return; }
  if (port != null && (!Number.isInteger(port) || port < 1 || port > 65535)) { setWdMsg('端口需为 1–65535 的整数。'); return; }
  const proto = $('wdProto').value;
  if (port != null && proto !== 'tcp' && proto !== 'udp') { setWdMsg('按端口阻断时协议请选择 TCP 或 UDP。'); return; }
  wdState.rules.push({ id: `r${Date.now()}${Math.floor(Math.random() * 1e3)}`, direction: $('wdDirection').value, proto, host, port });
  $('wdHost').value = '';
  $('wdPort').value = '';
  setWdMsg('');
  renderWdRules();
});

$('wdRuleList').addEventListener('click', (e) => {
  const btn = e.target.closest('[data-wd-del]');
  if (!btn) return;
  wdState.rules.splice(Number(btn.dataset.wdDel), 1);
  renderWdRules();
});

// ---- DNS 域名阻断 ----
function addBlockDomain() {
  const d = normalizeDomain($('wdBlockDomain').value);
  if (!d || !d.includes('.')) { setWdMsg('请输入合法域名，如 ads.example.com。'); return; }
  if (wdState.blockDomains.includes(d)) { setWdMsg('该域名已在阻断列表。'); return; }
  wdState.blockDomains.push(d);
  $('wdBlockDomain').value = '';
  setWdMsg('');
  renderWdBlockDomains();
}
$('btnWdBlockAdd').addEventListener('click', addBlockDomain);
$('wdBlockList').addEventListener('click', (e) => {
  const b = e.target.closest('[data-block-del]');
  if (!b) return;
  wdState.blockDomains.splice(Number(b.dataset.blockDel), 1);
  renderWdBlockDomains();
});

// ---- DNS 劫持 ----
function addHijack() {
  const domain = normalizeDomain($('wdHijackDomain').value);
  const ip = $('wdHijackIp').value.trim();
  if (!domain || !domain.includes('.')) { setWdMsg('请输入合法的劫持域名。'); return; }
  if (!/^(\d{1,3}\.){3}\d{1,3}$/.test(ip) || ip.split('.').some((n) => +n > 255)) {
    setWdMsg('请输入合法的 IPv4 地址。'); return;
  }
  wdState.dnsHijack = wdState.dnsHijack.filter((h) => h.domain !== domain);
  wdState.dnsHijack.push({ domain, ip });
  $('wdHijackDomain').value = '';
  $('wdHijackIp').value = '';
  setWdMsg('');
  renderWdHijack();
}
$('btnWdHijackAdd').addEventListener('click', addHijack);
$('wdHijackList').addEventListener('click', (e) => {
  const b = e.target.closest('[data-hijack-del]');
  if (!b) return;
  wdState.dnsHijack.splice(Number(b.dataset.hijackDel), 1);
  renderWdHijack();
});

// ---- HTTP 等长替换 ----
function addHttpRule() {
  const name = $('wdHttpName').value.trim();
  const port = Number($('wdHttpPort').value) || 80;
  const find = $('wdHttpFind').value;
  const replace = $('wdHttpReplace').value;
  if (!find) { setWdMsg('HTTP 替换的“查找文本”不能为空。'); return; }
  if (utf8Bytes(find) !== utf8Bytes(replace)) {
    setWdMsg(`查找与替换必须 UTF-8 字节等长（当前 ${utf8Bytes(find)} / ${utf8Bytes(replace)} 字节）。变长修改请用 HTTP 断点。`);
    return;
  }
  wdState.httpRules.push({
    id: `h${Date.now()}${Math.floor(Math.random() * 1e3)}`,
    name: name || `:${port}`, port, find, replace, enabled: true
  });
  $('wdHttpName').value = '';
  $('wdHttpFind').value = '';
  $('wdHttpReplace').value = '';
  setWdMsg('');
  renderWdHttp();
}
$('btnWdHttpAdd').addEventListener('click', addHttpRule);
$('wdHttpList').addEventListener('click', (e) => {
  const b = e.target.closest('[data-http-del]');
  if (!b) return;
  wdState.httpRules.splice(Number(b.dataset.httpDel), 1);
  renderWdHttp();
});

$('btnWdClearDns').addEventListener('click', async () => {
  wdState.dns = [];
  renderWdDns();
  try { await window.api.wdClearDns(); } catch { /* ignore */ }
});

$('wdDnsLearn').addEventListener('change', (e) => { wdState.dnsLearn = e.target.checked; });

// 回车快捷添加
[['wdBlockDomain', addBlockDomain], ['wdHijackIp', addHijack], ['wdHttpReplace', addHttpRule]].forEach(([id, fn]) => {
  const el = $(id);
  if (el) el.addEventListener('keydown', (ev) => { if (ev.key === 'Enter') fn(); });
});

function wdHasAnyCapability() {
  return wdState.rules.length
    || wdState.blockDomains.length
    || wdState.dnsHijack.length
    || wdState.httpRules.length
    || wdState.dnsLearn;
}

$('btnWdStart').addEventListener('click', async () => {
  if (!wdHasAnyCapability()) {
    setWdMsg('请至少启用一项：IP/端口阻断、域名阻断、DNS 学习、DNS 劫持或 HTTP 替换。');
    return;
  }
  for (const h of wdState.httpRules) {
    if (h.enabled !== false && utf8Bytes(h.find) !== utf8Bytes(h.replace)) {
      setWdMsg(`HTTP 规则“${h.name}”查找/替换不等长，请删除或修正。`);
      return;
    }
  }
  setWdMsg('正在加载驱动并启动网卡引擎…');
  const payload = {
    rules: wdState.rules,
    dnsLearn: wdState.dnsLearn,
    blockDomains: wdState.blockDomains,
    dnsHijack: wdState.dnsHijack,
    httpRules: wdState.httpRules
  };
  const r = await window.api.wdStart(payload);
  if (r && r.ok) {
    wdState.running = !!r.running;
    wdState.filter = r.filter || '';
    if (r.status) {
      wdState.dns = r.status.dns || wdState.dns;
      wdState.stats = r.status.stats || null;
    }
    setWdMsg(r.running ? '网卡引擎已生效，可随时停止恢复网络。' : '配置已保存（当前无匹配流量）。');
  } else if (r && r.code === 'elevation') {
    wdState.elevated = false;
    setWdMsg(r.message || '需要管理员权限。');
  } else {
    setWdMsg(`启动失败：${(r && r.message) || '未知错误'}`);
  }
  renderWd();
});

$('btnWdStop').addEventListener('click', async () => {
  const r = await window.api.wdStop();
  wdState.running = false;
  wdState.filter = '';
  wdState.stats = null;
  setWdMsg(r && r.ok ? '已停止，网络恢复。' : `停止异常：${(r && r.message) || ''}`);
  renderWd();
});

$('btnWdElevate').addEventListener('click', async () => {
  setWdMsg('将保存当前状态、还原系统代理，并以管理员身份重启；请在 UAC 弹窗点“是”。');
  try { await window.api.wdElevate(); } catch { /* 应用即将退出 */ }
});

if (window.api.onWdLog) window.api.onWdLog((t) => { setLog(t); setWdMsg(t); });
if (window.api.onWdStats) window.api.onWdStats((s) => { wdState.stats = s; renderWdStats(); });
if (window.api.onWdDns) window.api.onWdDns((items) => { wdState.dns = items || []; renderWdDns(); });
if (window.api.onWdCrashed) window.api.onWdCrashed(() => {
  wdState.running = false;
  wdState.stats = null;
  setWdMsg('网卡引擎进程已退出，过滤器已由系统回收，网络不受残留影响。可重新启动。');
  renderWd();
});

(async function init() {
  try {
    const info = await window.api.init();
    state.settings = info.settings || {};
    state.cert = info.cert;
    state.engine = info.engine;
    $('setVersion').textContent = `v${info.version || '0.4.0'}`;
    state.appVersion = info.version || '';
    $('updCurrent').textContent = `v${info.version || ''}`;

    const s = state.settings;
    const appPrefs = { ...DEFAULT_APP, ...(s.appearance || {}) };
    // 按需求：升级后首次进入默认让明暗主题与强调色跟随系统；仅迁移一次，之后尊重手动选择。
    if (!appPrefs.followSystemMigrated) {
      appPrefs.theme = 'system';
      appPrefs.accent = 'system';
      appPrefs.followSystemMigrated = true;
      s.appearance = appPrefs;
      window.api.saveSettings({ appearance: { ...appPrefs } }).catch(() => {});
    }
    state.appearance = appPrefs;
    try { state.systemAccent = await window.api.getSystemAccent(); } catch { /* 忽略 */ }
    applyAppearance(state.appearance);
    if (window.api.onAccentChanged) {
      window.api.onAccentChanged((c) => {
        state.systemAccent = c;
        if (state.appearance.accent === 'system') applyAppearance(state.appearance);
      });
    }

    $('port').value = s.port || 8888;
    $('setPort').value = s.port || 8888;
    $('autoProxy').checked = s.autoSystemProxy !== false;
    $('setAutoProxy').checked = s.autoSystemProxy !== false;
    $('setCaptureAll').checked = !!s.captureAll;
    $('bpReq').checked = !!s.breakOnRequest;
    $('bpRes').checked = !!s.breakOnResponse;
    $('filter').value = s.breakFilter || '';
    applyWindowPrefs({ alwaysOnTop: !!s.alwaysOnTop, compactMode: !!s.compactMode });
    updateBreakToggle();
    updateChannels();

    renderCert(info.cert);
    renderSessionList();
    flushPackets();
    updateCaptureUi();
    refreshEngine();
    refreshNpcap().catch(() => {});
    loadInterfaces();
    refreshSys();

    // 启动后静默检查应用更新与 Npcap 版本；网络失败不打扰，仅在设置页体现。
    setTimeout(() => { checkAppUpdate(false).catch(() => {}); }, 2600);

    const sessions = await window.api.listSessions();
    (sessions || []).forEach((x) => state.sessions.set(x.id, x));
    renderSessionList();

    const pkts = await window.api.snifferList();
    (pkts || []).forEach((p) => state.packets.set(p.id, p));
    flushPackets();

    if (info.wd) {
      // 统一走 refreshWd，确保 DNS/HTTP/计数等 v0.6.0 字段一并同步。
      refreshWd().catch(() => {});
    }
    if (info.proxyRecovery && info.proxyRecovery.recovered) {
      const reason = info.proxyRecovery.reason;
      if (reason === 'orphan-residue' || info.proxyRecovery.source === 'safe-clean') {
        setLog('检测到上次异常退出后残留的本地代理地址，已清理并恢复系统代理设置。');
      } else {
        setLog('检测到上次程序异常退出后系统代理未还原，已自动恢复你原来的代理设置。');
      }
    } else {
      setLog('就绪：点“开始捕获”同时启动代理解密与 wpcap 网卡采集');
    }
  } catch (e) {
    setLog(`初始化失败：${e.message || e}`);
  }
})();
