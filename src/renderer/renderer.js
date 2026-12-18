/**
 * renderer.js —— 渲染进程逻辑
 * 代理会话/拦截改包、网卡报文（节流渲染）、抓包引擎、设置与首启向导。
 */

const $ = (id) => document.getElementById(id);

const state = {
  sessions: new Map(),
  selectedId: null,
  pending: new Map(),
  tab: 'overview',
  proxyRunning: false,
  trusted: false,
  viewMode: { reqBody: 'text', resBody: 'text' },
  traffic: { up: 0, down: 0 },
  settings: {}
};

const sniff = {
  packets: new Map(),
  selectedId: null,
  running: false,
  ifaces: [],
  ifacesLoaded: false,
  engine: null,
  dirty: false,
  flushTimer: null
};

const RENDER_PACKET_LIMIT = 800; // DOM 最多保留的报文行数（数据层最多 5000）

// ------------------------------------------------------------ 工具

function fmtSize(n) {
  if (!n) return '0 B';
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(2)} MB`;
}

function fmtMs(ms) {
  if (!ms) return '—';
  return ms < 1000 ? `${ms} ms` : `${(ms / 1000).toFixed(2)} s`;
}

function methodClass(m) {
  return { GET: 'm-get', POST: 'm-post', PUT: 'm-put', DELETE: 'm-delete' }[m] || 'm-other';
}

function statusClass(code) {
  if (!code) return 's-0';
  if (code < 300) return 's-2';
  if (code < 400) return 's-3';
  if (code < 500) return 's-4';
  return 's-5';
}

function escapeHtml(s) {
  return String(s == null ? '' : s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function hexView(hex) {
  if (!hex) return '';
  const bytes = hex.match(/.{2}/g) || [];
  const lines = [];
  for (let i = 0; i < bytes.length; i += 16) {
    const slice = bytes.slice(i, i + 16);
    const off = i.toString(16).padStart(8, '0');
    const h = slice.join(' ');
    const asc = slice.map((b) => {
      const c = parseInt(b, 16);
      return c >= 32 && c < 127 ? String.fromCharCode(c) : '.';
    }).join('');
    lines.push(`${off}  ${h.padEnd(48)}  ${asc}`);
  }
  return lines.join('\n');
}

function tryPrettyJson(text) {
  try {
    return JSON.stringify(JSON.parse(text), null, 2);
  } catch {
    return null;
  }
}

function fmtTime(iso) {
  const d = new Date(iso);
  const p = (n, l = 2) => String(n).padStart(l, '0');
  return `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}.${p(d.getMilliseconds(), 3)}`;
}

function addrPort(addr, port) {
  return port ? `${addr}:${port}` : addr;
}

function log(msg) {
  if (msg) $('logLine').textContent = msg;
}

function setPill(el, text, cls) {
  if (!el) return;
  el.textContent = text;
  el.className = `state-pill ${cls || 'muted'}`;
}

// ------------------------------------------------------------ 导航

function switchView(name) {
  document.querySelectorAll('.nav-btn').forEach((b) =>
    b.classList.toggle('active', b.dataset.view === name));
  $('viewMitm').hidden = name !== 'mitm';
  $('viewSniffer').hidden = name !== 'sniffer';
  $('viewEngine').hidden = name !== 'engine';
  $('viewSettings').hidden = name !== 'settings';

  if (name === 'engine') refreshEngine();
  if (name === 'settings') refreshSettings();
  if (name === 'sniffer' && !sniff.ifacesLoaded) loadInterfaces();
}

// ------------------------------------------------------------ 网卡报文（节流）

function packetRowHtml(p) {
  const selectedCls = sniff.selectedId === p.id ? ' selected' : '';
  const flags = (p.flags || []).join(' ');
  return `<tr data-pid="${p.id}" class="${selectedCls}">
    <td class="size-cell">${p.seq}</td>
    <td class="size-cell">${fmtTime(p.time)}</td>
    <td><span class="method m-other">${escapeHtml(p.protocol)}</span></td>
    <td class="path-cell">${escapeHtml(addrPort(p.src, p.srcPort))}</td>
    <td class="path-cell">${escapeHtml(addrPort(p.dst, p.dstPort))}</td>
    <td class="size-cell">${p.length}</td>
    <td class="size-cell">${escapeHtml(flags)}</td>
  </tr>`;
}

function flushPackets() {
  sniff.dirty = false;
  const tbody = $('packetRows');
  const panel = $('sniffPanel');
  const rows = [...sniff.packets.values()].sort((a, b) => a.seq - b.seq);
  const visible = rows.slice(-RENDER_PACKET_LIMIT);

  const nearBottom = panel
    ? panel.scrollHeight - panel.scrollTop - panel.clientHeight < 80
    : true;

  if (!visible.length) {
    tbody.innerHTML = '<tr class="empty-row"><td colspan="7">暂无报文 —— 选择网卡并点击「开始嗅探」</td></tr>';
  } else {
    tbody.innerHTML = visible.map(packetRowHtml).join('');
  }
  $('statPackets').textContent = `报文 ${sniff.packets.size}`;

  if (nearBottom && panel) panel.scrollTop = panel.scrollHeight;
}

function schedulePacketFlush() {
  sniff.dirty = true;
  if (sniff.flushTimer) return;
  sniff.flushTimer = setInterval(() => {
    if (sniff.dirty) flushPackets();
  }, 150);
}

async function selectPacket(id) {
  sniff.selectedId = id;
  flushPackets();
  const detail = await api.snifferDetail(id);
  if (!detail) return;
  const hex = hexView(detail.hex);
  const summary = `协议 ${detail.protocol}　${addrPort(detail.src, detail.srcPort)} → ${addrPort(detail.dst, detail.dstPort)}　长度 ${detail.length}　载荷 ${detail.payloadLen} 字节`;
  $('packetBody').innerHTML = `<div class="meta-grid" style="margin-bottom:12px">
      <div class="meta-item"><div class="k">摘要</div><div class="v">${escapeHtml(summary)}</div></div>
    </div>
    <pre class="body-view">${escapeHtml(hex) || '无可显示字节'}</pre>`;
}

async function loadInterfaces() {
  try {
    const ifaces = await api.snifferInterfaces();
    sniff.ifaces = ifaces || [];
    sniff.ifacesLoaded = true;
    $('ifaceSelect').innerHTML = sniff.ifaces.length
      ? sniff.ifaces.map((i) => `<option value="${i.index}">${escapeHtml(i.description || i.name)}</option>`).join('')
      : '<option value="">未检测到网卡/引擎</option>';
  } catch (e) {
    $('ifaceSelect').innerHTML = '<option value="">网卡检测失败</option>';
  }
}

// ------------------------------------------------------------ 会话列表

function rowHtml(s) {
  const pendingCls = state.pending.has(s.id) ? ' pending' : '';
  const selectedCls = state.selectedId === s.id ? ' selected' : '';
  const status = s.statusCode
    ? `<span class="status ${statusClass(s.statusCode)}">${s.statusCode}</span>`
    : '<span class="status s-0">—</span>';
  return `<tr data-id="${s.id}" class="${pendingCls}${selectedCls}">
    <td class="size-cell">${s.seq}</td>
    <td><span class="method ${methodClass(s.method)}">${escapeHtml(s.method)}</span></td>
    <td>${escapeHtml(s.host)}</td>
    <td class="path-cell">${escapeHtml(s.path)}</td>
    <td>${status}</td>
    <td>${escapeHtml(s.resType)}</td>
    <td class="size-cell">${fmtSize(s.sizeReq)}</td>
    <td class="size-cell">${fmtSize(s.sizeRes)}</td>
    <td class="time-cell">${fmtMs(s.durationMs)}</td>
  </tr>`;
}

function renderList() {
  const filter = $('filter').value.trim().toLowerCase();
  const rows = [...state.sessions.values()]
    .filter((s) => !filter || s.url.toLowerCase().includes(filter) || s.host.toLowerCase().includes(filter))
    .sort((a, b) => a.seq - b.seq);

  const tbody = $('sessionRows');
  if (!rows.length) {
    tbody.innerHTML = '<tr class="empty-row"><td colspan="9">暂无流量 —— 启动代理并将系统代理指向对应端口</td></tr>';
  } else {
    tbody.innerHTML = rows.map(rowHtml).join('');
  }

  const up = [...state.sessions.values()].reduce((a, s) => a + s.sizeReq, 0);
  const down = [...state.sessions.values()].reduce((a, s) => a + s.sizeRes, 0);
  $('statCount').textContent = `会话 ${state.sessions.size}`;
  $('statTraffic').textContent = `上行 ${fmtSize(up)} · 下行 ${fmtSize(down)}`;
  $('statPending').textContent = `待拦截 ${state.pending.size}`;
}

// ------------------------------------------------------------ 会话详情

function headersHtml(headers) {
  if (!headers || !headers.length) return '<div class="placeholder">无请求头</div>';
  const rows = headers.map((h) => `<tr>
    <td class="k">${escapeHtml(h.k)}</td>
    <td class="v">${escapeHtml(h.v)}</td>
  </tr>`).join('');
  return `<table class="kv-table">${rows}</table>`;
}

function bodyToolbar(kind) {
  const modes = ['text', 'json', 'hex'];
  const label = { text: '文本', json: 'JSON 美化', hex: '十六进制' };
  const btns = modes.map((m) => {
    const active = state.viewMode[kind] === m ? ' active' : '';
    return `<button class="mini-btn${active}" data-kind="${kind}" data-mode="${m}">${label[m]}</button>`;
  }).join('');
  const editable = state.pending.has(state.selectedId);
  return `<div class="body-toolbar">${btns}${editable ? '<span style="color:var(--purple);font-size:12px">编辑后放行将提交修改内容</span>' : ''}</div>`;
}

function bodyView(kind, detail) {
  const bodyText = kind === 'reqBody' ? detail.reqBodyText : detail.resBodyText;
  const bodyHex = kind === 'reqBody' ? detail.reqBodyHex : detail.resBodyHex;
  const mode = state.viewMode[kind];

  if (!bodyText && !bodyHex) return '<div class="placeholder">无消息体</div>';

  if (state.pending.has(state.selectedId)) {
    return `<textarea class="body-edit" id="${kind}Edit">${escapeHtml(bodyText)}</textarea>`;
  }

  let content = bodyText;
  if (mode === 'json') {
    content = tryPrettyJson(bodyText) || bodyText;
  } else if (mode === 'hex') {
    content = hexView(bodyHex);
  }
  return `<pre class="body-view">${escapeHtml(content)}</pre>`;
}

function renderDetail(detail) {
  const box = $('detailBody');
  const tab = state.tab;

  if (tab === 'overview') {
    box.innerHTML = `<div class="meta-grid">
      <div class="meta-item"><div class="k">请求方法</div><div class="v">${escapeHtml(detail.method)}</div></div>
      <div class="meta-item"><div class="k">请求 URL</div><div class="v">${escapeHtml(detail.url)}</div></div>
      <div class="meta-item"><div class="k">主机</div><div class="v">${escapeHtml(detail.host)}</div></div>
      <div class="meta-item"><div class="k">路径</div><div class="v">${escapeHtml(detail.path)}</div></div>
      <div class="meta-item"><div class="k">状态码</div><div class="v">${detail.statusCode || '—'} ${escapeHtml(detail.statusMessage)}</div></div>
      <div class="meta-item"><div class="k">加密</div><div class="v">${detail.encrypted ? 'HTTPS（已解密）' : 'HTTP'}</div></div>
      <div class="meta-item"><div class="k">请求大小</div><div class="v">${fmtSize(detail.sizeReq)}</div></div>
      <div class="meta-item"><div class="k">响应大小</div><div class="v">${fmtSize(detail.sizeRes)}</div></div>
      <div class="meta-item"><div class="k">耗时</div><div class="v">${fmtMs(detail.durationMs)}</div></div>
      <div class="meta-item"><div class="k">状态</div><div class="v">${escapeHtml(detail.state)}${detail.error ? ' · ' + escapeHtml(detail.error) : ''}</div></div>
    </div>`;
    return;
  }

  if (tab === 'reqHeaders' || tab === 'resHeaders') {
    const editable = state.pending.has(state.selectedId);
    const list = tab === 'reqHeaders' ? detail.reqHeaders : detail.resHeaders;
    if (editable) {
      const text = list.map((h) => `${h.k}: ${h.v}`).join('\n');
      const id = tab === 'reqHeaders' ? 'reqHeadersEdit' : 'resHeadersEdit';
      box.innerHTML = `<textarea class="headers-edit" id="${id}">${escapeHtml(text)}</textarea>`;
    } else {
      box.innerHTML = headersHtml(list);
    }
    return;
  }

  if (tab === 'reqBody' || tab === 'resBody') {
    box.innerHTML = bodyToolbar(tab) + bodyView(tab, detail);
  }
}

async function selectSession(id) {
  state.selectedId = id;
  renderList();
  const detail = await api.getSession(id);
  if (!detail) return;
  if (state.pending.has(id)) {
    showInterceptBar(state.pending.get(id).stage);
  } else {
    $('interceptBar').hidden = true;
  }
  renderDetail(detail);
}

// ------------------------------------------------------------ 拦截

function showInterceptBar(stage) {
  $('interceptBar').hidden = false;
  $('interceptTitle').textContent = stage === 'request' ? '请求已挂起，等待处理' : '响应已挂起，等待处理';
}

function parseHeaderText(text) {
  const out = [];
  for (const line of text.split('\n')) {
    const i = line.indexOf(':');
    if (i > 0) out.push({ k: line.slice(0, i).trim(), v: line.slice(i + 1).trim() });
  }
  return out;
}

async function resolveForward() {
  const id = state.selectedId;
  const pending = state.pending.get(id);
  if (!pending) return;

  const decision = { action: 'forward' };
  if (pending.stage === 'request') {
    const headersEl = $('reqHeadersEdit');
    const bodyEl = $('reqBodyEdit');
    const req = {};
    if (headersEl) req.headers = parseHeaderText(headersEl.value);
    if (bodyEl) req.body = bodyEl.value;
    decision.request = req;
  } else {
    const headersEl = $('resHeadersEdit');
    const bodyEl = $('resBodyEdit');
    const res = {};
    if (headersEl) res.headers = parseHeaderText(headersEl.value);
    if (bodyEl) res.body = bodyEl.value;
    decision.response = res;
  }
  await api.resolveIntercept(id, decision);
  state.pending.delete(id);
  $('interceptBar').hidden = true;
  renderList();
}

async function resolveDrop() {
  const id = state.selectedId;
  await api.resolveIntercept(id, { action: 'drop' });
  state.pending.delete(id);
  $('interceptBar').hidden = true;
  renderList();
}

// ------------------------------------------------------------ 证书

function certText(details) {
  if (!details) return '证书尚未生成。';
  return `主题: ${details.subject}\n颁发者: ${details.issuer}\n序列号: ${details.serialNumber}\n` +
    `SHA1 指纹: ${details.fingerprintSha1}\n生效时间: ${details.notBefore}\n到期时间: ${details.notAfter}`;
}

function renderCert(trusted, details) {
  state.trusted = !!trusted;
  $('certBanner').hidden = state.trusted;

  const text = certText(details);
  $('certInfo').textContent = text;
  $('setCertInfo').textContent = text;

  const pill = $('setCertPill');
  if (trusted) setPill(pill, '已信任', 'ok');
  else setPill(pill, '未信任', 'warn');
}

function showCertDetail(detail) {
  const has = !!(detail && String(detail).trim());
  $('setCertDetailWrap').hidden = !has;
  $('certModalDetailWrap').hidden = !has;
  if (has) {
    $('setCertDetail').textContent = detail;
    $('certModalDetail').textContent = detail;
  }
}

async function doInstallCert() {
  const res = await api.installCert();
  const st = await api.certStatus();
  renderCert(st.trusted, st.details);

  if (res.ok) {
    $('certModal').hidden = true;
    showCertDetail('');
    log(res.message || '根证书已安装。');
    return;
  }

  log(res.message || '证书安装未完成。');
  showCertDetail(res.detail || '');
  // 弹出干净的中文指引；底层 certutil 文本折叠在“安装诊断信息”里，不再刷屏。
  $('certModal').hidden = false;
}

// ------------------------------------------------------------ 抓包引擎

function triState(el, value, yesText, noText, unknownText) {
  if (value === true) { el.textContent = yesText; el.className = 'v ok'; }
  else if (value === false) { el.textContent = noText; el.className = 'v warn'; }
  else { el.textContent = unknownText; el.className = 'v'; }
}

async function refreshEngine() {
  let s;
  try {
    s = await api.engineStatus();
  } catch {
    return;
  }
  sniff.engine = s;

  // 代理 / 证书通道
  if (state.trusted) setPill($('engProxyState'), '证书已信任', 'ok');
  else setPill($('engProxyState'), '证书未安装', 'warn');

  // Npcap
  const npcapOk = !!(s.npcap && s.npcap.installed) || s.npcapService === true;
  if (npcapOk) setPill($('engNpcapState'), '已检测到 Npcap', 'ok');
  else setPill($('engNpcapState'), '未安装（图形向导）', 'warn');

  // PacketSpyCap
  const ps = s.pscap || {};
  if (ps.serviceRunning) setPill($('engPsState'), '驱动运行中', 'ok');
  else if (ps.readerExists) setPill($('engPsState'), '读取器就绪，驱动未运行', 'warn');
  else setPill($('engPsState'), '未安装', 'muted');

  triState($('engTsState'), s.system ? s.system.testsigning : null, '已开启 testsigning', '未开启', '未知（需管理员读取）');
  triState($('engSbState'), s.system ? s.system.secureBoot : null, '开启（需关闭）', '已关闭', '未知');
  $('engReaderState').textContent = ps.readerExists ? 'packetspy-reader.exe 存在' : '未找到读取器';
  $('engReaderState').className = ps.readerExists ? 'v ok' : 'v warn';

  // 网卡页提示
  const ready = s.anyInstalled || npcapOk;
  $('sniffEngineHint').hidden = !!ready;
  $('sniffHintText').textContent = ready
    ? '已检测到可用捕获引擎。'
    : '未检测到 Npcap 或 PacketSpyCap。可前往“抓包引擎”安装，或仅使用“证书 + 代理”捕获 HTTP/HTTPS。';

  if (ready && !sniff.ifacesLoaded) loadInterfaces();
}

let npcapPollTimer = null;
function pollEngineForNpcap() {
  if (npcapPollTimer) clearInterval(npcapPollTimer);
  let tries = 0;
  npcapPollTimer = setInterval(async () => {
    tries += 1;
    const s = await api.engineStatus();
    const ok = (s.npcap && s.npcap.installed) || s.npcapService === true || (s.pscap && s.pscap.available);
    if (ok || tries > 80) {
      clearInterval(npcapPollTimer);
      npcapPollTimer = null;
    }
    refreshEngine();
  }, 3000);
}

// ------------------------------------------------------------ 设置

async function refreshSettings() {
  const [sys, bypass, st] = await Promise.all([
    api.systemProxyStatus().catch(() => null),
    api.defaultBypass().catch(() => ''),
    api.certStatus().catch(() => null)
  ]);

  if (sys) {
    $('setSysState').textContent = sys.proxyEnable ? '系统代理已开启' : '系统代理未开启';
    $('setSysState').className = sys.proxyEnable ? 'v ok' : 'v';
    $('setSysServer').textContent = sys.proxyServer || '（无）';
  }
  if (bypass) $('setBypass').textContent = bypass;
  if (st) renderCert(st.trusted, st.details);
}

function fillSettings(s) {
  state.settings = s || {};
  $('port').value = s.port || 8888;
  $('setPort').value = s.port || 8888;
  $('autoProxy').checked = s.autoSystemProxy !== false;
  $('setAutoProxy').checked = s.autoSystemProxy !== false;
  $('setCaptureAll').checked = !!s.captureAll;
  $('bpReq').checked = !!s.breakOnRequest;
  $('bpRes').checked = !!s.breakOnResponse;
}

// ------------------------------------------------------------ 首启向导

function maybeShowWizard() {
  if (!state.settings.wizardChoice) {
    $('wizardModal').hidden = false;
  }
}

async function chooseWizard(choice) {
  await api.saveSettings({ wizardChoice: choice });
  state.settings.wizardChoice = choice;
  $('wizardModal').hidden = true;
  if (choice === 'proxy') {
    switchView('mitm');
    if (!state.trusted) setTimeout(() => { $('certModal').hidden = false; }, 250);
  } else if (choice === 'driver') {
    switchView('engine');
  }
}

// ------------------------------------------------------------ 事件

function bindEvents() {
  // 导航
  $('navSwitch').addEventListener('click', (e) => {
    const btn = e.target.closest('.nav-btn');
    if (btn) switchView(btn.dataset.view);
  });
  $('goEngine').addEventListener('click', () => switchView('engine'));

  // 代理启停
  $('toggleProxy').addEventListener('click', async () => {
    if (state.proxyRunning) {
      await api.stopProxy();
      state.proxyRunning = false;
      $('toggleProxy').textContent = '启动代理';
      $('toggleProxy').classList.remove('warn');
      log('代理已停止，系统代理已还原。');
    } else {
      const port = Number($('port').value) || 8888;
      const res = await api.startProxy(port);
      state.proxyRunning = res.running;
      $('toggleProxy').textContent = res.running ? '停止代理' : '启动代理';
      log(res.running ? `代理运行于 127.0.0.1:${res.port}` : '代理启动失败，请查看日志或更换端口。');
    }
  });

  $('bpReq').addEventListener('change', async (e) => {
    await api.setBreakpoints({ request: e.target.checked, response: $('bpRes').checked });
  });
  $('bpRes').addEventListener('change', async (e) => {
    await api.setBreakpoints({ request: $('bpReq').checked, response: e.target.checked });
  });

  $('filter').addEventListener('input', renderList);
  $('clear').addEventListener('click', async () => {
    await api.clearSessions();
    state.sessions.clear();
    state.selectedId = null;
    renderList();
    $('detailBody').innerHTML = '<div class="placeholder">选择左侧会话查看详情</div>';
  });

  $('sessionRows').addEventListener('click', (e) => {
    const tr = e.target.closest('tr[data-id]');
    if (tr) selectSession(tr.dataset.id);
  });

  $('detailTabs').addEventListener('click', (e) => {
    const btn = e.target.closest('.tab');
    if (!btn) return;
    state.tab = btn.dataset.tab;
    document.querySelectorAll('#detailTabs .tab').forEach((t) => t.classList.toggle('active', t === btn));
    if (state.selectedId) selectSession(state.selectedId);
  });

  $('detailBody').addEventListener('click', (e) => {
    const btn = e.target.closest('.mini-btn');
    if (!btn) return;
    state.viewMode[btn.dataset.kind] = btn.dataset.mode;
    if (state.selectedId) selectSession(state.selectedId);
  });

  // 证书（横幅 / 模态 / 设置共用）
  $('installCert').addEventListener('click', doInstallCert);
  $('modalInstall').addEventListener('click', doInstallCert);
  $('setCertInstall').addEventListener('click', doInstallCert);
  $('openFolder').addEventListener('click', () => api.openCertFolder());
  $('setCertFolder').addEventListener('click', () => api.openCertFolder());
  $('modalLater').addEventListener('click', () => { $('certModal').hidden = true; });
  $('modalManual').addEventListener('click', async () => {
    const r = await api.openCertInstaller();
    if (!r.ok) log(r.message || '无法打开证书文件。');
  });
  $('setCertManual').addEventListener('click', async () => {
    const r = await api.openCertInstaller();
    if (!r.ok) log(r.message || '无法打开证书文件。');
  });
  $('setCertUninstall').addEventListener('click', async () => {
    if (!confirm('确定从当前用户根存储移除 PacketSpy Root CA 吗？移除后 HTTPS 解密将再次失效。')) return;
    const r = await api.uninstallCert();
    log(r.message);
    const st = await api.certStatus();
    renderCert(st.trusted, st.details);
  });

  // 拦截
  $('btnForward').addEventListener('click', resolveForward);
  $('btnDrop').addEventListener('click', resolveDrop);

  // 系统代理快捷开关
  $('autoProxy').addEventListener('change', async (e) => {
    await api.saveSettings({ autoSystemProxy: e.target.checked });
    state.settings.autoSystemProxy = e.target.checked;
    $('setAutoProxy').checked = e.target.checked;
  });

  // 网卡嗅探
  $('toggleSniffer').addEventListener('click', async () => {
    if (!sniff.running) {
      const iface = Number($('ifaceSelect').value);
      if (Number.isNaN(iface)) { log('请先选择网卡或可用捕获引擎。'); return; }
      const res = await api.snifferStart(iface);
      sniff.running = !!res.running;
      if (!res.started) log('嗅探未能启动，请确认引擎/驱动状态。');
    } else {
      await api.snifferStop();
      sniff.running = false;
    }
    $('toggleSniffer').textContent = sniff.running ? '停止嗅探' : '开始嗅探';
  });

  $('clearSniffer').addEventListener('click', async () => {
    await api.snifferClear();
    sniff.packets.clear();
    sniff.selectedId = null;
    flushPackets();
    $('packetBody').innerHTML = '<div class="placeholder">选择左侧报文查看十六进制与内容</div>';
  });

  $('packetRows').addEventListener('click', (e) => {
    const tr = e.target.closest('tr[data-pid]');
    if (tr) selectPacket(tr.dataset.pid);
  });

  // 引擎页
  $('engGoProxy').addEventListener('click', () => switchView('mitm'));
  $('engInstallCert').addEventListener('click', doInstallCert);
  $('engNpcapDownload').addEventListener('click', () => api.engineDownload());
  $('engNpcapPick').addEventListener('click', async () => {
    const r = await api.enginePickNpcap();
    if (r.ok) { log(r.message); pollEngineForNpcap(); }
    else if (r.code !== 'canceled') log(r.message || '启动安装包失败。');
  });
  $('engRefresh').addEventListener('click', refreshEngine);
  $('engPsTestCert').addEventListener('click', async () => {
    const r = await api.engineRunScript('testcert');
    log(r.message);
  });
  $('engPsTestsigning').addEventListener('click', async () => {
    if (!confirm('将设置 Windows 测试签名模式（bcdedit testsigning on）。\n需要 Secure Boot 已关闭，且设置后需手动重启才生效。\n\n现在继续吗？（不会自动重启）')) return;
    const r = await api.engineRunScript('testsigning');
    log(r.message);
  });
  $('engPsInstall').addEventListener('click', async () => {
    if (!confirm('将通过 netcfg 安装/更新 PacketSpyCap，网卡会短暂重置。\n请确认已进入测试模式，且火绒已放行。继续？')) return;
    const r = await api.engineRunScript('install');
    log(r.message);
    setTimeout(refreshEngine, 4000);
  });
  $('engPsUninstall').addEventListener('click', async () => {
    if (!confirm('确定卸载 PacketSpyCap 过滤驱动吗？网卡会短暂重置。')) return;
    const r = await api.engineRunScript('uninstall');
    log(r.message);
    setTimeout(refreshEngine, 4000);
  });
  $('engPsFolder').addEventListener('click', () => api.engineOpenFolder());

  // 设置页
  $('setProxySave').addEventListener('click', async () => {
    const port = Number($('setPort').value) || 8888;
    const patch = {
      port,
      autoSystemProxy: $('setAutoProxy').checked,
      captureAll: $('setCaptureAll').checked
    };
    await api.saveSettings(patch);
    fillSettings({ ...state.settings, ...patch });
    log('代理设置已保存；若代理正在运行，重启代理后端口/绕过策略生效。');
    refreshSettings();
  });
  $('setProxyRestore').addEventListener('click', async () => {
    await api.restoreSystemProxy();
    log('已还原系统代理设置。');
    refreshSettings();
  });
  $('setProxyRefresh').addEventListener('click', refreshSettings);
  $('setOpenData').addEventListener('click', () => api.openCertFolder());
  $('setOpenDriver').addEventListener('click', () => api.engineOpenFolder());

  // 向导
  $('wizProxy').addEventListener('click', () => chooseWizard('proxy'));
  $('wizDriver').addEventListener('click', () => chooseWizard('driver'));
  $('wizSkip').addEventListener('click', () => chooseWizard('skipped'));
}

// ------------------------------------------------------------ 启动

async function init() {
  bindEvents();
  schedulePacketFlush();

  const data = await api.init();
  fillSettings(data.settings);
  state.proxyRunning = !!(data.proxy && data.proxy.running);
  $('toggleProxy').textContent = state.proxyRunning ? '停止代理' : '启动代理';
  $('setVersion').textContent = `v${data.version || '0.0.0'}`;

  renderCert(data.cert.trusted, data.cert.details);
  if (data.engine) {
    sniff.engine = data.engine;
    refreshEngine();
  }
  refreshSettings();
  maybeShowWizard();

  api.onSession((summary) => {
    state.sessions.set(summary.id, summary);
    if (state.selectedId === summary.id) selectSession(summary.id);
    else renderList();
  });

  api.onIntercept((d) => {
    state.pending.set(d.sessionId, { stage: d.stage, snapshot: d.snapshot });
    if (!state.selectedId) selectSession(d.sessionId);
    else if (state.selectedId === d.sessionId) selectSession(d.sessionId);
    renderList();
  });

  api.onLog((msg) => log(msg));

  api.onSnifferPacket((p) => {
    sniff.packets.set(p.id, p);
    sniff.dirty = true;
  });
  api.onSnifferLog((msg) => log(msg));

  renderList();
  flushPackets();
}

init();
