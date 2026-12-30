'use strict';

/* PacketSpy 独立 IDE 编辑器渲染逻辑（无构建、无外部依赖，CodeMirror 本地加载）。 */

const api = window.api || {};
const $ = (id) => document.getElementById(id);
const sessionId = new URLSearchParams(location.search).get('id') || '';

const ACCENTS = {
  blue: ['#2f6fed', '#245bd0'],
  green: ['#22a06b', '#1b8057'],
  purple: ['#8b5cf6', '#7148d6'],
  orange: ['#e08a1e', '#bd7014'],
  red: ['#d84848', '#b83636'],
  cyan: ['#0ea5b7', '#0b8594']
};

const state = {
  ctx: null,
  mode: 'loading', // intercept | view | missing
  editableStage: null, // request | response（仅拦截态且未结束）
  activeTab: 'request',
  drafts: { request: '', response: '' },
  baseline: { request: '', response: '' },
  finished: false,
  expiresAt: 0,
  countdownTimer: null,
  switching: false,
  ai: { busy: false, requestId: null, history: [] }
};

let cm = null;

// ------------------------------------------------------------ 主题
function applyAppearance(appearance) {
  const a = appearance || {};
  let theme = a.theme || 'dark';
  if (theme === 'system') {
    theme = window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
  }
  document.documentElement.dataset.theme = theme === 'light' ? 'light' : 'dark';
  const pair = ACCENTS[a.accent] || ACCENTS.blue;
  document.documentElement.style.setProperty('--accent', pair[0]);
  document.documentElement.style.setProperty('--accent-strong', pair[1]);
}

// ------------------------------------------------------------ 轻量 HTTP 语法高亮
function definePacketMode() {
  if (!window.CodeMirror) return;
  window.CodeMirror.defineMode('packet-http', () => ({
    startState() {
      return { lineNo: 0, inBody: false };
    },
    token(stream, st) {
      if (st.inBody) return tokenJson(stream);

      if (stream.sol()) st.atLineStart = true;

      if (st.atLineStart) {
        st.atLineStart = false;
        // 空行：进入报文体
        if (stream.peek() == null) {
          st.inBody = true;
          return null;
        }
        if (st.lineNo === 0) {
          st.lineNo = 1;
          if (stream.match(/^HTTP\/[\d.]+/)) return 'meta';
          if (stream.match(/^[A-Z]+/)) return 'keyword';
        } else if (stream.match(/^[^:\s][^:]*(?=\s*:)/)) {
          return 'property';
        }
      }

      if (stream.peek() === ':') {
        stream.next();
        return 'punctuation';
      }
      if (stream.match(/^[^\r\n]+/)) return 'string';
      stream.next();
      return null;
    }
  }));

  function tokenJson(stream) {
    if (stream.eatSpace()) return null;
    if (stream.match(/^"(?:\\.|[^"\\])*"/)) {
      const rest = stream.string.slice(stream.pos);
      if (/^\s*:/.test(rest)) return 'property';
      return 'string';
    }
    if (stream.match(/^-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/)) return 'number';
    if (stream.match(/^(?:true|false|null)\b/)) return 'keyword';
    stream.next();
    return null;
  }
}

// ------------------------------------------------------------ 报文工具（前端仅用于格式化/提取）
function splitHeadBody(text) {
  const raw = String(text || '');
  // 换行风格从原始文本首个换行判断；完全没有换行时按 HTTP 规范默认 CRLF。
  const firstNl = /\r?\n/.exec(raw);
  const eol = firstNl && firstNl[0] === '\n' ? '\n' : '\r\n';
  const m = /\r?\n\r?\n/.exec(raw);
  if (!m) return { head: raw, body: '', eol, sep: '' };
  return { head: raw.slice(0, m.index), body: raw.slice(m.index + m[0].length), eol, sep: m[0] };
}

function prettyJsonBody() {
  const current = cm.getValue();
  const { head, body, eol } = splitHeadBody(current);
  if (!body.trim()) { setHint('报文体为空，没有可格式化的 JSON。', true); return; }
  try {
    const formatted = JSON.stringify(JSON.parse(body), null, 2);
    cm.setValue(`${head}${eol}${eol}${formatted}`);
    state.drafts[state.activeTab] = cm.getValue();
    setHint('JSON 已美化。', false);
  } catch (e) {
    setHint(`报文体不是合法 JSON：${e.message}`, true);
  }
}

function extractHttpBlock(markdown) {
  const text = String(markdown || '');
  const re = /```(?:http|raw|HTTP)?\s*\r?\n([\s\S]*?)```/g;
  let last = null;
  let m;
  while ((m = re.exec(text)) !== null) {
    const block = m[1].replace(/^\r?\n/, '').replace(/\s+$/, '');
    if (block) last = block;
  }
  return last;
}

function escapeHtml(s) {
  return String(s == null ? '' : s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

let hintTimer = null;
function setHint(text, isError) {
  const el = $('abTip');
  if (!el) return;
  el.textContent = text;
  el.style.color = isError ? 'var(--danger)' : '';
  clearTimeout(hintTimer);
  if (!isError && state.mode === 'intercept' && !state.finished) {
    hintTimer = setTimeout(() => { el.textContent = '超时未操作将自动放行'; el.style.color = ''; }, 2500);
  }
}

// ------------------------------------------------------------ 初始化编辑器
function initEditor() {
  definePacketMode();
  cm = window.CodeMirror.fromTextArea($('packetEditor'), {
    lineNumbers: true,
    mode: 'packet-http',
    indentUnit: 2,
    tabSize: 2,
    lineWrapping: true,
    styleActiveLine: true,
    matchBrackets: true,
    autoCloseBrackets: true,
    autofocus: true,
    extraKeys: {
      'Ctrl-Enter': () => { if (state.mode === 'intercept' && !state.finished) decide('modify'); },
      'Cmd-Enter': () => { if (state.mode === 'intercept' && !state.finished) decide('modify'); }
    }
  });
  cm.on('change', () => {
    if (state.switching) return;
    state.drafts[state.activeTab] = cm.getValue();
    updateDirty();
    updateLength();
  });
  cm.on('cursorActivity', updateCursor);
}

function updateCursor() {
  if (!cm) return;
  const c = cm.getCursor();
  $('sbCursor').textContent = `行 ${c.line + 1}，列 ${c.ch + 1}`;
}

function updateLength() {
  const len = cm ? cm.getValue().length : 0;
  $('sbLength').textContent = `${len} 字符`;
}

function updateDirty() {
  const dirty = cm && cm.getValue() !== state.baseline[state.activeTab];
  $('dirtyHint').hidden = !dirty;
}

function editableNow() {
  return state.mode === 'intercept' && !state.finished && state.activeTab === state.editableStage;
}

function updateReadOnly() {
  if (!cm) return;
  const canEdit = editableNow();
  cm.setOption('readOnly', !canEdit);
  cm.getWrapperElement().classList.toggle('cm-readonly', !canEdit);
}

function selectTab(tab, force) {
  if (!force && tab === state.activeTab) return;
  if (!state.drafts[tab]) return; // 尚未产生的阶段（如请求断点时的响应）
  if (cm) state.drafts[state.activeTab] = cm.getValue();
  state.activeTab = tab;
  document.querySelectorAll('.tab').forEach((b) => b.classList.toggle('active', b.dataset.tab === tab));
  state.switching = true;
  cm.setValue(state.drafts[tab] || '');
  state.switching = false;
  state.baseline[tab] = state.drafts[tab];
  updateReadOnly();
  updateDirty();
  updateLength();
  updateCursor();
  updateEmptyState();
}

function updateEmptyState() {
  const has = !!(state.drafts[state.activeTab] && state.drafts[state.activeTab].trim());
  $('emptyState').hidden = has;
}

// ------------------------------------------------------------ 上下文渲染
function renderContext(ctx) {
  state.ctx = ctx;
  applyAppearance(ctx.appearance);
  $('sbVersion').textContent = `PacketSpy v${ctx.version || ''}`;

  const d = ctx.detail || {};
  const target = `${d.method || ''} ${d.host || ''}${d.path || d.url || ''}`.trim();
  $('targetLine').textContent = target || sessionId;
  $('targetLine').title = d.url || target;

  state.drafts.request = ctx.rawRequest || '';
  state.drafts.response = ctx.rawResponse || '';
  state.baseline = { ...state.drafts };

  const reqTab = $('tabRequest');
  const resTab = $('tabResponse');
  reqTab.disabled = !state.drafts.request;
  resTab.disabled = !state.drafts.response;

  if (ctx.pending) {
    state.mode = 'intercept';
    state.editableStage = ctx.pending.stage === 'response' ? 'response' : 'request';
    state.expiresAt = ctx.pending.expiresAt || 0;
    $('actionbar').hidden = false;
    $('viewbar').hidden = true;
    $('doneBadge').hidden = true;
    $('countdown').hidden = false;

    const badge = $('stageBadge');
    badge.hidden = false;
    if (state.editableStage === 'response') {
      badge.textContent = '响应断点 · 可修改后放行';
      badge.className = 'badge badge-response';
    } else {
      badge.textContent = '请求断点 · 可修改后放行';
      badge.className = 'badge badge-request';
    }
    $('abTip').textContent = '超时未操作将自动放行';
    startCountdown();

    state.activeTab = state.editableStage;
    selectTab(state.activeTab, true);
  } else {
    state.mode = 'view';
    state.editableStage = null;
    $('actionbar').hidden = true;
    $('viewbar').hidden = false;
    $('countdown').hidden = true;
    $('stageBadge').hidden = true;
    $('doneBadge').hidden = true;
    $('viewTip').textContent = ctx.detail
      ? '历史会话只读。需要改包，请在抓包页对处于拦截队列的请求使用“修改并放行”。'
      : '该会话已结束或不存在，未获取到可展示的报文。';

    state.activeTab = state.drafts.request ? 'request' : (state.drafts.response ? 'response' : 'request');
    selectTab(state.activeTab, true);
  }

  $('sbMode').textContent = state.mode === 'intercept' ? '拦截中' : '只读查看';
  $('sbStage').textContent = state.editableStage
    ? (`可编辑：${state.editableStage === 'response' ? '响应' : '请求'}`)
    : (state.activeTab === 'response' ? '响应报文' : '请求报文');
  updateEmptyState();
}

function startCountdown() {
  clearInterval(state.countdownTimer);
  const tick = () => {
    if (state.finished) { clearInterval(state.countdownTimer); return; }
    if (!state.expiresAt) { $('countdown').hidden = true; return; }
    const remain = Math.max(0, state.expiresAt - Date.now());
    const el = $('countdown');
    el.hidden = false;
    if (remain <= 0) {
      el.textContent = '即将自动放行';
      el.classList.add('urgent');
      return;
    }
    el.classList.remove('urgent');
    const s = Math.ceil(remain / 1000);
    el.textContent = `自动放行 ${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`;
  };
  tick();
  state.countdownTimer = setInterval(tick, 500);
}

function markFinished(text) {
  if (state.finished) return;
  state.finished = true;
  clearInterval(state.countdownTimer);
  $('countdown').hidden = true;
  const badge = $('doneBadge');
  badge.hidden = false;
  badge.textContent = text || '已处理';
  $('stageBadge').hidden = true;
  $('btnDrop').disabled = true;
  $('btnForward').disabled = true;
  $('btnModify').disabled = true;
  $('abTip').textContent = '该拦截已结束，窗口可保留查看或直接关闭。';
  updateReadOnly();
  $('sbMode').textContent = '已结束';
}

// ------------------------------------------------------------ 裁决
async function decide(action) {
  if (state.mode !== 'intercept' || state.finished) return;
  if (!api.ideResolve) { setHint('当前版本不支持 IDE 裁决接口。', true); return; }

  let raw;
  if (action === 'modify') {
    state.drafts[state.activeTab] = cm.getValue();
    raw = state.drafts[state.editableStage];
    if (!raw || !raw.trim()) { setHint('报文内容为空，无法修改后放行。', true); return; }
  }

  $('btnDrop').disabled = true;
  $('btnForward').disabled = true;
  $('btnModify').disabled = true;
  try {
    const res = await api.ideResolve({
      id: sessionId,
      action: action === 'modify' ? 'forward' : action,
      stage: state.editableStage,
      raw
    });
    if (!res || !res.ok) {
      setHint(`裁决失败：${(res && res.error) || '未知错误'}`, true);
      $('btnDrop').disabled = false;
      $('btnForward').disabled = false;
      $('btnModify').disabled = false;
      return;
    }
    const label = action === 'drop' ? '已丢弃' : action === 'forward' ? '已原样放行' : '修改后已放行';
    if (action === 'modify') state.baseline[state.editableStage] = raw;
    markFinished(label);
  } catch (e) {
    setHint(`裁决异常：${e.message || e}`, true);
    $('btnDrop').disabled = false;
    $('btnForward').disabled = false;
    $('btnModify').disabled = false;
  }
}

// ------------------------------------------------------------ AI 助手
function addMessage(role, text) {
  const box = $('aiMessages');
  const wrap = document.createElement('div');
  wrap.className = `msg msg-${role}`;
  const label = document.createElement('div');
  label.className = 'msg-role';
  label.textContent = role === 'user' ? '我' : role === 'error' ? '错误' : '助手';
  const body = document.createElement('div');
  body.className = 'msg-body';
  wrap.appendChild(label);
  wrap.appendChild(body);
  box.appendChild(wrap);
  box.scrollTop = box.scrollHeight;
  return body;
}

function renderAssistant(body, text, streaming) {
  body.innerHTML = '';
  const segments = splitCodeBlocks(text);
  for (const seg of segments) {
    if (seg.type === 'code') {
      const pre = document.createElement('pre');
      pre.textContent = seg.text;
      body.appendChild(pre);
      if (!streaming) {
        const btn = document.createElement('button');
        btn.className = 'btn btn-small btn-primary apply-block';
        btn.textContent = '应用到编辑器';
        btn.addEventListener('click', () => applyAiBlock(seg.text));
        body.appendChild(btn);
      }
    } else if (seg.text.trim()) {
      const p = document.createElement('div');
      p.textContent = seg.text;
      body.appendChild(p);
    }
  }
  if (streaming) {
    const cur = document.createElement('span');
    cur.className = 'ai-cursor';
    body.appendChild(cur);
  }
  $('aiMessages').scrollTop = $('aiMessages').scrollHeight;
}

// 把 markdown 拆成 文本/代码块。
function splitCodeBlocks(text) {
  const out = [];
  const re = /```(?:http|raw|HTTP)?\s*\r?\n([\s\S]*?)```/g;
  let last = 0;
  let m;
  while ((m = re.exec(text)) !== null) {
    if (m.index > last) out.push({ type: 'text', text: text.slice(last, m.index) });
    out.push({ type: 'code', text: m[1].replace(/\s+$/, '') });
    last = re.lastIndex;
  }
  if (last < text.length) out.push({ type: 'text', text: text.slice(last) });
  return out;
}

function applyAiBlock(block) {
  if (!editableNow()) {
    setHint(state.finished ? '该拦截已结束，不能再应用修改。' : '当前标签为只读，请切换到可编辑的断点报文标签。', true);
    return;
  }
  const text = (block || '').trim();
  if (!text) return;
  cm.setValue(text);
  state.drafts[state.editableStage] = text;
  state.activeTab = state.editableStage;
  document.querySelectorAll('.tab').forEach((b) => b.classList.toggle('active', b.dataset.tab === state.editableStage));
  updateDirty();
  updateLength();
  updateEmptyState();
  cm.focus();
  setHint('AI 报文已填入编辑器，确认后点击“修改后放行”。', false);
}

function setAiBusy(busy) {
  state.ai.busy = busy;
  $('btnAiSend').hidden = busy;
  $('btnAiStop').hidden = !busy;
}

async function sendAi(presetText) {
  if (state.ai.busy) return;
  const input = $('aiInput');
  const text = (presetText || input.value || '').trim();
  if (!text) return;
  if (!api.aiChat) { addMessage('error', '当前版本不支持 AI 接口。'); return; }

  if (!presetText) input.value = '';
  addMessage('user', text);
  state.ai.history.push({ role: 'user', content: text });

  const body = addMessage('assistant', '');
  setAiBusy(true);
  const requestId = `ai-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
  state.ai.requestId = requestId;
  let acc = '';

  state.ai.onChunk = (d) => {
    if (!d || d.requestId !== requestId) return;
    acc += d.delta || '';
    renderAssistant(body, acc, true);
  };
  state.ai.onDone = (d) => {
    if (!d || d.requestId !== requestId) return;
    setAiBusy(false);
    state.ai.requestId = null;
    if (d.error) {
      renderAssistant(body, acc, false);
      addMessage('error', d.error);
      return;
    }
    renderAssistant(body, acc, false);
    if (acc.trim()) state.ai.history.push({ role: 'assistant', content: acc });
  };
  state.ai.onError = (d) => {
    if (!d || d.requestId !== requestId) return;
    setAiBusy(false);
    state.ai.requestId = null;
    renderAssistant(body, acc, false);
    addMessage('error', d.error || 'AI 请求失败');
  };

  const packetText = cm ? cm.getValue() : '';
  api.aiChat({
    requestId,
    messages: state.ai.history.slice(-12),
    packetText,
    stage: state.activeTab
  });
}

function initAiEvents() {
  $('btnAiSend').addEventListener('click', () => sendAi());
  $('aiInput').addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) { e.preventDefault(); sendAi(); }
  });
  $('btnAiStop').addEventListener('click', () => {
    if (state.ai.requestId && api.aiCancel) api.aiCancel(state.ai.requestId);
    setAiBusy(false);
  });

  document.querySelectorAll('.ai-quick .chip').forEach((chip) => {
    chip.addEventListener('click', () => {
      const q = chip.dataset.q;
      if (q === 'explain') sendAi('请解释当前这个 HTTP 报文的作用、关键字段和可能的风险。');
      else if (q === 'headers') sendAi('请检查当前报文头部是否存在问题（缺失、冲突、编码、长度、CORS/Cookie 等），用简洁列表说明。');
      else if (q === 'modify') { $('aiInput').focus(); }
    });
  });

  // 设置面板
  const panel = $('aiSettings');
  $('btnAiSettings').addEventListener('click', () => { panel.hidden = !panel.hidden; });
  document.querySelectorAll('.preset-row .chip').forEach((b) => {
    b.addEventListener('click', () => {
      const p = b.dataset.preset;
      if (p === 'deepseek') { $('aiBaseUrl').value = 'https://api.deepseek.com/v1'; $('aiModel').value = 'deepseek-chat'; }
      if (p === 'ollama') { $('aiBaseUrl').value = 'http://127.0.0.1:11434/v1'; $('aiModel').value = 'qwen2.5:7b'; $('aiApiKey').value = ''; }
      if (p === 'openai') { $('aiBaseUrl').value = 'https://api.openai.com/v1'; $('aiModel').value = 'gpt-4o-mini'; }
    });
  });
  $('btnAiSave').addEventListener('click', async () => {
    const patch = {
      aiBaseUrl: $('aiBaseUrl').value.trim(),
      aiModel: $('aiModel').value.trim()
    };
    const key = $('aiApiKey').value.trim();
    if (key) patch.aiApiKey = key; // 留空表示保留已保存密钥，避免误清空
    const msg = $('aiSaveMsg');
    try {
      await api.saveSettings(patch);
      msg.textContent = '已保存';
      $('aiApiKey').value = '';
      setTimeout(() => { msg.textContent = ''; }, 2000);
    } catch (e) {
      msg.style.color = 'var(--danger)';
      msg.textContent = `保存失败：${e.message || e}`;
    }
  });

  // 侧栏折叠
  const ws = document.querySelector('.workspace');
  $('btnAiCollapse').addEventListener('click', () => {
    ws.classList.add('ai-collapsed');
    $('btnAiExpand').hidden = false;
  });
  $('btnAiExpand').addEventListener('click', () => {
    ws.classList.remove('ai-collapsed');
    $('btnAiExpand').hidden = true;
  });

  // 流式事件（全局只注册一次，按 requestId 分发）
  if (api.onAiChunk) api.onAiChunk((d) => state.ai.onChunk && state.ai.onChunk(d));
  if (api.onAiDone) api.onAiDone((d) => state.ai.onDone && state.ai.onDone(d));
  if (api.onAiError) api.onAiError((d) => state.ai.onError && state.ai.onError(d));
}

// ------------------------------------------------------------ 顶部工具 / 裁决事件
function initActions() {
  document.querySelectorAll('.tabbar .tab').forEach((b) => {
    b.addEventListener('click', () => selectTab(b.dataset.tab));
  });
  $('btnFormatJson').addEventListener('click', prettyJsonBody);
  $('btnCopy').addEventListener('click', () => {
    const text = cm.getValue();
    if (api.copyText) api.copyText(text);
    setHint('已复制到剪贴板。', false);
  });
  $('btnDrop').addEventListener('click', () => decide('drop'));
  $('btnForward').addEventListener('click', () => decide('forward'));
  $('btnModify').addEventListener('click', () => decide('modify'));

  if (api.onIdeInterceptDone) {
    api.onIdeInterceptDone((d) => {
      if (!d || d.sessionId !== sessionId || state.finished) return;
      const map = { timeout: '超时已自动放行', 'client-close': '客户端已断开', drop: '已丢弃', forward: '已放行' };
      markFinished(map[d.reason] || '拦截已结束');
    });
  }
}

// ------------------------------------------------------------ 启动
async function boot() {
  initEditor();
  initActions();
  initAiEvents();

  if (!sessionId || !api.ideContext) {
    applyAppearance({});
    $('emptyTitle').textContent = '未指定会话';
    $('emptySub').textContent = '请从抓包页右键或双击挂起的请求打开 IDE。';
    $('emptyState').hidden = false;
    $('actionbar').hidden = true;
    return;
  }

  try {
    const ctx = await api.ideContext(sessionId);
    if (!ctx) throw new Error('主进程未返回会话上下文');
    $('aiBaseUrl').value = ctx.ai?.baseUrl || '';
    $('aiModel').value = ctx.ai?.model || '';
    $('aiApiKey').placeholder = ctx.ai?.hasKey ? '已保存密钥；如需更换请输入新密钥' : '云端密钥；本地模型可留空';
    renderContext(ctx);
  } catch (e) {
    applyAppearance({});
    $('emptyTitle').textContent = '加载报文失败';
    $('emptySub').textContent = String(e.message || e);
    $('emptyState').hidden = false;
    $('actionbar').hidden = true;
  }
}

document.addEventListener('DOMContentLoaded', boot);
