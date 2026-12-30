'use strict';

/**
 * 统一的 OpenAI 兼容 Chat Completions 流式客户端。
 *
 * 同时覆盖：
 *  - 云端服务：OpenAI / DeepSeek / 通义 / 智谱 / 各类中转（自定义 BaseURL + Key + 模型）
 *  - 本地模型：Ollama（默认 http://127.0.0.1:11434/v1，Key 可填任意非空占位）
 *             以及 LM Studio 等兼容 /v1/chat/completions 的本地服务。
 *
 * 主进程直连（不经过系统代理），保证本机 Ollama 一定可达；云端请使用可直连的
 * 服务商或中转地址。仅依赖 Electron/Node 内置 fetch，不引入第三方 SDK。
 */

const DEFAULT_TIMEOUT_MS = 120000;

function normalizeEndpoint(baseUrl) {
  let base = String(baseUrl || '').trim().replace(/\/+$/, '');
  if (!base) base = 'http://127.0.0.1:11434/v1';
  // 允许用户直接粘贴到 .../chat/completions，也允许只填到 /v1 或主机根。
  if (/\/chat\/completions$/i.test(base)) return base;
  // Ollama 常见填法是 http://127.0.0.1:11434 ，自动补 /v1。
  if (!/\/v\d+$/i.test(base)) base = `${base}/v1`;
  return `${base}/chat/completions`;
}

function buildMessages({ system, messages, packetText, stage }) {
  const out = [];
  const sys = system || [
    '你是 PacketSpy 内置的 HTTP 报文修改助手，运行在用户本机的抓包工具中。',
    '用户会给你一段被拦截的 HTTP 报文（请求或响应）。',
    '需要直接改包时，只输出一个 ```http 代码块，内含完整报文：起始行、所有头部、空行与报文体；',
    '不要省略头部，不要输出解释在代码块内部。若只是分析，则用简洁中文说明。',
    '修改 Content-Length 等长度头没有必要，工具会按最终报文体自动重算；但请保持头部格式合法。'
  ].join('\n');
  out.push({ role: 'system', content: sys });
  if (packetText) {
    out.push({
      role: 'user',
      content: `当前报文阶段：${stage === 'response' ? '响应' : '请求'}。\n\n\`\`\`http\n${packetText}\n\`\`\``
    });
  }
  for (const m of Array.isArray(messages) ? messages : []) {
    if (m && (m.role === 'user' || m.role === 'assistant' || m.role === 'system') && m.content) {
      out.push({ role: m.role, content: String(m.content) });
    }
  }
  return out;
}

/**
 * 流式对话。onDelta(textChunk) 逐段回调；也可 for await (const t of streamChat(...))。
 * signal 为 AbortSignal，用于“停止生成”。
 */
async function* streamChat(options = {}) {
  const url = normalizeEndpoint(options.baseUrl);
  const model = String(options.model || '').trim() || 'gpt-4o-mini';
  const headers = { 'Content-Type': 'application/json', Accept: 'text/event-stream' };
  if (options.apiKey) headers.Authorization = `Bearer ${options.apiKey}`;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(new Error('请求超时')), options.timeoutMs || DEFAULT_TIMEOUT_MS);
  if (options.signal) {
    if (options.signal.aborted) controller.abort();
    else options.signal.addEventListener('abort', () => controller.abort(), { once: true });
  }

  let res;
  try {
    res = await fetch(url, {
      method: 'POST',
      headers,
      signal: controller.signal,
      body: JSON.stringify({
        model,
        messages: buildMessages(options),
        stream: true,
        temperature: typeof options.temperature === 'number' ? options.temperature : 0.3
      })
    });
  } catch (e) {
    clearTimeout(timer);
    if (e && e.name === 'AbortError') throw e;
    const local = /127\.0\.0\.1|localhost|\[::1\]/i.test(url);
    throw new Error(local
      ? `无法连接本地模型服务（${url}）。请确认 Ollama/LM Studio 已启动，并已拉取模型。原始错误：${e.message}`
      : `无法连接 AI 接口（${url}）：${e.message}。如网络需要代理，请使用可直连的中转地址。`);
  }

  if (!res.ok || !res.body) {
    clearTimeout(timer);
    let detail = '';
    try { detail = (await res.text()).slice(0, 600); } catch { /* ignore */ }
    throw new Error(`AI 接口返回 HTTP ${res.status}${detail ? `：${detail}` : ''}`);
  }

  const reader = res.body.getReader();
  const decoder = new TextDecoder('utf-8');
  let buffer = '';
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      let nl;
      while ((nl = buffer.indexOf('\n')) >= 0) {
        const line = buffer.slice(0, nl).trim();
        buffer = buffer.slice(nl + 1);
        if (!line.startsWith('data:')) continue;
        const data = line.slice(5).trim();
        if (!data || data === '[DONE]') continue;
        try {
          const json = JSON.parse(data);
          const delta = json.choices && json.choices[0] && json.choices[0].delta;
          const piece = (delta && (delta.content ?? delta.reasoning_content)) || '';
          if (piece) yield piece;
        } catch {
          // 个别服务会插入非 JSON 心跳行，忽略即可。
        }
      }
    }
  } finally {
    clearTimeout(timer);
    try { reader.releaseLock(); } catch { /* ignore */ }
  }
}

/** 一次性返回完整文本（用于“测试连接”）。 */
async function chatOnce(options = {}) {
  let out = '';
  for await (const chunk of streamChat(options)) out += chunk;
  return out;
}

module.exports = { normalizeEndpoint, buildMessages, streamChat, chatOnce };
