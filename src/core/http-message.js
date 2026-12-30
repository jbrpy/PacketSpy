'use strict';

/**
 * HTTP 原始报文（请求行/状态行 + 头部 + 报文体）解析与重组。
 *
 * IDE 编辑器面向“整段报文文本”，而代理内核的裁决协议使用
 * { method,path,headers:[{name,value}],body } 结构，这里负责两者互转。
 * 纯函数、无 Electron 依赖，可被主进程 IPC 与单元测试共用。
 */

/** 按第一个空行切分头部区与报文体，同时推断换行风格。 */
function splitHeadBody(text) {
  const raw = String(text == null ? '' : text);
  // 换行风格从原始文本的第一个换行判断（切出的 head 末行不含换行符）；
  // 完全没有换行时按 HTTP 规范默认 CRLF。
  const firstNl = /\r?\n/.exec(raw);
  const eol = firstNl && firstNl[0] === '\n' ? '\n' : '\r\n';
  const m = /\r?\n\r?\n/.exec(raw);
  if (!m) {
    return { head: raw, body: '', eol, sep: '' };
  }
  return {
    head: raw.slice(0, m.index),
    body: raw.slice(m.index + m[0].length),
    eol,
    sep: m[0]
  };
}

/** 解析头部行（不含起始行）。保留重复头与原始顺序；容忍折叠/残缺行。 */
function parseHeaderLines(headerText) {
  const headers = [];
  const lines = String(headerText == null ? '' : headerText).split(/\r?\n/);
  for (const line of lines) {
    if (!line) continue;
    const idx = line.indexOf(':');
    if (idx <= 0) {
      // 头部折叠（续行）或没有冒号的噪声行：并入上一个头值，避免丢失内容。
      if (headers.length) {
        headers[headers.length - 1].value += ` ${line.trim()}`;
      }
      continue;
    }
    const name = line.slice(0, idx).trim();
    const value = line.slice(idx + 1).trim();
    if (name) headers.push({ name, value });
  }
  return headers;
}

function parseStartLine(firstLine) {
  return String(firstLine || '').trim();
}

/** 解析请求报文：METHOD target HTTP/x.y */
function parseRequestRaw(text) {
  const { head, body, eol } = splitHeadBody(text);
  const lines = head.split(/\r?\n/);
  const startLine = parseStartLine(lines[0]);
  const m = /^(\S+)\s+(\S+)(?:\s+(HTTP\/[\d.]+))?\s*$/i.exec(startLine);
  return {
    kind: 'request',
    method: m ? m[1].toUpperCase() : 'GET',
    path: m ? m[2] : '/',
    version: m && m[3] ? m[3].toUpperCase() : 'HTTP/1.1',
    startLine,
    headers: parseHeaderLines(lines.slice(1).join('\n')),
    body,
    eol
  };
}

/** 解析响应报文：HTTP/x.y STATUS REASON */
function parseResponseRaw(text) {
  const { head, body, eol } = splitHeadBody(text);
  const lines = head.split(/\r?\n/);
  const startLine = parseStartLine(lines[0]);
  const m = /^HTTP\/([\d.]+)\s+(\d{3})(?:\s+(.*))?$/i.exec(startLine);
  const statusCode = m ? parseInt(m[2], 10) : 200;
  return {
    kind: 'response',
    version: m ? `HTTP/${m[1]}` : 'HTTP/1.1',
    statusCode: Number.isFinite(statusCode) ? statusCode : 200,
    statusMessage: m && m[3] ? m[3].trim() : '',
    startLine,
    headers: parseHeaderLines(lines.slice(1).join('\n')),
    body,
    eol
  };
}

function serializeHeaders(headers, eol) {
  return (Array.isArray(headers) ? headers : [])
    .filter((h) => h && h.name)
    .map((h) => `${h.name}: ${h.value == null ? '' : h.value}`)
    .join(eol);
}

function serializeRequest({ method, path, version, headers, body, eol }) {
  const nl = eol === '\n' ? '\n' : '\r\n';
  const start = `${method || 'GET'} ${path || '/'} ${version || 'HTTP/1.1'}`;
  const head = `${start}${nl}${serializeHeaders(headers, nl)}`;
  // 即使没有头部也要保留起始行后的空行，body 才能被对端正确识别。
  return `${head}${nl}${nl}${body == null ? '' : body}`;
}

function serializeResponse({ version, statusCode, statusMessage, headers, body, eol }) {
  const nl = eol === '\n' ? '\n' : '\r\n';
  const code = statusCode || 200;
  const reason = statusMessage || defaultReason(code);
  const start = `${version || 'HTTP/1.1'} ${code} ${reason}`.trimEnd();
  const head = `${start}${nl}${serializeHeaders(headers, nl)}`;
  return `${head}${nl}${nl}${body == null ? '' : body}`;
}

function defaultReason(code) {
  const map = {
    200: 'OK', 201: 'Created', 204: 'No Content', 301: 'Moved Permanently',
    302: 'Found', 304: 'Not Modified', 400: 'Bad Request', 401: 'Unauthorized',
    403: 'Forbidden', 404: 'Not Found', 500: 'Internal Server Error', 502: 'Bad Gateway', 503: 'Service Unavailable'
  };
  return map[code] || '';
}

/** 由 buildDetail() 的结构化会话生成 IDE 初始文本。stage: request|response。 */
function detailToRaw(stage, d) {
  const detail = d || {};
  if (stage === 'response') {
    return serializeResponse({
      statusCode: detail.statusCode || 200,
      statusMessage: detail.statusMessage || '',
      headers: detail.resHeaders || [],
      body: detail.resBodyText || ''
    });
  }
  return serializeRequest({
    method: detail.method || 'GET',
    path: detail.path || detail.url || '/',
    headers: detail.reqHeaders || [],
    body: detail.reqBodyText || ''
  });
}

/** 尝试把 JSON 文本美化；失败返回 ok:false，由界面提示而非抛异常。 */
function prettyJson(body) {
  const text = String(body == null ? '' : body).trim();
  if (!text) return { ok: false, error: '报文体为空' };
  try {
    return { ok: true, text: JSON.stringify(JSON.parse(text), null, 2) };
  } catch (e) {
    return { ok: false, error: e.message };
  }
}

/** 从 AI 回复中提取最后一个 http/raw 代码块；没有代码块时返回 null。 */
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

module.exports = {
  splitHeadBody,
  parseHeaderLines,
  parseRequestRaw,
  parseResponseRaw,
  serializeRequest,
  serializeResponse,
  detailToRaw,
  prettyJson,
  extractHttpBlock,
  defaultReason
};
