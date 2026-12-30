/**
 * proxy.js —— 本地 HTTP/HTTPS 中间人（MITM）代理引擎
 *
 * 工作方式：
 *  - 在 127.0.0.1 上监听本地代理端口；
 *  - 明文 HTTP 请求直接转发到上游；
 *  - HTTPS 通过 CONNECT 建立隧道，使用根 CA 动态签发的站点证书与客户端握手解密，
 *    再以独立 TLS 连接访问上游服务器，从而在本机解密明文流量；
 *  - 全程记录请求 / 响应头与体（自动解压 gzip / deflate / br）；
 *  - 支持「请求断点」「响应断点」：命中后挂起，等待界面指令放行 / 修改 / 丢弃。
 *
 * 说明：当前版本聚焦 HTTP/1.1；HTTP/2、WebSocket 升级帧暂按透传处理。
 */

const net = require('net');
const tls = require('tls');
const zlib = require('zlib');
const { EventEmitter } = require('events');
const { shouldBreak } = require('./domain');

const HOP_BY_HOP = new Set([
  'connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization',
  'te', 'trailer', 'transfer-encoding', 'upgrade', 'proxy-connection'
]);

// ---------------------------------------------------------------- 工具函数

function getHeader(headers, name) {
  const hit = headers.find((h) => h.k.toLowerCase() === name.toLowerCase());
  return hit ? hit.v : '';
}

function removeHeader(headers, name) {
  return headers.filter((h) => h.k.toLowerCase() !== name.toLowerCase());
}

/** 内部报文头 {k,v} -> 对外 IPC/界面统一的 {name,value}（兼容已是 name/value 的输入）。 */
function headersToApi(headers) {
  return (headers || []).map((h) => {
    if (!h) return null;
    if (h.k !== undefined) return { name: h.k, value: h.v == null ? '' : String(h.v) };
    return { name: h.name || '', value: h.value == null ? '' : String(h.value) };
  }).filter((h) => h && h.name);
}

/** 界面裁决回来的 {name,value} -> 转发层使用的 {k,v}（兼容旧格式）。 */
function headersFromApi(headers) {
  return (headers || []).map((h) => {
    if (!h) return null;
    if (h.k !== undefined) return { k: h.k, v: h.v == null ? '' : String(h.v) };
    return { k: h.name || '', v: h.value == null ? '' : String(h.value) };
  }).filter((h) => h && h.k);
}

/** 是否为 WebSocket / HTTP Upgrade 握手（这类长连接不做请求体缓冲与断点改包）。 */
function isUpgradeRequest(headers) {
  const upgrade = (getHeader(headers, 'upgrade') || '').trim().toLowerCase();
  if (upgrade && upgrade !== 'keep-alive') return true;
  const connection = (getHeader(headers, 'connection') || '').toLowerCase();
  return /(?:^|,)\s*upgrade\s*(?:,|$)/.test(connection);
}

// 断点保护：避免用户不操作或页面大量并发时连接/内存无限堆积导致卡死或退出。
const INTERCEPT_TIMEOUT_MS = 300000; // 单个拦截最长挂起 5 分钟，超时自动原样放行
const MAX_PENDING_INTERCEPTS = 64;    // 同时挂起的请求/响应上限，超出的新流量直接放行

function nextData(sock) {
  return new Promise((resolve, reject) => {
    const onChunk = (chunk) => {
      sock.removeListener('data', onChunk);
      resolve(chunk);
    };
    sock.once('data', onChunk);
    sock.once('error', reject);
  });
}

function parseHead(headBuf) {
  const text = headBuf.toString('utf8');
  const lines = text.split('\r\n');
  const firstLine = lines.shift() || '';
  const headers = [];
  for (const line of lines) {
    const i = line.indexOf(':');
    if (i > 0) headers.push({ k: line.slice(0, i).trim(), v: line.slice(i + 1).trim() });
  }
  return { firstLine, headers };
}

/** 读取请求 / 响应头，返回 { head, rest } */
function readHeaders(sock) {
  return new Promise((resolve, reject) => {
    let buf = Buffer.alloc(0);
    const onData = (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      const idx = buf.indexOf('\r\n\r\n');
      if (idx !== -1) {
        sock.removeListener('data', onData);
        sock.removeListener('error', onErr);
        resolve({ ...parseHead(buf.slice(0, idx)), rest: buf.slice(idx + 4) });
      }
    };
    const onErr = (err) => {
      sock.removeListener('data', onData);
      reject(err);
    };
    sock.on('data', onData);
    sock.once('error', onErr);
  });
}

async function readChunked(sock, initial) {
  let buf = initial || Buffer.alloc(0);
  const chunks = [];
  // 持续读取直到遇到 0 长度块
  for (;;) {
    let lineEnd = buf.indexOf('\r\n');
    while (lineEnd === -1) {
      buf = Buffer.concat([buf, await nextData(sock)]);
      lineEnd = buf.indexOf('\r\n');
    }
    const sizeLine = buf.slice(0, lineEnd).toString('utf8').trim();
    const size = parseInt(sizeLine.split(';')[0], 16);
    buf = buf.slice(lineEnd + 2);
    if (size === 0) break;
    while (buf.length < size + 2) {
      buf = Buffer.concat([buf, await nextData(sock)]);
    }
    chunks.push(buf.slice(0, size));
    buf = buf.slice(size + 2); // 跳过 chunk 末尾 CRLF
  }
  return Buffer.concat(chunks);
}

function bodyMustBeEmpty(method, status) {
  if (method === 'HEAD') return true;
  if (status === 204 || status === 304) return true;
  if (Number.isInteger(status) && status >= 100 && status < 200) return true;
  return false;
}

/** 读取直到对端关闭连接（用于既无 Content-Length 也非 chunked 的响应）。 */
function readUntilClose(sock, initial) {
  return new Promise((resolve, reject) => {
    let buf = initial || Buffer.alloc(0);
    const onData = (c) => { buf = Buffer.concat([buf, c]); };
    const onEnd = () => { cleanup(); resolve(buf); };
    const onErr = (e) => { cleanup(); reject(e); };
    function cleanup() {
      sock.removeListener('data', onData);
      sock.removeListener('end', onEnd);
      sock.removeListener('error', onErr);
    }
    sock.on('data', onData);
    sock.on('end', onEnd);
    sock.on('error', onErr);
  });
}

async function readBody(sock, headers, initial, opts = {}) {
  if (bodyMustBeEmpty(opts.method, opts.status)) return Buffer.alloc(0);

  const te = getHeader(headers, 'transfer-encoding');
  const cl = parseInt(getHeader(headers, 'content-length'), 10);
  let buf = initial || Buffer.alloc(0);

  if (/chunked/i.test(te || '')) return readChunked(sock, buf);

  if (Number.isFinite(cl) && cl > 0) {
    while (buf.length < cl) {
      buf = Buffer.concat([buf, await nextData(sock)]);
    }
    return buf.slice(0, cl);
  }

  // 请求侧无长度时不能等连接关闭（连接可能复用），按空 body 处理；
  // 仅响应侧允许按“连接关闭”作为 body 结束标志。
  if (opts.allowEof) return readUntilClose(sock, buf);
  return Buffer.alloc(0);
}

function decodeContent(body, encoding) {
  if (!encoding || !body.length) return body;
  switch (encoding.toLowerCase()) {
    case 'gzip':
    case 'x-gzip':
      return zlib.gunzipSync(body);
    case 'deflate':
      try { return zlib.inflateSync(body); } catch { return zlib.inflateRawSync(body); }
    case 'br':
      return zlib.brotliDecompressSync(body);
    default:
      return body;
  }
}

/** 解码失败时保留原始字节与内容编码，避免删掉编码头却回传未解压数据导致页面损坏。 */
function decodeOrRaw(body, encoding) {
  if (!encoding || !body.length) return { body, decoded: true };
  try {
    return { body: decodeContent(body, encoding), decoded: true };
  } catch {
    return { body, decoded: false };
  }
}

function classifyType(contentType) {
  const t = (contentType || '').toLowerCase();
  if (t.includes('json')) return 'json';
  if (t.includes('html')) return 'html';
  if (t.includes('javascript') || t.includes('ecmascript')) return 'js';
  if (t.includes('css')) return 'css';
  if (t.includes('xml')) return 'xml';
  if (t.startsWith('image/')) return 'image';
  if (t.startsWith('font/')) return 'font';
  if (t.includes('text')) return 'text';
  return 'other';
}

function bodyToText(buf) {
  if (!buf || !buf.length) return '';
  // 简单判断可打印文本，避免把二进制大段输出为乱码
  const sample = buf.slice(0, 512);
  let nonPrint = 0;
  for (const b of sample) {
    if (b === 9 || b === 10 || b === 13 || (b >= 32 && b < 127) || b >= 128) continue;
    nonPrint++;
  }
  if (nonPrint / sample.length > 0.15) return '';
  return buf.toString('utf8');
}

// ---------------------------------------------------------------- 代理引擎

class MitmProxy extends EventEmitter {
  /**
   * @param {{port:number, certManager:object}} opts
   */
  constructor(opts) {
    super();
    this.port = opts.port || 8888;
    this.certs = opts.certManager;
    this.server = null;
    this.running = false;
    this.sessions = new Map();
    this.seq = 0;
    this.maxSessions = 2000;
    this.breakOnRequest = false;
    this.breakOnResponse = false;
    this.breakFilter = ''; // 断点域名过滤；为空表示拦截全部
    // 软暂停“读取”：代理仍正常转发并保留系统代理，但不记录会话、不触发断点挂起。
    // 与 stop() 不同，暂停期间浏览器网络不中断；恢复后原有断点勾选继续生效。
    this.capturePaused = false;
    this._pending = new Map(); // sessionId -> { stage, resolve }
    this._clients = new Set();
  }

  start() {
    if (this.running) return Promise.resolve();
    this.capturePaused = false; // 重新启动代理时恢复读取
    return new Promise((resolve, reject) => {
      this.server = net.createServer((sock) => this._onClient(sock).catch((err) => {
        this.emit('log', `连接处理异常: ${err.stack || err.message}`);
        sock.destroy();
      }));
      this.server.on('error', (err) => {
        this.emit('log', `代理服务错误: ${err.message}`);
        reject(err);
      });
      this.server.listen(this.port, '127.0.0.1', () => {
        this.running = true;
        this.emit('log', `代理已启动：127.0.0.1:${this.port}`);
        resolve();
      });
    });
  }

  stop() {
    this.capturePaused = false; // 停止即结束软暂停态，下次启动默认读取
    if (!this.running) return;
    this.running = false;
    for (const sock of this._clients) sock.destroy();
    this._clients.clear();
    if (this.server) {
      this.server.close(() => this.emit('log', '代理已停止。'));
      this.server = null;
    }
  }

  setBreakpoints({ request, response }) {
    this.breakOnRequest = !!request;
    this.breakOnResponse = !!response;
  }

  /** 设置断点域名过滤（仅影响是否挂起，不影响查看记录）。 */
  setBreakFilter(text) {
    this.breakFilter = String(text || '').trim();
  }

  /** 暂停/恢复 HTTP(S) 读取（记录与断点），不停止代理转发。 */
  setCapturePaused(paused) {
    this.capturePaused = !!paused;
    if (this.capturePaused) {
      // 暂停读取时不应再产生新的挂起；已挂起的包保留，用户仍可裁决。
      this.emit('log', '已暂停 HTTP(S) 读取：代理继续转发，但不记录新会话、不触发新拦截。');
    } else {
      this.emit('log', '已恢复 HTTP(S) 读取。');
    }
    return this.capturePaused;
  }

  _breakAllowed(session) {
    if (this.capturePaused) return false;
    return shouldBreak(session, this.breakFilter);
  }

  clearSessions() {
    this.sessions.clear();
  }

  getSession(id) {
    return this.sessions.get(id) || null;
  }

  listSessions() {
    return [...this.sessions.values()].map((s) => this.buildSummary(s));
  }

  // ------------------------------------------------------------- 连接入口

  async _onClient(sock) {
    this._clients.add(sock);
    sock.on('error', () => { try { sock.destroy(); } catch { /* 忽略 */ } });
    sock.on('close', () => this._clients.delete(sock));

    let head;
    try {
      head = await readHeaders(sock);
      this.emit('log', `解析首行: ${JSON.stringify(head.firstLine)}`);
    } catch (err) {
      this.emit('log', `读取头失败: ${err.message}`);
      return sock.destroy();
    }
    if (!head.firstLine) return sock.destroy();

    const match = head.firstLine.match(/^(\S+)\s+(\S+)\s+HTTP\/([\d.]+)/);
    if (!match) return sock.destroy();

    const method = match[1];
    const target = match[2];
    const version = match[3];

    if (method === 'CONNECT') {
      await this._handleConnect(sock, target, head);
    } else {
      await this._handlePlain(sock, method, target, version, head, {
        scheme: 'http', encrypted: false
      });
    }
  }

  async _handleConnect(sock, target, head) {
    const idx = target.lastIndexOf(':');
    const host = idx > 0 ? target.slice(0, idx) : target;
    const port = idx > 0 ? parseInt(target.slice(idx + 1), 10) : 443;

    // 先回复客户端隧道已建立
    sock.write('HTTP/1.1 200 Connection Established\r\n\r\n');

    let secure;
    try {
      const entry = this.certs.getHostCertificate(host);
      secure = new tls.TLSSocket(sock, {
        secureContext: entry.context,
        isServer: true,
        servername: host,
        // 本代理的报文解析器面向 HTTP/1.x；显式拒绝与浏览器协商 HTTP/2，
        // 否则浏览器可能发来 h2 二进制帧，表现为大量网站经代理后打不开。
        ALPNProtocols: ['http/1.1']
      });
      await new Promise((resolve, reject) => {
        secure.once('secure', resolve);
        secure.once('error', reject);
      });
    } catch (err) {
      this.emit('log', `TLS 握手失败 ${host}: ${err.message}`);
      return sock.destroy();
    }

    // 握手后客户端发来明文 HTTP 请求
    let inner;
    try {
      inner = await readHeaders(secure);
    } catch (err) {
      return secure.destroy();
    }
    const m = inner.firstLine.match(/^(\S+)\s+(\S+)\s+HTTP\/([\d.]+)/);
    if (!m) return secure.destroy();

    await this._handlePlain(secure, m[1], m[2], m[3], inner, {
      scheme: 'https', encrypted: true, host, port
    });
  }

  // ------------------------------------------------------------- 明文转发

  async _handlePlain(sock, method, target, version, head, meta) {
    let host = meta.host || '';
    let port = meta.port || (meta.scheme === 'https' ? 443 : 80);
    let path = target;

    // 绝对 URI（明文代理常见）
    if (/^https?:\/\//i.test(target)) {
      const u = new URL(target);
      host = u.hostname;
      port = u.port ? parseInt(u.port, 10) : (u.protocol === 'https:' ? 443 : 80);
      path = u.pathname + u.search;
      meta.scheme = u.protocol.replace(':', '');
    } else {
      const hostHeader = getHeader(head.headers, 'host');
      if (hostHeader) {
        const hi = hostHeader.lastIndexOf(':');
        host = hi > 0 ? hostHeader.slice(0, hi) : hostHeader;
        port = hi > 0 ? parseInt(hostHeader.slice(hi + 1), 10) : port;
      }
    }
    if (!host) return sock.destroy();

    // WebSocket / Upgrade 长连接：原样双向隧道透传，不缓冲请求体、不进断点改包。
    // 否则握手被挂起或按“单请求后关闭”处理，浏览器会反复重连并反复弹出拦截窗。
    if (isUpgradeRequest(head.headers)) {
      return this._tunnelUpgrade(sock, { method, path, head, host, port, tls: meta.scheme === 'https' });
    }

    // 读取请求体
    const reqBodyRaw = await readBody(sock, head.headers, head.rest, { method });
    const reqEncoding = getHeader(head.headers, 'content-encoding');
    const reqDecoded = decodeOrRaw(reqBodyRaw, reqEncoding);
    const reqBodyDecoded = reqDecoded.body;

    const session = this._newSession({
      method, host, port, path, scheme: meta.scheme, encrypted: meta.encrypted,
      reqHeaders: head.headers, reqBody: reqBodyDecoded
    });
    session.upstream = null;

    // 请求断点
    let reqHeaders = head.headers.map((h) => ({ ...h }));
    let finalReqBody = reqBodyDecoded;
    if (this.breakOnRequest && this._breakAllowed(session)) {
      if (this._pending.size >= MAX_PENDING_INTERCEPTS) {
        this.emit('log', `挂起拦截已达上限 ${MAX_PENDING_INTERCEPTS}，本次自动放行：${session.host}${session.path}`);
      } else {
        const decision = await this._awaitIntercept(session, 'request', sock);
        if (!decision || decision.action === 'drop') {
          session.state = decision && decision.clientClosed ? 'canceled' : 'dropped';
          session.error = decision && decision.clientClosed ? '客户端已断开' : '请求被手动丢弃';
          this._pushUpdate(session);
          return sock.destroy();
        }
        if (decision.request) {
          if (decision.request.headers) reqHeaders = decision.request.headers;
          if (decision.request.body !== undefined) finalReqBody = Buffer.from(decision.request.body, 'utf8');
          // IDE 允许改写请求起始行的方法与目标路径；host/上游连接保持不变。
          if (decision.request.method) method = String(decision.request.method).toUpperCase();
          if (decision.request.path) path = String(decision.request.path);
        }
      }
    }
    this._applyRequest(session, reqHeaders, finalReqBody);
    // 断点里改过 body 后按明文转发，需要移除原内容编码；否则沿用解码是否成功。
    const reqEncodingStripped = reqDecoded.decoded || finalReqBody !== reqBodyDecoded;

    this.emit('log', `收到 ${method} ${target} -> ${host}:${port}${path}`);

    // 连接上游
    let upstream;
    try {
      upstream = await this._connectUpstream(host, port, meta.scheme === 'https', host);
      session.upstream = upstream;
      this.emit('log', `上游已连接 ${host}:${port}`);
    } catch (err) {
      session.state = 'error';
      session.error = `上游连接失败: ${err.message}`;
      this._pushUpdate(session);
      this._safeWrite(sock, this._buildResponse(502, 'Bad Gateway', [], Buffer.from(session.error)));
      return sock.destroy();
    }

    upstream.on('error', (err) => this.emit('log', `上游错误 ${host}: ${err.message}`));

    // 构造并发送请求报文
    const requestLine = `${method} ${path} HTTP/1.1`;
    const forwardHeaders = this._cleanHeaders(reqHeaders, finalReqBody.length, {
      stripEncoding: reqEncodingStripped
    });
    upstream.write(this._buildRequest(requestLine, forwardHeaders, finalReqBody));

    // 读取响应
    let resHead;
    try {
      resHead = await readHeaders(upstream);
    } catch (err) {
      session.state = 'error';
      session.error = `读取响应失败: ${err.message}`;
      this._pushUpdate(session);
      return sock.destroy();
    }

    this.emit('log', `上游响应: ${resHead.firstLine}`);
    const resLineMatch = resHead.firstLine.match(/^HTTP\/([\d.]+)\s+(\d+)\s*(.*)$/);
    const statusCode = resLineMatch ? parseInt(resLineMatch[2], 10) : 0;
    const statusMessage = resLineMatch ? resLineMatch[3] : '';
    const resBodyRaw = await readBody(upstream, resHead.headers, resHead.rest, {
      method,
      status: statusCode,
      allowEof: true
    });
    const resEncoding = getHeader(resHead.headers, 'content-encoding');
    const resDecoded = decodeOrRaw(resBodyRaw, resEncoding);
    const resBody = resDecoded.body;

    this._applyResponse(session, statusCode, statusMessage, resHead.headers, resBody);

    // 响应断点
    let resHeaders = resHead.headers.map((h) => ({ ...h }));
    let finalResBody = resBody;
    if (this.breakOnResponse && this._breakAllowed(session)) {
      if (this._pending.size >= MAX_PENDING_INTERCEPTS) {
        this.emit('log', `挂起拦截已达上限 ${MAX_PENDING_INTERCEPTS}，响应自动放行：${session.host}${session.path}`);
      } else {
        const decision = await this._awaitIntercept(session, 'response', sock);
        if (!decision || decision.action === 'drop') {
          session.state = decision && decision.clientClosed ? 'canceled' : 'dropped';
          session.error = decision && decision.clientClosed ? '客户端已断开' : '响应被手动丢弃';
          this._pushUpdate(session);
          return sock.destroy();
        }
        if (decision.response) {
          if (decision.response.statusCode !== undefined) session.statusCode = decision.response.statusCode;
          if (decision.response.statusMessage) session.statusMessage = String(decision.response.statusMessage);
          if (decision.response.headers) resHeaders = decision.response.headers;
          if (decision.response.body !== undefined) finalResBody = Buffer.from(decision.response.body, 'utf8');
        }
      }
    }
    this._applyResponse(session, session.statusCode, session.statusMessage, resHeaders, finalResBody);

    // 回写客户端（成功解压或断点改写后去掉内容编码与分块，按实际长度回写；
    // 若原始压缩体解码失败则保留原编码，原样透传，避免损坏响应）。
    const resEncodingStripped = resDecoded.decoded || finalResBody !== resBody;
    const clientHeaders = this._cleanHeaders(resHeaders, finalResBody.length, {
      stripEncoding: resEncodingStripped
    });
    this._safeWrite(sock, this._buildResponse(session.statusCode, session.statusMessage, clientHeaders, finalResBody));

    session.state = 'done';
    session.durationMs = Date.now() - session.startedAt;
    this._pushUpdate(session);

    // MVP：处理完单请求后关闭连接（keep-alive 复用见后续版本）
    upstream.destroy();
    sock.destroy();
  }

  /**
   * WebSocket / Upgrade 隧道：把解密后的客户端字节原样转发到上游，
   * 上游 101 响应及后续双向帧直接 pipe，不解析消息体、不触发断点。
   */
  async _tunnelUpgrade(client, { method, path, head, host, port, tls }) {
    let upstream;
    try {
      upstream = await this._connectUpstream(host, port, tls, host);
    } catch (err) {
      this.emit('log', `升级隧道上游连接失败 ${host}: ${err.message}`);
      this._safeWrite(client, this._buildResponse(502, 'Bad Gateway', [], Buffer.from(err.message)));
      return client.destroy();
    }

    let closed = false;
    const cleanup = () => {
      if (closed) return;
      closed = true;
      try { client.destroy(); } catch { /* 忽略 */ }
      try { upstream.destroy(); } catch { /* 忽略 */ }
    };
    client.on('error', cleanup);
    upstream.on('error', cleanup);
    client.on('close', cleanup);
    upstream.on('close', cleanup);

    try {
      // 原样重建握手请求（保留 Connection/Upgrade/Sec-WebSocket-* 等头）；
      // head.rest 是头部之后可能已预读到的首帧，需一并转发，之后交给 pipe。
      const requestLine = `${method} ${path} HTTP/1.1`;
      upstream.write(this._buildRequest(requestLine, head.headers, head.rest || Buffer.alloc(0)));
      upstream.pipe(client);
      client.pipe(upstream);
      this.emit('log', `升级隧道已建立：${host}${path}`);
    } catch (err) {
      this.emit('log', `升级隧道转发异常 ${host}: ${err.message}`);
      cleanup();
    }
  }

  _connectUpstream(host, port, secure, servername) {
    return new Promise((resolve, reject) => {
      let conn;
      if (secure) {
        conn = tls.connect({ host, port, servername, rejectUnauthorized: false, minVersion: 'TLSv1.2' });
      } else {
        conn = net.connect({ host, port });
      }
      const onReady = () => {
        // 连接建立后取消连接超时，避免长响应/空闲连接被定时器误杀。
        conn.setTimeout(0);
        resolve(conn);
      };
      conn.once('connect', onReady);
      conn.once('secureConnect', onReady);
      conn.once('error', reject);
      conn.setTimeout(15000, () => { conn.destroy(); reject(new Error('连接超时')); });
    });
  }

  // ------------------------------------------------------------- 报文构造

  _cleanHeaders(headers, bodyLen, opts = {}) {
    const stripEncoding = opts.stripEncoding !== false;
    let out = headers.filter((h) => !HOP_BY_HOP.has(h.k.toLowerCase()));
    if (stripEncoding) out = removeHeader(out, 'content-encoding');
    out = removeHeader(out, 'content-length');
    // 当前每个连接只处理一个请求/响应后主动关闭，显式告知对端，
    // 避免浏览器在已关闭的 keep-alive 连接上复用导致偶发加载失败。
    out = removeHeader(out, 'connection');
    out.push({ k: 'Connection', v: 'close' });
    if (bodyLen > 0) out.push({ k: 'Content-Length', v: String(bodyLen) });
    return out;
  }

  _buildRequest(requestLine, headers, body) {
    const head = [requestLine];
    for (const h of headers) head.push(`${h.k}: ${h.v}`);
    return Buffer.concat([
      Buffer.from(head.join('\r\n') + '\r\n\r\n', 'utf8'),
      body
    ]);
  }

  _buildResponse(statusCode, statusMessage, headers, body) {
    const head = [`HTTP/1.1 ${statusCode} ${statusMessage || ''}`];
    for (const h of headers) head.push(`${h.k}: ${h.v}`);
    return Buffer.concat([
      Buffer.from(head.join('\r\n') + '\r\n\r\n', 'utf8'),
      body
    ]);
  }

  _safeWrite(sock, data) {
    if (!sock.destroyed) sock.write(data);
  }

  // ------------------------------------------------------------- 会话记录

  _newSession(data) {
    const id = 's' + (++this.seq);
    const portPart = (data.port !== 80 && data.port !== 443) ? `:${data.port}` : '';
    const session = {
      id,
      seq: this.seq,
      method: data.method,
      host: data.host,
      port: data.port,
      path: data.path,
      scheme: data.scheme,
      encrypted: data.encrypted,
      url: `${data.scheme}://${data.host}${portPart}${data.path}`,
      reqHeaders: data.reqHeaders,
      referer: getHeader(data.reqHeaders, 'referer') || '',
      origin: getHeader(data.reqHeaders, 'origin') || '',
      reqBody: data.reqBody,
      reqBodyText: bodyToText(data.reqBody),
      statusCode: 0,
      statusMessage: '',
      resHeaders: [],
      resBody: Buffer.alloc(0),
      resBodyText: '',
      resType: '',
      sizeReq: data.reqBody.length,
      sizeRes: 0,
      durationMs: 0,
      state: 'request',
      error: '',
      startedAt: Date.now(),
      upstream: null
    };
    if (!this.capturePaused) {
      this.sessions.set(id, session);
      if (this.sessions.size > this.maxSessions) {
        const first = this.sessions.keys().next().value;
        this.sessions.delete(first);
      }
    }
    this._pushUpdate(session);
    return session;
  }

  _applyRequest(session, headers, body) {
    session.reqHeaders = headers;
    session.reqBody = body;
    session.reqBodyText = bodyToText(body);
    session.sizeReq = body.length;
  }

  _applyResponse(session, statusCode, statusMessage, headers, body) {
    session.statusCode = statusCode;
    session.statusMessage = statusMessage;
    session.resHeaders = headers;
    session.resBody = body;
    session.resBodyText = bodyToText(body);
    session.resType = classifyType(getHeader(headers, 'content-type'));
    session.sizeRes = body.length;
  }

  buildSummary(session) {
    return {
      id: session.id,
      seq: session.seq,
      method: session.method,
      url: session.url,
      host: session.host,
      path: session.path,
      scheme: session.scheme,
      encrypted: session.encrypted,
      referer: session.referer || '',
      statusCode: session.statusCode,
      statusMessage: session.statusMessage,
      resType: session.resType,
      sizeReq: session.sizeReq,
      sizeRes: session.sizeRes,
      durationMs: session.durationMs,
      state: session.state,
      error: session.error,
      startedAt: session.startedAt
    };
  }

  buildDetail(session) {
    return {
      ...this.buildSummary(session),
      reqHeaders: headersToApi(session.reqHeaders),
      resHeaders: headersToApi(session.resHeaders),
      reqBodyText: session.reqBodyText,
      resBodyText: session.resBodyText,
      reqBodyHex: session.reqBody.length ? session.reqBody.toString('hex') : '',
      resBodyHex: session.resBody.length ? session.resBody.toString('hex') : ''
    };
  }

  _pushUpdate(session) {
    if (this.capturePaused) return; // 软暂停期间不向界面推送会话
    this.emit('session-updated', this.buildSummary(session));
  }

  // ------------------------------------------------------------- 断点拦截

  _awaitIntercept(session, stage, sock) {
    return new Promise((resolve) => {
      let settled = false;
      let timer = null;

      const finish = (decision, reason) => {
        if (settled) return;
        settled = true;
        if (timer) clearTimeout(timer);
        if (sock) { try { sock.removeListener('close', onClose); } catch { /* 忽略 */ } }
        this._pending.delete(session.id);
        this.emit('intercept-done', { sessionId: session.id, stage, reason: reason || 'resolve' });
        resolve(decision);
      };
      const onClose = () => finish({ action: 'drop', clientClosed: true }, 'client-close');

      // 超时兜底：用户长时间不处理时自动放行，避免连接与内存堆积。
      timer = setTimeout(() => {
        this.emit('log', `拦截等待超时（${INTERCEPT_TIMEOUT_MS / 1000}s），自动放行：${session.host}${session.path}`);
        finish({ action: 'forward', timeout: true }, 'timeout');
      }, INTERCEPT_TIMEOUT_MS);

      // 客户端断开（关页面/取消请求）时立即结束等待，避免协程与 socket 泄漏。
      if (sock && typeof sock.once === 'function') sock.once('close', onClose);

      this._pending.set(session.id, { stage, resolve: (d) => finish(d, 'user') });
      this.emit('intercept', {
        sessionId: session.id,
        stage,
        timeoutMs: INTERCEPT_TIMEOUT_MS,
        expiresAt: Date.now() + INTERCEPT_TIMEOUT_MS,
        snapshot: this.buildDetail(session)
      });
    });
  }

  /**
   * 界面对拦截会话作出裁决。
   * @param {string} sessionId
   * @param {{action:'forward'|'drop', request?:{headers:Array,body:string}, response?:{statusCode:number,headers:Array,body:string}}} decision
   */
  resolveIntercept(sessionId, decision) {
    const pending = this._pending.get(sessionId);
    if (!pending) return;
    this._pending.delete(sessionId);

    // 界面使用 {name,value}，转发层使用 {k,v}，裁决进入转发流程前统一转换。
    if (decision && decision.request && Array.isArray(decision.request.headers)) {
      decision.request.headers = headersFromApi(decision.request.headers);
    }
    if (decision && decision.response && Array.isArray(decision.response.headers)) {
      decision.response.headers = headersFromApi(decision.response.headers);
    }
    pending.resolve(decision);
  }
}

module.exports = { MitmProxy };
