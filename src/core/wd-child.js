/**
 * wd-child.js —— WinDivert 数据面子进程（ELECTRON_RUN_AS_NODE）
 *
 * 为什么独立进程：高频 WinDivertRecv/Send 与 koffi FFI 运行在紧凑循环里，
 * 任何原生层异常都不应拖垮 Electron 主进程（与 sniffer-child 同一隔离策略）。
 *
 * 生命周期：主进程每次“开始”fork 一个本进程，“停止”时直接 kill；
 * 进程死亡后 OS 立即回收 WinDivert 句柄与过滤器，不会在内核留下规则。
 *
 * 裁决顺序（命中即定）：
 *   1. IP/端口/协议阻断规则  -> 丢弃（不回注）
 *   2. DNS 查询域名阻断      -> 丢弃查询
 *   3. DNS 响应学习 / A 记录劫持改写 -> 回注（可能已改）
 *   4. 明文 HTTP 等长替换    -> 回注（已重算 TCP 校验和）
 *   5. 其余命中过滤器的包    -> 原样回注（绝不吞包）
 */

'use strict';

const {
  WdQueue, ADDR_SIZE, isOutboundAddr, markChecksumsValid,
  buildCaptureFilter, ruleHitsPacket, isValidIpv4
} = require('./wd-engine');
const U = require('./packet-utils');

let queue = null;
let running = false;
let cfg = null;
let filter = '';

const stats = {
  recv: 0,
  reinject: 0,
  dropped: 0,
  blockHits: {},
  dnsQueries: 0,
  dnsResponses: 0,
  dnsBlocked: 0,
  dnsHijacked: 0,
  dnsLearned: 0,
  httpSeen: 0,
  httpReplaced: 0,
  sendErrors: 0,
  startedAt: 0
};

/** domain -> Set<ip>，增量批量上报后清空。 */
const learn = new Map();
let lastFlush = 0;

function send(msg) {
  try { process.send(msg); } catch { /* 主进程已断开 */ }
}

function flushLearn(force) {
  const now = Date.now();
  if (!force && now - lastFlush < 1000) return;
  lastFlush = now;

  if (learn.size) {
    const items = [];
    for (const [domain, set] of learn) {
      items.push({ domain, ips: Array.from(set) });
      if (items.length >= 500) break;
    }
    for (const it of items) learn.delete(it.domain);
    if (items.length) send({ type: 'event', event: 'dns-learned', items });
  }
  send({ type: 'event', event: 'stats', stats: { ...stats, blockHits: { ...stats.blockHits } } });
}

function rememberDns(domain, ips) {
  if (!domain || !ips || !ips.length) return;
  let set = learn.get(domain);
  if (!set) {
    set = new Set();
    learn.set(domain, set);
  }
  for (const ip of ips) {
    if (!set.has(ip)) {
      set.add(ip);
      stats.dnsLearned++;
    }
  }
}

/**
 * 处理单个包，返回 'drop' | 'send'。
 * 任何解析/改写异常都不得吞包：异常时原样回注。
 */
function classify(pkt, len, addr, outbound) {
  let info = null;
  try {
    info = U.parsePacket(pkt);
  } catch {
    return 'send';
  }
  if (!info) return 'send';

  // 1) 阻断规则
  const rules = Array.isArray(cfg.rules) ? cfg.rules : [];
  for (const r of rules) {
    let hit = false;
    try { hit = ruleHitsPacket(info, outbound, r); } catch { hit = false; }
    if (hit) {
      stats.dropped++;
      const key = r.id || `${r.direction || 'out'}:${r.proto || 'any'}:${r.port || ''}:${(r.ips || []).join('|')}`;
      stats.blockHits[key] = (stats.blockHits[key] || 0) + 1;
      return 'drop';
    }
  }

  const isDns = info.proto === 'udp'
    && (info.srcPort === 53 || info.dstPort === 53)
    && info.payload && info.payload.length;

  // 2/3) DNS
  if (isDns) {
    let dns = null;
    try { dns = U.parseDns(info.payload); } catch { dns = null; }
    if (dns) {
      const qname = dns.questions && dns.questions[0] && dns.questions[0].name;
      const dnsCfg = cfg.dns || {};

      if (!dns.qr) {
        stats.dnsQueries++;
        const blockDomains = dnsCfg.blockDomains || [];
        if (qname && blockDomains.some((d) => U.domainMatches(qname, d))) {
          stats.dnsBlocked++;
          return 'drop';
        }
      } else {
        stats.dnsResponses++;
        const ips = (dns.aRecords || []).map((a) => a.ip);
        if (dnsCfg.learn && qname) rememberDns(qname, ips);

        const hijack = dnsCfg.hijack || [];
        if (qname && hijack.length && ips.length) {
          for (const h of hijack) {
            if (!h || !h.ip || !isValidIpv4(h.ip)) continue;
            if (!U.domainMatches(qname, h.domain)) continue;
            try {
              const n = U.rewriteDnsA(pkt, info, h.domain, h.ip);
              if (n > 0) {
                stats.dnsHijacked += n;
                markChecksumsValid(addr, 'udp');
              }
            } catch (e) {
              send({ type: 'event', event: 'warn', message: `DNS 改写失败：${e.message}` });
            }
            break; // 一个域名只应用第一条命中的劫持映射
          }
        }
      }
    }
    return 'send';
  }

  // 4) 明文 HTTP 等长替换（仅出站请求）
  const httpRules = Array.isArray(cfg.http) ? cfg.http : [];
  if (outbound && info.proto === 'tcp' && info.payload && info.payload.length && httpRules.length) {
    for (const h of httpRules) {
      if (!h || h.enabled === false || !h.find || h.replace == null) continue;
      const port = Number(h.port) || 80;
      if (info.dstPort !== port) continue;
      try {
        const n = U.replaceEqualLength(info.payload, h.find, h.replace);
        if (n > 0) {
          U.fixTransportChecksum(pkt, info);
          markChecksumsValid(addr, 'tcp');
          stats.httpReplaced += n;
          stats.httpSeen++;
        }
      } catch (e) {
        // 变长等不支持的替换：上报一次类别的提示由上层校验，这里不吞包
        if (!h._warned) {
          h._warned = true;
          send({ type: 'event', event: 'warn', message: `HTTP 替换未生效：${e.message}` });
        }
      }
    }
  }

  return 'send';
}

async function loop() {
  const pkt = Buffer.alloc(65535);
  const addr = Buffer.alloc(ADDR_SIZE);
  let sinceYield = 0;

  send({ type: 'event', event: 'started', filter, startedAt: stats.startedAt });

  while (running) {
    let len;
    try {
      len = queue.recv(pkt, addr);
    } catch (e) {
      if (!running || (e && e.closed)) break;
      send({ type: 'event', event: 'error', message: e.message, code: e.win32Code });
      await new Promise((r) => setTimeout(r, 50));
      continue;
    }
    if (!len || len <= 0) continue;

    stats.recv++;
    let action = 'send';
    try {
      const outbound = isOutboundAddr(addr);
      action = classify(pkt, len, addr, outbound);
    } catch (e) {
      action = 'send'; // 裁决异常绝不吞包
      send({ type: 'event', event: 'warn', message: `处理异常已放行：${e.message}` });
    }

    if (action === 'drop') {
      // 不回注即内核丢弃
    } else {
      try {
        queue.send(pkt, len, addr);
        stats.reinject++;
      } catch (e) {
        stats.sendErrors++;
      }
    }

    sinceYield++;
    // 时间驱动 + 批量驱动：DNS 等稀疏流量也要在收到包时周期性上报。
    // flush 后让出一次事件循环，确保 process.send 的 IPC 真正写出。
    if (sinceYield >= 128 || Date.now() - lastFlush >= 1000) {
      sinceYield = 0;
      flushLearn(true);
      await new Promise((r) => setImmediate(r));
    }
  }

  flushLearn(true);
  send({ type: 'event', event: 'stopped', stats: { ...stats } });
}

function start(config) {
  stopInternal();
  cfg = config || {};
  filter = buildCaptureFilter(cfg);
  if (!filter) {
    running = false;
    send({ type: 'event', event: 'idle', message: '没有需要捕获的规则' });
    return { running: false, filter: '' };
  }
  queue = new WdQueue(cfg.dllDir);
  queue.open(filter, 0);
  running = true;
  stats.startedAt = Date.now();
  Object.assign(stats, {
    recv: 0, reinject: 0, dropped: 0, blockHits: {},
    dnsQueries: 0, dnsResponses: 0, dnsBlocked: 0, dnsHijacked: 0,
    dnsLearned: 0, httpSeen: 0, httpReplaced: 0, sendErrors: 0
  });
  learn.clear();
  // 关键：先让 start 的 IPC 回复发出并留出 flush 时间，再进入阻塞式 recv 循环；
  // 否则同步 WinDivertRecv 会卡住消息循环，主进程永远收不到 reply。
  setTimeout(() => {
    loop().catch((e) => {
      send({ type: 'event', event: 'fatal', message: e.message, stack: e.stack });
      process.exit(2);
    });
  }, 150);
  return { running: true, filter, startedAt: stats.startedAt };
}

function stopInternal() {
  running = false;
  if (queue) {
    try { queue.close(); } catch { /* ignore */ }
    queue = null;
  }
}

process.on('message', (msg) => {
  if (!msg || msg.type !== 'cmd') return;
  const { reqId, cmd, args } = msg;
  const reply = (ok, data) => {
    try { process.send({ type: 'reply', reqId, ok, data }); } catch { /* ignore */ }
  };
  try {
    if (cmd === 'ping') return reply(true, 'pong');
    if (cmd === 'start') {
      const r = start(args && args.config);
      return reply(true, r);
    }
    if (cmd === 'stop') {
      stopInternal();
      return reply(true, { running: false });
    }
    if (cmd === 'quit') {
      stopInternal();
      reply(true, {});
      setTimeout(() => process.exit(0), 50);
      return;
    }
    reply(false, `未知命令 ${cmd}`);
  } catch (e) {
    reply(false, { message: e.message, code: e.win32Code, stack: e.stack });
  }
});

process.on('uncaughtException', (e) => {
  try { send({ type: 'event', event: 'fatal', message: e.message, stack: e.stack }); } catch { /* ignore */ }
  setTimeout(() => process.exit(1), 50);
});

send({ type: 'ready' });
