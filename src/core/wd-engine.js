/**
 * wd-engine.js —— WinDivert 网络层阻断引擎
 *
 * 设计原则（安全第一，避免规则 bug 断网）：
 *  - 使用 WinDivert 2.2 的 WINDIVERT_FLAG_DROP 句柄：只有“精确命中过滤器”的包
 *    才由内核直接丢弃；未命中的流量根本不进入本进程，性能与稳定性与本程序无关。
 *  - 不做全流量用户态转发，因此不存在“JS 循环卡住/崩溃导致全网断流”的路径。
 *  - 关闭句柄或进程退出时，驱动立即清除该过滤器；异常死亡由 OS 回收句柄，
 *    不会在内核留下永久阻断规则，也不需要预装/常驻一个内核服务。
 *  - 每条规则必须限定“目标地址或端口”，拒绝生成纯方向/纯协议的宽过滤器，
 *    防止误把全部 TCP/UDP 丢弃。
 *
 * 域名由上层解析为 IPv4 地址后传入（WinDivert 过滤器只接受字面 IP）。
 */

const path = require('path');
const fs = require('fs');
const { execFileSync } = require('child_process');
const koffi = require('koffi');

const LAYER_NETWORK = 0;
const FLAG_DROP = 0x0002;
const INVALID = -1;

/** 定位 WinDivert.dll / WinDivert64.sys 所在目录（打包后在 resources/windivert）。 */
function resolveWdDir() {
  if (process.env.PACKETSPY_WD_DIR) return process.env.PACKETSPY_WD_DIR;
  try {
    // 打包后的 Electron 主进程：process.resourcesPath/windivert
    const res = process.resourcesPath;
    if (res && fs.existsSync(path.join(res, 'windivert', 'WinDivert.dll'))) {
      return path.join(res, 'windivert');
    }
  } catch { /* 非 Electron 环境 */ }
  // 开发环境：仓库内官方 SDK
  return path.join(__dirname, '..', '..', 'vendor', 'windivert', 'sdk', 'WinDivert-2.2.2-A', 'x64');
}

function dllPath() {
  return path.join(resolveWdDir(), 'WinDivert.dll');
}

/** 当前进程是否以管理员身份运行（WinDivertOpen 需要提升）。 */
function isElevatedSync() {
  try {
    execFileSync('net', ['session'], { stdio: 'ignore', windowsHide: true, timeout: 3000 });
    return true;
  } catch {
    return false;
  }
}

function isValidIpv4(ip) {
  const m = String(ip || '').trim().match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return false;
  return m.slice(1).every((n) => Number(n) >= 0 && Number(n) <= 255);
}

/**
 * 把单条规则编译为 WinDivert 过滤表达式。
 * @param {{direction?:string,proto?:string,port?:number|string,ips?:string[]}} r
 * @returns {string}
 */
function ruleExpression(r) {
  const direction = r.direction === 'in' ? 'inbound' : r.direction === 'both' ? '' : 'outbound';
  const proto = ['tcp', 'udp', 'icmp'].includes(String(r.proto).toLowerCase())
    ? String(r.proto).toLowerCase() : '';
  const port = r.port === '' || r.port == null ? null : Number(r.port);
  const ips = Array.isArray(r.ips) ? r.ips.filter(isValidIpv4) : [];

  if (!ips.length && !port) {
    throw new Error('每条阻断规则至少要填写目标地址（IP/域名）或端口，已拒绝过宽规则');
  }
  if (port != null && (!Number.isInteger(port) || port < 1 || port > 65535)) {
    throw new Error(`端口非法：${r.port}`);
  }
  if (port != null && proto !== 'tcp' && proto !== 'udp') {
    throw new Error('按端口阻断时协议需选择 TCP 或 UDP');
  }

  const parts = [];
  if (direction) parts.push(direction);
  if (proto) parts.push(proto);

  if (ips.length) {
    // 出站阻断“目标地址”，入站阻断“远端源地址”。
    const addrField = direction === 'inbound' ? 'ip.SrcAddr' : 'ip.DstAddr';
    const addrExpr = ips.map((ip) => `${addrField} == ${ip}`).join(' or ');
    parts.push(`(${addrExpr})`);
  }
  if (port != null) {
    parts.push(`${proto}.DstPort == ${port}`);
  }
  return `(${parts.join(' and ')})`;
}

/**
 * 规则集 -> 完整过滤器；多条规则之间为“或”。
 * @param {Array} rules
 * @returns {string}
 */
function buildFilter(rules) {
  if (!Array.isArray(rules) || !rules.length) {
    throw new Error('没有启用的阻断规则');
  }
  if (rules.length > 64) throw new Error('最多支持 64 条阻断规则');
  const exprs = rules.map(ruleExpression);
  const filter = exprs.join(' or ');
  if (filter.length > 20000) throw new Error('规则过多，过滤器超长');
  return filter;
}

/** 把常见 Win32 错误码翻译为可操作提示。 */
function explainError(code) {
  switch (code) {
    case 5: return '需要管理员权限：请用“以管理员身份重启”后再开启网卡阻断（WinDivert 驱动需提升权限加载）。';
    case 87: return '过滤器表达式无效，请检查规则中的 IP / 端口 / 协议。';
    case 2: return '找不到 WinDivert 运行文件（WinDivert.dll / WinDivert64.sys），请重新安装本程序。';
    case 577: return 'Windows 拒绝加载驱动（签名校验失败或安全策略限制），请确认安装包完整并放行安全软件。';
    case 1275: return '驱动被系统或安全软件阻止加载（ERROR_DRIVER_BLOCKED），请在安全软件中放行 WinDivert64.sys。';
    case 1058: return 'WinDivert 驱动服务被禁用。';
    default: return `WinDivertOpen 失败，Win32 错误码 ${code}。`;
  }
}

class WdBlocker {
  constructor() {
    this.handle = null;
    this.filter = '';
    this.rules = [];
    this.startedAt = 0;
    this.dllDir = resolveWdDir();
    this._api = null;
  }

  available() {
    return fs.existsSync(path.join(this.dllDir, 'WinDivert.dll'))
      && fs.existsSync(path.join(this.dllDir, 'WinDivert64.sys'));
  }

  _load() {
    if (this._api) return this._api;
    const dll = koffi.load(dllPath());
    const kernel32 = koffi.load('kernel32.dll');
    this._api = {
      Open: dll.func('intptr_t WinDivertOpen(const char *filter, int layer, int16 priority, uint64 flags)'),
      Close: dll.func('int WinDivertClose(intptr_t handle)'),
      GetLastError: kernel32.func('uint32 GetLastError(void)')
    };
    return this._api;
  }

  /**
   * 用 DROP 过滤器开始阻断。
   * @param {Array} rules 已解析好 ips 的规则
   * @returns {{running:boolean,filter:string}}
   */
  start(rules) {
    if (this.handle != null) this.stop();
    if (!this.available()) {
      const e = new Error(explainError(2)); e.code = 2; throw e;
    }
    const filter = buildFilter(rules);
    const api = this._load();

    const h = api.Open(Buffer.from(filter + '\0', 'ascii'), LAYER_NETWORK, 0, BigInt(FLAG_DROP));
    const code = api.GetLastError();
    const hv = Number(h);
    if (hv === INVALID || hv === 0 || h === -1n) {
      const err = new Error(explainError(code));
      err.win32Code = code;
      throw err;
    }
    this.handle = h;
    this.filter = filter;
    this.rules = rules;
    this.startedAt = Date.now();
    return { running: true, filter, startedAt: this.startedAt };
  }

  stop() {
    if (this.handle == null) return { running: false };
    try {
      const api = this._load();
      api.Close(this.handle);
    } catch { /* 句柄关闭失败也继续清空引用，进程退出时 OS 会回收 */ }
    this.handle = null;
    this.filter = '';
    this.rules = [];
    this.startedAt = 0;
    return { running: false };
  }

  status() {
    return {
      running: this.handle != null,
      elevated: isElevatedSync(),
      available: this.available(),
      dllDir: this.dllDir,
      filter: this.filter,
      ruleCount: this.rules.length,
      startedAt: this.startedAt
    };
  }
}

// ---------------------------------------------------------------------------
// 数据面（v0.6.0）：可收包 / 改包 / 回注的普通 NETWORK 句柄
// ---------------------------------------------------------------------------

const ADDR_SIZE = 80; // sizeof(WINDIVERT_ADDRESS)，2.2.x x64
const BIT_OUTBOUND = 0x00020000;   // flags 偏移 8 处的 Outbound 位（bit17）
const BIT_IP_CKSUM = 0x00200000;   // bit21
const BIT_TCP_CKSUM = 0x00400000;  // bit22
const BIT_UDP_CKSUM = 0x00800000;  // bit23

function isOutboundAddr(addr) {
  try {
    return (addr.readUInt32LE(8) & BIT_OUTBOUND) !== 0;
  } catch {
    return false;
  }
}

/** 手动重算校验和后，把对应“校验和有效”位置位，避免网卡/驱动重复卸载计算。 */
function markChecksumsValid(addr, proto) {
  let f = addr.readUInt32LE(8);
  f |= BIT_IP_CKSUM;
  if (proto === 'tcp') f |= BIT_TCP_CKSUM;
  else if (proto === 'udp') f |= BIT_UDP_CKSUM;
  addr.writeUInt32LE(f >>> 0, 8);
}

/**
 * 组合数据面统一过滤器：阻断规则 OR DNS53（学习/劫持/域名阻断）OR 明文 HTTP 端口。
 * 返回空串表示没有任何需要捕获的流量。
 * @param {{rules?:Array,dns?:object,http?:Array}} cfg
 */
function buildCaptureFilter(cfg) {
  cfg = cfg || {};
  const parts = [];
  for (const r of Array.isArray(cfg.rules) ? cfg.rules : []) {
    try {
      parts.push(ruleExpression(r));
    } catch { /* 非法规则忽略，start 前应已校验 */ }
  }
  const dns = cfg.dns || {};
  const dnsWanted = dns.learn
    || (Array.isArray(dns.blockDomains) && dns.blockDomains.length)
    || (Array.isArray(dns.hijack) && dns.hijack.length);
  if (dnsWanted) {
    parts.push('(udp and (udp.SrcPort == 53 or udp.DstPort == 53))');
  }
  const ports = new Set();
  for (const h of Array.isArray(cfg.http) ? cfg.http : []) {
    const p = Number(h && h.port) || 80;
    if (Number.isInteger(p) && p >= 1 && p <= 65535) ports.add(p);
  }
  for (const p of ports) {
    parts.push(`(outbound and tcp and tcp.DstPort == ${p})`);
  }
  const filter = parts.join(' or ');
  if (filter.length > 20000) throw new Error('规则过多，过滤器超长');
  return filter;
}

/**
 * 用户态精确判定一个已入队的包是否命中阻断规则（与 ruleExpression 语义一致）。
 * 端口统一按 DstPort：出站=远端目标端口，入站=本机服务端口。
 */
function ruleHitsPacket(info, outbound, r) {
  if (!info) return false;
  const proto = String(r.proto || 'any').toLowerCase();
  if (proto === 'tcp' && info.proto !== 'tcp') return false;
  if (proto === 'udp' && info.proto !== 'udp') return false;
  if (proto === 'icmp' && info.proto !== 1 && info.proto !== 'icmp') return false;

  const dir = r.direction === 'in' ? 'in' : r.direction === 'both' ? 'both' : 'out';
  if (dir === 'out' && !outbound) return false;
  if (dir === 'in' && outbound) return false;

  const port = r.port === '' || r.port == null ? null : Number(r.port);
  const ips = Array.isArray(r.ips) ? r.ips.filter(isValidIpv4) : [];
  const peerIp = outbound ? info.dstIp : info.srcIp;

  if (port == null && !ips.length) return false; // 拒绝过宽规则
  if (port != null && info.dstPort !== port) return false;
  if (ips.length && !ips.includes(peerIp)) return false;
  return true;
}

/** 可收包 / 回注 / 改包的 WinDivert NETWORK 句柄（在独立子进程中高频调用）。 */
class WdQueue {
  constructor(dllDir) {
    this.dllDir = dllDir || resolveWdDir();
    this.handle = null;
    this.filter = '';
    this._api = null;
  }

  available() {
    return fs.existsSync(path.join(this.dllDir, 'WinDivert.dll'))
      && fs.existsSync(path.join(this.dllDir, 'WinDivert64.sys'));
  }

  _load() {
    if (this._api) return this._api;
    const dll = koffi.load(path.join(this.dllDir, 'WinDivert.dll'));
    const kernel32 = koffi.load('kernel32.dll');
    this._api = {
      Open: dll.func('intptr_t WinDivertOpen(const char *filter, int layer, int16 priority, uint64 flags)'),
      Close: dll.func('int WinDivertClose(intptr_t handle)'),
      Recv: dll.func('int WinDivertRecv(intptr_t handle, uint8_t *pPacket, uint packetLen, uint *pRecvLen, uint8_t *pAddr)'),
      Send: dll.func('int WinDivertSend(intptr_t handle, uint8_t *pPacket, uint packetLen, uint *pSendLen, const uint8_t *pAddr)'),
      GetLastError: kernel32.func('uint32 GetLastError(void)')
    };
    return this._api;
  }

  open(filter, priority = 0) {
    if (this.handle != null) this.close();
    if (!this.available()) {
      const e = new Error(explainError(2)); e.win32Code = 2; throw e;
    }
    if (!filter || !filter.trim()) throw new Error('过滤器为空，无需开启数据面');
    const api = this._load();
    const h = api.Open(Buffer.from(filter + '\0', 'ascii'), LAYER_NETWORK, priority, 0n);
    const code = api.GetLastError();
    if (Number(h) === INVALID || h === 0 || h === -1n) {
      const err = new Error(explainError(code));
      err.win32Code = code;
      throw err;
    }
    this.handle = h;
    this.filter = filter;
  }

  /** 阻塞接收一个包；pkt/addr 由调用方复用。返回实际包长。 */
  recv(pkt, addr) {
    const lenBuf = Buffer.alloc(4);
    const ok = this._api.Recv(this.handle, pkt, pkt.length, lenBuf, addr);
    if (!ok) {
      const code = this._api.GetLastError();
      const e = new Error(`WinDivertRecv 失败（错误码 ${code}）`);
      e.win32Code = code;
      e.closed = (code === 995 || code === 6); // ERROR_OPERATION_ABORTED / ERROR_INVALID_HANDLE
      throw e;
    }
    return lenBuf.readUInt32LE(0);
  }

  /** 回注（可能已修改的）包，addr 必须原样传回。 */
  send(pkt, len, addr) {
    const sentBuf = Buffer.alloc(4);
    const ok = this._api.Send(this.handle, pkt, len, sentBuf, addr);
    if (!ok) {
      const code = this._api.GetLastError();
      const e = new Error(`WinDivertSend 失败（错误码 ${code}）`);
      e.win32Code = code;
      throw e;
    }
    return sentBuf.readUInt32LE(0);
  }

  close() {
    if (this.handle == null) return;
    try { this._api && this._api.Close(this.handle); } catch { /* 进程退出由 OS 回收 */ }
    this.handle = null;
    this.filter = '';
  }
}

module.exports = {
  WdBlocker,
  WdQueue,
  ADDR_SIZE,
  isOutboundAddr,
  markChecksumsValid,
  buildCaptureFilter,
  ruleHitsPacket,
  resolveWdDir,
  buildFilter,
  ruleExpression,
  isElevatedSync,
  isValidIpv4,
  explainError
};
