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

module.exports = {
  WdBlocker,
  resolveWdDir,
  buildFilter,
  ruleExpression,
  isElevatedSync,
  isValidIpv4,
  explainError
};
