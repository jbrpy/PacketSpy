/**
 * proxy-settings.js —— Windows 系统代理自动设置与还原
 *
 * 启动代理时备份当前系统代理原值，指向 127.0.0.1:端口；
 * 停止时完整还原（原值不存在的注册表值会被删除，而不是残留），
 * 并通过 WININET API 广播设置变更通知浏览器/系统刷新。
 *
 * 备份文件：
 *  - proxy-backup.json   本次“接管前”的状态，正常还原并校验成功后删除；
 *                        异常退出时保留，作为启动自愈的依据。
 *  - proxy-original.json 最近一次确认是“用户/其他代理软件真实配置”的长期基线，
 *                        不会在退出时删除。用于注册表已残留本程序地址、会话备份
 *                        丢失或被污染（把 127.0.0.1:8888 当成原值）时仍能恢复。
 *
 * 说明：本机可能存在其他代理软件写入的超长 ProxyOverride（大量域名直连）。
 * 抓包期间默认临时替换为“仅绕过本机/内网”的最小列表，使远程流量都经过
 * PacketSpy；停止后原样恢复用户的绕过名单。
 */

const { execFile, execFileSync } = require('child_process');
const fs = require('fs');
const path = require('path');
const { sys32, powershell } = require('./win-bin');

const DEFAULT_REG_KEY = 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings';
const REG_EXE = sys32('reg.exe');

// 没有任何可信原始配置、但确认当前残留是本程序写入时的安全目标：
// 关闭系统代理并清掉本程序留下的服务器/绕过/PAC 残留。
const SAFE_DISABLED = Object.freeze({
  proxyEnable: false,
  proxyServer: null,
  proxyOverride: null,
  autoConfigUrl: null
});

// 抓包期间保留的最小绕过：本机回环、私网地址与本地主机名，避免内网/本地服务异常。
function defaultBypass() {
  const parts = ['localhost', '127.*', '10.*', '192.168.*', '<local>'];
  for (let i = 16; i <= 31; i++) parts.push(`172.${i}.*`);
  return parts.join(';');
}

function parseRegLine(stdout, name) {
  const line = String(stdout || '').split(/\r?\n/).find((l) => l.trim().includes(name));
  if (!line) return null;
  const parts = line.trim().split(/\s{2,}/);
  // 类型(REG_SZ/REG_DWORD)之后才是值；REG_DWORD 为 0x1
  return parts.length >= 3 ? parts.slice(2).join(' ').trim() : null;
}

function parseEnable(v) {
  return v === '0x1' || v === '1' || v === 1 || v === true;
}

function normalizeState(s) {
  if (!s || typeof s !== 'object') return null;
  const clean = (v) => {
    if (v === undefined || v === null) return null;
    const str = String(v).trim();
    return str ? str : null;
  };
  return {
    proxyEnable: parseEnable(s.proxyEnable),
    proxyServer: clean(s.proxyServer),
    proxyOverride: clean(s.proxyOverride),
    autoConfigUrl: clean(s.autoConfigUrl)
  };
}

/** proxyServer 是否为本机回环地址（可能是 host:port，也可能是 http=..;https=.. 多协议形式）。 */
function serverIsLocal(server) {
  if (!server) return false;
  return /(^|[=;/\s])(127\.0\.0\.1|localhost|\[?::1\]?)(?::\d+)?/i.test(String(server));
}

/** proxyServer 中是否存在指向指定端口的本机端点。 */
function serverPointsToPort(server, port) {
  if (!server || !port) return false;
  const re = new RegExp(`(127\\.0\\.0\\.1|localhost|\\[?::1\\]?):${port}(?![0-9])`, 'i');
  return re.test(String(server));
}

/**
 * ProxyOverride 是否带有本程序 defaultBypass 的强指纹。
 * 普通用户/常见代理软件很少完整写入 172.16-31 全部私网段，因此用它降低误判。
 */
function overrideLooksOurs(override) {
  if (!override) return false;
  const tokens = new Set(
    String(override).split(';').map((t) => t.trim().toLowerCase()).filter(Boolean)
  );
  let score = 0;
  if (tokens.has('127.*')) score++;
  if (tokens.has('10.*')) score++;
  if (tokens.has('192.168.*')) score++;
  if (tokens.has('<local>')) score++;
  let p172 = 0;
  for (let i = 16; i <= 31; i++) if (tokens.has(`172.${i}.*`)) p172++;
  if (p172 >= 8) score += 2;
  return p172 >= 8 || score >= 5;
}

/**
 * 判断一份代理状态是否是 PacketSpy 自己写入的残留，而不是用户/其他代理软件的配置。
 * 必要条件是服务器为本机（且端口匹配，或绕过列表命中本程序指纹）；
 * 存在 PAC 自动配置脚本时不自动判定，避免误删企业环境配置。
 */
function isPacketSpyState(state, port) {
  const s = normalizeState(state);
  if (!s) return false;
  if (s.autoConfigUrl) return false;
  if (port && serverPointsToPort(s.proxyServer, port)) return true;
  if (serverIsLocal(s.proxyServer) && overrideLooksOurs(s.proxyOverride)) return true;
  return false;
}

/**
 * 选择退出/自愈时应还原到的目标状态。
 * 优先级：未被污染的本次会话备份 > 长期干净基线 > 清理当前本程序残留 > 不覆盖外部代理。
 * 返回 { target } 或 { target:null, skipped:true, reason }。
 */
function chooseRestoreTarget(opts = {}) {
  const port = opts.port;
  const backup = normalizeState(opts.backup);
  const original = normalizeState(opts.original);
  const current = normalizeState(opts.current);

  if (backup && !isPacketSpyState(backup, port)) {
    return { target: backup, source: 'session' };
  }
  if (original && !isPacketSpyState(original, port)) {
    return { target: original, source: 'original' };
  }
  if (current && isPacketSpyState(current, port)) {
    return { target: { ...SAFE_DISABLED }, source: 'safe-clean' };
  }
  if (current && !isPacketSpyState(current, port)) {
    // 用户或其他代理软件（Clash/v2ray/企业代理）已经自行接管，不能用空备份覆盖它。
    return { target: null, skipped: true, reason: 'external-managed', current };
  }
  return { target: null, skipped: true, reason: 'no-target' };
}

function serverMatches(a, b) {
  const norm = (v) => String(v || '').trim().replace(/;+$/, '').toLowerCase();
  return norm(a) === norm(b);
}

/** 写后校验核心字段：开关与服务器一致即可（绕过列表可能被系统规范化，不强制比较）。 */
function stateMatches(actual, target) {
  const a = normalizeState(actual);
  const t = normalizeState(target);
  if (!a || !t) return false;
  if (a.proxyEnable !== t.proxyEnable) return false;
  if (!serverMatches(a.proxyServer, t.proxyServer)) return false;
  return true;
}

class SystemProxy {
  constructor(dataDir, options = {}) {
    this.dataDir = dataDir;
    this.regKey = options.regKey || DEFAULT_REG_KEY;
    this.broadcastEnabled = options.broadcast !== false;
    this.backup = null;
    this.lastPort = options.port || null;
    this.active = false;
    this.restoredOnce = false;
    this.lastRestore = null;
    this.recoveryPromise = null;
    this.backupFile = path.join(dataDir, 'proxy-backup.json');
    this.originalFile = path.join(dataDir, 'proxy-original.json');
  }

  // ------------------------------------------------------------- 注册表原语
  _execReg(args) {
    return new Promise((resolve) => {
      execFile(REG_EXE, args, { encoding: 'utf8', windowsHide: true, timeout: 6000 }, (err, stdout) => {
        resolve({ stdout: stdout || '', code: err && err.code ? 1 : 0 });
      });
    });
  }

  _queryValueSync(name) {
    try {
      const stdout = execFileSync(
        REG_EXE,
        ['query', this.regKey, '/v', name],
        { encoding: 'utf8', windowsHide: true, timeout: 4000 }
      );
      return parseRegLine(stdout, name);
    } catch {
      return null;
    }
  }

  async _queryValue(name) {
    const { stdout } = await this._execReg(['query', this.regKey, '/v', name]);
    return parseRegLine(stdout, name);
  }

  async readProxy() {
    const enable = await this._queryValue('ProxyEnable');
    return {
      proxyEnable: parseEnable(enable),
      proxyServer: await this._queryValue('ProxyServer'),
      proxyOverride: await this._queryValue('ProxyOverride'),
      autoConfigUrl: await this._queryValue('AutoConfigURL')
    };
  }

  readProxySync() {
    return {
      proxyEnable: parseEnable(this._queryValueSync('ProxyEnable')),
      proxyServer: this._queryValueSync('ProxyServer'),
      proxyOverride: this._queryValueSync('ProxyOverride'),
      autoConfigUrl: this._queryValueSync('AutoConfigURL')
    };
  }

  _regAdd(args) {
    return new Promise((resolve, reject) => {
      execFile(REG_EXE, ['add', this.regKey, ...args, '/f'], { encoding: 'utf8', windowsHide: true, timeout: 6000 }, (err) =>
        err ? reject(err) : resolve());
    });
  }

  _regDeleteValue(name) {
    return new Promise((resolve) => {
      // 值不存在时 reg delete 返回非 0，这里统一视为“已不存在”，不报错。
      execFile(REG_EXE, ['delete', this.regKey, '/v', name, '/f'], { encoding: 'utf8', windowsHide: true, timeout: 6000 }, () => resolve());
    });
  }

  _setString(name, value) {
    return value
      ? this._regAdd(['/v', name, '/t', 'REG_SZ', '/d', String(value)])
      : this._regDeleteValue(name);
  }

  _setStringSync(name, value) {
    try {
      if (value) {
        execFileSync(REG_EXE, ['add', this.regKey, '/v', name, '/t', 'REG_SZ', '/d', String(value), '/f'],
          { encoding: 'utf8', windowsHide: true, timeout: 4000 });
      } else {
        execFileSync(REG_EXE, ['delete', this.regKey, '/v', name, '/f'],
          { encoding: 'utf8', windowsHide: true, timeout: 4000 });
      }
    } catch {
      /* 单值失败不阻断其余值还原 */
    }
  }

  /** 通过 WININET 广播：设置已变更(39) + 刷新(37) */
  broadcastSettings() {
    if (!this.broadcastEnabled) return Promise.resolve();
    const ps = [
      "$sig='[System.Runtime.InteropServices.DllImport(\"wininet.dll\")] public static extern bool InternetSetOption(System.IntPtr h,int opt,System.IntPtr buf,int len);';",
      "$t=Add-Type -MemberDefinition $sig -Name WinINet -Namespace PInvoke -PassThru;",
      "[void]$t::InternetSetOption([System.IntPtr]::Zero,39,[System.IntPtr]::Zero,0);",
      "[void]$t::InternetSetOption([System.IntPtr]::Zero,37,[System.IntPtr]::Zero,0);"
    ].join('');
    return new Promise((resolve) => {
      execFile(powershell(), ['-NoProfile', '-NonInteractive', '-Command', ps],
        { encoding: 'utf8', windowsHide: true, timeout: 6000 }, () => resolve());
    });
  }

  // ------------------------------------------------------------- 文件基线
  _readJson(file) {
    try {
      if (!fs.existsSync(file)) return null;
      return normalizeState(JSON.parse(fs.readFileSync(file, 'utf8')));
    } catch {
      return null;
    }
  }

  _writeJson(file, state) {
    try {
      fs.mkdirSync(this.dataDir, { recursive: true });
      const tmp = `${file}.tmp`;
      fs.writeFileSync(tmp, JSON.stringify(state, null, 2), 'utf8');
      fs.renameSync(tmp, file);
    } catch {
      /* 备份落盘失败不影响本次注册表写入 */
    }
  }

  // ------------------------------------------------------------- 写入状态
  /**
   * 按正确顺序写入一份完整代理状态：
   * 开启时先写服务器/绕过/PAC，最后置 ProxyEnable=1；
   * 关闭时先 ProxyEnable=0 断开指向，再清理服务器/绕过/PAC，避免中间态把流量打到死端口。
   */
  async applyState(target) {
    const s = normalizeState(target) || { ...SAFE_DISABLED };
    if (s.proxyEnable) {
      await this._setString('ProxyServer', s.proxyServer);
      await this._setString('ProxyOverride', s.proxyOverride);
      if (Object.prototype.hasOwnProperty.call(target || {}, 'autoConfigUrl')) {
        await this._setString('AutoConfigURL', s.autoConfigUrl);
      }
      await this._regAdd(['/v', 'ProxyEnable', '/t', 'REG_DWORD', '/d', '1']);
    } else {
      await this._regAdd(['/v', 'ProxyEnable', '/t', 'REG_DWORD', '/d', '0']);
      await this._setString('ProxyServer', s.proxyServer);
      await this._setString('ProxyOverride', s.proxyOverride);
      if (Object.prototype.hasOwnProperty.call(target || {}, 'autoConfigUrl')) {
        await this._setString('AutoConfigURL', s.autoConfigUrl);
      }
    }
    await this.broadcastSettings();
  }

  applyStateSync(target) {
    const s = normalizeState(target) || { ...SAFE_DISABLED };
    const enableArgs = ['/v', 'ProxyEnable', '/t', 'REG_DWORD', '/d', s.proxyEnable ? '1' : '0'];
    try {
      if (s.proxyEnable) {
        this._setStringSync('ProxyServer', s.proxyServer);
        this._setStringSync('ProxyOverride', s.proxyOverride);
        this._setStringSync('AutoConfigURL', s.autoConfigUrl);
        execFileSync(REG_EXE, ['add', this.regKey, ...enableArgs, '/f'],
          { encoding: 'utf8', windowsHide: true, timeout: 4000 });
      } else {
        execFileSync(REG_EXE, ['add', this.regKey, ...enableArgs, '/f'],
          { encoding: 'utf8', windowsHide: true, timeout: 4000 });
        this._setStringSync('ProxyServer', s.proxyServer);
        this._setStringSync('ProxyOverride', s.proxyOverride);
        this._setStringSync('AutoConfigURL', s.autoConfigUrl);
      }
    } catch {
      /* 单值失败不阻断其余值 */
    }
  }

  // ------------------------------------------------------------- 接管 / 还原
  /**
   * 备份原值并把系统代理指向本地。
   * @param {string} host
   * @param {number} port
   * @param {{captureAll?:boolean, bypass?:string}} [opts] captureAll=true 时不设置任何绕过（含本地）。
   */
  async enable(host, port, opts = {}) {
    this.lastPort = port;
    // 启动自愈可能仍在进行，避免“刚清理又被接管”竞争。
    if (this.recoveryPromise) {
      try { await this.recoveryPromise; } catch { /* 忽略 */ }
    }

    const current = await this.readProxy().catch(() => null);
    let backup = this.backup || this._readJson(this.backupFile);
    let pollutedFallback = false;

    // 会话备份若已被本程序地址污染，不能作为还原目标，改找长期基线或安全关闭。
    if (backup && isPacketSpyState(backup, port)) backup = null;

    if (!backup) {
      if (current && !isPacketSpyState(current, port)) {
        backup = current;
      } else {
        const original = this._readJson(this.originalFile);
        if (original && !isPacketSpyState(original, port)) {
          backup = original;
        } else {
          backup = { ...SAFE_DISABLED };
          pollutedFallback = true;
        }
      }
    }

    this.backup = normalizeState(backup);
    this._writeJson(this.backupFile, this.backup);

    // 仅当当前确实是用户/其他软件的真实代理时，才刷新长期干净基线。
    if (current && !isPacketSpyState(current, port)) {
      this._writeJson(this.originalFile, normalizeState(current));
    }

    const bypass = opts.captureAll ? null : (opts.bypass || defaultBypass());
    await this.applyState({
      proxyEnable: true,
      proxyServer: `${host}:${port}`,
      proxyOverride: bypass
      // 不主动删除 AutoConfigURL：保留企业 PAC，避免扩大改动；还原时按备份恢复。
    });

    this.active = true;
    this.restoredOnce = false;
    this.pollutedFallback = pollutedFallback;
    return this.status();
  }

  /**
   * 还原系统代理。优先级见 chooseRestoreTarget。
   * 成功写后会读回校验，不一致再用同步 reg 写重试一次。
   */
  async restore() {
    const port = this.lastPort;
    const backup = this.backup || this._readJson(this.backupFile);
    const original = this._readJson(this.originalFile);
    const current = await this.readProxy().catch(() => null);

    const choice = chooseRestoreTarget({ backup, original, current, port });
    if (choice.skipped) {
      this.active = false;
      this.lastRestore = { restored: false, reason: choice.reason, at: Date.now() };
      return { restored: false, skipped: true, reason: choice.reason, current };
    }

    const target = normalizeState(choice.target);
    await this.applyState(target);

    let after = await this.readProxy().catch(() => null);
    let verified = stateMatches(after, target);
    if (!verified) {
      // 异步 reg/广播可能超时或被安全软件拦截，用同步写兜底重试一次。
      this.applyStateSync(target);
      await this.broadcastSettings();
      after = await this.readProxy().catch(() => null);
      verified = stateMatches(after, target);
    }

    // 会话备份完成使命后删除；长期 original 基线保留，供异常/污染时再次恢复。
    try { if (fs.existsSync(this.backupFile)) fs.unlinkSync(this.backupFile); } catch { /* 忽略 */ }

    this.backup = target;
    this.active = false;
    this.restoredOnce = true;
    this.lastRestore = { restored: true, source: choice.source, verified, at: Date.now() };
    return { restored: true, source: choice.source, verified, target, after };
  }

  /** 手动“立即还原”：语义同 restore，即使当前没有接管也允许清理残留。 */
  forceRestore() {
    return this.restore();
  }

  /**
   * 同步还原：供进程即将退出、异步 restore 可能被超时强杀时兜底。
   * 幂等：仅在“本程序处于接管状态 / 会话备份存在 / 注册表仍是本程序残留”时写入，
   * 不会在用户从未开启系统代理接管时误改注册表。
   * 不等待 WinINET 广播（注册表值正确即可，系统/浏览器会在下次刷新时生效）。
   */
  restoreSync() {
    const port = this.lastPort;
    const backup = this.backup || this._readJson(this.backupFile);
    const original = this._readJson(this.originalFile);
    const current = this.readProxySync();

    const needAction =
      this.active === true ||
      fs.existsSync(this.backupFile) ||
      isPacketSpyState(current, port);

    if (!needAction) return { acted: false, reason: 'idle' };

    const choice = chooseRestoreTarget({ backup, original, current, port });
    if (choice.skipped) {
      this.active = false;
      return { acted: false, reason: choice.reason };
    }

    this.applyStateSync(normalizeState(choice.target));
    try { if (fs.existsSync(this.backupFile)) fs.unlinkSync(this.backupFile); } catch { /* 忽略 */ }
    this.active = false;
    this.restoredOnce = true;
    return { acted: true, source: choice.source };
  }

  /**
   * 异常退出自愈：上次被强杀/断电时来不及 restore，会留下指向本地的系统代理。
   *  - 有会话备份且备份/当前是本程序状态：按 备份→长期基线→安全清理 还原；
   *  - 无会话备份但注册表是本程序孤儿残留：用长期基线或安全关闭清理；
   *  - 当前已是其他代理地址：不覆盖，仅跳过。
   * @param {number} [expectedPort]
   */
  async recoverStale(expectedPort) {
    if (expectedPort) this.lastPort = expectedPort;
    const port = this.lastPort;
    const backup = this._readJson(this.backupFile);
    const current = await this.readProxy().catch(() => null);
    const oursNow = !!(current && isPacketSpyState(current, port));

    if (backup) {
      const backupOurs = isPacketSpyState(backup, port);
      if (backupOurs || oursNow) {
        const r = await this.restore();
        return { recovered: r.restored !== false, reason: backupOurs ? 'polluted-backup' : 'stale-local', ...r };
      }
      return { recovered: false, reason: 'proxy-changed', current };
    }

    if (oursNow) {
      const r = await this.restore();
      return { recovered: r.restored !== false, reason: 'orphan-residue', ...r };
    }

    return { recovered: false, reason: 'clean' };
  }

  async status() {
    const cur = await this.readProxy().catch(() => normalizeState({}));
    return {
      ...cur,
      managed: this.active,
      hasOriginal: fs.existsSync(this.originalFile),
      defaultBypass: defaultBypass()
    };
  }
}

module.exports = {
  SystemProxy,
  defaultBypass,
  SAFE_DISABLED,
  isPacketSpyState,
  chooseRestoreTarget,
  overrideLooksOurs,
  serverIsLocal,
  serverPointsToPort,
  normalizeState,
  stateMatches
};
