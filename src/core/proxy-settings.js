/**
 * proxy-settings.js —— Windows 系统代理自动设置与还原
 *
 * 启动代理时备份当前系统代理原值，指向 127.0.0.1:端口；
 * 停止时完整还原（原值不存在的注册表值会被删除，而不是残留），
 * 并通过 WININET API 广播设置变更通知浏览器/系统刷新。
 *
 * 说明：本机可能存在其他代理软件写入的超长 ProxyOverride（大量域名直连）。
 * 抓包期间默认临时替换为“仅绕过本机/内网”的最小列表，使远程流量都经过
 * PacketSpy；停止后原样恢复用户的绕过名单。
 */

const { execFile, execFileSync } = require('child_process');
const fs = require('fs');
const path = require('path');
const { sys32, powershell } = require('./win-bin');

const REG = 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings';
const REG_EXE = sys32('reg.exe');

// 抓包期间保留的最小绕过：本机回环、私网地址与本地主机名，避免内网/本地服务异常。
function defaultBypass() {
  const parts = ['localhost', '127.*', '10.*', '192.168.*', '<local>'];
  for (let i = 16; i <= 31; i++) parts.push(`172.${i}.*`);
  return parts.join(';');
}

function execReg(args) {
  return new Promise((resolve) => {
    execFile(REG_EXE, args, { encoding: 'utf8', windowsHide: true, timeout: 6000 }, (err, stdout) => {
      resolve({ stdout: stdout || '', code: err && err.code ? 1 : 0 });
    });
  });
}

async function queryValue(name) {
  const { stdout } = await execReg(['query', REG, '/v', name]);
  const line = stdout.split(/\r?\n/).find((l) => l.trim().includes(name));
  if (!line) return null;
  const parts = line.trim().split(/\s{2,}/);
  // 类型(REG_SZ/REG_DWORD)之后才是值；REG_DWORD 为 0x1
  return parts.length >= 3 ? parts.slice(2).join(' ').trim() : null;
}

async function readProxy() {
  const enable = await queryValue('ProxyEnable');
  return {
    proxyEnable: enable === '0x1' || enable === '1',
    proxyServer: await queryValue('ProxyServer'),
    proxyOverride: await queryValue('ProxyOverride'),
    autoConfigUrl: await queryValue('AutoConfigURL')
  };
}

function regAdd(args) {
  return new Promise((resolve, reject) => {
    execFile(REG_EXE, ['add', REG, ...args, '/f'], { encoding: 'utf8', windowsHide: true, timeout: 6000 }, (err) =>
      err ? reject(err) : resolve());
  });
}

function regDeleteValue(name) {
  return new Promise((resolve) => {
    // 值不存在时 reg delete 返回非 0，这里统一视为“已不存在”，不报错。
    execFile(REG_EXE, ['delete', REG, '/v', name, '/f'], { encoding: 'utf8', windowsHide: true, timeout: 6000 }, () => resolve());
  });
}

/** 通过 WININET 广播：设置已变更(39) + 刷新(37) */
function broadcastSettings() {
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

class SystemProxy {
  constructor(dataDir) {
    this.backup = null;
    this.backupFile = path.join(dataDir, 'proxy-backup.json');
    this.active = false;
  }

  /**
   * 备份原值并把系统代理指向本地。
   * @param {string} host
   * @param {number} port
   * @param {{captureAll?:boolean}} [opts] captureAll=true 时不设置任何绕过（含本地）。
   */
  async enable(host, port, opts = {}) {
    if (!this.backup) {
      // 优先复用磁盘备份，避免应用异常重启后把“自己设置的代理”当成原始值。
      if (fs.existsSync(this.backupFile)) {
        try { this.backup = JSON.parse(fs.readFileSync(this.backupFile, 'utf8')); } catch { this.backup = null; }
      }
      if (!this.backup) this.backup = await readProxy();
      try { fs.writeFileSync(this.backupFile, JSON.stringify(this.backup, null, 2)); } catch { /* 忽略 */ }
    }

    await regAdd(['/v', 'ProxyEnable', '/t', 'REG_DWORD', '/d', '1']);
    await regAdd(['/v', 'ProxyServer', '/t', 'REG_SZ', '/d', `${host}:${port}`]);

    const bypass = opts.captureAll ? '' : defaultBypass();
    if (bypass) {
      await regAdd(['/v', 'ProxyOverride', '/t', 'REG_SZ', '/d', bypass]);
    } else {
      await regDeleteValue('ProxyOverride');
    }

    await broadcastSettings();
    this.active = true;
    return this.status();
  }

  /** 完整还原备份的系统代理原值；原本不存在的值删除。 */
  async restore() {
    let backup = this.backup;
    if (!backup && fs.existsSync(this.backupFile)) {
      try { backup = JSON.parse(fs.readFileSync(this.backupFile, 'utf8')); } catch { backup = null; }
    }

    if (backup) {
      await regAdd(['/v', 'ProxyEnable', '/t', 'REG_DWORD', '/d', backup.proxyEnable ? '1' : '0']);

      if (backup.proxyServer) {
        await regAdd(['/v', 'ProxyServer', '/t', 'REG_SZ', '/d', backup.proxyServer]);
      } else {
        await regDeleteValue('ProxyServer');
      }

      if (backup.proxyOverride) {
        await regAdd(['/v', 'ProxyOverride', '/t', 'REG_SZ', '/d', backup.proxyOverride]);
      } else {
        await regDeleteValue('ProxyOverride');
      }

      if (backup.autoConfigUrl) {
        await regAdd(['/v', 'AutoConfigURL', '/t', 'REG_SZ', '/d', backup.autoConfigUrl]);
      } else {
        await regDeleteValue('AutoConfigURL');
      }
    }

    await broadcastSettings();
    this.active = false;
    try { if (fs.existsSync(this.backupFile)) fs.unlinkSync(this.backupFile); } catch { /* 忽略 */ }
    return this.status();
  }

  /**
   * 同步还原：供进程即将退出、异步 restore 可能被超时强杀时兜底。
   * reg 写入是毫秒级操作，这里逐条同步执行，确保 app.exit 前注册表已改回。
   * 不等待 WinINET 广播（注册表值正确即可，系统/浏览器会在下次刷新时生效）。
   */
  restoreSync() {
    let backup = this.backup;
    if (!backup && fs.existsSync(this.backupFile)) {
      try { backup = JSON.parse(fs.readFileSync(this.backupFile, 'utf8')); } catch { backup = null; }
    }
    if (!backup) return false;

    const add = (args) => {
      try { execFileSync(REG_EXE, ['add', REG, ...args, '/f'], { encoding: 'utf8', windowsHide: true, timeout: 4000 }); }
      catch { /* 单值失败不阻断其余值还原 */ }
    };
    const del = (name) => {
      try { execFileSync(REG_EXE, ['delete', REG, '/v', name, '/f'], { encoding: 'utf8', windowsHide: true, timeout: 4000 }); }
      catch { /* 值不存在等错误忽略 */ }
    };

    add(['/v', 'ProxyEnable', '/t', 'REG_DWORD', '/d', backup.proxyEnable ? '1' : '0']);
    if (backup.proxyServer) add(['/v', 'ProxyServer', '/t', 'REG_SZ', '/d', backup.proxyServer]);
    else del('ProxyServer');
    if (backup.proxyOverride) add(['/v', 'ProxyOverride', '/t', 'REG_SZ', '/d', backup.proxyOverride]);
    else del('ProxyOverride');
    if (backup.autoConfigUrl) add(['/v', 'AutoConfigURL', '/t', 'REG_SZ', '/d', backup.autoConfigUrl]);
    else del('AutoConfigURL');

    this.active = false;
    try { if (fs.existsSync(this.backupFile)) fs.unlinkSync(this.backupFile); } catch { /* 忽略 */ }
    return true;
  }

  /**
   * 异常退出自愈：上次被强杀/断电时来不及 restore，会留下备份文件，且系统代理
   * 仍指向 127.0.0.1:本程序端口。启动时若检测到这一特征，自动还原。
   * 若用户/其他代理软件已把 ProxyServer 改成非本地地址，则不覆盖，仅跳过。
   * @param {number} [expectedPort]
   */
  async recoverStale(expectedPort) {
    if (!fs.existsSync(this.backupFile)) return { recovered: false, reason: 'no-backup' };
    let backup = null;
    try { backup = JSON.parse(fs.readFileSync(this.backupFile, 'utf8')); } catch { backup = null; }
    if (!backup) return { recovered: false, reason: 'bad-backup' };

    const cur = await readProxy().catch(() => null);
    const server = (cur && cur.proxyServer) || '';
    const pointsLocal = /(127\.0\.0\.1|localhost|\[?::1\]?)/i.test(server)
      && (!expectedPort || new RegExp(`:${expectedPort}(?:\\s|$|;)`, 'i').test(server) || server.includes(`:${expectedPort}`));

    if (pointsLocal) {
      await this.restore();
      return { recovered: true, reason: 'stale-local', before: cur };
    }
    return { recovered: false, reason: 'proxy-changed', current: cur };
  }

  async status() {
    const cur = await readProxy();
    return { ...cur, managed: this.active, defaultBypass: defaultBypass() };
  }
}

module.exports = { SystemProxy, defaultBypass };
