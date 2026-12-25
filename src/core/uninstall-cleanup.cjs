/**
 * uninstall-cleanup.cjs —— 卸载/覆盖安装前的一次性系统代理清理
 *
 * 由 NSIS 卸载器以 ELECTRON_RUN_AS_NODE=1 调用，也可直接用 Node 运行。
 * 不依赖 Electron、不创建窗口：同步还原系统代理并广播 WinINET 刷新。
 *
 * 清理优先级与正常退出一致（见 proxy-settings.js）：
 *   未污染的会话备份 -> 长期干净基线 proxy-original.json ->
 *   确认是本程序残留时安全关闭并删除 ProxyServer/ProxyOverride。
 * 若当前已是其他代理软件（Clash/公司代理）接管，则不覆盖。
 *
 * 可注入环境变量（仅测试用）：
 *   PACKETSPY_DATA_DIR  覆盖 %APPDATA%\PacketSpy
 *   PACKETSPY_REG_KEY   覆盖 HKCU Internet Settings 注册表路径
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const { SystemProxy } = require('./proxy-settings');

function logFile() {
  const explicit = process.env.PACKETSPY_CLEANUP_LOG;
  if (explicit) return explicit;
  const tmp = process.env.TEMP || process.env.TMP || os.tmpdir();
  return path.join(tmp, 'packetspy-uninstall-proxy.log');
}

function log(line) {
  const msg = `${new Date().toISOString()} ${line}\n`;
  try { fs.appendFileSync(logFile(), msg, 'utf8'); } catch { /* 忽略日志失败 */ }
}

async function main() {
  const dataDir = process.env.PACKETSPY_DATA_DIR ||
    path.join(process.env.APPDATA || path.join(os.homedir(), 'AppData', 'Roaming'), 'PacketSpy');

  let port = null;
  try {
    const settings = JSON.parse(fs.readFileSync(path.join(dataDir, 'settings.json'), 'utf8'));
    if (settings && Number.isInteger(settings.port)) port = settings.port;
  } catch { /* 无设置文件时按指纹/默认逻辑判断 */ }

  const options = { port, broadcast: true };
  if (process.env.PACKETSPY_REG_KEY) options.regKey = process.env.PACKETSPY_REG_KEY;

  log(`uninstall cleanup start dataDir=${dataDir} port=${port || '-'} regKey=${options.regKey || 'default'}`);

  const sp = new SystemProxy(dataDir, options);
  let result = null;
  try {
    result = sp.restoreSync();
  } catch (e) {
    result = { acted: false, error: e && e.message ? e.message : String(e) };
  }

  // restoreSync 为了退出可靠没有等待广播；卸载器场景进程短暂存活，补一次刷新通知。
  try { await sp.broadcastSettings(); } catch { /* 忽略 */ }

  log(`uninstall cleanup done ${JSON.stringify(result)}`);
  process.exit(0);
}

main().catch((e) => {
  log(`uninstall cleanup fatal: ${e && e.stack ? e.stack : e}`);
  process.exit(0); // 卸载流程不应因清理失败而中断
});
