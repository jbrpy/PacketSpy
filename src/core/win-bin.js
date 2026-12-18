/**
 * win-bin.js —— Windows 系统工具绝对路径
 *
 * 部分启动方式（精简 PATH / 服务 / 某些沙箱宿主）下进程 PATH 不含 System32，
 * 直接 spawn('certutil') / 'reg' / 'powershell' 会 ENOENT。统一用绝对路径。
 */
const path = require('path');

function systemRoot() {
  return process.env.SystemRoot || process.env.windir || 'C:\\Windows';
}

function sys32(name) {
  return path.join(systemRoot(), 'System32', name);
}

function powershell() {
  return sys32(path.join('WindowsPowerShell', 'v1.0', 'powershell.exe'));
}

module.exports = { systemRoot, sys32, powershell };
