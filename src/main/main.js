/**
 * main.js —— Electron 主进程
 *
 * 负责：窗口创建、证书管理器与代理引擎的生命周期、IPC 接口、引擎事件转发、
 * 用户设置持久化，以及抓包引擎（MITM 代理 / Npcap 引导 / PacketSpyCap）编排。
 */
const { app, BrowserWindow, ipcMain, shell, dialog } = require('electron');
const path = require('path');
const fs = require('fs');
const { spawn, execFile } = require('child_process');
const { CertificateManager } = require('../core/ca');
const { MitmProxy } = require('../core/proxy');
const { SystemProxy, defaultBypass } = require('../core/proxy-settings');
const { RawSniffer, detectDriver } = require('../core/pcap');
const { SettingsStore } = require('../core/settings-store');
const { sys32, powershell } = require('../core/win-bin');

const dataDir = path.join(app.getPath('appData'), 'PacketSpy');
const bootLogPath = path.join(dataDir, 'boot.log');

function bootLog(msg) {
  try {
    fs.mkdirSync(path.dirname(bootLogPath), { recursive: true });
    fs.appendFileSync(bootLogPath, `${new Date().toISOString()} ${msg}\n`);
  } catch { /* 忽略日志写入失败 */ }
}
bootLog('main.js 已加载');

const DEFAULT_SETTINGS = {
  port: 8888,
  autoSystemProxy: true,
  captureAll: false,
  breakOnRequest: false,
  breakOnResponse: false,
  wizardChoice: '' // '' | 'proxy' | 'driver'
};

let win = null;
let certs = null;
let proxy = null;
let systemProxy = null;
let sniffer = null;
let store = null;
let settings = { ...DEFAULT_SETTINGS };

function buildEngine(port) {
  if (proxy) proxy.stop();
  proxy = new MitmProxy({ port, certManager: certs });
  proxy.setBreakpoints({ request: settings.breakOnRequest, response: settings.breakOnResponse });
  proxy.on('session-updated', (s) => win && win.webContents.send('session-updated', s));
  proxy.on('intercept', (d) => win && win.webContents.send('intercept', d));
  proxy.on('log', (t) => win && win.webContents.send('log', t));
}

function createWindow() {
  win = new BrowserWindow({
    width: 1360,
    height: 860,
    minWidth: 1100,
    minHeight: 660,
    title: '截流 PacketSpy',
    backgroundColor: '#0d1117',
    autoHideMenuBar: true,
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false
    }
  });

  win.loadFile(path.join(__dirname, '..', 'renderer', 'index.html'));
  win.webContents.on('did-finish-load', () => bootLog('渲染页加载完成'));
  win.webContents.on('did-fail-load', (_e, code, desc, url) => bootLog(`渲染页加载失败 ${code} ${desc} ${url}`));
  win.webContents.on('console-message', (_e, level, message) => bootLog(`[renderer] ${message}`));
  win.on('closed', () => { win = null; });
}

app.whenReady().then(() => {
  try {
    bootLog('app ready，初始化数据目录');
    fs.mkdirSync(dataDir, { recursive: true });
    store = new SettingsStore(path.join(dataDir, 'settings.json'), DEFAULT_SETTINGS);
    settings = { ...DEFAULT_SETTINGS, ...store.getAll() };

    certs = new CertificateManager(dataDir);
    certs.ensureRootCa();
    buildEngine(settings.port);

    systemProxy = new SystemProxy(dataDir);
    sniffer = new RawSniffer();
    sniffer.on('packet', (p) => win && win.webContents.send('sniffer:packet', p));
    sniffer.on('log', (t) => win && win.webContents.send('sniffer:log', t));

    createWindow();
    bootLog('窗口已创建');

    app.on('activate', () => {
      if (BrowserWindow.getAllWindows().length === 0) createWindow();
    });
  } catch (err) {
    bootLog(`初始化异常: ${err.stack || err.message}`);
    dialog.showErrorBox('启动失败', `${err.stack || err.message}`);
  }
});

app.on('uncaughtException', (err) => bootLog(`uncaughtException: ${err.stack || err.message}`));

app.on('window-all-closed', async () => {
  if (proxy) proxy.stop();
  if (sniffer) sniffer.stop();
  if (systemProxy) await systemProxy.restore().catch(() => { /* 忽略 */ });
  if (process.platform !== 'darwin') app.quit();
});

// ------------------------------------------------------------- 路径 / 系统信息

function driverBaseDir() {
  const candidates = [
    path.join(process.resourcesPath || '', 'driver'),
    path.join(__dirname, '..', '..', 'driver')
  ];
  return candidates.find((d) => fs.existsSync(d)) || candidates[1];
}

const DRIVER_SCRIPTS = {
  testsigning: ['enable-testsigning.ps1'],
  install: ['cap', 'update-cap.ps1'],
  uninstall: ['cap', 'uninstall-cap.ps1'],
  testcert: ['install-test-cert.ps1']
};

function queryTestSigning() {
  return new Promise((resolve) => {
    execFile(sys32('bcdedit.exe'), ['/enum', '{current}'], { windowsHide: true }, (err, stdout) => {
      if (err) return resolve({ testsigning: null });
      const m = /testsigning\s+(Yes|No|是|否)/i.exec(stdout || '');
      if (!m) return resolve({ testsigning: false });
      return resolve({ testsigning: /yes|是/i.test(m[1]) });
    });
  });
}

function querySecureBoot() {
  return new Promise((resolve) => {
    const ps = "try { if (Confirm-SecureBootUEFI) { 'True' } else { 'False' } } catch { 'Unknown' }";
    execFile(powershell(), ['-NoProfile', '-NonInteractive', '-Command', ps],
      { windowsHide: true, timeout: 8000 }, (_err, stdout) => {
        const v = (stdout || '').trim();
        resolve({ secureBoot: v === 'True' ? true : v === 'False' ? false : null });
      });
  });
}

async function engineStatus() {
  const driver = detectDriver();
  const [ts, sb] = await Promise.all([queryTestSigning(), querySecureBoot()]);
  return {
    ...driver,
    system: {
      testsigning: ts.testsigning,
      secureBoot: sb.secureBoot,
      driverDir: driverBaseDir()
    }
  };
}

/** 以管理员身份在独立可见窗口运行固定白名单脚本（弹 UAC，不自动重启）。 */
function runElevatedScript(absPath) {
  const psExe = path.join(process.env.SystemRoot || 'C:\\Windows', 'System32',
    'WindowsPowerShell', 'v1.0', 'powershell.exe');
  const inner =
    `Start-Process -FilePath '${psExe}' -Verb RunAs ` +
    `-ArgumentList '-NoExit','-ExecutionPolicy','Bypass','-File','"${absPath}"'`;
  const encoded = Buffer.from(inner, 'utf16le').toString('base64');
  const child = spawn(powershell(), ['-NoProfile', '-NonInteractive', '-EncodedCommand', encoded], {
    detached: true,
    stdio: 'ignore',
    windowsHide: true
  });
  child.unref();
}

// ------------------------------------------------------------- IPC：应用 / 设置

ipcMain.handle('app:init', async () => {
  return {
    version: app.getVersion(),
    cert: certStatus(),
    proxy: { running: proxy && proxy.running, port: settings.port },
    settings: { ...settings },
    engine: await engineStatus()
  };
});

ipcMain.handle('settings:get', () => ({ ...settings }));

ipcMain.handle('settings:save', (_e, patch) => {
  const next = patch || {};
  Object.assign(settings, next);
  if (store) store.set(next);
  if (proxy && (next.breakOnRequest !== undefined || next.breakOnResponse !== undefined)) {
    proxy.setBreakpoints({
      request: settings.breakOnRequest,
      response: settings.breakOnResponse
    });
  }
  return { ...settings };
});

function certStatus() {
  const details = certs.getRootCaDetails();
  return { trusted: certs.isRootTrusted(), details };
}

// ------------------------------------------------------------- IPC：证书

ipcMain.handle('cert:status', () => certStatus());

ipcMain.handle('cert:install', () => certs.installRootCa());

ipcMain.handle('cert:uninstall', () => certs.uninstallRootCa());

ipcMain.handle('cert:openInstaller', () => {
  try {
    const p = certs.getInstallerCertPath();
    const err = shell.openPath(p);
    return { ok: !err, path: p, message: err || '' };
  } catch (e) {
    return { ok: false, message: e.message };
  }
});

ipcMain.handle('cert:openFolder', () => shell.openPath(dataDir));

// ------------------------------------------------------------- IPC：代理

ipcMain.handle('proxy:start', async (_e, port) => {
  const p = Number(port) || settings.port;
  if (p !== settings.port) {
    settings.port = p;
    if (store) store.set({ port: p });
    buildEngine(p);
  }
  proxy.start();
  if (settings.autoSystemProxy) {
    await systemProxy
      .enable('127.0.0.1', settings.port, { captureAll: !!settings.captureAll })
      .catch((err) => bootLog(`系统代理设置失败: ${err.message}`));
  }
  return { running: proxy.running, port: settings.port, systemProxy: await systemProxy.status() };
});

ipcMain.handle('proxy:stop', async () => {
  proxy.stop();
  await systemProxy.restore().catch(() => { /* 忽略还原失败 */ });
  return { running: false, port: settings.port, systemProxy: await systemProxy.status() };
});

ipcMain.handle('proxy:restore', async () => {
  await systemProxy.restore().catch(() => { /* 忽略 */ });
  return systemProxy.status();
});

ipcMain.handle('proxy:systemStatus', () => systemProxy.status());

ipcMain.handle('proxy:defaultBypass', () => defaultBypass());

ipcMain.handle('proxy:setAutoProxy', (_e, auto) => {
  settings.autoSystemProxy = !!auto;
  if (store) store.set({ autoSystemProxy: settings.autoSystemProxy });
  return { ...settings };
});

ipcMain.handle('proxy:setBreakpoints', (_e, bp) => {
  settings.breakOnRequest = !!bp.request;
  settings.breakOnResponse = !!bp.response;
  if (store) {
    store.set({
      breakOnRequest: settings.breakOnRequest,
      breakOnResponse: settings.breakOnResponse
    });
  }
  proxy.setBreakpoints({ request: settings.breakOnRequest, response: settings.breakOnResponse });
  return { ...settings };
});

// ------------------------------------------------------------- IPC：会话 / 拦截

ipcMain.handle('sessions:list', () => proxy.listSessions());

ipcMain.handle('session:detail', (_e, id) => {
  const s = proxy.getSession(id);
  return s ? proxy.buildDetail(s) : null;
});

ipcMain.handle('session:clear', () => {
  proxy.clearSessions();
  return true;
});

ipcMain.handle('intercept:resolve', (_e, id, decision) => {
  proxy.resolveIntercept(id, decision);
  return true;
});

// ------------------------------------------------------------- IPC：抓包引擎

ipcMain.handle('engine:status', () => engineStatus());

/** 打开官网下载页（不内置、不再分发 Npcap 安装器）。 */
ipcMain.handle('engine:openDownload', () => {
  shell.openExternal('https://npcap.com/#download');
  return true;
});

/** 选择用户已从官网下载的 Npcap 安装包，并启动其官方图形向导（用户自行点击/UAC）。 */
ipcMain.handle('engine:pickNpcap', async () => {
  const result = await dialog.showOpenDialog(win, {
    title: '选择已从 Npcap 官网下载的安装包',
    filters: [{ name: 'Windows 可执行程序', extensions: ['exe'] }],
    properties: ['openFile']
  });
  if (result.canceled || !result.filePaths.length) return { ok: false, code: 'canceled' };

  const exe = result.filePaths[0];
  try {
    const child = spawn(exe, [], { detached: true, stdio: 'ignore' });
    child.unref();
    return { ok: true, path: exe, message: '已启动 Npcap 图形安装向导，请按提示完成安装（火绒拦截时请放行）。' };
  } catch (e) {
    return { ok: false, message: `无法启动安装包：${e.message}` };
  }
});

ipcMain.handle('engine:openFolder', () => {
  const dir = driverBaseDir();
  shell.openPath(dir);
  return dir;
});

/** 运行 PacketSpyCap 相关的固定提权脚本（白名单，不接受任意路径）。 */
ipcMain.handle('engine:runScript', (_e, action) => {
  const rel = DRIVER_SCRIPTS[action];
  if (!rel) return { ok: false, message: '未知操作。' };
  const script = path.join(driverBaseDir(), ...rel);
  if (!fs.existsSync(script)) {
    return { ok: false, message: `脚本不存在：${script}` };
  }
  try {
    runElevatedScript(script);
    return { ok: true, message: '已请求管理员权限，请在弹出的 UAC 与 PowerShell 窗口中操作。' };
  } catch (e) {
    return { ok: false, message: e.message };
  }
});

// 兼容旧名称
ipcMain.handle('driver:status', () => engineStatus());
ipcMain.handle('driver:openDownload', () => {
  shell.openExternal('https://npcap.com/#download');
  return true;
});

// ------------------------------------------------------------- IPC：网卡嗅探

ipcMain.handle('sniffer:interfaces', () => sniffer.listInterfaces());
ipcMain.handle('sniffer:start', (_e, iface) => ({ started: sniffer.start(iface), running: sniffer.running }));
ipcMain.handle('sniffer:stop', () => { sniffer.stop(); return { running: false }; });
ipcMain.handle('sniffer:list', () => sniffer.listPackets());
ipcMain.handle('sniffer:detail', (_e, id) => sniffer.getPacket(id));
ipcMain.handle('sniffer:clear', () => { sniffer.clear(); return true; });
