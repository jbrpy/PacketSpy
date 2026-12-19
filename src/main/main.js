/**
 * main.js —— Electron 主进程（0.3）
 *
 * 统一抓包工作区：MITM 代理（HTTP/HTTPS 解密）+ Npcap/dumpcap 网卡采集。
 * 证书采用系统导入向导；设置持久化；域名关联断点。
 */
const { app, BrowserWindow, ipcMain, shell, dialog } = require('electron');
const path = require('path');
const fs = require('fs');
const { spawn } = require('child_process');
const { CertificateManager } = require('../core/ca');
const { MitmProxy } = require('../core/proxy');
const { SystemProxy, defaultBypass } = require('../core/proxy-settings');
const { RawSniffer, detectDriver, setDumpcapPath } = require('../core/pcap');
const { SettingsStore } = require('../core/settings-store');

const dataDir = path.join(app.getPath('appData'), 'PacketSpy');
const bootLogPath = path.join(dataDir, 'boot.log');

function bootLog(msg) {
  try {
    fs.mkdirSync(path.dirname(bootLogPath), { recursive: true });
    fs.appendFileSync(bootLogPath, `${new Date().toISOString()} ${msg}\n`);
  } catch { /* 忽略 */ }
}
bootLog('main.js 已加载');

const DEFAULT_SETTINGS = {
  port: 8888,
  autoSystemProxy: true,
  captureAll: false,
  breakOnRequest: false,
  breakOnResponse: false,
  breakFilter: '',
  dumpcapPath: '',
  appearance: {
    theme: 'dark',
    accent: 'blue',
    fontSize: 13,
    density: 'comfortable',
    autoScroll: true,
    httpRatio: 55
  }
};

let win = null;
let certs = null;
let proxy = null;
let systemProxy = null;
let sniffer = null;
let store = null;
let settings = { ...DEFAULT_SETTINGS };

function syncProxySettings() {
  if (!proxy) return;
  proxy.setBreakpoints({
    request: settings.breakOnRequest,
    response: settings.breakOnResponse
  });
  proxy.setBreakFilter(settings.breakFilter);
}

function buildEngine(port) {
  if (proxy) proxy.stop();
  proxy = new MitmProxy({ port, certManager: certs });
  syncProxySettings();
  proxy.on('session-updated', (s) => win && win.webContents.send('session-updated', s));
  proxy.on('intercept', (d) => win && win.webContents.send('intercept', d));
  proxy.on('intercept-done', (d) => win && win.webContents.send('intercept:done', d));
  proxy.on('log', (t) => win && win.webContents.send('log', t));
}

function createWindow() {
  win = new BrowserWindow({
    width: 1380,
    height: 880,
    minWidth: 1120,
    minHeight: 680,
    title: '截流 PacketSpy',
    backgroundColor: '#0b0f16',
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

  // 渲染进程崩溃 / 内存溢出时记录并尝试自动恢复，而不是让整个窗口消失。
  let reloads = 0;
  win.webContents.on('render-process-gone', (_e, details) => {
    bootLog(`render-process-gone reason=${details.reason} exit=${details.exitCode}`);
    if ((details.reason === 'crashed' || details.reason === 'oom') && reloads < 2) {
      reloads++;
      setTimeout(() => {
        try { if (win && !win.isDestroyed()) win.webContents.reload(); } catch (err) { bootLog(`恢复渲染失败: ${err.message}`); }
      }, 800);
    }
  });
  win.on('closed', () => { win = null; });
}

app.whenReady().then(() => {
  try {
    bootLog('app ready');
    fs.mkdirSync(dataDir, { recursive: true });
    store = new SettingsStore(path.join(dataDir, 'settings.json'), DEFAULT_SETTINGS);
    settings = { ...DEFAULT_SETTINGS, ...store.getAll() };
    if (settings.dumpcapPath) setDumpcapPath(settings.dumpcapPath);

    certs = new CertificateManager(dataDir);
    certs.ensureRootCa();
    buildEngine(settings.port);

    systemProxy = new SystemProxy(dataDir);
    sniffer = new RawSniffer();
    sniffer.on('packet', (p) => win && win.webContents.send('sniffer:packet', p));
    sniffer.on('log', (t) => win && win.webContents.send('sniffer:log', t));

    createWindow();
    app.on('activate', () => {
      if (BrowserWindow.getAllWindows().length === 0) createWindow();
    });
  } catch (err) {
    bootLog(`初始化异常: ${err.stack || err.message}`);
    dialog.showErrorBox('启动失败', `${err.stack || err.message}`);
  }
});

app.on('uncaughtException', (err) => bootLog(`uncaughtException: ${err.stack || err.message}`));
// 高并发代理下未捕获的 Promise 拒绝在新版 Node/Electron 中可能直接终止进程，
// 这里仅记录，不让单次连接异常拖垮整个抓包程序。
process.on('unhandledRejection', (reason) => {
  bootLog(`unhandledRejection: ${reason && reason.stack ? reason.stack : reason}`);
});
app.on('child-process-gone', (_e, details) => {
  bootLog(`child-process-gone type=${details.type} reason=${details.reason} exit=${details.exitCode}`);
});

// 单实例：避免多开同时改系统代理 / 抢占网卡句柄。
if (!app.requestSingleInstanceLock()) {
  app.quit();
} else {
  app.on('second-instance', () => {
    if (win) {
      if (win.isMinimized()) win.restore();
      win.focus();
    }
  });
}

let shuttingDown = false;
let cleaned = false;

/**
 * 统一清理：停止 MITM 代理、关闭 wpcap/dumpcap 抓包句柄、还原系统代理。
 * 注意：不会停止或卸载 Npcap 系统驱动服务——它是共享的系统组件，
 * 关闭本程序只需释放抓包句柄；系统代理必须还原，否则退出后无法上网。
 */
async function shutdown() {
  if (cleaned) return;
  cleaned = true;
  try { if (proxy) proxy.stop(); } catch (e) { bootLog(`停止代理异常: ${e.message}`); }
  try { if (sniffer) sniffer.stop(); } catch (e) { bootLog(`停止抓包异常: ${e.message}`); }
  try { if (systemProxy) await systemProxy.restore(); } catch (e) { bootLog(`还原代理异常: ${e.message}`); }
}

app.on('before-quit', async (e) => {
  if (shuttingDown) return;
  e.preventDefault();
  shuttingDown = true;
  await shutdown();
  app.exit(0);
});

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') app.quit();
});

// ------------------------------------------------------------- 初始化 / 设置

function certStatus() {
  return { trusted: certs.isRootTrusted(), details: certs.getRootCaDetails() };
}

ipcMain.handle('app:init', async () => ({
  version: app.getVersion(),
  cert: certStatus(),
  proxy: { running: !!(proxy && proxy.running), port: settings.port },
  settings: { ...settings },
  engine: detectDriver()
}));

ipcMain.handle('settings:get', () => ({ ...settings }));

ipcMain.handle('settings:save', (_e, patch) => {
  Object.assign(settings, patch || {});
  if (store) store.set(patch || {});
  syncProxySettings();
  if (patch && Object.prototype.hasOwnProperty.call(patch, 'dumpcapPath')) {
    setDumpcapPath(settings.dumpcapPath);
  }
  return { ...settings };
});

// ------------------------------------------------------------- 证书

ipcMain.handle('cert:status', () => certStatus());

// 打开 Windows 证书导入向导（DER .cer），由用户手动完成“当前用户→受信任根”。
ipcMain.handle('cert:install', async () => {
  try {
    const cer = certs.getInstallerCerPath();
    const err = await shell.openPath(cer);
    if (err) return { ok: false, message: err, path: cer };
    return {
      ok: true,
      code: 'wizard',
      path: cer,
      message: '已打开系统证书向导，请选择“安装证书 → 当前用户 → 受信任的根证书颁发机构”，完成后点“我已完成，重新检测”。'
    };
  } catch (e) {
    return { ok: false, message: e.message };
  }
});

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

// ------------------------------------------------------------- 代理

ipcMain.handle('proxy:start', async (_e, port) => {
  const p = Number(port) || settings.port;
  if (p !== settings.port) {
    settings.port = p;
    if (store) store.set({ port: p });
    buildEngine(p);
  }
  try {
    await proxy.start();
  } catch (err) {
    return { running: false, port: settings.port, error: err.message };
  }
  if (settings.autoSystemProxy) {
    await systemProxy
      .enable('127.0.0.1', settings.port, { captureAll: !!settings.captureAll })
      .catch((err) => bootLog(`系统代理设置失败: ${err.message}`));
  }
  return { running: proxy.running, port: settings.port, systemProxy: await systemProxy.status() };
});

ipcMain.handle('proxy:stop', async () => {
  if (proxy) proxy.stop();
  await systemProxy.restore().catch(() => { /* 忽略 */ });
  return { running: false, port: settings.port, systemProxy: await systemProxy.status() };
});

ipcMain.handle('proxy:restore', async () => {
  await systemProxy.restore().catch(() => { /* 忽略 */ });
  return systemProxy.status();
});

ipcMain.handle('proxy:systemStatus', () => systemProxy.status());
ipcMain.handle('proxy:defaultBypass', () => defaultBypass());

// ------------------------------------------------------------- 会话 / 拦截

ipcMain.handle('sessions:list', () => proxy.listSessions());
ipcMain.handle('session:detail', (_e, id) => {
  const s = proxy.getSession(id);
  return s ? proxy.buildDetail(s) : null;
});
ipcMain.handle('session:clear', () => { proxy.clearSessions(); return true; });
ipcMain.handle('intercept:resolve', (_e, id, decision) => {
  proxy.resolveIntercept(id, decision);
  return true;
});

// ------------------------------------------------------------- Npcap / dumpcap

ipcMain.handle('engine:status', () => detectDriver());

ipcMain.handle('engine:openDownload', () => {
  shell.openExternal('https://npcap.com/#download');
  return true;
});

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
    return { ok: true, message: '已启动 Npcap 图形安装向导，请按提示完成安装（安全软件拦截时请放行）。' };
  } catch (e) {
    return { ok: false, message: `无法启动安装包：${e.message}` };
  }
});

ipcMain.handle('engine:pickDumpcap', async () => {
  const result = await dialog.showOpenDialog(win, {
    title: '选择 dumpcap.exe（可来自 Wireshark 安装目录）',
    filters: [{ name: 'dumpcap 可执行文件', extensions: ['exe'] }],
    properties: ['openFile']
  });
  if (result.canceled || !result.filePaths.length) return { ok: false, code: 'canceled' };
  const exe = result.filePaths[0];
  setDumpcapPath(exe);
  settings.dumpcapPath = exe;
  if (store) store.set({ dumpcapPath: exe });
  return { ok: true, path: exe, engine: detectDriver() };
});

// ------------------------------------------------------------- 网卡嗅探

ipcMain.handle('sniffer:interfaces', () => sniffer.listInterfaces());
ipcMain.handle('sniffer:start', (_e, iface) => ({ started: sniffer.start(iface), running: sniffer.running }));
ipcMain.handle('sniffer:stop', () => { sniffer.stop(); return { running: false }; });
ipcMain.handle('sniffer:list', () => sniffer.listPackets());
ipcMain.handle('sniffer:detail', (_e, id) => sniffer.getPacket(id));
ipcMain.handle('sniffer:clear', () => { sniffer.clear(); return true; });
