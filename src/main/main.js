/**
 * main.js —— Electron 主进程（0.3）
 *
 * 统一抓包工作区：MITM 代理（HTTP/HTTPS 解密）+ Npcap/dumpcap 网卡采集。
 * 证书采用系统导入向导；设置持久化；域名关联断点。
 */
const { app, BrowserWindow, ipcMain, shell, dialog } = require('electron');
const path = require('path');
const fs = require('fs');
const dns = require('dns').promises;
const { spawn, execFile } = require('child_process');
const { CertificateManager } = require('../core/ca');
const { MitmProxy } = require('../core/proxy');
const { SystemProxy, defaultBypass } = require('../core/proxy-settings');
const { detectDriver, setDumpcapPath } = require('../core/pcap');
const { SnifferClient } = require('../core/sniffer-client');
const { WdBlocker, resolveWdDir, isElevatedSync } = require('../core/wd-engine');
const { SettingsStore } = require('../core/settings-store');

const dataDir = path.join(app.getPath('appData'), 'PacketSpy');
const bootLogPath = path.join(dataDir, 'boot.log');

function bootLog(msg) {
  try {
    fs.mkdirSync(path.dirname(bootLogPath), { recursive: true });
    fs.appendFileSync(bootLogPath, `${new Date().toISOString()} ${msg}\n`);
  } catch { /* 忽略 */ }
}
const APP_VERSION = (() => { try { return app.getVersion(); } catch { return 'unknown'; } })();
bootLog(`main.js 已加载 v${APP_VERSION}`);
// 正常进程退出一定会留下 code；若崩溃后没有这行，说明是被外部强杀或原生层直接终止。
process.on('exit', (code) => {
  try { fs.appendFileSync(bootLogPath, `${new Date().toISOString()} process exit code=${code}\n`); } catch { /* 忽略 */ }
});

const DEFAULT_SETTINGS = {
  port: 8888,
  autoSystemProxy: true,
  captureAll: false,
  breakOnRequest: false,
  breakOnResponse: false,
  breakFilter: '',
  dumpcapPath: '',
  wdRules: [],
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
// 渲染进程异常销毁时置位，window-all-closed 据此重建窗口而不是让整个代理/抓包进程退出。
let rendererGone = false;
// 启动时代理异常自愈的 Promise，供 app:init 等待并提示渲染层。
let proxyRecovery = null;
// WinDivert 网卡层阻断句柄（内核 DROP 过滤器），同一时刻最多一个活动规则集。
let wdBlocker = null;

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

// 网卡报文跨进程批量上报：高流量时避免每帧一条 IPC 把主进程/渲染进程打爆。
const packetBatch = [];
let packetBatchTimer = null;
function flushPacketBatch() {
  packetBatchTimer = null;
  if (!packetBatch.length) return;
  if (!win || win.isDestroyed()) { packetBatch.length = 0; return; }
  const batch = packetBatch.splice(0, packetBatch.length);
  try { win.webContents.send('sniffer:packets', batch); } catch { /* 忽略 */ }
}
function queuePacketBatch(p) {
  packetBatch.push(p);
  if (packetBatch.length >= 300) {
    if (packetBatchTimer) { clearTimeout(packetBatchTimer); packetBatchTimer = null; }
    flushPacketBatch();
  } else if (!packetBatchTimer) {
    packetBatchTimer = setTimeout(flushPacketBatch, 120);
  }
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
    rendererGone = true;
    bootLog(`render-process-gone reason=${details.reason} exit=${details.exitCode}`);
    if (reloads < 3) {
      reloads++;
      setTimeout(() => {
        try {
          if (win && !win.isDestroyed()) {
            win.webContents.reload();
            rendererGone = false;
          } else {
            createWindow();
            rendererGone = false;
          }
        } catch (err) {
          bootLog(`恢复渲染失败: ${err.message}`);
          try { createWindow(); } catch (e2) { bootLog(`重建窗口失败: ${e2.message}`); }
        }
      }, 800);
    }
  });
  win.webContents.on('unresponsive', () => bootLog('渲染进程无响应（可能在处理超大报文/断点）'));
  win.on('closed', () => { bootLog('主窗口 closed'); win = null; });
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
    // 上次被强杀/断电可能留下指向本地的系统代理，启动时自愈，避免“打不开网页”。
    proxyRecovery = systemProxy.recoverStale(settings.port)
      .then((r) => {
        if (r && r.recovered) bootLog('检测到上次异常退出残留的系统代理，已自动还原');
        return r;
      })
      .catch((e) => { bootLog(`启动代理自愈失败: ${e.message}`); return { recovered: false }; });
    // 网卡采集运行在独立子进程：wpcap/koffi 原生崩溃只结束采集进程，不拖垮主程序与代理。
    sniffer = new SnifferClient();
    sniffer.on('packet', (p) => queuePacketBatch(p));
    sniffer.on('log', (t) => { bootLog(`[sniffer] ${t}`); win && win.webContents.send('sniffer:log', t); });
    sniffer.on('crashed', (info) => {
      bootLog(`sniffer 采集子进程崩溃/退出: ${JSON.stringify(info || {})}`);
      try {
        if (win && !win.isDestroyed()) {
          win.webContents.send('sniffer:log', '网卡采集进程已停止，但 HTTP/HTTPS 代理抓包仍在运行；可重新点击“开始捕获”恢复网卡采集。');
        }
      } catch { /* 忽略 */ }
    });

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
    // 旧窗口可能已在渲染崩溃中销毁但进程仍在：此时直接重建，而不是点图标毫无反应。
    if (!win) { createWindow(); return; }
    if (win.isMinimized()) win.restore();
    win.show();
    win.focus();
  });
}

let shuttingDown = false;
let cleaned = false;

/**
 * 统一清理：停止 MITM 代理、关闭 wpcap/dumpcap 抓包句柄、还原系统代理。
 * 注意：不会停止或卸载 Npcap 系统驱动服务——它是共享的系统组件，
 * 关闭本程序只需释放抓包句柄；系统代理必须还原，否则退出后无法上网。
 * 任何一步卡住都不允许无限等待：最多 5 秒后强制退出，避免窗口消失后进程残留。
 */
async function shutdown() {
  if (cleaned) return;
  cleaned = true;
  bootLog('shutdown 开始：停止代理/网卡并还原系统代理');
  const tasks = [
    Promise.resolve().then(() => { if (proxy) proxy.stop(); }).catch((e) => bootLog(`停止代理异常: ${e.message}`)),
    Promise.resolve().then(() => { if (sniffer) return sniffer.dispose ? sniffer.dispose() : sniffer.stop(); }).catch((e) => bootLog(`停止抓包异常: ${e.message}`)),
    Promise.resolve().then(() => { if (systemProxy) return systemProxy.restore(); }).catch((e) => bootLog(`还原代理异常: ${e.message}`))
  ];
  let timer = null;
  const timeout = new Promise((resolve) => { timer = setTimeout(resolve, 6000); });
  await Promise.race([Promise.all(tasks), timeout]);
  if (timer) clearTimeout(timer);
  // 若异步还原因超时/reg 卡住未删掉备份，这里用同步方式再兜底一次，
  // 保证 app.exit 前系统代理注册表一定已还原（避免退出后无法上网）。
  try {
    if (systemProxy && fs.existsSync(systemProxy.backupFile)) {
      systemProxy.restoreSync();
      bootLog('shutdown 同步兜底还原系统代理完成');
    }
  } catch (e) { bootLog(`同步还原代理异常: ${e.message}`); }
  // 关闭网卡阻断句柄（若启用），驱动规则随即失效。
  try { if (wdBlocker) wdBlocker.stop(); } catch (e) { bootLog(`关闭网卡阻断异常: ${e.message}`); }
  bootLog('shutdown 结束');
}

app.on('before-quit', (e) => {
  // 始终阻止默认退出，等异步清理完成后用 app.exit 强制结束；shuttingDown 用于防重入。
  e.preventDefault();
  bootLog(`before-quit shuttingDown=${shuttingDown}`);
  if (shuttingDown) return;
  shuttingDown = true;
  shutdown().finally(() => {
    if (pendingElevate) scheduleElevatedRelaunch();
    bootLog('清理完成，app.exit(0)');
    app.exit(0);
  });
});

// 网卡阻断需要管理员：先正常退出并释放单实例锁，再由延迟脚本以 UAC 重启，
// 避免新提权实例与尚未退出的旧实例争抢单实例锁。
let pendingElevate = false;
function scheduleElevatedRelaunch() {
  try {
    const exe = process.execPath.replace(/'/g, "''");
    const cmd = `Start-Sleep -Milliseconds 700; Start-Process -FilePath '${exe}' -Verb RunAs`;
    spawn('powershell.exe', ['-NoProfile', '-NonInteractive', '-WindowStyle', 'Hidden', '-Command', cmd],
      { detached: true, stdio: 'ignore', windowsHide: true }).unref();
    bootLog('已安排管理员方式重启');
  } catch (e) {
    bootLog(`安排提权重启失败: ${e.message}`);
  }
}

app.on('will-quit', () => bootLog('will-quit'));

app.on('window-all-closed', () => {
  bootLog(`window-all-closed rendererGone=${rendererGone} shuttingDown=${shuttingDown}`);
  if (process.platform === 'darwin') return;
  // 渲染崩溃导致窗口销毁、且不是正常退出流程时：重建窗口，保留后台代理与抓包。
  if (rendererGone && !shuttingDown) {
    rendererGone = false;
    setTimeout(() => { if (!win && !shuttingDown) createWindow(); }, 400);
    return;
  }
  app.quit();
});

// ------------------------------------------------------------- 初始化 / 设置

function certStatus() {
  return { trusted: certs.isRootTrusted(), details: certs.getRootCaDetails() };
}

ipcMain.handle('app:init', async () => {
  const recovery = proxyRecovery ? await proxyRecovery : { recovered: false };
  return {
    version: app.getVersion(),
    cert: certStatus(),
    proxy: { running: !!(proxy && proxy.running), port: settings.port },
    settings: { ...settings },
    engine: detectDriver(),
    proxyRecovery: recovery || { recovered: false },
    wd: wdStatus()
  };
});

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
  bootLog(`IPC proxy:start port=${p} autoSystemProxy=${settings.autoSystemProxy}`);
  if (p !== settings.port) {
    settings.port = p;
    if (store) store.set({ port: p });
    buildEngine(p);
  }
  try {
    await proxy.start();
    bootLog('proxy.start 成功，开始监听');
  } catch (err) {
    bootLog(`proxy.start 失败: ${err.message}`);
    return { running: false, port: settings.port, error: err.message };
  }
  // 系统代理写入 + WinINET 广播可能耗时数秒，放到后台执行，不阻塞界面进入“运行中”。
  if (settings.autoSystemProxy) {
    systemProxy
      .enable('127.0.0.1', settings.port, { captureAll: !!settings.captureAll })
      .then(() => bootLog('系统代理已指向 127.0.0.1:' + settings.port))
      .catch((err) => bootLog(`系统代理设置失败: ${err.message}`));
  }
  let sysStatus = null;
  try { sysStatus = await systemProxy.status(); } catch { /* 忽略 */ }
  return { running: proxy.running, port: settings.port, systemProxy: sysStatus };
});

ipcMain.handle('proxy:stop', async () => {
  bootLog('IPC proxy:stop');
  try { if (proxy) proxy.stop(); } catch (e) { bootLog(`proxy.stop 异常: ${e.message}`); }
  await systemProxy.restore().catch((err) => bootLog(`还原系统代理失败: ${err.message}`));
  let sysStatus = null;
  try { sysStatus = await systemProxy.status(); } catch { /* 忽略 */ }
  return { running: false, port: settings.port, systemProxy: sysStatus };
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
ipcMain.handle('sniffer:start', async (_e, iface) => {
  try {
    bootLog(`IPC sniffer:start iface=${iface}`);
    const data = await sniffer.start(iface);
    bootLog(`sniffer.start=${data && data.started} running=${sniffer.running} engine=${sniffer.engine}`);
    return {
      started: !!(data && data.started),
      running: sniffer.running,
      engine: sniffer.engine,
      error: data && data.error
    };
  } catch (err) {
    bootLog(`sniffer:start 抛出异常: ${err.stack || err.message}`);
    return { started: false, running: false, error: err.message };
  }
});
ipcMain.handle('sniffer:stop', async () => {
  bootLog('IPC sniffer:stop');
  try { if (packetBatchTimer) { clearTimeout(packetBatchTimer); packetBatchTimer = null; } flushPacketBatch(); } catch { /* 忽略 */ }
  try { await sniffer.stop(); } catch (e) { bootLog(`sniffer.stop 异常: ${e.message}`); }
  return { running: false };
});
ipcMain.handle('sniffer:list', () => sniffer.listPackets());
ipcMain.handle('sniffer:detail', (_e, id) => sniffer.getPacket(id));
ipcMain.handle('sniffer:clear', () => { sniffer.clear(); return true; });

// ------------------------------------------------------------- WinDivert 网卡阻断

function wdStatus() {
  const base = wdBlocker
    ? wdBlocker.status()
    : {
        running: false,
        elevated: isElevatedSync(),
        available: false,
        dllDir: resolveWdDir(),
        filter: '',
        ruleCount: 0,
        startedAt: 0
      };
  // 未创建句柄时也要如实反映运行时文件是否齐全。
  if (!wdBlocker) {
    try {
      const probe = new WdBlocker();
      base.available = probe.available();
    } catch { /* 忽略 */ }
  }
  return { ...base, savedRules: Array.isArray(settings.wdRules) ? settings.wdRules : [] };
}

async function resolveRuleIps(rule) {
  const host = String((rule && rule.host) || '').trim();
  if (!host) return [];
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) return [host];
  try {
    const addrs = await dns.resolve4(host);
    if (!addrs.length) throw new Error('无 A 记录');
    return addrs;
  } catch (e) {
    const err = new Error(`域名“${host}”解析失败（${e.code || e.message}），可直接填写 IP，或检查 DNS 后重试`);
    err.code = 'dns';
    throw err;
  }
}

ipcMain.handle('wd:status', () => wdStatus());

// 仅解析域名，供界面在添加规则时预览将生效的 IP。
ipcMain.handle('wd:resolve', async (_e, host) => {
  try {
    const ips = await resolveRuleIps({ host });
    return { ok: true, ips };
  } catch (e) {
    return { ok: false, message: e.message };
  }
});

ipcMain.handle('wd:start', async (_e, rules) => {
  try {
    if (!isElevatedSync()) {
      return { ok: false, code: 'elevation', message: '网卡层阻断需要管理员权限加载 WinDivert 驱动。' };
    }
    if (!Array.isArray(rules) || !rules.length) {
      return { ok: false, message: '请先添加至少一条阻断规则（地址或端口）。' };
    }
    const resolved = [];
    for (const r of rules) {
      const ips = await resolveRuleIps(r);
      resolved.push({
        direction: r.direction || 'out',
        proto: r.proto || 'any',
        port: r.port || null,
        host: String(r.host || '').trim(),
        ips
      });
    }
    if (!wdBlocker) wdBlocker = new WdBlocker();
    const res = wdBlocker.start(resolved);
    settings.wdRules = rules;
    if (store) store.set({ wdRules: rules });
    bootLog(`WinDivert 阻断已启动（${resolved.length} 条规则）: ${res.filter}`);
    if (win && !win.isDestroyed()) {
      win.webContents.send('wd:log', `网卡阻断已生效：${res.filter}`);
    }
    return { ok: true, ...res, status: wdStatus() };
  } catch (e) {
    bootLog(`wd:start 失败: ${e.message}${e.win32Code ? ` (win32=${e.win32Code})` : ''}`);
    return { ok: false, message: e.message, win32Code: e.win32Code, code: e.code };
  }
});

ipcMain.handle('wd:stop', () => {
  try {
    if (wdBlocker) wdBlocker.stop();
    bootLog('WinDivert 阻断已停止，过滤器已移除');
    if (win && !win.isDestroyed()) win.webContents.send('wd:log', '网卡阻断已停止，相关流量恢复正常。');
    return { ok: true, status: wdStatus() };
  } catch (e) {
    return { ok: false, message: e.message };
  }
});

// 以管理员身份重启整个应用（会先正常还原系统代理与抓包句柄）。
ipcMain.handle('wd:elevate', () => {
  pendingElevate = true;
  app.quit();
  return { ok: true };
});
