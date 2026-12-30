/**
 * main.js —— Electron 主进程（0.3）
 *
 * 统一抓包工作区：MITM 代理（HTTP/HTTPS 解密）+ Npcap/dumpcap 网卡采集。
 * 证书采用系统导入向导；设置持久化；域名关联断点。
 */
const { app, BrowserWindow, ipcMain, shell, dialog, systemPreferences } = require('electron');
const path = require('path');
const fs = require('fs');
const dns = require('dns').promises;
const { spawn, execFile } = require('child_process');
const { CertificateManager } = require('../core/ca');
const { MitmProxy } = require('../core/proxy');
const { SystemProxy, defaultBypass } = require('../core/proxy-settings');
const { detectDriver, setDumpcapPath } = require('../core/pcap');
const { SnifferClient } = require('../core/sniffer-client');
const { WdQueue, resolveWdDir, isElevatedSync } = require('../core/wd-engine');
const { WdClient } = require('../core/wd-client');
const { SettingsStore } = require('../core/settings-store');
const appUpdater = require('../core/app-updater');
const npcapManager = require('../core/npcap-manager');
const { isNewer } = require('../core/version-utils');
const httpMessage = require('../core/http-message');
const aiClient = require('../core/ai-client');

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
  // v0.6.0 网卡数据面：DNS 学习 / 域名阻断 / hosts 式劫持 / 明文 HTTP 等长替换
  wdDnsLearn: false,
  wdBlockDomains: [],
  wdDnsHijack: [],
  wdHttpRules: [],
  // v0.7.0 窗口形态
  alwaysOnTop: false,
  compactMode: false,
  // v0.8.0 更新提醒：用户选择“跳过此版本”的版本号
  updateSkipVersion: '',
  npcapSkipVersion: '',
  // v0.8.2 上次成功的更新下载线路（mirror/official），下次优先使用
  updatePreferSource: '',
  // v1.0.0 IDE 包编辑器 AI 助手（OpenAI 兼容；本地 Ollama 同样走该协议）
  aiBaseUrl: 'https://api.deepseek.com/v1',
  aiApiKey: '',
  aiModel: 'deepseek-chat',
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
// WinDivert 数据面客户端（独立子进程收包/改包/回注），同一时刻最多一个活动实例。
let wdClient = null;
let wdStats = null;
const wdDnsMap = new Map(); // 学习到的 domain -> Set<ip>
const WD_DNS_MAX_DOMAINS = 1000;
// v1.0.0 独立 IDE 编辑器：每个被编辑会话一个窗口；拦截上下文在事件到达时缓存，
// 供后打开的 IDE 窗口读取（IDE 不自动弹出，由用户手动打开）。
const ideWindows = new Map(); // sessionId -> BrowserWindow
const interceptContexts = new Map(); // sessionId -> intercept payload
const aiAbortControllers = new Map(); // ai requestId -> AbortController

function broadcastToWindows(channel, payload) {
  if (win && !win.isDestroyed()) {
    try { win.webContents.send(channel, payload); } catch { /* 忽略 */ }
  }
  for (const w of ideWindows.values()) {
    if (w && !w.isDestroyed()) {
      try { w.webContents.send(channel, payload); } catch { /* 忽略 */ }
    }
  }
}

function wdAvailable() {
  try { return new WdQueue().available(); } catch { return false; }
}

function ensureWdClient() {
  if (wdClient) return wdClient;
  wdClient = new WdClient();
  wdClient.on('stats', (s) => {
    wdStats = s;
    if (win && !win.isDestroyed()) win.webContents.send('wd:stats', s);
  });
  wdClient.on('dns', (items) => {
    for (const it of items || []) {
      if (!it || !it.domain) continue;
      let set = wdDnsMap.get(it.domain);
      if (!set) {
        set = new Set();
        wdDnsMap.set(it.domain, set);
      }
      for (const ip of it.ips || []) set.add(ip);
    }
    while (wdDnsMap.size > WD_DNS_MAX_DOMAINS) {
      const firstKey = wdDnsMap.keys().next().value;
      wdDnsMap.delete(firstKey);
    }
    if (win && !win.isDestroyed()) win.webContents.send('wd:dns', wdDnsSnapshot());
  });
  wdClient.on('log', (m) => {
    const text = m && m.message ? m.message : `WinDivert 事件：${m && m.event}`;
    bootLog(`wd-child ${m && m.event}: ${m && m.message || ''}`);
    if (win && !win.isDestroyed()) win.webContents.send('wd:log', text);
  });
  wdClient.on('crashed', ({ code, signal } = {}) => {
    wdStats = null;
    bootLog(`wd 数据面子进程异常退出 code=${code} signal=${signal}`);
    if (win && !win.isDestroyed()) {
      win.webContents.send('wd:log', `网卡引擎子进程已退出（${code || signal}），过滤器由系统自动回收，网络不受残留影响。`);
      win.webContents.send('wd:crashed', { code, signal });
    }
  });
  return wdClient;
}

function wdDnsSnapshot() {
  const out = [];
  for (const [domain, set] of wdDnsMap) out.push({ domain, ips: Array.from(set) });
  return out.sort((a, b) => a.domain.localeCompare(b.domain));
}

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
  proxy.on('session-updated', (s) => broadcastToWindows('session-updated', s));
  proxy.on('intercept', (d) => {
    if (d && d.sessionId) interceptContexts.set(d.sessionId, d);
    broadcastToWindows('intercept', d);
  });
  proxy.on('intercept-done', (d) => {
    if (d && d.sessionId) interceptContexts.delete(d.sessionId);
    broadcastToWindows('intercept:done', d);
  });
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

// 进入小窗前保存的常规窗口边界，退出时还原。
let savedNormalBounds = null;

function createWindow() {
  const compact = !!settings.compactMode;
  win = new BrowserWindow({
    width: compact ? 720 : 1380,
    height: compact ? 540 : 880,
    minWidth: compact ? 560 : 1120,
    minHeight: compact ? 420 : 680,
    alwaysOnTop: !!settings.alwaysOnTop,
    title: '截流 PacketSpy',
    backgroundColor: '#0b0f16',
    autoHideMenuBar: true,
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false
    }
  });

  if (compact) {
    try { win.setAspectRatio(4 / 3); } catch { /* 旧系统忽略 */ }
  }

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

// v1.0.0 独立 IDE 报文编辑器：与主窗口分离的新窗口（非模态、不附着），
// 同一会话复用同一窗口；不随拦截事件自动弹出，只由用户手动打开。
function createIdeWindow(sessionId) {
  const key = String(sessionId || '');
  const existing = ideWindows.get(key);
  if (existing && !existing.isDestroyed()) {
    if (existing.isMinimized()) existing.restore();
    existing.show();
    existing.focus();
    return existing;
  }
  const theme = settings.appearance && settings.appearance.theme;
  const ide = new BrowserWindow({
    width: 1200,
    height: 820,
    minWidth: 940,
    minHeight: 620,
    title: 'PacketSpy IDE · 报文编辑器',
    backgroundColor: theme === 'light' ? '#f4f6f9' : '#0d1117',
    autoHideMenuBar: true,
    show: false,
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      spellcheck: false
    }
  });
  ide.setMenuBarVisibility(false);
  ide.loadFile(path.join(__dirname, '..', 'renderer', 'ide.html'), { query: { id: key } });
  ide.once('ready-to-show', () => { try { ide.show(); } catch { /* ignore */ } });
  ide.webContents.on('did-fail-load', (_e, code, desc) => bootLog(`IDE 页加载失败 ${code} ${desc}`));
  ide.on('closed', () => { ideWindows.delete(key); });
  ideWindows.set(key, ide);
  return ide;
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

    systemProxy = new SystemProxy(dataDir, { port: settings.port });
    // 上次被强杀/断电可能留下指向本地的系统代理，启动时自愈，避免“打不开网页”。
    proxyRecovery = systemProxy.recoverStale(settings.port)
      .then((r) => {
        if (r && r.recovered) {
          bootLog(`检测到异常退出/污染残留的系统代理，已自动还原 reason=${r.reason} source=${r.source || '-'} verified=${r.verified}`);
        } else {
          bootLog(`启动代理自检无需还原: ${r && r.reason}`);
        }
        return r;
      })
      .catch((e) => { bootLog(`启动代理自愈失败: ${e.message}`); return { recovered: false }; });
    systemProxy.recoveryPromise = proxyRecovery;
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

    // 系统强调色变化时推送给渲染层（用户切换 Windows 主题色后实时跟随）。
    try {
      systemPreferences.on('accent-color-changed', (_e, color) => {
        if (win && !win.isDestroyed()) win.webContents.send('system:accent-changed', color);
      });
    } catch (e) { bootLog(`系统强调色监听不可用: ${e.message}`); }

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
    Promise.resolve().then(async () => {
      if (!systemProxy) return;
      const r = await systemProxy.restore();
      if (r && r.restored === false) bootLog(`shutdown 代理还原跳过: ${r.reason}`);
      else if (r) bootLog(`shutdown 代理还原完成 source=${r.source} verified=${r.verified}`);
    }).catch((e) => bootLog(`还原代理异常: ${e.message}`))
  ];
  let timer = null;
  const timeout = new Promise((resolve) => { timer = setTimeout(resolve, 6000); });
  await Promise.race([Promise.all(tasks), timeout]);
  if (timer) clearTimeout(timer);
  // 同步兜底：不再以“备份文件仍存在”为前提（异步还原可能已删文件但注册表没写全，
  // 或只剩长期基线/孤儿残留）。restoreSync 内部幂等判断，无需还原时会直接跳过。
  try {
    if (systemProxy) {
      const sr = systemProxy.restoreSync();
      if (sr && sr.acted) bootLog(`shutdown 同步兜底还原系统代理完成 source=${sr.source}`);
    }
  } catch (e) { bootLog(`同步还原代理异常: ${e.message}`); }
  // 停止网卡数据面子进程（若启用），驱动句柄与过滤器随即回收。
  try { if (wdClient) await wdClient.stop(); } catch (e) { bootLog(`关闭网卡引擎异常: ${e.message}`); }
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
  // 置顶/小窗属于即时窗口状态，settings:save 也同步应用，避免设置页只落盘不生效。
  if (patch && Object.prototype.hasOwnProperty.call(patch, 'alwaysOnTop') && win && !win.isDestroyed()) {
    win.setAlwaysOnTop(!!settings.alwaysOnTop);
  }
  if (patch && Object.prototype.hasOwnProperty.call(patch, 'compactMode') && win && !win.isDestroyed()) {
    applyCompactWindow(!!settings.compactMode);
  }
  return { ...settings };
});

// ------------------------------------------------------------- 窗口形态

function applyCompactWindow(on) {
  if (!win || win.isDestroyed()) return;
  if (on) {
    if (win.isMaximized()) win.unmaximize();
    try { savedNormalBounds = win.getBounds(); } catch { savedNormalBounds = null; }
    win.setMinimumSize(560, 420);
    // 锁定 4:3 横版（水平 720 × 竖直 540），随后设置恰好满足比例的尺寸。
    try { win.setAspectRatio(4 / 3); } catch { /* 忽略 */ }
    const b = win.getBounds();
    // 保持左上角不跑偏，仅限制尺寸不超过当前工作区。
    win.setSize(720, 540, true);
    try {
      const wa = require('electron').screen.getDisplayMatching(b).workArea;
      const nb = win.getBounds();
      let x = nb.x, y = nb.y;
      if (x + nb.width > wa.x + wa.width) x = wa.x + wa.width - nb.width - 12;
      if (y + nb.height > wa.y + wa.height) y = wa.y + wa.height - nb.height - 12;
      win.setPosition(Math.max(wa.x + 8, x), Math.max(wa.y + 8, y), true);
    } catch { /* 忽略屏幕边界修正 */ }
  } else {
    // 必须先解除比例锁定，再恢复常规窗口尺寸。
    try { win.setAspectRatio(0); } catch { /* 忽略 */ }
    win.setMinimumSize(1120, 680);
    if (savedNormalBounds && savedNormalBounds.width >= 1120 && savedNormalBounds.height >= 680) {
      win.setBounds(savedNormalBounds, true);
    } else {
      win.setSize(1380, 880, true);
      win.center();
    }
    savedNormalBounds = null;
  }
}

ipcMain.handle('win:setAlwaysOnTop', (_e, on) => {
  const value = !!on;
  settings.alwaysOnTop = value;
  if (store) store.set({ alwaysOnTop: value });
  if (win && !win.isDestroyed()) win.setAlwaysOnTop(value);
  return { ok: true, alwaysOnTop: value };
});

ipcMain.handle('win:setCompact', (_e, on) => {
  const value = !!on;
  settings.compactMode = value;
  if (store) store.set({ compactMode: value });
  applyCompactWindow(value);
  return { ok: true, compact: value };
});

// Windows 系统强调色（#RRGGBB），供“强调色跟随系统”使用。
ipcMain.handle('system:accent', () => {
  try { return systemPreferences.getAccentColor(); } catch { return null; }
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
    // 若启动自愈仍在读写同一注册表项，先等它结束，避免“刚清理又被接管”的竞争。
    if (proxyRecovery) { try { await proxyRecovery; } catch { /* 忽略 */ } }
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
  try {
    const r = await systemProxy.restore();
    if (r && r.restored === false) bootLog(`IPC proxy:stop 代理还原跳过: ${r.reason}`);
    else if (r) bootLog(`IPC proxy:stop 代理已还原 source=${r.source} verified=${r.verified}`);
  } catch (err) { bootLog(`还原系统代理失败: ${err.message}`); }
  let sysStatus = null;
  try { sysStatus = await systemProxy.status(); } catch { /* 忽略 */ }
  return { running: false, port: settings.port, systemProxy: sysStatus };
});

ipcMain.handle('proxy:restore', async () => {
  let restoreResult = null;
  try {
    restoreResult = await systemProxy.forceRestore();
    if (restoreResult && restoreResult.restored) {
      bootLog(`手动还原系统代理完成 source=${restoreResult.source} verified=${restoreResult.verified}`);
    } else {
      bootLog(`手动还原系统代理未写入: ${restoreResult && restoreResult.reason}`);
    }
  } catch (err) {
    bootLog(`手动还原系统代理异常: ${err.message}`);
    restoreResult = { restored: false, error: err.message };
  }
  const sysStatus = await systemProxy.status().catch(() => ({}));
  return { ...sysStatus, restoreResult };
});

ipcMain.handle('proxy:systemStatus', () => systemProxy.status());
ipcMain.handle('proxy:defaultBypass', () => defaultBypass());

// 软暂停/恢复 HTTP(S) 读取：不停代理、不动系统代理，仅停止记录与新拦截。
ipcMain.handle('capture:setHttpPaused', (_e, paused) => {
  if (!proxy) return { ok: false, running: false, paused: false };
  const p = proxy.setCapturePaused(!!paused);
  return { ok: true, running: proxy.running, paused: p };
});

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

// ------------------------------------------------------------- IDE 独立编辑器
ipcMain.handle('ide:open', (_e, payload) => {
  const id = payload && payload.id;
  if (!id) return { ok: false, error: '缺少会话 id' };
  createIdeWindow(id);
  return { ok: true };
});

ipcMain.handle('ide:context', (_e, id) => {
  const key = String(id || '');
  const pending = interceptContexts.get(key) || null;
  let detail = null;
  try {
    const s = proxy && proxy.getSession(key);
    if (s) detail = proxy.buildDetail(s);
  } catch (err) {
    bootLog(`ide:context 读取详情失败: ${err.message}`);
  }
  const source = pending ? pending.snapshot : detail;
  let rawRequest = '';
  let rawResponse = '';
  try {
    if (source) {
      rawRequest = httpMessage.detailToRaw('request', source);
      rawResponse = source.statusCode ? httpMessage.detailToRaw('response', source) : '';
    }
  } catch (err) {
    bootLog(`ide:context 报文序列化失败: ${err.message}`);
  }
  return {
    id: key,
    pending: pending
      ? { stage: pending.stage, timeoutMs: pending.timeoutMs, expiresAt: pending.expiresAt }
      : null,
    detail,
    rawRequest,
    rawResponse,
    ai: { baseUrl: settings.aiBaseUrl, model: settings.aiModel, hasKey: !!settings.aiApiKey },
    appearance: settings.appearance || {},
    version: APP_VERSION
  };
});

// IDE 提交整段原始报文：主进程解析成内核裁决协议，避免渲染层直接拼 IPC。
ipcMain.handle('ide:resolve', (_e, payload) => {
  const p = payload || {};
  const id = p.id;
  if (!id || !proxy) return { ok: false, error: '代理未运行或缺少会话 id' };
  try {
    if (p.action === 'drop') {
      proxy.resolveIntercept(id, { action: 'drop' });
      return { ok: true, action: 'drop' };
    }
    if (p.action === 'forward' && !p.raw) {
      proxy.resolveIntercept(id, { action: 'forward' });
      return { ok: true, action: 'forward' };
    }
    const stage = p.stage === 'response' ? 'response' : 'request';
    if (stage === 'response') {
      const parsed = httpMessage.parseResponseRaw(p.raw || '');
      proxy.resolveIntercept(id, {
        action: 'forward',
        response: {
          statusCode: parsed.statusCode,
          statusMessage: parsed.statusMessage,
          headers: parsed.headers,
          body: parsed.body
        }
      });
    } else {
      const parsed = httpMessage.parseRequestRaw(p.raw || '');
      proxy.resolveIntercept(id, {
        action: 'forward',
        request: {
          method: parsed.method,
          path: parsed.path,
          headers: parsed.headers,
          body: parsed.body
        }
      });
    }
    return { ok: true, action: 'modify-forward' };
  } catch (err) {
    bootLog(`ide:resolve 失败: ${err.message}`);
    return { ok: false, error: err.message };
  }
});

// AI 流式对话：渲染层 ai:chat 发起，主进程按 requestId 回推 chunk/done/error。
ipcMain.on('ai:chat', async (event, req) => {
  const r = req || {};
  const requestId = String(r.requestId || Date.now());
  const ac = new AbortController();
  aiAbortControllers.set(requestId, ac);
  const sender = event.sender;
  const send = (channel, data) => {
    try { if (sender && !sender.isDestroyed()) sender.send(channel, data); } catch { /* ignore */ }
  };
  try {
    const stream = aiClient.streamChat({
      baseUrl: settings.aiBaseUrl,
      apiKey: settings.aiApiKey,
      model: settings.aiModel,
      messages: r.messages,
      packetText: r.packetText,
      stage: r.stage,
      signal: ac.signal
    });
    for await (const delta of stream) send('ai:chunk', { requestId, delta });
    send('ai:done', { requestId });
  } catch (err) {
    if (ac.signal.aborted) send('ai:done', { requestId, canceled: true });
    else send('ai:error', { requestId, error: (err && err.message) || String(err) });
  } finally {
    aiAbortControllers.delete(requestId);
  }
});

ipcMain.on('ai:cancel', (_e, requestId) => {
  const ac = aiAbortControllers.get(String(requestId || ''));
  if (ac) { try { ac.abort(); } catch { /* ignore */ } }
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

// ------------------------------------------------------------- Npcap 检测 / 下载 / 更新

ipcMain.handle('npcap:check', async () => {
  const eng = detectDriver();
  let installed = { version: null, source: null };
  try {
    installed = await npcapManager.getInstalledVersion();
  } catch (e) {
    bootLog(`Npcap 版本检测失败: ${e.message}`);
  }

  let latest = { version: null, url: null, pageUrl: npcapManager.OFFICIAL_PAGE };
  let reachable = false;
  try {
    latest = await npcapManager.getLatestInfo();
    reachable = true;
  } catch (e) {
    bootLog(`Npcap 最新版本检测失败: ${e.message}`);
  }

  // 仅信任卸载注册表中的 Npcap 版本号做更新比较；文件版本可能是 libpcap 版本。
  let updateAvailable = false;
  if (installed.source === 'registry' && installed.version && latest.version) {
    updateAvailable = isNewer(latest.version, installed.version);
  }
  const skipped = !!(latest.version && settings.npcapSkipVersion === latest.version);

  return {
    installed: !!eng.installed,
    captureReady: !!eng.captureReady,
    wpcapReady: !!eng.wpcapReady,
    serviceInstalled: !!eng.serviceInstalled,
    version: installed.version,
    versionSource: installed.source,
    latest: latest.version,
    downloadUrl: latest.url,
    pageUrl: latest.pageUrl,
    reachable,
    updateAvailable,
    skipped
  };
});

ipcMain.handle('npcap:download', async () => {
  try {
    const info = await npcapManager.getLatestInfo();
    if (!info.url) {
      return {
        ok: false,
        code: 'no-url',
        message: '未能解析最新版直链，请打开 Npcap 官网手动下载图形安装器。',
        pageUrl: info.pageUrl
      };
    }
    const file = await npcapManager.downloadInstaller(info, app.getPath('temp'), (p) => {
      if (win && !win.isDestroyed()) win.webContents.send('npcap:progress', p);
    });
    bootLog(`Npcap 安装包已下载: ${file}`);
    return { ok: true, path: file, version: info.version };
  } catch (e) {
    bootLog(`Npcap 下载失败: ${e.message}`);
    return { ok: false, message: e.message };
  }
});

ipcMain.handle('npcap:launch', async (_e, filePath) => {
  try {
    if (!filePath || !fs.existsSync(filePath)) return { ok: false, message: '安装包不存在，请重新下载。' };
    // shell.openPath 走 ShellExecute，Npcap 安装器会自行弹出 UAC 与图形向导。
    const err = await shell.openPath(filePath);
    if (err) return { ok: false, message: err };
    return { ok: true, message: '已启动 Npcap 图形安装向导，请在 UAC 与安装界面中完成安装，然后点“重新检测”。' };
  } catch (e) {
    return { ok: false, message: e.message };
  }
});

ipcMain.handle('npcap:openPage', () => {
  shell.openExternal(npcapManager.OFFICIAL_PAGE);
  return true;
});

ipcMain.handle('npcap:skipVersion', (_e, version) => {
  settings.npcapSkipVersion = version || '';
  if (store) store.set({ npcapSkipVersion: settings.npcapSkipVersion });
  return true;
});

// ------------------------------------------------------------- 应用自更新

ipcMain.handle('app:checkUpdate', async (_e, options) => {
  const force = !!(options && options.force);
  // process.resourcesPath 指向安装目录下的 resources，用于同版本补丁指纹比对。
  const resourcesDir = app.isPackaged ? process.resourcesPath : '';
  const info = await appUpdater.checkForUpdate(APP_VERSION, { resourcesDir });
  try {
    if (info && info.reachable && (info.manifestChecked || info.fingerprintReason || info.revision)) {
      bootLog(
        `指纹检测 latest=${info.latest} resources=${resourcesDir || '(dev)'} ` +
        `checked=${info.manifestCheckedCount || 0}/${info.manifestExpected || 0} ` +
        `mismatch=${info.manifestDiffCount || 0} missing=${(info.manifestMissing || []).length} ` +
        `unreadable=${(info.manifestUnreadable || []).length} revision=${!!info.revision} ` +
        `reason=${info.fingerprintReason || ''} manifest=${info.manifestUrl || ''}`
      );
    }
  } catch { /* 日志失败不影响更新 */ }
  // 同版本修订包（哈希变化）不受此前“跳过该版本”影响：补丁内容已不同，应重新提醒。
  if (info.hasUpdate && !force && !info.revision && settings.updateSkipVersion === info.latest) {
    info.skipped = true;
  }
  return info;
});

ipcMain.handle('app:downloadUpdate', async (_e, info) => {
  try {
    const result = await appUpdater.downloadUpdate(
      info,
      app.getPath('temp'),
      (p) => {
        if (win && !win.isDestroyed()) win.webContents.send('update:progress', p);
      },
      { preferSource: settings.updatePreferSource || '' }
    );
    const file = result.path;
    if (result.sourceKind && result.sourceKind !== settings.updatePreferSource) {
      settings.updatePreferSource = result.sourceKind;
      if (store) store.set({ updatePreferSource: result.sourceKind });
    }
    bootLog(`应用更新包已下载: ${file}（线路：${result.sourceLabel}，SHA256校验：${result.sha256Verified ? '是' : '无校验文件'}）`);
    return { ok: true, path: file, sourceLabel: result.sourceLabel };
  } catch (e) {
    bootLog(`应用更新下载失败: ${e.message}`);
    return { ok: false, message: e.message };
  }
});

ipcMain.handle('app:installUpdate', async (_e, filePath) => {
  try {
    if (!filePath || !fs.existsSync(filePath)) return { ok: false, message: '更新安装包不存在，请重新下载。' };
    bootLog(`准备静默安装更新: ${filePath}`);
    // 先还原系统代理 / 停止抓包子进程，再启动 NSIS 静默安装并退出，避免占用与断网残留。
    await shutdown();
    // 安装目录优先级：当前运行 exe 目录（上一代路径）-> 卸载注册表 -> 默认 C:\Program Files\packetspy。
    const currentExeDir = app.isPackaged ? path.dirname(app.getPath('exe')) : '';
    const resolvedDir = await appUpdater.resolveInstallDir({ currentExeDir });
    const installDir = resolvedDir.dir;
    const pid = appUpdater.launchSilentInstaller(filePath, { installDir });
    bootLog(`静默安装器已启动 pid=${pid} dir=${installDir}（目录来源 ${resolvedDir.source}），本进程即将退出`);
    setTimeout(() => app.exit(0), 800);
    return { ok: true };
  } catch (e) {
    bootLog(`启动更新安装失败: ${e.message}`);
    return { ok: false, message: e.message };
  }
});

ipcMain.handle('app:skipVersion', (_e, version) => {
  settings.updateSkipVersion = version || '';
  if (store) store.set({ updateSkipVersion: settings.updateSkipVersion });
  return true;
});

ipcMain.handle('app:openReleasePage', (_e, url) => {
  shell.openExternal(url || `https://github.com/${appUpdater.REPO_OWNER}/${appUpdater.REPO_NAME}/releases`);
  return true;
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
  const running = !!(wdClient && wdClient.isRunning());
  return {
    running,
    elevated: isElevatedSync(),
    available: wdAvailable(),
    dllDir: resolveWdDir(),
    filter: wdClient && wdClient.config ? (wdClient.lastFilter || '') : '',
    startedAt: wdStats && wdStats.startedAt ? wdStats.startedAt : 0,
    stats: wdStats || null,
    dns: wdDnsSnapshot(),
    savedRules: Array.isArray(settings.wdRules) ? settings.wdRules : [],
    dnsLearn: !!settings.wdDnsLearn,
    blockDomains: Array.isArray(settings.wdBlockDomains) ? settings.wdBlockDomains : [],
    dnsHijack: Array.isArray(settings.wdDnsHijack) ? settings.wdDnsHijack : [],
    httpRules: Array.isArray(settings.wdHttpRules) ? settings.wdHttpRules : []
  };
}

/** 校验明文 HTTP 等长替换：按 UTF-8 字节必须完全等长，否则跨包/长度变化会破坏 TCP 序号。 */
function validateHttpRules(httpRules) {
  for (const h of httpRules || []) {
    if (!h || h.enabled === false) continue;
    const find = String(h.find || '');
    const replace = String(h.replace == null ? '' : h.replace);
    if (!find) return `HTTP 替换规则“${h.name || ''}”的查找内容不能为空。`;
    if (Buffer.byteLength(find, 'utf8') !== Buffer.byteLength(replace, 'utf8')) {
      return `HTTP 替换“${find}”→“${replace}”必须等长（UTF-8 字节数相同）。变长修改请使用 HTTP 断点改包。`;
    }
    const port = Number(h.port) || 80;
    if (!Number.isInteger(port) || port < 1 || port > 65535) return `HTTP 替换端口非法：${h.port}`;
  }
  return null;
}

function validateHijack(hijack) {
  for (const h of hijack || []) {
    if (!h || !String(h.domain || '').trim()) return 'DNS 劫持规则缺少域名。';
    if (!/^(\d{1,3}\.){3}\d{1,3}$/.test(String(h.ip || '').trim())) return `DNS 劫持“${h.domain}”的目标 IP 非法：${h.ip}`;
  }
  return null;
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

ipcMain.handle('wd:start', async (_e, payload) => {
  try {
    if (!isElevatedSync()) {
      return { ok: false, code: 'elevation', message: '网卡层能力需要管理员权限加载 WinDivert 驱动。' };
    }

    // 兼容旧版直接传 rules 数组。
    const cfg = Array.isArray(payload) ? { rules: payload } : (payload || {});
    const rules = Array.isArray(cfg.rules) ? cfg.rules : [];
    const blockDomains = (cfg.blockDomains || []).map((s) => String(s || '').trim()).filter(Boolean);
    const dnsHijack = cfg.dnsHijack || [];
    const httpRules = cfg.httpRules || [];
    const dnsLearn = !!cfg.dnsLearn;

    if (!rules.length && !blockDomains.length && !dnsHijack.length
        && !httpRules.some((h) => h && h.enabled !== false) && !dnsLearn) {
      return { ok: false, message: '请至少启用一项网卡能力：IP/端口阻断、域名阻断、DNS 学习、DNS 劫持或 HTTP 替换。' };
    }

    const httpErr = validateHttpRules(httpRules);
    if (httpErr) return { ok: false, message: httpErr };
    const hijackErr = validateHijack(dnsHijack);
    if (hijackErr) return { ok: false, message: hijackErr };

    const resolved = [];
    for (const r of rules) {
      if (!r) continue;
      const ips = await resolveRuleIps(r);
      resolved.push({
        id: r.id || `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
        direction: r.direction || 'out',
        proto: r.proto || 'any',
        port: r.port || null,
        host: String(r.host || '').trim(),
        ips
      });
    }

    const dns = { learn: dnsLearn, blockDomains, hijack: dnsHijack };
    const client = ensureWdClient();
    const res = await client.start({
      rules: resolved,
      dns,
      http: httpRules.filter((h) => h && h.enabled !== false),
      dllDir: resolveWdDir()
    });
    client.lastFilter = res.filter || '';

    // 持久化用户配置（不含解析后的 IP，域名每次启动重新解析；DNS 学习缓存不入库）。
    settings.wdRules = rules;
    settings.wdDnsLearn = dnsLearn;
    settings.wdBlockDomains = blockDomains;
    settings.wdDnsHijack = dnsHijack;
    settings.wdHttpRules = httpRules;
    if (store) {
      store.set({
        wdRules: rules,
        wdDnsLearn,
        wdBlockDomains: blockDomains,
        wdDnsHijack,
        wdHttpRules: httpRules
      });
    }

    bootLog(`WinDivert 数据面已启动: ${res.filter || '(idle)'}`);
    if (win && !win.isDestroyed()) {
      win.webContents.send('wd:log', res.running ? `网卡引擎已生效：${res.filter}` : '配置已保存，但当前没有需要拦截的流量。');
    }
    return { ok: true, ...res, status: wdStatus() };
  } catch (e) {
    bootLog(`wd:start 失败: ${e.message}${e.win32Code ? ` (win32=${e.win32Code})` : ''}`);
    return { ok: false, message: e.message, win32Code: e.win32Code, code: e.code };
  }
});

ipcMain.handle('wd:stop', async () => {
  try {
    if (wdClient) await wdClient.stop();
    wdStats = null;
    bootLog('WinDivert 数据面已停止，过滤器已移除');
    if (win && !win.isDestroyed()) {
      win.webContents.send('wd:stats', null);
      win.webContents.send('wd:log', '网卡引擎已停止，相关流量恢复正常。');
    }
    return { ok: true, status: wdStatus() };
  } catch (e) {
    return { ok: false, message: e.message };
  }
});

ipcMain.handle('wd:clear-dns', () => {
  wdDnsMap.clear();
  if (win && !win.isDestroyed()) win.webContents.send('wd:dns', []);
  return { ok: true };
});

// 以管理员身份重启整个应用（会先正常还原系统代理与抓包句柄）。
ipcMain.handle('wd:elevate', () => {
  pendingElevate = true;
  app.quit();
  return { ok: true };
});
