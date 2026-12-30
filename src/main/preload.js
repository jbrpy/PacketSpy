/**
 * preload.js —— 安全桥接（contextIsolation）
 */
const { contextBridge, ipcRenderer, clipboard } = require('electron');

contextBridge.exposeInMainWorld('api', {
  // 初始化 / 设置
  init: () => ipcRenderer.invoke('app:init'),
  getSettings: () => ipcRenderer.invoke('settings:get'),
  saveSettings: (patch) => ipcRenderer.invoke('settings:save', patch),

  // 证书
  certStatus: () => ipcRenderer.invoke('cert:status'),
  installCert: () => ipcRenderer.invoke('cert:install'),
  openCertInstaller: () => ipcRenderer.invoke('cert:openInstaller'),
  openCertFolder: () => ipcRenderer.invoke('cert:openFolder'),

  // 代理
  startProxy: (port) => ipcRenderer.invoke('proxy:start', port),
  stopProxy: () => ipcRenderer.invoke('proxy:stop'),
  setHttpPaused: (paused) => ipcRenderer.invoke('capture:setHttpPaused', paused),
  restoreSystemProxy: () => ipcRenderer.invoke('proxy:restore'),
  systemProxyStatus: () => ipcRenderer.invoke('proxy:systemStatus'),
  defaultBypass: () => ipcRenderer.invoke('proxy:defaultBypass'),

  // 会话 / 拦截
  listSessions: () => ipcRenderer.invoke('sessions:list'),
  getSession: (id) => ipcRenderer.invoke('session:detail', id),
  clearSessions: () => ipcRenderer.invoke('session:clear'),
  resolveIntercept: (id, decision) => ipcRenderer.invoke('intercept:resolve', id, decision),

  // 独立 IDE 报文编辑器
  openIde: (id) => ipcRenderer.invoke('ide:open', { id }),
  ideContext: (id) => ipcRenderer.invoke('ide:context', id),
  ideResolve: (payload) => ipcRenderer.invoke('ide:resolve', payload),

  // IDE 内 AI 助手（流式）
  aiChat: (req) => ipcRenderer.send('ai:chat', req),
  aiCancel: (requestId) => ipcRenderer.send('ai:cancel', requestId),

  // Npcap / dumpcap
  engineStatus: () => ipcRenderer.invoke('engine:status'),
  engineDownload: () => ipcRenderer.invoke('engine:openDownload'),
  pickNpcap: () => ipcRenderer.invoke('engine:pickNpcap'),
  pickDumpcap: () => ipcRenderer.invoke('engine:pickDumpcap'),

  // Npcap 版本检测 / 官网下载 / 图形安装向导
  npcapCheck: () => ipcRenderer.invoke('npcap:check'),
  npcapDownload: () => ipcRenderer.invoke('npcap:download'),
  npcapLaunch: (file) => ipcRenderer.invoke('npcap:launch', file),
  npcapOpenPage: () => ipcRenderer.invoke('npcap:openPage'),
  skipNpcapVersion: (v) => ipcRenderer.invoke('npcap:skipVersion', v),

  // 应用自更新（GitHub Release）
  checkAppUpdate: (force) => ipcRenderer.invoke('app:checkUpdate', { force }),
  downloadAppUpdate: (info) => ipcRenderer.invoke('app:downloadUpdate', info),
  installAppUpdate: (file) => ipcRenderer.invoke('app:installUpdate', file),
  skipAppVersion: (v) => ipcRenderer.invoke('app:skipVersion', v),
  openReleasePage: (url) => ipcRenderer.invoke('app:openReleasePage', url),

  // 网卡嗅探
  snifferInterfaces: () => ipcRenderer.invoke('sniffer:interfaces'),
  snifferStart: (iface) => ipcRenderer.invoke('sniffer:start', iface),
  snifferStop: () => ipcRenderer.invoke('sniffer:stop'),
  snifferList: () => ipcRenderer.invoke('sniffer:list'),
  snifferDetail: (id) => ipcRenderer.invoke('sniffer:detail', id),
  snifferClear: () => ipcRenderer.invoke('sniffer:clear'),

  // WinDivert 网卡数据面（阻断 / DNS 学习与劫持 / HTTP 等长替换）
  wdStatus: () => ipcRenderer.invoke('wd:status'),
  wdResolve: (host) => ipcRenderer.invoke('wd:resolve', host),
  wdStart: (config) => ipcRenderer.invoke('wd:start', config),
  wdStop: () => ipcRenderer.invoke('wd:stop'),
  wdClearDns: () => ipcRenderer.invoke('wd:clear-dns'),
  wdElevate: () => ipcRenderer.invoke('wd:elevate'),

  // 窗口形态
  setAlwaysOnTop: (on) => ipcRenderer.invoke('win:setAlwaysOnTop', on),
  setCompact: (on) => ipcRenderer.invoke('win:setCompact', on),

  // 系统强调色
  getSystemAccent: () => ipcRenderer.invoke('system:accent'),
  onAccentChanged: (cb) => {
    const handler = (_event, color) => { try { cb(color); } catch { /* 忽略 */ } };
    ipcRenderer.on('system:accent-changed', handler);
    return () => ipcRenderer.removeListener('system:accent-changed', handler);
  },

  // 剪贴板
  copyText: (text) => clipboard.writeText(String(text == null ? '' : text)),

  // 事件
  onSession: (cb) => ipcRenderer.on('session-updated', (_e, s) => cb(s)),
  onIntercept: (cb) => ipcRenderer.on('intercept', (_e, d) => cb(d)),
  onInterceptDone: (cb) => ipcRenderer.on('intercept:done', (_e, d) => cb(d)),
  onIdeInterceptDone: (cb) => {
    const h = (_e, d) => { try { cb(d); } catch { /* 忽略 */ } };
    ipcRenderer.on('intercept:done', h);
    return () => ipcRenderer.removeListener('intercept:done', h);
  },

  // AI 流式回推（按 requestId 过滤由调用方处理）
  onAiChunk: (cb) => {
    const h = (_e, d) => { try { cb(d); } catch { /* 忽略 */ } };
    ipcRenderer.on('ai:chunk', h);
    return () => ipcRenderer.removeListener('ai:chunk', h);
  },
  onAiDone: (cb) => {
    const h = (_e, d) => { try { cb(d); } catch { /* 忽略 */ } };
    ipcRenderer.on('ai:done', h);
    return () => ipcRenderer.removeListener('ai:done', h);
  },
  onAiError: (cb) => {
    const h = (_e, d) => { try { cb(d); } catch { /* 忽略 */ } };
    ipcRenderer.on('ai:error', h);
    return () => ipcRenderer.removeListener('ai:error', h);
  },
  onLog: (cb) => ipcRenderer.on('log', (_e, t) => cb(t)),
  onSnifferPacket: (cb) => ipcRenderer.on('sniffer:packet', (_e, p) => cb(p)),
  onSnifferPackets: (cb) => ipcRenderer.on('sniffer:packets', (_e, arr) => cb(arr)),
  onSnifferLog: (cb) => ipcRenderer.on('sniffer:log', (_e, t) => cb(t)),
  onWdLog: (cb) => ipcRenderer.on('wd:log', (_e, t) => cb(t)),
  onWdStats: (cb) => ipcRenderer.on('wd:stats', (_e, s) => cb(s)),
  onWdDns: (cb) => ipcRenderer.on('wd:dns', (_e, items) => cb(items)),
  onWdCrashed: (cb) => ipcRenderer.on('wd:crashed', (_e, info) => cb(info)),

  // 下载进度
  onUpdateProgress: (cb) => {
    const h = (_e, p) => { try { cb(p); } catch { /* 忽略 */ } };
    ipcRenderer.on('update:progress', h);
    return () => ipcRenderer.removeListener('update:progress', h);
  },
  onNpcapProgress: (cb) => {
    const h = (_e, p) => { try { cb(p); } catch { /* 忽略 */ } };
    ipcRenderer.on('npcap:progress', h);
    return () => ipcRenderer.removeListener('npcap:progress', h);
  }
});
