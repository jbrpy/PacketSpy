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
  restoreSystemProxy: () => ipcRenderer.invoke('proxy:restore'),
  systemProxyStatus: () => ipcRenderer.invoke('proxy:systemStatus'),
  defaultBypass: () => ipcRenderer.invoke('proxy:defaultBypass'),

  // 会话 / 拦截
  listSessions: () => ipcRenderer.invoke('sessions:list'),
  getSession: (id) => ipcRenderer.invoke('session:detail', id),
  clearSessions: () => ipcRenderer.invoke('session:clear'),
  resolveIntercept: (id, decision) => ipcRenderer.invoke('intercept:resolve', id, decision),

  // Npcap / dumpcap
  engineStatus: () => ipcRenderer.invoke('engine:status'),
  engineDownload: () => ipcRenderer.invoke('engine:openDownload'),
  pickNpcap: () => ipcRenderer.invoke('engine:pickNpcap'),
  pickDumpcap: () => ipcRenderer.invoke('engine:pickDumpcap'),

  // 网卡嗅探
  snifferInterfaces: () => ipcRenderer.invoke('sniffer:interfaces'),
  snifferStart: (iface) => ipcRenderer.invoke('sniffer:start', iface),
  snifferStop: () => ipcRenderer.invoke('sniffer:stop'),
  snifferList: () => ipcRenderer.invoke('sniffer:list'),
  snifferDetail: (id) => ipcRenderer.invoke('sniffer:detail', id),
  snifferClear: () => ipcRenderer.invoke('sniffer:clear'),

  // WinDivert 网卡层阻断
  wdStatus: () => ipcRenderer.invoke('wd:status'),
  wdResolve: (host) => ipcRenderer.invoke('wd:resolve', host),
  wdStart: (rules) => ipcRenderer.invoke('wd:start', rules),
  wdStop: () => ipcRenderer.invoke('wd:stop'),
  wdElevate: () => ipcRenderer.invoke('wd:elevate'),

  // 剪贴板
  copyText: (text) => clipboard.writeText(String(text == null ? '' : text)),

  // 事件
  onSession: (cb) => ipcRenderer.on('session-updated', (_e, s) => cb(s)),
  onIntercept: (cb) => ipcRenderer.on('intercept', (_e, d) => cb(d)),
  onInterceptDone: (cb) => ipcRenderer.on('intercept:done', (_e, d) => cb(d)),
  onLog: (cb) => ipcRenderer.on('log', (_e, t) => cb(t)),
  onSnifferPacket: (cb) => ipcRenderer.on('sniffer:packet', (_e, p) => cb(p)),
  onSnifferPackets: (cb) => ipcRenderer.on('sniffer:packets', (_e, arr) => cb(arr)),
  onSnifferLog: (cb) => ipcRenderer.on('sniffer:log', (_e, t) => cb(t)),
  onWdLog: (cb) => ipcRenderer.on('wd:log', (_e, t) => cb(t))
});
