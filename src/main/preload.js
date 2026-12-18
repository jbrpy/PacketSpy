/**
 * preload.js —— 渲染进程与主进程之间的安全桥接（contextIsolation）
 */
const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('api', {
  // 初始化 / 设置
  init: () => ipcRenderer.invoke('app:init'),
  getSettings: () => ipcRenderer.invoke('settings:get'),
  saveSettings: (patch) => ipcRenderer.invoke('settings:save', patch),

  // 证书
  certStatus: () => ipcRenderer.invoke('cert:status'),
  installCert: () => ipcRenderer.invoke('cert:install'),
  uninstallCert: () => ipcRenderer.invoke('cert:uninstall'),
  openCertInstaller: () => ipcRenderer.invoke('cert:openInstaller'),
  openCertFolder: () => ipcRenderer.invoke('cert:openFolder'),

  // MITM 代理
  startProxy: (port) => ipcRenderer.invoke('proxy:start', port),
  stopProxy: () => ipcRenderer.invoke('proxy:stop'),
  restoreSystemProxy: () => ipcRenderer.invoke('proxy:restore'),
  systemProxyStatus: () => ipcRenderer.invoke('proxy:systemStatus'),
  defaultBypass: () => ipcRenderer.invoke('proxy:defaultBypass'),
  setAutoProxy: (auto) => ipcRenderer.invoke('proxy:setAutoProxy', auto),
  setBreakpoints: (bp) => ipcRenderer.invoke('proxy:setBreakpoints', bp),

  // MITM 会话
  listSessions: () => ipcRenderer.invoke('sessions:list'),
  getSession: (id) => ipcRenderer.invoke('session:detail', id),
  clearSessions: () => ipcRenderer.invoke('session:clear'),
  resolveIntercept: (id, decision) => ipcRenderer.invoke('intercept:resolve', id, decision),

  // 抓包引擎（Npcap 引导 / PacketSpyCap / 系统签名状态）
  engineStatus: () => ipcRenderer.invoke('engine:status'),
  enginePickNpcap: () => ipcRenderer.invoke('engine:pickNpcap'),
  engineDownload: () => ipcRenderer.invoke('engine:openDownload'),
  engineOpenFolder: () => ipcRenderer.invoke('engine:openFolder'),
  engineRunScript: (action) => ipcRenderer.invoke('engine:runScript', action),

  // 网卡嗅探
  snifferInterfaces: () => ipcRenderer.invoke('sniffer:interfaces'),
  snifferStart: (iface) => ipcRenderer.invoke('sniffer:start', iface),
  snifferStop: () => ipcRenderer.invoke('sniffer:stop'),
  snifferList: () => ipcRenderer.invoke('sniffer:list'),
  snifferDetail: (id) => ipcRenderer.invoke('sniffer:detail', id),
  snifferClear: () => ipcRenderer.invoke('sniffer:clear'),

  // 推送事件
  onSession: (cb) => ipcRenderer.on('session-updated', (_e, s) => cb(s)),
  onIntercept: (cb) => ipcRenderer.on('intercept', (_e, d) => cb(d)),
  onLog: (cb) => ipcRenderer.on('log', (_e, t) => cb(t)),
  onSnifferPacket: (cb) => ipcRenderer.on('sniffer:packet', (_e, p) => cb(p)),
  onSnifferLog: (cb) => ipcRenderer.on('sniffer:log', (_e, t) => cb(t))
});
