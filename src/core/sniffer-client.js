/**
 * sniffer-client.js —— 主进程侧的网卡采集代理（v0.4.4）
 *
 * 对外接口与旧的 RawSniffer 基本一致（事件 'packet' / 'log'，
 * 方法 listInterfaces/start/stop/listPackets/getPacket/clear），
 * 但真正的 wpcap/koffi 运行在独立子进程中。
 *
 * 子进程原生崩溃时本类只发出 'crashed' 事件并把 running 置 false，
 * 不会拖垮 Electron 主进程；用户再次开始捕获时会自动拉起新的采集进程。
 *
 * 报文摘要在主进程保留一份缓存：停止采集、子进程释放网卡后，
 * 列表仍可展示；查看单包 hex 详情时再向存活的子进程请求。
 */
'use strict';

const { EventEmitter } = require('events');
const { fork } = require('child_process');
const path = require('path');

const MAX_CACHE = 8000;

class SnifferClient extends EventEmitter {
  constructor() {
    super();
    this.child = null;
    this.ready = false;
    this.running = false;
    this.engine = null;
    // 主动 stop/dispose 期间的退出不算“崩溃”，不弹错误事件。
    this.intentionalExit = false;
    this.reqSeq = 0;
    this.pending = new Map();
    this.cache = new Map();
    this.readyWaiters = [];
  }

  _entryPath() {
    let p = path.join(__dirname, 'sniffer-child.js');
    try {
      // 打包后 core 被 asarUnpack 到 app.asar.unpacked，fork 必须使用真实磁盘路径。
      if (process.resourcesPath && p.includes(`${path.sep}app.asar${path.sep}`)) {
        p = p.replace(
          `${path.sep}app.asar${path.sep}`,
          `${path.sep}app.asar.unpacked${path.sep}`
        );
      }
    } catch { /* 路径替换失败则沿用原路径 */ }
    return p;
  }

  _ensureChild() {
    if (this.child) return this.child;

    this.intentionalExit = false;
    const env = { ...process.env, ELECTRON_RUN_AS_NODE: '1' };
    const child = fork(this._entryPath(), [], {
      execPath: process.execPath,
      env,
      silent: true,
      windowsHide: true
    });
    this.child = child;
    this.ready = false;

    if (child.stdout) {
      child.stdout.on('data', (d) => this.emit('log', `[采集进程] ${String(d).trim()}`));
    }
    if (child.stderr) {
      child.stderr.on('data', (d) => {
        const text = String(d).trim();
        if (text) this.emit('log', `[采集进程] ${text.slice(0, 800)}`);
      });
    }

    child.on('message', (m) => this._onMessage(m));

    child.on('exit', (code, signal) => {
      const wasRunning = this.running;
      this.child = null;
      this.ready = false;
      this.running = false;
      this.engine = null;

      for (const [, p] of this.pending) {
        clearTimeout(p.timer);
        try { p.reject(new Error('采集进程已退出')); } catch { /* 忽略 */ }
      }
      this.pending.clear();
      for (const resolve of this.readyWaiters.splice(0)) { try { resolve(); } catch { /* 忽略 */ } }

      if (!this.intentionalExit) {
        this.emit('crashed', { code, signal, wasRunning });
        this.emit(
          'log',
          `网卡采集进程异常退出（code=${code ?? 'null'} signal=${signal || 'null'}）。` +
          'HTTP/HTTPS 代理抓包仍在运行，可重新点击“开始捕获”恢复网卡采集。'
        );
      }
    });

    return child;
  }

  _onMessage(m) {
    if (!m || typeof m !== 'object') return;

    if (m.type === 'ready') {
      this.ready = true;
      for (const resolve of this.readyWaiters.splice(0)) { try { resolve(); } catch { /* 忽略 */ } }
      return;
    }

    if (m.type === 'packets') {
      for (const p of (m.list || [])) {
        this._cachePacket(p);
        this.emit('packet', p);
      }
      return;
    }

    if (m.type === 'event') {
      if (m.event === 'log') this.emit('log', m.payload);
      return;
    }

    if (m.type === 'reply') {
      const pending = this.pending.get(m.reqId);
      if (!pending) return;
      clearTimeout(pending.timer);
      this.pending.delete(m.reqId);
      if (m.ok) {
        pending.resolve(m.data);
      } else {
        pending.reject(new Error((m.data && m.data.message) || '采集进程返回错误'));
      }
    }
  }

  _cachePacket(p) {
    if (!p || !p.id) return;
    if (this.cache.size >= MAX_CACHE) {
      const firstKey = this.cache.keys().next().value;
      this.cache.delete(firstKey);
    }
    this.cache.set(p.id, p);
  }

  _waitReady(timeoutMs = 5000) {
    if (this.ready) return Promise.resolve();
    return new Promise((resolve) => {
      const timer = setTimeout(() => resolve(), timeoutMs);
      this.readyWaiters.push(() => { clearTimeout(timer); resolve(); });
    });
  }

  _request(cmd, args = [], timeoutMs = 12000) {
    const child = this._ensureChild();
    const reqId = ++this.reqSeq;

    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(reqId);
        reject(new Error(`${cmd} 响应超时（${timeoutMs}ms）`));
      }, timeoutMs);
      this.pending.set(reqId, { resolve, reject, timer });

      const send = () => {
        try {
          child.send({ reqId, cmd, args });
        } catch (e) {
          clearTimeout(timer);
          this.pending.delete(reqId);
          reject(e);
        }
      };

      if (this.ready) send();
      else this._waitReady().then(send);
    });
  }

  /** 枚举网卡（含“全部网卡”虚拟项）。 */
  listInterfaces() {
    return this._request('interfaces', [], 20000);
  }

  /** 开始采集。iface 为设备名 / 全部网卡标记 / 驱动索引。 */
  async start(iface) {
    const child = this._ensureChild();
    await this._waitReady();
    // 新一轮采集清空旧摘要缓存，并通知子进程清空其报文 Map。
    this.cache.clear();
    try { await this._request('clear', [], 4000); } catch { /* 忽略 */ }

    const data = await this._request('start', [iface], 25000);
    this.running = !!(data && data.running);
    this.engine = (data && data.engine) || null;
    return data || { started: false, running: false };
  }

  /** 停止采集但保留子进程与已抓报文，便于停止后继续查看详情。 */
  async stop() {
    this.running = false;
    if (!this.child) return { running: false };
    try {
      await this._request('stop', [], 4000);
    } catch { /* 退出/超时均忽略，调用方只关心最终不再占用网卡 */ }
    return { running: false };
  }

  /** 应用退出时彻底结束采集子进程并释放网卡句柄。 */
  async dispose() {
    this.running = false;
    const child = this.child;
    if (!child) return;
    this.intentionalExit = true;
    try { child.send({ reqId: ++this.reqSeq, cmd: 'quit', args: [] }); } catch { /* 忽略 */ }

    await new Promise((resolve) => {
      const timer = setTimeout(() => {
        try { child.kill(); } catch { /* 忽略 */ }
        resolve();
      }, 1500);
      child.once('exit', () => { clearTimeout(timer); resolve(); });
    });

    if (this.child === child) {
      this.child = null;
      this.ready = false;
    }
  }

  /** 报文摘要列表（直接读主进程缓存，同步返回，不额外拉起子进程）。 */
  listPackets() {
    return [...this.cache.values()];
  }

  /** 单包详情（含 hex）；子进程不在、已淘汰或超时时降级为摘要。 */
  async getPacket(id) {
    const summary = this.cache.get(id) || null;
    const fallback = summary
      ? { hex: '', previewHex: '', payloadOffset: 0, detail: '', ...summary }
      : null;
    if (!this.child || !this.ready) return fallback;
    try {
      const detail = await this._request('detail', [id], 6000);
      if (detail && detail.hex) return detail;
      return fallback || detail;
    } catch {
      return fallback;
    }
  }

  clear() {
    this.cache.clear();
    if (this.child && this.ready) {
      try { this.child.send({ reqId: ++this.reqSeq, cmd: 'clear', args: [] }); } catch { /* 忽略 */ }
    }
    return true;
  }
}

module.exports = { SnifferClient };
