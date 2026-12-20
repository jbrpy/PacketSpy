/**
 * wd-client.js —— WinDivert 数据面子进程的主进程句柄
 *
 * - fork 一个 ELECTRON_RUN_AS_NODE 的 wd-child 进程跑高频收包循环；
 * - start 下发完整配置（阻断 / DNS 学习与劫持 / HTTP 等长替换）；
 * - 停止优先发 stop，阻塞在 recv 时消息可能不被处理，超时直接 kill，
 *   进程死亡后 OS 回收驱动句柄，不会残留内核过滤器。
 */

'use strict';

const path = require('path');
const { fork } = require('child_process');
const { EventEmitter } = require('events');

class WdClient extends EventEmitter {
  constructor() {
    super();
    this.child = null;
    this.ready = false;
    this.started = false;
    this.reqId = 0;
    this.pending = new Map();
    this.intentional = false;
    this.config = null;
  }

  _entryPath() {
    let p = path.join(__dirname, 'wd-child.js');
    try {
      // asarUnpack 已把 src/core 解到 app.asar.unpacked，fork 必须用真实磁盘路径。
      // 注意必须按分隔符精确匹配 “\app.asar\”：本文件自身可能已位于
      // app.asar.unpacked 内，宽松替换会得到 app.asar.unpacked.unpacked。
      const marker = `${path.sep}app.asar${path.sep}`;
      if (process.resourcesPath && p.includes(marker)) {
        p = p.replace(marker, `${path.sep}app.asar.unpacked${path.sep}`);
      }
    } catch { /* 沿用原路径 */ }
    return p;
  }

  _ensureChild() {
    if (this.child) return;
    this.intentional = false;
    const child = fork(this._entryPath(), [], {
      execPath: process.execPath,
      env: { ...process.env, ELECTRON_RUN_AS_NODE: '1' },
      silent: true,
      windowsHide: true
    });
    this.child = child;
    this.ready = false;

    child.on('message', (m) => this._onMessage(m));
    child.on('exit', (code, signal) => {
      this.child = null;
      this.ready = false;
      this.started = false;
      this._rejectAll(`WinDivert 子进程退出（code=${code}, signal=${signal}）`);
      if (!this.intentional) this.emit('crashed', { code, signal });
      this.emit('exit', { code, signal, intentional: this.intentional });
    });
    if (child.stdout) child.stdout.on('data', (d) => this.emit('stdout', d.toString()));
    if (child.stderr) child.stderr.on('data', (d) => this.emit('stderr', d.toString()));
  }

  _rejectAll(reason) {
    for (const [, p] of this.pending) {
      clearTimeout(p.timer);
      try { p.reject(new Error(reason)); } catch { /* ignore */ }
    }
    this.pending.clear();
  }

  _onMessage(m) {
    if (!m || typeof m !== 'object') return;
    if (m.type === 'ready') {
      this.ready = true;
      this.emit('ready');
      return;
    }
    if (m.type === 'reply') {
      const p = this.pending.get(m.reqId);
      if (!p) return;
      clearTimeout(p.timer);
      this.pending.delete(m.reqId);
      if (m.ok) p.resolve(m.data);
      else {
        const data = m.data || {};
        const err = new Error(data.message || 'WinDivert 子进程返回错误');
        err.win32Code = data.code;
        err.stack = data.stack;
        p.reject(err);
      }
      return;
    }
    if (m.type === 'event') {
      if (m.event === 'stats') this.emit('stats', m.stats);
      else if (m.event === 'dns-learned') this.emit('dns', m.items || []);
      else this.emit('log', m);
    }
  }

  _cmd(cmd, args, timeoutMs = 10000) {
    return new Promise((resolve, reject) => {
      this._ensureChild();
      const reqId = ++this.reqId;
      const timer = setTimeout(() => {
        this.pending.delete(reqId);
        reject(new Error('WinDivert 子进程响应超时'));
      }, timeoutMs);
      this.pending.set(reqId, { resolve, reject, timer });

      const send = () => {
        try {
          this.child.send({ type: 'cmd', reqId, cmd, args });
        } catch (e) {
          clearTimeout(timer);
          this.pending.delete(reqId);
          reject(e);
        }
      };
      if (this.ready) send();
      else this.once('ready', send);
    });
  }

  /**
   * 启动数据面。
   * @param {object} config {rules,dns,http,dllDir}
   */
  async start(config) {
    const data = await this._cmd('start', { config }, 10000);
    this.started = !!(data && data.running);
    this.config = config;
    return data;
  }

  async stop() {
    this.intentional = true;
    const child = this.child;
    if (!child) {
      this.started = false;
      return { running: false };
    }
    try { child.send({ type: 'cmd', cmd: 'stop' }); } catch { /* ignore */ }

    await new Promise((resolve) => {
      const killTimer = setTimeout(() => {
        try { child.kill(); } catch { /* ignore */ }
        resolve();
      }, 800);
      child.once('exit', () => {
        clearTimeout(killTimer);
        resolve();
      });
    });

    this.child = null;
    this.ready = false;
    this.started = false;
    return { running: false };
  }

  dispose() {
    return this.stop();
  }

  isRunning() {
    return this.started;
  }
}

module.exports = { WdClient };
