/**
 * sniffer-child.js —— 网卡采集独立子进程入口（v0.4.4）
 *
 * 为什么需要它：
 *   wpcap.dll 经 koffi FFI 在高流量 / Electron 内嵌 Node 下可能触发原生层
 *   fatal（napi_fatal_error / 访问违例），这种崩溃无法被 JS try/catch 捕获，
 *   会直接 abort 整个 Electron 主进程，表现为“开启抓包后程序瞬间消失”。
 *
 * 把 RawSniffer（含 koffi/wpcap/dumpcap）放到 ELECTRON_RUN_AS_NODE 子进程后，
 * 原生崩溃只结束本进程；Electron 主进程、MITM 代理与界面全部存活，
 * 网卡采集可降级、可重启，HTTP/HTTPS 解密抓包不受影响。
 *
 * 通信：child_process.fork 的 IPC。
 *   主 -> 子：{ reqId, cmd, args }
 *   子 -> 主：{ type:'ready' }
 *             { type:'packets', list:[summary,...] }   批量报文摘要
 *             { type:'event', event:'log', payload }
 *             { type:'reply', reqId, ok, data | {message} }
 */
'use strict';

const { RawSniffer } = require('./pcap');

const sniffer = new RawSniffer();

function send(msg) {
  try {
    if (process.send) process.send(msg);
  } catch { /* 通道关闭时忽略 */ }
}

// 报文摘要批量聚合，避免高流量下 IPC 消息风暴。
let batch = [];
let flushTimer = null;

function flushPackets() {
  flushTimer = null;
  if (!batch.length) return;
  const list = batch;
  batch = [];
  send({ type: 'packets', list });
}

sniffer.on('packet', (p) => {
  batch.push(p);
  if (batch.length >= 300) {
    if (flushTimer) { clearTimeout(flushTimer); flushTimer = null; }
    flushPackets();
  } else if (!flushTimer) {
    flushTimer = setTimeout(flushPackets, 100);
  }
});

sniffer.on('log', (msg) => {
  send({ type: 'event', event: 'log', payload: String(msg) });
});

// JS 层未捕获异常：尽量上报后退出，由主进程决定是否重启；原生 abort 走不到这里。
process.on('uncaughtException', (err) => {
  send({ type: 'event', event: 'log', payload: '[采集进程异常] ' + ((err && err.stack) || err) });
  setTimeout(() => process.exit(2), 120);
});

process.on('message', async (msg) => {
  if (!msg || typeof msg !== 'object' || typeof msg.cmd !== 'string') return;
  const reqId = msg.reqId;
  const args = Array.isArray(msg.args) ? msg.args : [];
  const reply = (ok, data) => send({ type: 'reply', reqId, ok, data });

  try {
    switch (msg.cmd) {
      case 'ping':
        reply(true, { running: sniffer.running, engine: sniffer.engine });
        break;

      case 'interfaces':
        reply(true, await sniffer.listInterfaces());
        break;

      case 'start': {
        // start 内部会先 stop 旧句柄；返回布尔，运行状态/引擎以属性为准。
        const started = sniffer.start(args[0]);
        reply(true, {
          started,
          running: !!sniffer.running,
          engine: sniffer.engine || null
        });
        break;
      }

      case 'stop':
        // 仅停止采集、释放网卡句柄，但保留已捕获报文，便于停止后查看详情。
        try { sniffer.stop(); } catch (e) { send({ type: 'event', event: 'log', payload: 'stop: ' + e.message }); }
        if (flushTimer) { clearTimeout(flushTimer); flushTimer = null; }
        flushPackets();
        reply(true, { running: false });
        break;

      case 'list':
        reply(true, sniffer.listPackets());
        break;

      case 'detail':
        reply(true, sniffer.getPacket(args[0]));
        break;

      case 'clear':
        sniffer.clear();
        reply(true, true);
        break;

      case 'quit':
        try { sniffer.stop(); } catch { /* 忽略 */ }
        if (flushTimer) { clearTimeout(flushTimer); flushTimer = null; }
        flushPackets();
        // 给 IPC 一点时间把尾部消息发出再退出。
        setTimeout(() => process.exit(0), 60);
        break;

      default:
        reply(false, { message: '未知采集命令: ' + msg.cmd });
    }
  } catch (err) {
    reply(false, { message: err && err.message, stack: err && err.stack });
  }
});

send({ type: 'ready' });
