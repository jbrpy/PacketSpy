/**
 * pcap.js —— 网卡层全协议嗅探引擎
 *
 * 支持两种数据来源，均输出标准 pcap 字节流并在 Node 内流式解析：
 *   1. 自研 PacketSpyCap NDIS 过滤驱动 + packetspy-reader.exe（无需 Npcap）；
 *   2. Npcap 自带的 dumpcap（备选）。
 *
 * 支持 Ethernet / IPv4（TCP / UDP / ICMP / ARP），记录四元组、协议、标志与字节预览。
 * 网络层捕获到的 TLS / QUIC 等加密流量仍为密文，解密由 MITM 代理层完成。
 */

const { spawn, execFileSync } = require('child_process');
const fs = require('fs');
const path = require('path');
const { EventEmitter } = require('events');
const wpcap = require('./wpcap');

const PROTO_NAME = { 1: 'ICMP', 6: 'TCP', 17: 'UDP' };
const MAX_PACKETS = 8000;

/* 渲染层会把网卡下拉值 Number() 化；dumpcap 索引从 1 开始，故用 -1 表示
   自研驱动的“所有网卡”虚拟接口。 */
const PSCAP_INDEX = -1;
const PSCAP_SERVICE = 'PacketSpyCap';

// wpcap“全部网卡”虚拟设备名：同时打开并采集所有可打开的 Npcap 适配器。
const ALL_WPCAP_DEVICES = '__ALL_WPCAP_DEVICES__';

// 0.3 起产品采集通道统一为 Npcap/dumpcap；自研 PacketSpyCap 不在界面与自动流程中启用。
const ENABLE_PSCAP = false;

// 用户手动指定的 dumpcap.exe（例如随 Wireshark 安装的版本）。
let customDumpcapPath = null;
function setDumpcapPath(p) {
  customDumpcapPath = p && fs.existsSync(p) ? p : null;
}

function dumpcapCandidates() {
  return [
    'C:\\Program Files\\Npcap\\dumpcap.exe',
    'C:\\Program Files (x86)\\Npcap\\dumpcap.exe',
    'C:\\Program Files\\Wireshark\\dumpcap.exe'
  ];
}

function findDumpcap() {
  if (customDumpcapPath && fs.existsSync(customDumpcapPath)) return customDumpcapPath;
  return dumpcapCandidates().find((p) => fs.existsSync(p)) || null;
}

function npcapDirCandidates() {
  const pf = process.env.ProgramFiles || 'C:\\Program Files';
  const pf86 = process.env['ProgramFiles(x86)'] || 'C:\\Program Files (x86)';
  return [path.join(pf, 'Npcap'), path.join(pf86, 'Npcap')];
}

function findNpcapDir() {
  return npcapDirCandidates().find((d) => fs.existsSync(d)) || null;
}

/** 目录中存在实际驱动/运行库文件，而非仅残留的 install.log。 */
function npcapDirHasFiles(dir) {
  if (!dir) return false;
  return ['npcap.sys', 'wpcap.dll', 'Packet.dll', 'npcap.cat', 'NPCAP.CAT']
    .some((f) => fs.existsSync(path.join(dir, f)));
}

/** npcap 内核服务是否已注册（存在即可，STOPPED 也算已安装）。 */
function isNpcapServiceInstalled() {
  try {
    const out = execFileSync(systemScPath(), ['query', 'npcap'], {
      encoding: 'utf8',
      timeout: 3000,
      windowsHide: true
    });
    return /SERVICE_NAME:\s*npcap/i.test(out) || /STATE\s*:/i.test(out);
  } catch {
    return false;
  }
}

function psReaderCandidates() {
  const resourcesPath = process.resourcesPath || '';
  return [
    path.join(resourcesPath, 'driver', 'cap', 'package', 'reader', 'packetspy-reader.exe'),
    path.join(resourcesPath, 'driver', 'reader', 'packetspy-reader.exe'),
    path.join(__dirname, '..', '..', 'driver', 'cap', 'package', 'reader', 'packetspy-reader.exe'),
    path.join(__dirname, '..', '..', 'driver', 'cap', 'build', 'x64', 'packetspy-reader.exe')
  ];
}

function findPsReader() {
  return psReaderCandidates().find((p) => fs.existsSync(p)) || null;
}

function systemScPath() {
  const root = process.env.SystemRoot || 'C:\\Windows';
  return path.join(root, 'System32', 'sc.exe');
}

/** 查询 PacketSpyCap 内核服务是否 RUNNING（同步、毫秒级）。 */
function isPsServiceRunning() {
  try {
    const out = execFileSync(systemScPath(), ['query', PSCAP_SERVICE], {
      encoding: 'utf8',
      timeout: 3000,
      windowsHide: true
    });
    return /RUNNING/i.test(out);
  } catch {
    return false;
  }
}

/** 自研驱动 + 用户态读取器状态。 */
function detectPsCap() {
  const reader = findPsReader();
  const serviceRunning = isPsServiceRunning();
  return {
    index: PSCAP_INDEX,
    id: 'packetspycap-all',
    engine: 'packetspycap',
    service: PSCAP_SERVICE,
    reader,
    readerExists: !!reader,
    serviceRunning,
    available: !!reader && serviceRunning
  };
}

/** 检测可用抓包引擎；wpcap 直连优先，dumpcap 作为后备；兼容旧字段。 */
function detectDriver() {
  const dumpcap = findDumpcap();
  const npcapDir = findNpcapDir();
  const npcapService = isNpcapServiceInstalled();
  const npcapFiles = npcapDirHasFiles(npcapDir);
  const wpcapReady = wpcap.isAvailable();
  const wpcapVersion = wpcapReady ? wpcap.version() : '';
  // 只要服务、运行库、dumpcap 或 wpcap 任一可用，即视为已安装 Npcap 能力。
  const npcapInstalled = npcapService || npcapFiles || !!dumpcap || wpcapReady;
  // 真正能开始抓包：wpcap 直连或 dumpcap 解析器。
  const captureReady = wpcapReady || !!dumpcap;
  const npcap = {
    installed: npcapInstalled,
    dumpcap,
    dir: npcapDir,
    service: 'npcap',
    serviceInstalled: npcapService,
    wpcapReady,
    wpcapVersion,
    captureReady,
    dumpcapReady: captureReady
  };
  const pscap = detectPsCap();
  const installed = npcap.installed || pscap.available;
  return {
    ...npcap,
    npcap,
    npcapService,
    wpcapReady,
    wpcapVersion,
    captureReady,
    pscap,
    installed,
    anyInstalled: installed,
    engine: wpcapReady ? 'wpcap' : (dumpcap ? 'dumpcap' : (pscap.available ? 'packetspycap' : null))
  };
}

function tcpFlags(flag) {
  const out = [];
  if (flag & 0x01) out.push('FIN');
  if (flag & 0x02) out.push('SYN');
  if (flag & 0x04) out.push('RST');
  if (flag & 0x08) out.push('PSH');
  if (flag & 0x10) out.push('ACK');
  if (flag & 0x20) out.push('URG');
  return out;
}

class RawSniffer extends EventEmitter {
  constructor() {
    super();
    this.proc = null;
    this.buf = Buffer.alloc(0);
    this.globalParsed = false;
    this.packets = new Map();
    this.seq = 0;
    this.running = false;
    this.iface = null;
    this.engine = null;
    this.wpcapCapture = null;
    this.wpcapCaptures = [];
  }

  /** 列出网卡：自研全局捕获项（若读取器存在）+ dumpcap 网卡列表。 */
  listInterfaces() {
    return new Promise((resolve) => {
      const items = [];
      const ps = ENABLE_PSCAP ? detectPsCap() : null;

      if (ps && ps.readerExists) {
        items.push({
          index: PSCAP_INDEX,
          name: 'PacketSpyCap 全局捕获',
          description: ps.serviceRunning
            ? 'PacketSpyCap 自研内核驱动 · 所有网卡'
            : 'PacketSpyCap（驱动未运行，需测试模式并加载）',
          engine: 'packetspycap'
        });
      }

      // 优先使用 wpcap 直连枚举（不依赖 dumpcap/Wireshark）。
      if (wpcap.isAvailable()) {
        const devs = wpcap.listDevices();
        if (devs.length) {
          const all = {
            name: ALL_WPCAP_DEVICES,
            description: `全部网卡（同时采集 ${devs.length} 个适配器）`,
            engine: 'wpcap-all'
          };
          resolve([all].concat(devs.map((d) => ({
            name: d.name,
            description: d.description || d.name,
            engine: 'wpcap'
          }))));
          return;
        }
      }

      const dumpcap = findDumpcap();
      if (!dumpcap) return resolve(items);

      const proc = spawn(dumpcap, ['-D'], { encoding: 'utf8', windowsHide: true });
      let out = '';
      proc.stdout.on('data', (d) => (out += d));
      proc.on('close', () => {
        const list = out.split(/\r?\n/).map((line) => {
          const m = line.match(/^\s*(\d+)\.(.*?)(?:\s+\((.*)\))?\s*$/);
          if (!m) return null;
          return {
            index: Number(m[1]),
            name: m[2].trim(),
            description: m[3] || m[2].trim(),
            engine: 'npcap'
          };
        }).filter(Boolean);
        resolve(items.concat(list));
      });
      proc.on('error', () => resolve(items));
    });
  }

  start(iface) {
    this.stop();
    this.iface = iface;
    this.buf = Buffer.alloc(0);
    this.globalParsed = false;

    // 显式选择自研引擎（仅在启用开关打开时）。
    if (ENABLE_PSCAP && Number(iface) === PSCAP_INDEX) {
      return this._startPsReader();
    }

    // wpcap 全部网卡：为每个可打开设备建立独立捕获句柄。
    if (wpcap.isAvailable() && iface === ALL_WPCAP_DEVICES) {
      return this._startWpcapAll();
    }

    // wpcap 直连：设备名为 \Device\NPF_{GUID} 或 NPF_Loopback。
    if (wpcap.isAvailable() && typeof iface === 'string' &&
        /NPF_|\\Device\\/i.test(iface)) {
      return this._startWpcap(iface);
    }

    const dumpcap = findDumpcap();
    if (!dumpcap) {
      this.emit('log', '未找到 dumpcap。请安装 Npcap 与抓包命令行组件（或 Wireshark），或在设置中手动选择 dumpcap.exe。');
      return false;
    }

    this.engine = 'npcap';
    this.proc = spawn(dumpcap, ['-i', String(iface), '-w', '-'], {
      stdio: ['ignore', 'pipe', 'pipe'],
      windowsHide: true
    });
    this.running = true;

    this.proc.stdout.on('data', (chunk) => this._feed(chunk));
    this.proc.stderr.on('data', (d) => this.emit('log', `dumpcap: ${d.toString().trim()}`));
    this.proc.on('close', (code) => {
      this.running = false;
      this.emit('log', `嗅探进程退出（代码 ${code}）`);
    });
    this.proc.on('error', (err) => {
      this.running = false;
      this.emit('log', `嗅探启动失败: ${err.message}`);
    });
    this.emit('log', `网卡嗅探已启动（适配器 ${iface}）`);
    return true;
  }

  /** 启动 packetspy-reader.exe，其 stdout 为标准 pcap 流。 */
  _startPsReader() {
    const reader = findPsReader();
    if (!reader) {
      this.emit('log', '未找到 packetspy-reader.exe，无法使用自研驱动抓包。');
      return false;
    }

    const ps = detectPsCap();
    if (!ps.serviceRunning) {
      this.emit('log', 'PacketSpyCap 驱动未运行。请确认已进入测试签名模式、重启并安装驱动（driver\\cap\\update-cap.ps1）。');
      return false;
    }

    this.engine = 'packetspycap';
    this.proc = spawn(reader, [], {
      stdio: ['ignore', 'pipe', 'pipe'],
      windowsHide: true
    });
    this.running = true;

    this.proc.stdout.on('data', (chunk) => this._feed(chunk));
    this.proc.stderr.on('data', (d) => {
      const msg = d.toString().trim();
      if (msg) this.emit('log', `PacketSpyCap: ${msg}`);
    });
    this.proc.on('close', (code) => {
      this.running = false;
      this.emit('log', `内核捕获读取器退出（代码 ${code}）`);
    });
    this.proc.on('error', (err) => {
      this.running = false;
      this.emit('log', `读取器启动失败: ${err.message}`);
    });

    this.emit('log', 'PacketSpyCap 内核捕获已启动（全部网卡，以太网帧）。');
    return true;
  }

  /** 通过 wpcap.dll 直接抓帧，帧交给与 pcap 记录相同的解析器。 */
  _startWpcap(device) {
    this.engine = 'wpcap';
    try {
      this.wpcapCapture = new wpcap.WpcapCapture(device, {
        onFrame: (frame, sec, usec, origLen) => {
          this._parseRecord(frame, sec, usec, origLen);
        },
        onError: (msg) => {
          this.emit('log', `wpcap: ${msg}`);
          this.running = false;
        }
      });
    } catch (e) {
      this.emit('log', `wpcap 初始化失败：${e.message}`);
      this.running = false;
      return false;
    }
    const ok = this.wpcapCapture.start();
    this.running = !!ok;
    if (ok) this.emit('log', `网卡嗅探已启动（wpcap 直连：${device}）`);
    return ok;
  }

  /** “全部网卡”：并发打开所有 Npcap 设备，帧统一进入同一解析器。 */
  _startWpcapAll() {
    this.engine = 'wpcap-all';
    this.wpcapCaptures = [];
    const devs = wpcap.listDevices();
    if (!devs.length) {
      this.emit('log', '未枚举到任何网卡设备。');
      this.running = false;
      return false;
    }

    let okCount = 0;
    for (const d of devs) {
      try {
        const label = d.description || d.name;
        const cap = new wpcap.WpcapCapture(d.name, {
          onFrame: (frame, sec, usec, origLen) => {
            this._parseRecord(frame, sec, usec, origLen);
          },
          onError: (msg) => {
            this.emit('log', `wpcap[${label}]: ${msg}`);
          }
        });
        if (cap.start()) {
          this.wpcapCaptures.push(cap);
          okCount++;
        } else {
          try { cap.stop(); } catch { /* 忽略 */ }
        }
      } catch (e) {
        this.emit('log', `网卡 ${d.description || d.name} 打开失败：${e.message}`);
      }
    }

    this.running = okCount > 0;
    if (okCount > 0) {
      this.emit('log', `全部网卡采集已启动：${okCount}/${devs.length} 个适配器（不同适配器可能出现重复帧）`);
    } else {
      this.emit('log', '所有网卡均打开失败：请以管理员身份运行，并确认 Npcap 已安装且勾选了 WinPcap 兼容模式。');
    }
    return this.running;
  }

  stop() {
    if (this.wpcapCaptures && this.wpcapCaptures.length) {
      for (const cap of this.wpcapCaptures) {
        try { cap.stop(); } catch { /* 忽略 */ }
      }
      this.wpcapCaptures = [];
    }
    if (this.wpcapCapture) {
      try { this.wpcapCapture.stop(); } catch { /* 忽略 */ }
      this.wpcapCapture = null;
    }
    if (this.proc) {
      try { this.proc.kill(); } catch { /* 忽略 */ }
      this.proc = null;
    }
    this.running = false;
  }

  _feed(chunk) {
    this.buf = Buffer.concat([this.buf, chunk]);

    if (!this.globalParsed) {
      if (this.buf.length < 24) return;
      const magic = this.buf.readUInt32LE(0);
      if (magic !== 0xa1b2c3d4 && magic !== 0xa1b2cd34) {
        this.emit('log', 'pcap 全局头校验失败，无法识别抓包格式。');
        this.stop();
        return;
      }
      this.buf = this.buf.slice(24);
      this.globalParsed = true;
    }

    while (this.buf.length >= 16) {
      const tsSec = this.buf.readUInt32LE(0);
      const tsUsec = this.buf.readUInt32LE(4);
      const inclLen = this.buf.readUInt32LE(8);
      const origLen = this.buf.readUInt32LE(12);
      if (inclLen <= 0 || inclLen > 65535) break;
      if (this.buf.length < 16 + inclLen) break;

      const record = this.buf.slice(16, 16 + inclLen);
      this.buf = this.buf.slice(16 + inclLen);
      this._parseRecord(record, tsSec, tsUsec, origLen);
    }
  }

  _parseRecord(record, tsSec, tsUsec, origLen) {
    if (record.length < 14) return;
    const ethType = record.readUInt16BE(12);
    let packet = {
      id: 'p' + (++this.seq),
      seq: this.seq,
      time: new Date(tsSec * 1000 + tsUsec / 1000),
      protocol: 'Other',
      src: '', srcPort: null,
      dst: '', dstPort: null,
      length: record.length,
      origLen,
      flags: [],
      // 原始帧先保留为 Buffer，hex 延迟到用户查看详情时再计算，避免高流量下每帧转字符串。
      raw: Buffer.from(record),
      payloadOffset: 14,
      payloadLen: 0,
      detail: ''
    };

    if (ethType === 0x0806) {
      packet.protocol = 'ARP';
      packet.src = record.slice(6, 12).map((b) => b.toString(16).padStart(2, '0')).join(':');
      packet.dst = record.slice(0, 6).map((b) => b.toString(16).padStart(2, '0')).join(':');
    } else if (ethType === 0x86dd) {
      packet.protocol = 'IPv6';
    } else if (ethType === 0x0800) {
      this._parseIpv4(record, packet);
    }

    // 容量控制
    if (this.packets.size >= MAX_PACKETS) {
      const first = this.packets.keys().next().value;
      this.packets.delete(first);
    }
    this.packets.set(packet.id, packet);
    this.emit('packet', this.buildSummary(packet));
  }

  _parseIpv4(record, packet) {
    const ipOff = 14;
    if (record.length < ipOff + 20) return;
    const ihl = (record[ipOff] & 0x0f) * 4;
    const proto = record[ipOff + 9];
    packet.src = `${record[ipOff + 12]}.${record[ipOff + 13]}.${record[ipOff + 14]}.${record[ipOff + 15]}`;
    packet.dst = `${record[ipOff + 16]}.${record[ipOff + 17]}.${record[ipOff + 18]}.${record[ipOff + 19]}`;
    packet.protocol = PROTO_NAME[proto] || `IP(${proto})`;

    const transportOff = ipOff + ihl;
    if (proto === 6 && record.length >= transportOff + 20) {
      packet.srcPort = record.readUInt16BE(transportOff);
      packet.dstPort = record.readUInt16BE(transportOff + 2);
      const dataOff = (record[transportOff + 12] >> 4) * 4;
      packet.flags = tcpFlags(record[transportOff + 13]);
      packet.payloadOffset = transportOff + dataOff;
    } else if (proto === 17 && record.length >= transportOff + 8) {
      packet.srcPort = record.readUInt16BE(transportOff);
      packet.dstPort = record.readUInt16BE(transportOff + 2);
      packet.payloadOffset = transportOff + 8;
    }
    packet.payloadLen = Math.max(0, record.length - packet.payloadOffset);
  }

  buildSummary(p) {
    return {
      id: p.id,
      seq: p.seq,
      time: p.time.toISOString(),
      protocol: p.protocol,
      src: p.src,
      srcPort: p.srcPort,
      dst: p.dst,
      dstPort: p.dstPort,
      length: p.length,
      flags: p.flags,
      payloadLen: p.payloadLen
    };
  }

  listPackets() {
    return [...this.packets.values()].map((p) => this.buildSummary(p));
  }

  getPacket(id) {
    const p = this.packets.get(id);
    if (!p) return null;
    const hex = p.hex || (p.raw ? p.raw.toString('hex') : '');
    const previewHex = hex.slice(0, 64);
    return {
      ...this.buildSummary(p),
      hex,
      previewHex,
      payloadOffset: p.payloadOffset,
      payloadLen: p.payloadLen,
      detail: p.detail
    };
  }

  clear() {
    this.packets.clear();
    this.seq = 0;
  }
}

module.exports = {
  RawSniffer,
  detectDriver,
  detectPsCap,
  findPsReader,
  isPsServiceRunning,
  setDumpcapPath,
  findDumpcap,
  PSCAP_INDEX
};
