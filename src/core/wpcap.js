/**
 * wpcap.js —— 直接通过 FFI(koffi) 调用 Npcap 的 wpcap.dll 抓包
 *
 * 相比 dumpcap 子进程方案：
 *  - 不依赖随 Wireshark 分发的 dumpcap.exe（免费版 Npcap 不自带）；
 *  - 只要安装 Npcap（或保留了 System32\\wpcap.dll 与 npcap 服务）即可枚举/打开网卡；
 *  - 帧在本进程内直接交给 pcap.js 的解析器。
 *
 * 仅使用公开的 libpcap/wpcap C API；不修改、不解包、不捆绑 Npcap 驱动本身。
 *
 * 已在 Npcap 1.90 / libpcap 1.10.7 实测：
 *  - pcap_pkthdr 在线格式为 16 字节：tv_sec(u32) tv_usec(u32) caplen(u32) len(u32)。
 */

const path = require('path');

let koffi = null;
try {
  // koffi 为 N-API 预编译模块，Electron 与 Node 共用同一 ABI。
  koffi = require('koffi');
} catch {
  koffi = null;
}

const ERRBUF_SIZE = 256;
const PUMP_INTERVAL_MS = 10;
const PUMP_BUDGET = 120;

function dllCandidates() {
  const sys = process.env.SystemRoot || 'C:\\Windows';
  const pf = process.env.ProgramFiles || 'C:\\Program Files';
  return [
    'wpcap.dll',
    path.join(sys, 'System32', 'wpcap.dll'),
    path.join(sys, 'System32', 'Npcap', 'wpcap.dll'),
    path.join(pf, 'Npcap', 'wpcap.dll')
  ];
}

let lib = null;
let loadError = '';
let fns = null;
let types = null;

function ensure() {
  if (fns) return true;
  if (!koffi) {
    loadError = 'koffi 原生模块不可用';
    return false;
  }
  if (!lib) {
    for (const candidate of dllCandidates()) {
      try {
        lib = koffi.load(candidate);
        break;
      } catch (e) {
        loadError = e.message;
      }
    }
  }
  if (!lib) return false;

  try {
    const PcapIf = koffi.opaque('ps_pcap_if');
    const PcapIfPtr = koffi.pointer(PcapIf);
    const PcapT = koffi.opaque('ps_pcap_t');
    const PcapTPtr = koffi.pointer(PcapT);

    const Dev = koffi.struct('ps_pcap_if_struct', {
      next: PcapIfPtr,
      name: 'char *',
      description: 'char *',
      addresses: 'void *',
      flags: 'uint32'
    });

    fns = {
      version: lib.func('const char *pcap_lib_version(void)'),
      findAll: lib.func('pcap_findalldevs', 'int', [koffi.out(koffi.pointer(PcapIfPtr)), 'char *']),
      freeAll: lib.func('pcap_freealldevs', 'void', [PcapIfPtr]),
      openLive: lib.func('pcap_open_live', PcapTPtr, ['const char *', 'int', 'int', 'int', 'char *']),
      setNonBlock: lib.func('pcap_setnonblock', 'int', [PcapTPtr, 'int', 'char *']),
      nextEx: lib.func('pcap_next_ex', 'int', [
        PcapTPtr,
        koffi.out(koffi.pointer(koffi.pointer('uint8'))),
        koffi.out(koffi.pointer(koffi.pointer('uint8')))
      ]),
      close: lib.func('pcap_close', 'void', [PcapTPtr]),
      getErr: lib.func('pcap_geterr', 'const char *', [PcapTPtr])
    };
    types = { Dev };
    return true;
  } catch (e) {
    loadError = e.message;
    fns = null;
    return false;
  }
}

function isAvailable() {
  return ensure();
}

function version() {
  if (!ensure()) return '';
  try {
    return fns.version();
  } catch {
    return '';
  }
}

function lastLoadError() {
  return loadError;
}

/**
 * 枚举可捕获网卡。
 * @returns {Array<{name:string,description:string,flags:number}>}
 */
function listDevices() {
  if (!ensure()) return [];
  const errbuf = Buffer.alloc(ERRBUF_SIZE);
  const out = [null];
  let root = null;
  try {
    const rc = fns.findAll(out, errbuf);
    if (rc !== 0) return [];
    root = out[0];
    const result = [];
    let cur = root;
    let guard = 0;
    while (cur && guard < 64) {
      const d = koffi.decode(cur, types.Dev);
      if (d && d.name) {
        result.push({
          name: d.name,
          description: d.description || d.name,
          flags: d.flags >>> 0
        });
      }
      cur = d ? d.next : null;
      guard++;
    }
    return result;
  } catch {
    return [];
  } finally {
    if (root) {
      try { fns.freeAll(root); } catch { /* 忽略 */ }
    }
  }
}

/**
 * 单网卡捕获会话。非阻塞轮询，避免长时间卡住 Electron 主事件循环。
 */
class WpcapCapture {
  /**
   * @param {string} device pcap 设备名（\Device\NPF_{GUID} 或 NPF_Loopback）
   * @param {{onFrame?:(frame:Buffer,sec:number,usec:number,origLen:number)=>void,
   *          onError?:(message:string)=>void}} [handlers]
   */
  constructor(device, handlers = {}) {
    this.device = device;
    this.onFrame = handlers.onFrame || null;
    this.onError = handlers.onError || null;
    this.handle = null;
    this.timer = null;
    this.running = false;
    this.headerOut = [null];
    this.dataOut = [null];
  }

  start() {
    if (!ensure()) {
      this._fail(`wpcap 不可用：${loadError}`);
      return false;
    }
    const errbuf = Buffer.alloc(ERRBUF_SIZE);
    let handle = null;
    try {
      handle = fns.openLive(this.device, 65535, 1, 200, errbuf);
    } catch (e) {
      this._fail(`打开网卡异常：${e.message}`);
      return false;
    }
    if (!handle) {
      const msg = errbuf.toString('utf8').replace(/\0+$/g, '').trim();
      this._fail(msg || '无法打开网卡（可能需要管理员权限，或 Npcap 未以兼容模式安装）');
      return false;
    }
    this.handle = handle;

    try {
      fns.setNonBlock(this.handle, 1, errbuf);
    } catch { /* 非阻塞设置失败时依赖超时，仍可工作 */ }

    this.running = true;
    this.timer = setInterval(() => this._pump(), PUMP_INTERVAL_MS);
    return true;
  }

  _pump() {
    if (!this.handle || !this.running) return;
    let budget = PUMP_BUDGET;
    try {
      while (budget-- > 0) {
        this.headerOut[0] = null;
        this.dataOut[0] = null;
        const rc = fns.nextEx(this.handle, this.headerOut, this.dataOut);
        if (rc === 1) {
          const hp = this.headerOut[0];
          const dp = this.dataOut[0];
          if (!hp || !dp) break;

          // pcap_pkthdr：sec,usec,caplen,len（均 u32）
          const hdr = Buffer.from(koffi.view(hp, 16));
          const sec = hdr.readUInt32LE(0);
          const usec = hdr.readUInt32LE(4);
          const caplen = hdr.readUInt32LE(8);
          const origLen = hdr.readUInt32LE(12);
          if (caplen <= 0 || caplen > 65535) continue;

          // 必须拷贝：data 指向 pcap 内部缓冲，下一帧即失效。
          const frame = Buffer.from(koffi.view(dp, caplen));
          if (this.onFrame) this.onFrame(frame, sec, usec, origLen || caplen);
        } else if (rc === 0) {
          break; // 当前无更多报文
        } else if (rc === -1) {
          let msg = '抓包读取错误';
          try { msg = fns.getErr(this.handle) || msg; } catch { /* 忽略 */ }
          this._fail(msg);
          this.stop();
          break;
        } else {
          break; // -2 离线/EOF
        }
      }
    } catch (e) {
      this._fail(`解析报文异常：${e.message}`);
      this.stop();
    }
  }

  _fail(message) {
    if (this.onError) this.onError(message);
  }

  stop() {
    this.running = false;
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
    if (this.handle) {
      try { fns.close(this.handle); } catch { /* 忽略 */ }
      this.handle = null;
    }
  }
}

module.exports = {
  isAvailable,
  version,
  listDevices,
  lastLoadError,
  WpcapCapture
};
