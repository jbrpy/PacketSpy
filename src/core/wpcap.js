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
let memmove = null;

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

    // pcap_pkthdr：本机 Npcap 1.90 / Win64 实测 16 字节（timeval 两个 32 位 long）。
    // 用显式结构体解码，避免对二级指针反复 koffi.view 触发 N-API 外部缓冲致命错误。
    const PcapHdr = koffi.struct('ps_pcap_pkthdr', {
      tv_sec: 'uint32',
      tv_usec: 'uint32',
      caplen: 'uint32',
      len: 'uint32'
    });
    const PcapHdrPtr2 = koffi.pointer(PcapHdr, 2); // pcap_pkthdr**
    const U8Ptr2 = koffi.pointer('uint8', 2);      // const u_char**

    fns = {
      version: lib.func('const char *pcap_lib_version(void)'),
      findAll: lib.func('pcap_findalldevs', 'int', [koffi.out(koffi.pointer(PcapIfPtr)), 'char *']),
      freeAll: lib.func('pcap_freealldevs', 'void', [PcapIfPtr]),
      openLive: lib.func('pcap_open_live', PcapTPtr, ['const char *', 'int', 'int', 'int', 'char *']),
      setNonBlock: lib.func('pcap_setnonblock', 'int', [PcapTPtr, 'int', 'char *']),
      nextEx: lib.func('pcap_next_ex', 'int', [
        PcapTPtr,
        koffi.out(PcapHdrPtr2),
        koffi.out(U8Ptr2)
      ]),
      close: lib.func('pcap_close', 'void', [PcapTPtr]),
      getErr: lib.func('pcap_geterr', 'const char *', [PcapTPtr])
    };
    types = { Dev, PcapHdr };

    // 用系统内存拷贝把帧数据复制进自有 Buffer，避免 koffi.view 直接包装
    // pcap 内部缓冲在新版 V8/Electron 下触发 detached ArrayBuffer 致命错误。
    try {
      const k32 = koffi.load('kernel32.dll');
      memmove = k32.func('void RtlMoveMemory(void *Destination, const void *Source, size_t Length)');
    } catch {
      memmove = null;
    }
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
    const Hdr = types.PcapHdr;
    try {
      while (budget-- > 0) {
        // 每次调用使用全新的输出容器，绝不跨调用复用 koffi out 缓冲，
        // 避免外部 ArrayBuffer 被分离（napi_is_detached_arraybuffer）导致进程 abort。
        const headerOut = [null];
        const dataOut = [null];
        const rc = fns.nextEx(this.handle, headerOut, dataOut);
        if (rc === 1) {
          const hp = headerOut[0];
          const dp = dataOut[0];
          if (!hp || !dp) break;

          // 结构体值解码，避免对帧头指针反复建立外部视图
          let h;
          try {
            h = koffi.decode(hp, Hdr);
          } catch { continue; }
          const sec = h.tv_sec >>> 0;
          const usec = h.tv_usec >>> 0;
          const caplen = h.caplen >>> 0;
          const origLen = h.len >>> 0;
          // open 时 snaplen=65535，这里只拦截明显非法长度，防止越界读取
          if (!caplen || caplen > 65535) continue;

          // 必须立即拷贝：data 指向 pcap 内部缓冲，下一次读取即失效。
          // 优先 RtlMoveMemory 到自有 Buffer；koffi.view 仅作兜底。
          let frame;
          try {
            frame = Buffer.allocUnsafe(caplen);
            if (memmove) {
              memmove(frame, dp, caplen);
            } else {
              frame = Buffer.from(koffi.view(dp, caplen));
            }
          } catch { continue; }
          try {
            if (this.onFrame) this.onFrame(frame, sec, usec, origLen || caplen);
          } catch { /* 单帧解析异常不影响采集循环 */ }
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
