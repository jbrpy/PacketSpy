/**
 * packet-utils.js —— 网卡层原始报文解析与改写工具（仅 IPv4）
 *
 * WinDivert NETWORK 层收到的是从 IP 头开始的完整 IP 数据报（不含以太网帧）。
 * 本模块只做同步字节操作与校验和重算，不涉及 FFI / 网络发送，便于单元测试。
 *
 * 支持：
 *  - IPv4 / TCP / UDP 头解析；
 *  - IP、TCP、UDP 校验和计算与修复（含伪首部）；
 *  - DNS 报文域名 / A 记录解析，以及等长 A 记录 IP 改写；
 *  - 明文 HTTP 载荷的“等长字节串”替换（不改变 TCP 序列号与报文长度）。
 *
 * 限制：不做 TCP 流重组，跨段的关键字 / 长度变化的 body 改写不在此层处理，
 * 那些场景应走 MITM 代理断点。
 */

'use strict';

// ------------------------------------------------------------- 校验和

/** 标准 Internet 16 位反码求和。输入应为偶数长度；奇数尾部补 0。 */
function checksum16(buf) {
  let sum = 0;
  const len = buf.length;
  for (let i = 0; i + 1 < len; i += 2) {
    sum += (buf[i] << 8) | buf[i + 1];
  }
  if (len & 1) sum += buf[len - 1] << 8;
  while (sum >>> 16) sum = (sum & 0xffff) + (sum >>> 16);
  return (~sum) & 0xffff;
}

function ipHeaderChecksum(ip) {
  const ihl = (ip[0] & 0x0f) * 4;
  const h = Buffer.from(ip.subarray(0, ihl));
  // 计算时校验和字段（偏移 10..11）必须为 0。
  h[10] = 0; h[11] = 0;
  return checksum16(h);
}

function pseudoHeader(src, dst, proto, l4Len) {
  const p = Buffer.alloc(12);
  src.copy(p, 0);
  dst.copy(p, 4);
  p[9] = proto;
  p.writeUInt16BE(l4Len, 10);
  return p;
}

/**
 * 计算 TCP/UDP 校验和。
 * @param {Buffer} ip 完整 IPv4 数据报
 * @param {number} l4Offset TCP/UDP 头起始偏移
 * @param {number} proto 6=TCP 17=UDP
 */
function transportChecksum(ip, l4Offset, proto) {
  const totalLen = ip.readUInt16BE(2);
  const l4Len = totalLen - l4Offset;
  const src = ip.subarray(12, 16);
  const dst = ip.subarray(16, 20);
  const pseudo = pseudoHeader(src, dst, proto, l4Len);
  const l4 = Buffer.from(ip.subarray(l4Offset, l4Offset + l4Len));
  // 校验和字段：TCP 偏移 16，UDP 偏移 6；计算前置 0。
  const csumOff = proto === 6 ? 16 : 6;
  l4[csumOff] = 0; l4[csumOff + 1] = 0;
  return checksum16(Buffer.concat([pseudo, l4]));
}

/** 改写传输层载荷后修复校验和（IP 头未变时无需重算 IP 校验和）。 */
function fixTransportChecksum(pkt, info) {
  const isTcp = info.proto === 6 || info.proto === 'tcp';
  const isUdp = info.proto === 17 || info.proto === 'udp';
  if (isTcp) {
    const c = transportChecksum(pkt, info.l4Offset, 6);
    pkt.writeUInt16BE(c, info.l4Offset + 16);
  } else if (isUdp) {
    const c = transportChecksum(pkt, info.l4Offset, 17);
    pkt.writeUInt16BE(c, info.l4Offset + 6);
  }
}

// ------------------------------------------------------------- 解析

/**
 * 解析 IPv4 数据报关键字段。非 IPv4 / 非法头返回 null。
 * @returns {{version,ihl,proto,src,dst,srcStr,dstStr,totalLen,l4Offset}|null}
 */
function parseIPv4(pkt) {
  if (!Buffer.isBuffer(pkt) || pkt.length < 20) return null;
  const version = pkt[0] >> 4;
  if (version !== 4) return null;
  const ihl = (pkt[0] & 0x0f) * 4;
  if (ihl < 20 || ihl > pkt.length) return null;
  const totalLen = pkt.readUInt16BE(2);
  if (totalLen < ihl || totalLen > pkt.length) {
    // 网卡 offload / 截断时 totalLen 可能与捕获长度不一致，退化为捕获长度。
  }
  const proto = pkt[9];
  const src = pkt.subarray(12, 16);
  const dst = pkt.subarray(16, 20);
  const fmt = (b) => `${b[0]}.${b[1]}.${b[2]}.${b[3]}`;
  return {
    version, ihl, proto,
    src: Buffer.from(src), dst: Buffer.from(dst),
    srcStr: fmt(src), dstStr: fmt(dst),
    totalLen: Math.min(totalLen || pkt.length, pkt.length),
    l4Offset: ihl
  };
}

function parseTCP(pkt, ip) {
  const o = ip.l4Offset;
  if (o + 20 > pkt.length) return null;
  const dataOffset = (pkt[o + 12] >> 4) * 4;
  if (dataOffset < 20) return null;
  const flags = pkt[o + 13];
  const payloadOffset = o + dataOffset;
  const end = Math.min(ip.totalLen || pkt.length, pkt.length);
  return {
    srcPort: pkt.readUInt16BE(o),
    dstPort: pkt.readUInt16BE(o + 2),
    seq: pkt.readUInt32BE(o + 4),
    ack: pkt.readUInt32BE(o + 8),
    flags,
    syn: !!(flags & 0x02),
    fin: !!(flags & 0x01),
    psh: !!(flags & 0x08),
    payloadOffset,
    payload: pkt.subarray(payloadOffset, end)
  };
}

function parseUDP(pkt, ip) {
  const o = ip.l4Offset;
  if (o + 8 > pkt.length) return null;
  const len = pkt.readUInt16BE(o + 4);
  const end = Math.min(o + (len || pkt.length - o), ip.totalLen || pkt.length, pkt.length);
  return {
    srcPort: pkt.readUInt16BE(o),
    dstPort: pkt.readUInt16BE(o + 2),
    length: len,
    payloadOffset: o + 8,
    payload: pkt.subarray(o + 8, end)
  };
}

/** 综合解析：返回 ip + tcp/udp + 载荷，便于引擎分类。 */
function parsePacket(pkt) {
  const ip = parseIPv4(pkt);
  if (!ip) return null;
  if (ip.proto === 6) {
    const tcp = parseTCP(pkt, ip);
    return tcp ? { ip, proto: 'tcp', l4Offset: ip.l4Offset, ...tcp } : null;
  }
  if (ip.proto === 17) {
    const udp = parseUDP(pkt, ip);
    return udp ? { ip, proto: 'udp', l4Offset: ip.l4Offset, ...udp } : null;
  }
  return { ip, proto: ip.proto === 1 ? 'icmp' : String(ip.proto), l4Offset: ip.l4Offset, payload: Buffer.alloc(0) };
}

// ------------------------------------------------------------- DNS

/** 读取 DNS wire 格式域名，支持压缩指针。返回域名与该字段之后的偏移。 */
function readDnsName(buf, offset) {
  const labels = [];
  let p = offset;
  let nextOffset = -1;
  let jumped = false;
  let guard = 0;

  while (p < buf.length) {
    const len = buf[p];
    if (len === 0) {
      p += 1;
      if (!jumped) nextOffset = p;
      break;
    }
    if ((len & 0xc0) === 0xc0) {
      if (p + 1 >= buf.length) throw new Error('DNS 压缩指针越界');
      const ptr = ((len & 0x3f) << 8) | buf[p + 1];
      if (!jumped) nextOffset = p + 2;
      p = ptr;
      jumped = true;
    } else {
      p += 1;
      if (p + len > buf.length) throw new Error('DNS 域名标签越界');
      labels.push(buf.subarray(p, p + len).toString('ascii'));
      p += len;
      if (!jumped) nextOffset = p;
    }
    if (++guard > 128) throw new Error('DNS 域名循环');
  }
  return { name: labels.join('.').toLowerCase(), nextOffset };
}

/**
 * 解析 DNS 报文。仅提取问题名与 A 记录，供学习 / 改写。
 * @returns {{id,qr,questions:Array, aRecords:Array}|null}
 */
function parseDns(dns) {
  if (!Buffer.isBuffer(dns) || dns.length < 12) return null;
  const id = dns.readUInt16BE(0);
  const flags = dns.readUInt16BE(2);
  const qd = dns.readUInt16BE(4);
  const an = dns.readUInt16BE(6);

  const questions = [];
  const aRecords = [];
  let off = 12;
  try {
    for (let i = 0; i < qd; i++) {
      const q = readDnsName(dns, off);
      off = q.nextOffset;
      if (off + 4 > dns.length) return null;
      const type = dns.readUInt16BE(off);
      questions.push({ name: q.name, type });
      off += 4; // qtype + qclass
    }

    for (let i = 0; i < an; i++) {
      const rn = readDnsName(dns, off);
      off = rn.nextOffset;
      if (off + 10 > dns.length) break;
      const type = dns.readUInt16BE(off);
      const rdlength = dns.readUInt16BE(off + 8);
      const rdataOffset = off + 10;
      if (rdataOffset + rdlength > dns.length) break;
      if (type === 1 && rdlength === 4) {
        aRecords.push({
          name: rn.name,
          ip: `${dns[rdataOffset]}.${dns[rdataOffset + 1]}.${dns[rdataOffset + 2]}.${dns[rdataOffset + 3]}`,
          rdataOffset
        });
      }
      off = rdataOffset + rdlength;
    }
  } catch {
    return null;
  }

  return { id, qr: !!(flags & 0x8000), questions, aRecords };
}

/** 域名匹配：精确或子域（d 为规则，q 为查询名）。 */
function domainMatches(qname, rule) {
  if (!qname || !rule) return false;
  const q = String(qname).toLowerCase().replace(/\.$/, '');
  const d = String(rule).toLowerCase().trim().replace(/\.$/, '');
  if (!d) return false;
  return q === d || q.endsWith(`.${d}`);
}

/**
 * 把 DNS 响应中属于 domain（或其问题名）的 A 记录 IP 原地替换为 newIp。
 * 长度不变（IPv4 4 字节），随后应调用 fixTransportChecksum 重算 UDP 校验和。
 * @returns {number} 替换的记录数
 */
function rewriteDnsA(pkt, info, domain, newIp) {
  if (info.proto !== 'udp' || info.dstPort !== 53 && info.srcPort !== 53) return 0;
  const dnsOff = info.payloadOffset;
  const dns = pkt.subarray(dnsOff);
  const parsed = parseDns(dns);
  if (!parsed || !parsed.qr) return 0;

  const ipParts = String(newIp).trim().split('.').map(Number);
  if (ipParts.length !== 4 || ipParts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    throw new Error(`非法 IPv4：${newIp}`);
  }

  const qname = parsed.questions[0] && parsed.questions[0].name;
  let changed = 0;
  for (const rec of parsed.aRecords) {
    const hit = domain
      ? (domainMatches(rec.name, domain) || domainMatches(qname, domain))
      : true; // 未指定域名时替换该响应全部 A 记录
    if (hit) {
      const abs = dnsOff + rec.rdataOffset;
      pkt[abs] = ipParts[0];
      pkt[abs + 1] = ipParts[1];
      pkt[abs + 2] = ipParts[2];
      pkt[abs + 3] = ipParts[3];
      changed++;
    }
  }
  if (changed) fixTransportChecksum(pkt, info);
  return changed;
}

// ------------------------------------------------------------- HTTP 等长替换

/**
 * 在载荷中做等长字节串替换。find/replace 的 UTF-8 字节长度必须相同，
 * 否则会改变 TCP 载荷长度与序列号，本层不允许（请走 MITM）。
 * 原地写入并返回替换次数；调用方在 changed>0 后修复 TCP 校验和。
 */
function replaceEqualLength(payloadBuf, findText, replaceText) {
  const find = Buffer.from(String(findText), 'utf8');
  const repl = Buffer.from(String(replaceText), 'utf8');
  if (!find.length) throw new Error('查找内容不能为空');
  if (find.length !== repl.length) {
    throw new Error(`等长替换要求字节数相同：查找 ${find.length}B，替换 ${repl.length}B；变长修改请使用 HTTP 断点`);
  }
  let count = 0;
  let from = 0;
  while (true) {
    const idx = payloadBuf.indexOf(find, from);
    if (idx < 0) break;
    repl.copy(payloadBuf, idx);
    count++;
    from = idx + find.length;
  }
  return count;
}

module.exports = {
  checksum16,
  ipHeaderChecksum,
  transportChecksum,
  fixTransportChecksum,
  parseIPv4,
  parseTCP,
  parseUDP,
  parsePacket,
  readDnsName,
  parseDns,
  domainMatches,
  rewriteDnsA,
  replaceEqualLength
};
