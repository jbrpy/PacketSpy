const assert = require('assert');
const U = require('../src/core/packet-utils');

function ipHeader(proto, src, dst, payloadLen) {
  const ip = Buffer.alloc(20);
  ip[0] = 0x45; ip[1] = 0;
  ip.writeUInt16BE(20 + payloadLen, 2);
  ip.writeUInt16BE(0x1111, 4);
  ip[8] = 64; ip[9] = proto;
  src.split('.').forEach((n, i) => { ip[12 + i] = +n; });
  dst.split('.').forEach((n, i) => { ip[16 + i] = +n; });
  const c = U.ipHeaderChecksum(ip);
  ip.writeUInt16BE(c, 10);
  return ip;
}

function dnsName(name) {
  const b = Buffer.alloc(name.length + 2);
  let o = 0;
  for (const label of name.split('.')) {
    b[o++] = label.length;
    b.write(label, o); o += label.length;
  }
  b[o] = 0;
  return b;
}

// ---------- DNS 响应 ----------
const qname = dnsName('www.example.com');
const dns = Buffer.concat([
  Buffer.from([0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]),
  qname, Buffer.from([0, 1, 0, 1]),
  Buffer.from([0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4])
]);
const udp = Buffer.alloc(8);
udp.writeUInt16BE(53, 0); udp.writeUInt16BE(53000, 2);
udp.writeUInt16BE(8 + dns.length, 4);
const ip = ipHeader(17, '8.8.8.8', '10.0.0.2', 8 + dns.length);
const pkt = Buffer.concat([ip, udp, dns]);
// 先填 UDP 校验和
const info0 = U.parsePacket(pkt);
const csum = U.transportChecksum(pkt, info0.l4Offset, 17);
pkt.writeUInt16BE(csum, info0.l4Offset + 6);

const parsed = U.parseDns(pkt.subarray(info0.payloadOffset));
assert.strictEqual(parsed.questions[0].name, 'www.example.com');
assert.strictEqual(parsed.aRecords[0].ip, '1.2.3.4');
console.log('DNS 解析 ✓', parsed.questions[0].name, parsed.aRecords[0].ip);

const info = U.parsePacket(pkt);
const changed = U.rewriteDnsA(pkt, info, 'example.com', '5.6.7.8');
assert.strictEqual(changed, 1);
const reparsed = U.parseDns(pkt.subarray(U.parsePacket(pkt).payloadOffset));
assert.strictEqual(reparsed.aRecords[0].ip, '5.6.7.8');
// 校验和必须仍正确（重算后整体求和为 0）
const pseudo = Buffer.concat([pkt.subarray(12, 16), pkt.subarray(16, 20), Buffer.from([0, 17]), Buffer.alloc(2).fill(0)]);
pseudo.writeUInt16BE(8 + dns.length, 10);
const udpSeg = pkt.subarray(20, 20 + 8 + dns.length);
assert.strictEqual(U.checksum16(Buffer.concat([pseudo, udpSeg])), 0, 'UDP 校验和应自洽');
console.log('DNS A 改写 + UDP 校验和 ✓ ->', reparsed.aRecords[0].ip);

assert.ok(U.domainMatches('a.b.example.com', 'example.com'));
assert.ok(!U.domainMatches('notexample.com', 'example.com'));
console.log('域名匹配 ✓');

// ---------- TCP HTTP 等长替换 ----------
const body = Buffer.from('GET /aaa?x=1 HTTP/1.1\r\nHost: example.com\r\n\r\n');
const tcp = Buffer.alloc(20);
tcp.writeUInt16BE(51234, 0); tcp.writeUInt16BE(80, 2);
tcp.writeUInt32BE(1, 4); tcp.writeUInt32BE(1, 8);
tcp[12] = 0x50; tcp[13] = 0x18; // data offset 5, PSH+ACK
tcp.writeUInt16BE(8192, 14);
const ip2 = ipHeader(6, '10.0.0.2', '93.184.216.34', 20 + body.length);
const pkt2 = Buffer.concat([ip2, tcp, body]);
const tinfo = U.parsePacket(pkt2);
assert.strictEqual(tinfo.dstPort, 80);
assert.ok(tinfo.payload.toString().includes('/aaa'));

const n = U.replaceEqualLength(tinfo.payload, '/aaa', '/bbb');
assert.strictEqual(n, 1);
U.fixTransportChecksum(pkt2, tinfo);
const pseudo2 = Buffer.alloc(12);
pkt2.subarray(12, 16).copy(pseudo2, 0); pkt2.subarray(16, 20).copy(pseudo2, 4);
pseudo2[9] = 6; pseudo2.writeUInt16BE(20 + body.length, 10);
const tcpSeg = pkt2.subarray(20, 20 + 20 + body.length);
assert.strictEqual(U.checksum16(Buffer.concat([pseudo2, tcpSeg])), 0, 'TCP 校验和应自洽');
assert.ok(pkt2.subarray(tinfo.payloadOffset).toString().includes('/bbb'));
assert.strictEqual(pkt2.length, 20 + 20 + body.length, '长度不变');
console.log('HTTP 等长替换 + TCP 校验和 ✓');

// 变长必须拒绝
assert.throws(() => U.replaceEqualLength(Buffer.from('abc'), 'a', 'xx'), /等长/);
console.log('变长替换被拒绝 ✓');

console.log('ALL PACKET TESTS PASSED');
