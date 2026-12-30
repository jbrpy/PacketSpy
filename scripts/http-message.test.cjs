'use strict';

const assert = require('assert');
const m = require('../src/core/http-message');

let n = 0;
function test(name, fn) {
  fn();
  n++;
  console.log(`  ok - ${name}`);
}

test('解析并重组 POST 请求（CRLF + 重复头 + body）', () => {
  const raw = 'POST /api/login HTTP/1.1\r\nHost: example.com\r\nX-A: 1\r\nX-A: 2\r\nContent-Type: application/json\r\n\r\n{"a":1}';
  const p = m.parseRequestRaw(raw);
  assert.strictEqual(p.method, 'POST');
  assert.strictEqual(p.path, '/api/login');
  assert.strictEqual(p.version, 'HTTP/1.1');
  assert.strictEqual(p.headers.length, 4);
  assert.deepStrictEqual(p.headers[3], { name: 'Content-Type', value: 'application/json' });
  assert.strictEqual(p.body, '{"a":1}');
  assert.strictEqual(p.eol, '\r\n');
  const out = m.serializeRequest(p);
  assert.ok(out.startsWith('POST /api/login HTTP/1.1\r\n'));
  assert.ok(out.includes('X-A: 1\r\nX-A: 2\r\n'));
  assert.ok(out.endsWith('\r\n\r\n{"a":1}'));
});

test('修改方法与路径后生效', () => {
  const p = m.parseRequestRaw('GET /old?x=1 HTTP/1.1\nHost: x\n\n');
  p.method = 'PUT';
  p.path = '/new?y=2';
  const out = m.serializeRequest(p);
  assert.ok(out.startsWith('PUT /new?y=2 HTTP/1.1'));
});

test('解析响应状态行与 body', () => {
  const raw = 'HTTP/1.1 201 Created\r\nContent-Length: 2\r\n\r\n{}';
  const r = m.parseResponseRaw(raw);
  assert.strictEqual(r.statusCode, 201);
  assert.strictEqual(r.statusMessage, 'Created');
  assert.strictEqual(r.body, '{}');
  const out = m.serializeResponse(r);
  assert.ok(out.startsWith('HTTP/1.1 201 Created\r\n'));
});

test('缺少状态短语时按状态码补默认短语', () => {
  const r = m.parseResponseRaw('HTTP/1.1 404\r\n\r\n');
  assert.strictEqual(r.statusCode, 404);
  const out = m.serializeResponse(r);
  assert.ok(out.startsWith('HTTP/1.1 404 Not Found\r\n'));
});

test('detailToRaw 生成请求与响应文本', () => {
  const d = {
    method: 'GET', path: '/p', url: 'http://h/p',
    reqHeaders: [{ name: 'Host', value: 'h' }], reqBodyText: '',
    statusCode: 200, statusMessage: 'OK',
    resHeaders: [{ name: 'Content-Type', value: 'text/plain' }], resBodyText: 'hi'
  };
  const req = m.detailToRaw('request', d);
  assert.match(req, /^GET \/p HTTP\/1\.1/);
  assert.ok(req.includes('Host: h'));
  const res = m.detailToRaw('response', d);
  assert.match(res, /^HTTP\/1\.1 200 OK/);
  assert.ok(res.endsWith('hi'));
});

test('prettyJson 校验与美化', () => {
  const ok = m.prettyJson('{"b":2,"a":1}');
  assert.strictEqual(ok.ok, true);
  assert.ok(ok.text.includes('\n  "b"'));
  const bad = m.prettyJson('not-json');
  assert.strictEqual(bad.ok, false);
});

test('extractHttpBlock 取最后一个 http 代码块', () => {
  const md = '说明\n```http\nGET /1 HTTP/1.1\n\n```\n再改：\n```\nPOST /2 HTTP/1.1\n\nx\n```';
  const block = m.extractHttpBlock(md);
  assert.ok(block.startsWith('POST /2'));
  assert.ok(block.endsWith('x'));
  assert.strictEqual(m.extractHttpBlock('没有代码块'), null);
});

test('无空行的残缺报文不丢内容', () => {
  const p = m.parseRequestRaw('GET / HTTP/1.1\r\nHost: x');
  assert.strictEqual(p.path, '/');
  assert.strictEqual(p.headers.length, 1);
  assert.strictEqual(p.body, '');
});

console.log(`\nhttp-message tests: ${n} passed`);
