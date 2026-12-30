'use strict';

const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const fp = require('../src/core/install-fingerprint');

let n = 0;
function test(name, fn) {
  fn();
  n += 1;
  console.log(`  ok - ${name}`);
}

function makeResources() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'ps-fp-'));
  fs.mkdirSync(path.join(root, 'app.asar.unpacked', 'src', 'core'), { recursive: true });
  fs.writeFileSync(path.join(root, 'app.asar'), 'ASAR-CONTENT-v1');
  fs.writeFileSync(path.join(root, 'app.asar.unpacked', 'src', 'core', 'a.js'), 'module.exports=1;');
  return root;
}

test('完全一致：matched，不提示修订', async () => {
  const root = makeResources();
  const manifest = await fp.buildManifest(root, '1.0.0');
  const diff = await fp.verifyManifest(root, manifest);
  assert.strictEqual(diff.expected, 2);
  assert.strictEqual(diff.matched, 2);
  assert.deepStrictEqual(diff.mismatched, []);
  assert.deepStrictEqual(diff.missing, []);
  assert.deepStrictEqual(diff.unreadable, []);
  const v = fp.shouldFlagRevision(diff);
  assert.strictEqual(v.revision, false);
  assert.strictEqual(v.reason, 'match');
});

test('文件内容被改：mismatched 且判定为修订', async () => {
  const root = makeResources();
  const manifest = await fp.buildManifest(root, '1.0.0');
  fs.writeFileSync(path.join(root, 'app.asar.unpacked', 'src', 'core', 'a.js'), 'module.exports=2;');
  const diff = await fp.verifyManifest(root, manifest);
  assert.strictEqual(diff.mismatched.length, 1);
  assert.ok(diff.mismatched[0].endsWith('a.js'));
  assert.strictEqual(fp.shouldFlagRevision(diff).revision, true);
});

test('仅文件缺失（无内容差异）：不判定为修订，避免杀软/旧版缺文件误报', async () => {
  const root = makeResources();
  const manifest = await fp.buildManifest(root, '1.0.0');
  fs.rmSync(path.join(root, 'app.asar.unpacked', 'src', 'core', 'a.js'));
  const diff = await fp.verifyManifest(root, manifest);
  assert.deepStrictEqual(diff.mismatched, []);
  assert.strictEqual(diff.missing.length, 1);
  const v = fp.shouldFlagRevision(diff);
  assert.strictEqual(v.revision, false);
  assert.strictEqual(v.reason, 'missing-only');
});

test('路径是目录/不可读：归入 unreadable，不判定为修订', async () => {
  const root = makeResources();
  const manifest = await fp.buildManifest(root, '1.0.0');
  const target = path.join(root, 'app.asar.unpacked', 'src', 'core', 'a.js');
  fs.rmSync(target);
  fs.mkdirSync(target); // 清单期望文件，实际是目录 -> 读取异常而非哈希不符
  const diff = await fp.verifyManifest(root, manifest);
  assert.deepStrictEqual(diff.mismatched, []);
  assert.strictEqual(diff.unreadable.length, 1);
  assert.strictEqual(fp.shouldFlagRevision(diff).revision, false);
});

test('整个 resources 为空（checked=0）：判定不可信，不提示修订', async () => {
  const src = makeResources();
  const manifest = await fp.buildManifest(src, '1.0.0');
  const empty = fs.mkdtempSync(path.join(os.tmpdir(), 'ps-fp-empty-'));
  const diff = await fp.verifyManifest(empty, manifest);
  assert.strictEqual(diff.checked, 0);
  assert.strictEqual(diff.missing.length, 2);
  const v = fp.shouldFlagRevision(diff);
  assert.strictEqual(v.revision, false);
  assert.strictEqual(v.reliable, false);
  assert.strictEqual(v.reason, 'nothing-readable');
});

test('补丁同时改 asar 并新增文件（旧安装缺新文件）：仍由 mismatch 触发修订', async () => {
  const root = makeResources();
  const manifest = await fp.buildManifest(root, '1.0.0');
  // 官方新清单多了一个文件，且 app.asar 已变化。
  manifest.files['app.asar.unpacked/src/core/new.js'] =
    '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
  fs.writeFileSync(path.join(root, 'app.asar'), 'ASAR-CONTENT-v2');
  const diff = await fp.verifyManifest(root, manifest);
  assert.ok(diff.mismatched.includes('app.asar'));
  assert.ok(diff.missing.some((x) => x.endsWith('new.js')));
  assert.strictEqual(fp.shouldFlagRevision(diff).revision, true);
});

test('isValidManifest 拦截空/坏哈希/数组 files/非对象', () => {
  assert.strictEqual(fp.isValidManifest({ files: { 'app.asar': 'a'.repeat(64) } }), true);
  assert.strictEqual(fp.isValidManifest(null), false);
  assert.strictEqual(fp.isValidManifest({}), false);
  assert.strictEqual(fp.isValidManifest({ files: {} }), false);
  assert.strictEqual(fp.isValidManifest({ files: [] }), false);
  assert.strictEqual(fp.isValidManifest({ files: { 'app.asar': 'not-a-hash' } }), false);
});

test('manifestMatchesVersion 严格匹配并拒绝缺版本/跨版本/坏清单', () => {
  const m = { version: '1.0.0', files: { 'app.asar': 'a'.repeat(64) } };
  assert.strictEqual(fp.manifestMatchesVersion(m, '1.0.0'), true);
  assert.strictEqual(fp.manifestMatchesVersion({ ...m, version: 'v1.0.0' }, '1.0.0'), true);
  assert.strictEqual(fp.manifestMatchesVersion(m, '0.8.2'), false);
  assert.strictEqual(fp.manifestMatchesVersion({ files: m.files }, '1.0.0'), false);
  assert.strictEqual(fp.manifestMatchesVersion({ version: '1.0.0', files: {} }, '1.0.0'), false);
});

console.log(`\ninstall-fingerprint tests: ${n} passed`);
