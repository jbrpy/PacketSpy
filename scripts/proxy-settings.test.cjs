/**
 * proxy-settings 集成测试：使用独立的 HKCU 临时注册表键，不触碰真实 Internet Settings。
 * 运行：node scripts/proxy-settings.test.cjs
 */
const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');
const {
  SystemProxy,
  defaultBypass,
  isPacketSpyState,
  chooseRestoreTarget
} = require('../src/core/proxy-settings');
const { sys32 } = require('../src/core/win-bin');

const REG = 'HKCU\\Software\\PacketSpyTest\\Internet Settings';
const REG_ROOT = 'HKCU\\Software\\PacketSpyTest';
const REG_EXE = sys32('reg.exe');
const PORT = 8888;

function reg(args) {
  try {
    execFileSync(REG_EXE, args, { encoding: 'utf8', windowsHide: true, timeout: 6000 });
  } catch (e) {
    // 删除不存在的键会非 0，忽略；其余抛出。
    if (args[0] !== 'delete') throw e;
  }
}

function resetReg(values = {}) {
  reg(['delete', REG_ROOT, '/f']);
  reg(['add', REG, '/f']);
  if (values.proxyEnable !== undefined) {
    reg(['add', REG, '/v', 'ProxyEnable', '/t', 'REG_DWORD', '/d', values.proxyEnable ? '1' : '0', '/f']);
  }
  for (const [name, key] of [
    ['ProxyServer', 'proxyServer'],
    ['ProxyOverride', 'proxyOverride'],
    ['AutoConfigURL', 'autoConfigUrl']
  ]) {
    if (values[key]) reg(['add', REG, '/v', name, '/t', 'REG_SZ', '/d', values[key], '/f']);
  }
}

function tmpDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'ps-proxy-test-'));
}

function writeJson(file, obj) {
  fs.writeFileSync(file, JSON.stringify(obj, null, 2), 'utf8');
}

async function main() {
  let n = 0;
  const ok = (name) => { n++; console.log(`  ✓ ${name}`); };

  // A. 用户原本是 Clash(7890)：接管后必须完整还原。
  {
    resetReg({ proxyEnable: true, proxyServer: '127.0.0.1:7890', proxyOverride: 'localhost;<local>' });
    const dir = tmpDir();
    const sp = new SystemProxy(dir, { regKey: REG, broadcast: false, port: PORT });

    await sp.enable('127.0.0.1', PORT);
    let s = await sp.status();
    assert.strictEqual(s.proxyEnable, true);
    assert.ok(s.proxyServer.includes(`:${PORT}`), '接管后应指向 8888');
    assert.ok(fs.existsSync(sp.backupFile), '应写会话备份');
    assert.ok(fs.existsSync(sp.originalFile), '应写长期基线');
    assert.strictEqual(JSON.parse(fs.readFileSync(sp.backupFile, 'utf8')).proxyServer, '127.0.0.1:7890');

    const r = await sp.restore();
    assert.strictEqual(r.restored, true);
    assert.strictEqual(r.source, 'session');
    s = await sp.status();
    assert.strictEqual(s.proxyEnable, true);
    assert.strictEqual(s.proxyServer, '127.0.0.1:7890');
    assert.strictEqual(s.proxyOverride, 'localhost;<local>');
    assert.ok(!fs.existsSync(sp.backupFile), '还原成功后删除会话备份');
    assert.ok(fs.existsSync(sp.originalFile), '长期基线保留');
    ok('A 第三方代理接管后完整还原，备份文件正确生命周期');
  }

  // B. 无备份但注册表残留 8888 + 本程序绕过列表（孤儿残留）：安全清理。
  {
    resetReg({ proxyEnable: false, proxyServer: `127.0.0.1:${PORT}`, proxyOverride: defaultBypass() });
    const dir = tmpDir();
    const sp = new SystemProxy(dir, { regKey: REG, broadcast: false, port: PORT });

    const r = await sp.recoverStale(PORT);
    assert.strictEqual(r.recovered, true);
    assert.strictEqual(r.reason, 'orphan-residue');
    assert.strictEqual(r.source, 'safe-clean');
    const s = await sp.status();
    assert.strictEqual(s.proxyEnable, false);
    assert.strictEqual(s.proxyServer, null);
    assert.strictEqual(s.proxyOverride, null);
    ok('B 无备份的孤儿本地代理残留被清理');
  }

  // C. 会话备份被污染（备份成 8888），但长期基线是 7890：回退长期基线。
  {
    resetReg({ proxyEnable: true, proxyServer: `127.0.0.1:${PORT}`, proxyOverride: defaultBypass() });
    const dir = tmpDir();
    const sp = new SystemProxy(dir, { regKey: REG, broadcast: false, port: PORT });
    writeJson(sp.backupFile, {
      proxyEnable: false, proxyServer: `127.0.0.1:${PORT}`,
      proxyOverride: defaultBypass(), autoConfigUrl: null
    });
    writeJson(sp.originalFile, {
      proxyEnable: true, proxyServer: '127.0.0.1:7890',
      proxyOverride: '<local>', autoConfigUrl: null
    });

    const r = await sp.restore();
    assert.strictEqual(r.restored, true);
    assert.strictEqual(r.source, 'original');
    const s = await sp.status();
    assert.strictEqual(s.proxyEnable, true);
    assert.strictEqual(s.proxyServer, '127.0.0.1:7890');
    assert.strictEqual(s.proxyOverride, '<local>');
    ok('C 污染会话备份被识别并回退到干净长期基线');
  }

  // D. 无备份且当前是外部代理：不得覆盖。
  {
    resetReg({ proxyEnable: true, proxyServer: '127.0.0.1:7890', proxyOverride: '<local>' });
    const dir = tmpDir();
    const sp = new SystemProxy(dir, { regKey: REG, broadcast: false, port: PORT });

    const r = await sp.restore();
    assert.strictEqual(r.restored, false);
    assert.strictEqual(r.reason, 'external-managed');
    const s = await sp.status();
    assert.strictEqual(s.proxyServer, '127.0.0.1:7890');
    assert.strictEqual(s.proxyEnable, true);
    ok('D 外部代理自行接管时不覆盖');
  }

  // E. 同步退出兜底：enable 后不跑异步 restore，直接 restoreSync 也能还原。
  {
    resetReg({ proxyEnable: false });
    const dir = tmpDir();
    const sp = new SystemProxy(dir, { regKey: REG, broadcast: false, port: PORT });
    await sp.enable('127.0.0.1', PORT);
    assert.ok(fs.existsSync(sp.backupFile));

    const sr = sp.restoreSync();
    assert.strictEqual(sr.acted, true);
    assert.strictEqual(sr.source, 'session');
    const s = sp.readProxySync();
    assert.strictEqual(s.proxyEnable, false);
    assert.strictEqual(s.proxyServer, null);
    assert.ok(!fs.existsSync(sp.backupFile));

    // 再次调用应幂等跳过，不报错。
    const again = sp.restoreSync();
    assert.strictEqual(again.acted, false);
    ok('E restoreSync 同步还原且幂等');
  }

  // F. 纯判定函数。
  {
    assert.strictEqual(isPacketSpyState({ proxyServer: `127.0.0.1:${PORT}` }, PORT), true);
    assert.strictEqual(
      isPacketSpyState({ proxyServer: '127.0.0.1:7890', proxyOverride: defaultBypass() }, PORT),
      true,
      '本地端口不同但绕过列表是本程序强指纹也应识别'
    );
    assert.strictEqual(
      isPacketSpyState({ proxyServer: '127.0.0.1:7890', proxyOverride: '<local>' }, PORT),
      false,
      '普通本地代理不应误判'
    );
    assert.strictEqual(
      isPacketSpyState({ proxyServer: 'proxy.corp.example:8080', proxyOverride: defaultBypass() }, PORT),
      false,
      '非本地公司代理不应因绕过列表误判'
    );
    assert.strictEqual(
      isPacketSpyState({ proxyServer: `127.0.0.1:${PORT}`, autoConfigUrl: 'http://corp/proxy.pac' }, PORT),
      false,
      '存在 PAC 时不自动判定/清理'
    );

    const choice = chooseRestoreTarget({
      backup: { proxyEnable: false, proxyServer: `127.0.0.1:${PORT}`, proxyOverride: defaultBypass() },
      original: null,
      current: { proxyEnable: true, proxyServer: '127.0.0.1:7890' },
      port: PORT
    });
    assert.strictEqual(choice.skipped, true);
    assert.strictEqual(choice.reason, 'external-managed');
    ok('F 污染识别与还原目标选择纯函数正确');
  }

  reg(['delete', REG_ROOT, '/f']);
  console.log(`\nproxy-settings 测试全部通过（${n} 组）`);
}

main().catch((e) => {
  try { reg(['delete', REG_ROOT, '/f']); } catch { /* ignore */ }
  console.error('测试失败:', e);
  process.exit(1);
});
