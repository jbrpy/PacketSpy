/**
 * install-fingerprint.js —— 已安装程序文件指纹校验
 *
 * 用途：版本号相同但安装包被重新打包 / 打了补丁（覆盖同名 Release）时，
 * 通过比对官方发布的安装后文件 SHA256 清单，判断当前安装是否与最新发布一致。
 *
 * 只哈希会随代码改动的自有文件：
 *   - resources/app.asar（主进程 / 渲染层 / preload）
 *   - resources/app.asar.unpacked/src/**（asarUnpack 的核心模块）
 * Electron 运行时、koffi 原生二进制、WinDivert 驱动等不随 JS 补丁变化，
 * 不纳入清单；若它们变更会伴随版本号升级，走常规版本更新。
 */
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const ASAR_FILE = 'app.asar';
const UNPACKED_SRC_PREFIX = 'app.asar.unpacked/src/';

/** 清单纳入规则（生成端与校验端必须一致），rel 使用正斜杠相对 resources。 */
function isTracked(rel) {
  const norm = String(rel || '').replace(/\\/g, '/').replace(/^\.\//, '');
  if (norm === ASAR_FILE) return true;
  if (norm.startsWith(UNPACKED_SRC_PREFIX)) return true;
  return false;
}

function hashFile(file) {
  return new Promise((resolve, reject) => {
    const hash = crypto.createHash('sha256');
    const input = fs.createReadStream(file);
    input.on('error', reject);
    input.on('data', (c) => hash.update(c));
    input.on('end', () => resolve(hash.digest('hex')));
  });
}

/** 递归列出目录下所有文件，返回相对路径（正斜杠）。 */
function listFiles(root) {
  const out = [];
  const walk = (dir, prefix) => {
    let entries = [];
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const ent of entries) {
      const abs = path.join(dir, ent.name);
      const rel = prefix ? `${prefix}/${ent.name}` : ent.name;
      if (ent.isDirectory()) walk(abs, rel);
      else if (ent.isFile()) out.push(rel);
    }
  };
  walk(root, '');
  return out;
}

/** 生成 resources 目录的指纹清单对象。 */
async function buildManifest(resourcesDir, version) {
  const all = listFiles(resourcesDir).filter(isTracked).sort();
  const files = {};
  for (const rel of all) {
    const abs = path.join(resourcesDir, ...rel.split('/'));
    files[rel] = await hashFile(abs);
  }
  return {
    schema: 1,
    version: version || '',
    generatedAt: new Date().toISOString(),
    files
  };
}

/** 防止清单中的相对路径逃逸出 resources 目录。 */
function safeJoin(resourcesDir, rel) {
  const base = path.resolve(resourcesDir);
  const target = path.resolve(base, ...String(rel).split('/'));
  if (target !== base && !target.startsWith(base + path.sep)) return null;
  return target;
}

/**
 * 按官方清单校验本地 resources。
 * @returns {Promise<{checked:number, mismatched:string[], missing:string[], different:number}>}
 */
async function verifyManifest(resourcesDir, manifest) {
  const files = (manifest && manifest.files) || {};
  const expected = Object.keys(files);
  const mismatched = [];
  const missing = [];
  let checked = 0;

  for (const rel of expected) {
    const abs = safeJoin(resourcesDir, rel);
    if (!abs) { mismatched.push(rel); continue; }
    if (!fs.existsSync(abs)) { missing.push(rel); continue; }
    try {
      const actual = await hashFile(abs);
      checked += 1;
      if (actual.toLowerCase() !== String(files[rel]).toLowerCase()) {
        mismatched.push(rel);
      }
    } catch {
      missing.push(rel);
    }
  }

  return {
    checked,
    mismatched,
    missing,
    different: mismatched.length + missing.length
  };
}

module.exports = {
  ASAR_FILE,
  UNPACKED_SRC_PREFIX,
  isTracked,
  hashFile,
  listFiles,
  buildManifest,
  verifyManifest
};
