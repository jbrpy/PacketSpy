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

const SHA256_RE = /^[a-f0-9]{64}$/i;
const MIN_MANIFEST_FILES = 1;
const MAX_MANIFEST_FILES = 5000;

/**
 * 清单结构是否可信：必须是非空 files 对象，且每个值都是合法 SHA256。
 * 用于拦截镜像返回的 HTML/JSON 错误页、截断或被替换的异常清单。
 */
function isValidManifest(manifest) {
  if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest.files)) return false;
  const files = manifest.files;
  if (!files || typeof files !== 'object') return false;
  const keys = Object.keys(files);
  if (keys.length < MIN_MANIFEST_FILES || keys.length > MAX_MANIFEST_FILES) return false;
  return keys.every((k) => typeof files[k] === 'string' && SHA256_RE.test(files[k]));
}

/** 清单版本必须与当前 Release 严格一致（清单由构建端写入 package.json 版本）。 */
function manifestMatchesVersion(manifest, version) {
  if (!isValidManifest(manifest)) return false;
  if (manifest.version == null || manifest.version === '') return false;
  const norm = (v) => String(v).replace(/^[vV]/, '');
  return norm(manifest.version) === norm(version);
}

/**
 * 按官方清单校验本地 resources。
 *
 * 三类异常严格分开，避免把“文件被占用 / 杀软拦截 / 权限不足 / 目录不对”
 * 误计成“文件内容被修改”：
 *  - mismatched：文件能正常读取，但 SHA256 与清单不同（内容确实变化，硬证据）；
 *  - missing：路径不存在（ENOENT，可能是旧版本缺新增文件，也可能是被杀软删除）；
 *  - unreadable：存在但无法 stat/读取（占用、权限、EISDIR 等），不代表内容不同。
 *
 * @returns {Promise<{expected,checked,matched,mismatched,missing,unreadable,different}>}
 */
async function verifyManifest(resourcesDir, manifest) {
  const files = (manifest && manifest.files) || {};
  const expected = Object.keys(files);
  const mismatched = [];
  const missing = [];
  const unreadable = [];
  let checked = 0;
  let matched = 0;

  for (const rel of expected) {
    const abs = safeJoin(resourcesDir, rel);
    if (!abs) { unreadable.push(rel); continue; }

    let stat;
    try {
      stat = fs.statSync(abs);
    } catch (e) {
      if (e && e.code === 'ENOENT') missing.push(rel);
      else unreadable.push(rel);
      continue;
    }
    if (!stat.isFile()) { unreadable.push(rel); continue; }

    try {
      const actual = await hashFile(abs);
      checked += 1;
      if (actual.toLowerCase() === String(files[rel]).toLowerCase()) matched += 1;
      else mismatched.push(rel);
    } catch {
      // 读取中途被占用 / 权限 / IO 错误：不能据此判定哈希不符。
      unreadable.push(rel);
    }
  }

  return {
    expected: expected.length,
    checked,
    matched,
    mismatched,
    missing,
    unreadable,
    // 仅用于日志/统计的异常总数；是否提示“修订包”请用 shouldFlagRevision。
    different: mismatched.length + missing.length + unreadable.length
  };
}

/**
 * 决定是否向用户提示“同版本修订包”。
 *
 * 保守策略（降低误报）：只有出现“可正常读取且哈希确实不同”的文件才提示。
 * 真实的同版本补丁必然改动 app.asar 或解包的 src 模块，因此一定产生
 * mismatched；而单纯的缺失 / 占用 / 权限 / 目录错配 / 清单异常不提示为补丁，
 * 只记录日志，避免弱网、杀软或文件锁导致反复误报更新。
 *
 * @returns {{revision:boolean, reliable:boolean, reason:string}}
 */
function shouldFlagRevision(diff) {
  if (!diff || typeof diff !== 'object') {
    return { revision: false, reliable: false, reason: 'no-result' };
  }
  if (Array.isArray(diff.mismatched) && diff.mismatched.length > 0) {
    return { revision: true, reliable: true, reason: 'hash-mismatch' };
  }
  const expected = diff.expected || 0;
  const checked = diff.checked || 0;
  if (expected > 0 && checked === 0) {
    return { revision: false, reliable: false, reason: 'nothing-readable' };
  }
  if ((diff.unreadable || []).length > 0) {
    return { revision: false, reliable: false, reason: 'unreadable' };
  }
  if ((diff.missing || []).length > 0) {
    return { revision: false, reliable: false, reason: 'missing-only' };
  }
  return { revision: false, reliable: true, reason: 'match' };
}

module.exports = {
  ASAR_FILE,
  UNPACKED_SRC_PREFIX,
  isTracked,
  hashFile,
  listFiles,
  buildManifest,
  isValidManifest,
  manifestMatchesVersion,
  verifyManifest,
  shouldFlagRevision
};
