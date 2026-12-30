/**
 * app-updater.js —— 截流 PacketSpy 应用自更新
 *
 * 数据源：GitHub 公开仓库 jbrpy/PacketSpy 的最新 Release。
 *
 * 弱网策略（v0.8.2）：
 *  - 版本检测：GitHub API 直连 → 加速镜像代理 API → releases/latest 网页重定向兜底；
 *  - 安装包下载：加速镜像 / 官方源多线路故障转移，.part 断点续传，
 *    按 GitHub 声明大小与可选 SHA256 校验，避免镜像损坏或篡改；
 *  - 只负责“检测 / 选包 / 下载 / 启动安装器”，退出前还原代理由 main.js shutdown() 处理。
 */
const path = require('path');
const fs = require('fs');
const { spawn, execFile } = require('child_process');
const { fetchJson, fetchText } = require('./net-http');
const { downloadWithFailover } = require('./download-manager');
const {
  verifyManifest,
  isValidManifest,
  manifestMatchesVersion,
  shouldFlagRevision
} = require('./install-fingerprint');
const { isNewer } = require('./version-utils');

const REPO_OWNER = 'jbrpy';
const REPO_NAME = 'PacketSpy';
const LATEST_URL = `https://api.github.com/repos/${REPO_OWNER}/${REPO_NAME}/releases/latest`;
const LATEST_WEB_URL = `https://github.com/${REPO_OWNER}/${REPO_NAME}/releases/latest`;

// 公共 GitHub 加速前缀（前缀 + 完整原始 URL）。仅内置实测可用的线路，
// 其余公共代理失效/劫持频繁，不内置；下载后统一做大小与 SHA256 校验。
const MIRROR_PREFIXES = [
  'https://gh-proxy.com/'
];

function viaMirrors(url) {
  return MIRROR_PREFIXES.map((p) => p + url);
}

/** 下载候选地址：默认镜像优先（国内网络），preferSource 可固定上次成功线路。 */
function buildDownloadUrls(officialUrl, preferSource) {
  if (!officialUrl) return [];
  const mirrors = viaMirrors(officialUrl);
  const ordered = preferSource === 'official'
    ? [officialUrl, ...mirrors]
    : [...mirrors, officialUrl];
  return [...new Set(ordered.filter(Boolean))];
}

function pickInstallerAsset(assets) {
  const list = Array.isArray(assets) ? assets : [];
  const exes = list
    .filter((a) => a && /\.exe$/i.test(a.name || '') && !/blockmap/i.test(a.name || ''))
    .sort((a, b) => (b.size || 0) - (a.size || 0));
  // 优先 electron-builder 的 Setup 安装包，其次任意 exe。
  return (
    exes.find((a) => /setup/i.test(a.name)) ||
    exes.find((a) => /packetspy/i.test(a.name)) ||
    exes[0] ||
    null
  );
}

function pickShaAsset(assets, installerName) {
  const list = Array.isArray(assets) ? assets : [];
  const shas = list.filter((a) => a && /\.sha256$/i.test(a.name || ''));
  if (!shas.length) return null;
  if (installerName) {
    const exact = shas.find((a) => a.name === `${installerName}.sha256` || a.name === `${installerName}.sha256.txt`);
    if (exact) return exact;
  }
  return shas[0];
}

/** 网页兜底：抓 releases/latest 最终 HTML 中的 tag。 */
async function fetchLatestTagFromWeb() {
  try {
    const html = await fetchText(LATEST_WEB_URL, { timeout: 10000 });
    const m = /\/releases\/tag\/([^"<>?#/\s]+)/i.exec(html || '');
    if (m && m[1]) return decodeURIComponent(m[1]).replace(/^[vV]/, '');
  } catch { /* 忽略，交由上层统一网络错误 */ }
  return '';
}

/**
 * 获取最新 Release 元数据。
 * 返回 { rel, tag, metaSource }；rel 可能为 null（仅网页兜底拿到 tag）。
 * 全部通道失败时抛最后一个错误。
 */
async function fetchLatestRelease() {
  const channels = [
    { kind: 'api', url: LATEST_URL },
    { kind: 'api-mirror', url: MIRROR_PREFIXES[0] ? MIRROR_PREFIXES[0] + LATEST_URL : '' }
  ].filter((c) => c.url);

  let lastError = null;
  for (const ch of channels) {
    try {
      const rel = await fetchJson(ch.url, { timeout: 12000 });
      if (rel && rel.tag_name) return { rel, tag: String(rel.tag_name), metaSource: ch.kind };
      lastError = new Error('返回数据缺少 tag_name');
    } catch (e) {
      lastError = e;
    }
  }

  const tag = await fetchLatestTagFromWeb();
  if (tag) return { rel: null, tag: `v${tag}`, metaSource: 'web' };

  throw lastError || new Error('无法获取最新版本信息');
}

function pickManifestAsset(assets) {
  const list = Array.isArray(assets) ? assets : [];
  return list.find((a) => a && /^installed-manifest.*\.json$/i.test(a.name || '')) || null;
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/**
 * 多通道下载安装指纹清单（镜像 + 官方），每个通道短暂重试。
 * 仅返回结构合法的清单；网络错误、镜像错误页、截断 JSON 均视为不可用。
 * @returns {Promise<{manifest:object|null, url:string, error:string}>}
 */
async function fetchInstallManifest(manifestUrl) {
  if (!manifestUrl) return { manifest: null, url: '', error: 'no-url' };
  const urls = buildDownloadUrls(manifestUrl, 'official');
  let lastError = 'unknown';
  for (const url of urls) {
    for (let attempt = 0; attempt < 2; attempt += 1) {
      try {
        const m = await fetchJson(url, { timeout: 15000 });
        if (isValidManifest(m)) return { manifest: m, url, error: '' };
        lastError = 'invalid-manifest';
      } catch (e) {
        lastError = (e && e.message) || String(e);
      }
      await sleep(600);
    }
  }
  return { manifest: null, url: manifestUrl, error: lastError };
}

/**
 * 检查更新。网络不可达时不抛异常，返回 reachable:false，
 * 启动静默检查场景下调用方直接忽略即可。
 *
 * options.resourcesDir：打包后传入 process.resourcesPath，
 * 用于“版本号相同但同版本被重新打包/打补丁”的文件指纹比对。
 */
async function checkForUpdate(currentVersion, options = {}) {
  let fetched;
  try {
    fetched = await fetchLatestRelease();
  } catch (e) {
    return { reachable: false, hasUpdate: false, error: e.message };
  }

  const { rel, metaSource } = fetched;
  const tagName = (rel && rel.tag_name) || fetched.tag || '';
  if (!tagName) {
    return { reachable: true, hasUpdate: false, reason: 'no-release' };
  }

  const latest = String(tagName).replace(/^[vV]/, '');
  const versionNewer = isNewer(latest, currentVersion);
  let hasUpdate = versionNewer;
  const asset = rel ? pickInstallerAsset(rel.assets) : null;
  const shaAsset = rel ? pickShaAsset(rel.assets, asset && asset.name) : null;
  const manifestAsset = rel ? pickManifestAsset(rel.assets) : null;

  // 网页兜底没有 assets 列表，按发布命名约定推导英文安装包地址。
  const fallbackName = `PacketSpy-Setup-${latest}.exe`;
  const fallbackUrl = `https://github.com/${REPO_OWNER}/${REPO_NAME}/releases/download/v${latest}/${fallbackName}`;
  const installerUrl = asset ? asset.browser_download_url : fallbackUrl;

  const result = {
    reachable: true,
    hasUpdate,
    current: currentVersion,
    latest,
    tag: tagName,
    metaSource,
    notes: (rel && rel.body) || '',
    htmlUrl: (rel && rel.html_url) || `https://github.com/${REPO_OWNER}/${REPO_NAME}/releases/tag/v${latest}`,
    publishedAt: (rel && rel.published_at) || '',
    asset: asset
      ? { name: asset.name, url: installerUrl, size: asset.size || 0 }
      : { name: fallbackName, url: fallbackUrl, size: 0, inferred: true },
    shaAsset: shaAsset
      ? { name: shaAsset.name, url: shaAsset.browser_download_url }
      : null,
    manifestAsset: manifestAsset
      ? { name: manifestAsset.name, url: manifestAsset.browser_download_url }
      : null,
    // 同版本修订包（确认存在哈希不同的文件）检测结果
    revision: false,
    manifestChecked: false,
    manifestDiffCount: 0,
    manifestMismatch: [],
    manifestMissing: [],
    manifestUnreadable: [],
    manifestExpected: 0,
    manifestCheckedCount: 0,
    fingerprintReliable: false,
    fingerprintReason: ''
  };

  // 版本号相同（无新版本）且提供了安装目录时，用文件指纹识别同版本补丁/重打包。
  const sameVersion = String(currentVersion || '').replace(/^[vV]/, '') === latest;
  if (!versionNewer && sameVersion && options.resourcesDir) {
    const manifestUrl =
      (manifestAsset && manifestAsset.browser_download_url) ||
      `${installerUrl.replace(/\/[^/]*\.exe$/i, '')}/installed-manifest.json`;
    result.manifestUrl = manifestUrl;
    try {
      const fetchedManifest = await fetchInstallManifest(manifestUrl);
      const manifest = fetchedManifest.manifest;
      result.manifestUrl = fetchedManifest.url || manifestUrl;

      if (manifest && manifestMatchesVersion(manifest, latest)) {
        const diff = await verifyManifest(options.resourcesDir, manifest);
        const verdict = shouldFlagRevision(diff);

        result.manifestChecked = true;
        result.manifestExpected = diff.expected;
        result.manifestCheckedCount = diff.checked;
        // 仅把“确实读到且哈希不同”的文件计入修订差异，避免缺失/占用误报。
        result.manifestDiffCount = diff.mismatched.length;
        result.manifestMismatch = diff.mismatched.slice(0, 10);
        result.manifestMissing = diff.missing.slice(0, 10);
        result.manifestUnreadable = diff.unreadable.slice(0, 10);
        result.fingerprintReliable = verdict.reliable;
        result.fingerprintReason = verdict.reason;

        if (verdict.revision) {
          result.revision = true;
          result.hasUpdate = true;
        }
      } else if (manifest) {
        // 清单结构合法但版本不匹配：不用于当前版本判定。
        result.fingerprintReason = 'manifest-version-mismatch';
      } else {
        result.fingerprintReason = `manifest-unavailable:${fetchedManifest.error || 'unknown'}`;
      }
    } catch (e) {
      // 指纹校验整体异常（文件占用/权限/清单缺失）不阻断常规更新判断，也不提示修订。
      result.fingerprintReason = `verify-error:${(e && e.message) || e}`;
    }
  }

  return result;
}

/** 解析 SHA256 校验值：优先 .sha256 资产，其次约定的 <exe>.sha256 地址；多通道获取。 */
async function resolveExpectedSha(info) {
  const candidates = [];
  if (info && info.shaAsset && info.shaAsset.url) candidates.push(info.shaAsset.url);
  if (info && info.asset && info.asset.url) candidates.push(`${info.asset.url}.sha256`);

  for (const official of candidates) {
    const urls = buildDownloadUrls(official, 'official');
    for (const url of urls) {
      try {
        const text = await fetchText(url, { timeout: 15000 });
        const m = /([a-f0-9]{64})/i.exec(text || '');
        if (m) return m[1].toLowerCase();
      } catch { /* 尝试下一通道 */ }
    }
  }
  return '';
}

/**
 * 下载选中的安装包到临时目录，多线路 + 断点续传 + 校验。
 * @returns {Promise<{path:string,size:number,sourceLabel:string,sourceKind:string}>}
 */
async function downloadUpdate(info, tempDir, onProgress, options = {}) {
  if (!info || !info.asset || !info.asset.url) {
    throw new Error('该版本没有可直接下载的 exe 安装包');
  }
  const safeName = (info.asset.name || `PacketSpy-Setup-${info.latest}.exe`)
    .replace(/[\\/:*?"<>|]/g, '_');
  const dest = path.join(tempDir, `packetspy-update-${info.latest}-${safeName}`);

  const expectedSha = await resolveExpectedSha(info);
  const urls = buildDownloadUrls(info.asset.url, options.preferSource);

  const result = await downloadWithFailover(urls, dest, {
    expectedSize: info.asset.size || 0,
    expectedSha256: expectedSha,
    onProgress
  });
  result.sha256Verified = !!expectedSha;
  return result;
}

/**
 * 默认安装目录：探测不到上一代路径时使用（用户明确指定）。
 * 该目录位于 Program Files，启动安装器时会触发一次 UAC 提权。
 */
const DEFAULT_INSTALL_DIR = 'C:\\Program Files\\packetspy';

/**
 * 从注册表风格的路径字符串中提取安装目录。
 * 兼容：
 *   "C:\Program Files\packetspy\截流 PacketSpy.exe",0   （DisplayIcon，带图标索引）
 *   "C:\Program Files\packetspy\Uninstall xxx.exe" /allusers（UninstallString，带参数）
 *   C:\Program Files\packetspy\                          （InstallLocation 目录）
 */
function dirFromPathLike(value) {
  if (!value) return '';
  let s = String(value).trim();

  // 去掉结尾的图标索引 “,0”
  s = s.replace(/,\s*\d+\s*$/, '');

  // 优先取引号内的可执行文件路径
  const quoted = /^"([^"]+?\.(?:exe|dll))"/i.exec(s);
  if (quoted) {
    s = quoted[1];
  } else {
    // 无引号时截断到第一个 .exe，去掉后面的启动参数
    const exe = /^(.*?\.exe)/i.exec(s);
    if (exe) s = exe[1];
  }

  // 指向文件则取目录；否则本身就是目录（InstallLocation）
  const looksLikeFile = /\.[a-z0-9]{1,5}$/i.test(path.basename(s));
  let dir = looksLikeFile ? path.dirname(s) : s;
  dir = dir.replace(/[\\/]+$/, '');

  return path.isAbsolute(dir) ? dir : '';
}

/**
 * 从卸载注册表项解析上一代安装目录。
 * electron-builder NSIS 常把 InstallLocation 留空，因此依次尝试
 * InstallLocation / DisplayIcon / UninstallString。
 * 仅用 ASCII 关键字 PacketSpy 匹配，避免中文注册表输出编码问题；
 * 最终目录取到的是 ...\packetspy（ASCII），不受中文 exe 名影响。
 */
function findInstallDirFromRegistry() {
  return new Promise((resolve) => {
    const ps = [
      "$ErrorActionPreference='SilentlyContinue';",
      "$roots=@(",
      "'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*',",
      "'HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*',",
      "'HKCU:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*'",
      ");",
      "Get-ItemProperty $roots |",
      " Where-Object { $_.DisplayName -match 'PacketSpy' } |",
      " Select-Object -First 1 InstallLocation,DisplayIcon,UninstallString |",
      " ConvertTo-Json -Compress"
    ].join(' ');

    execFile(
      'powershell.exe',
      ['-NoProfile', '-NonInteractive', '-WindowStyle', 'Hidden', '-Command', ps],
      { timeout: 10000, windowsHide: true, maxBuffer: 1024 * 256 },
      (err, stdout) => {
        if (err || !stdout || !stdout.trim()) return resolve('');
        let obj;
        try {
          obj = JSON.parse(stdout.trim());
        } catch {
          return resolve('');
        }
        if (Array.isArray(obj)) obj = obj[0];
        if (!obj) return resolve('');

        const candidates = [
          dirFromPathLike(obj.InstallLocation),
          dirFromPathLike(obj.DisplayIcon),
          dirFromPathLike(obj.UninstallString)
        ].filter(Boolean);

        // 优先返回真实存在的目录；否则返回第一个合法绝对路径（NSIS 会重建目录）。
        const existing = candidates.find((d) => {
          try { return fs.existsSync(d); } catch { return false; }
        });
        resolve(existing || candidates[0] || '');
      }
    );
  });
}

/**
 * 解析更新静默安装目录，优先级：
 *   1. 当前运行 exe 所在目录（上一代真实安装路径，最权威）；
 *   2. 卸载注册表中的 InstallLocation / DisplayIcon / UninstallString；
 *   3. 固定默认目录 C:\Program Files\packetspy。
 * 返回 { dir, source }，source ∈ current-exe | registry | default。
 */
async function resolveInstallDir(options = {}) {
  const current = String(options.currentExeDir || '').trim().replace(/[\\/]+$/, '');
  if (current && path.isAbsolute(current)) {
    return { dir: current, source: 'current-exe' };
  }

  const fromRegistry = await findInstallDirFromRegistry().catch(() => '');
  if (fromRegistry) return { dir: fromRegistry, source: 'registry' };

  return { dir: DEFAULT_INSTALL_DIR, source: 'default' };
}

/**
 * 以 NSIS 静默参数 /S 启动安装器（electron-builder NSIS 原生支持）。
 *
 * 安装目录：
 *  - 显式传入 installDir（当前运行 exe 所在目录）并追加 /D=<dir>，强制覆盖回原位置；
 *    NSIS 的 /D 必须是命令行最后一个参数、路径即使含空格也不加引号。
 *  - electron-builder 安装器本身也会把 InstallLocation 写入注册表，不带 /D 时同样记忆。
 *
 * 不直接 spawn 安装器：先由一个隐藏 PowerShell 等待本进程退出，避免 exe 占用；
 * 若目标在 Program Files（per-machine 目录），通过 -Verb RunAs 提权，
 * 用户确认一次 UAC 后即可无人值守完成覆盖安装；装在用户目录则不提权。
 */
function launchSilentInstaller(filePath, options = {}) {
  const waitPid = options.waitPid || process.pid;
  const installDir = options.installDir || '';
  const probeDir = installDir || process.resourcesPath || '';
  const needElevation = /Program Files/i.test(probeDir);
  const safePath = String(filePath).replace(/'/g, "''");
  const safeDir = String(installDir).replace(/'/g, "''");

  // /D 必须位于最后且不加引号；作为一整段 ArgumentList 传给 Start-Process。
  let argLine = '/S';
  if (safeDir) argLine += ` /D=${safeDir}`;

  const elevation = needElevation ? ' -Verb RunAs' : '';
  const command =
    `try { Wait-Process -Id ${waitPid} -Timeout 15 -ErrorAction SilentlyContinue } catch {}; ` +
    `Start-Process -FilePath '${safePath}' -ArgumentList '${argLine}'${elevation}`;

  const child = spawn(
    'powershell.exe',
    ['-NoProfile', '-NonInteractive', '-WindowStyle', 'Hidden', '-Command', command],
    { detached: true, stdio: 'ignore', windowsHide: true }
  );
  child.unref();
  return child.pid;
}

module.exports = {
  REPO_OWNER,
  REPO_NAME,
  MIRROR_PREFIXES,
  LATEST_URL,
  checkForUpdate,
  downloadUpdate,
  launchSilentInstaller,
  resolveInstallDir,
  findInstallDirFromRegistry,
  dirFromPathLike,
  DEFAULT_INSTALL_DIR,
  pickInstallerAsset,
  pickShaAsset,
  pickManifestAsset,
  buildDownloadUrls,
  fetchLatestRelease,
  fetchInstallManifest
};
