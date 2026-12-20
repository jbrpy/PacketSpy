/**
 * app-updater.js —— 截流 PacketSpy 应用自更新
 *
 * 数据源：GitHub 公开仓库 jbrpy/PacketSpy 的最新 Release。
 * 只负责“检测 / 选包 / 下载 / 启动安装器”，不负责退出主进程
 * （退出前必须先还原系统代理，由 main.js 的 shutdown() 统一处理）。
 */
const path = require('path');
const { spawn } = require('child_process');
const { fetchJson, downloadToFile } = require('./net-http');
const { isNewer } = require('./version-utils');

const REPO_OWNER = 'jbrpy';
const REPO_NAME = 'PacketSpy';
const LATEST_URL = `https://api.github.com/repos/${REPO_OWNER}/${REPO_NAME}/releases/latest`;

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

/**
 * 检查更新。网络不可达时不抛异常，返回 reachable:false，
 * 启动静默检查场景下调用方直接忽略即可。
 */
async function checkForUpdate(currentVersion) {
  let rel;
  try {
    rel = await fetchJson(LATEST_URL, { timeout: 12000 });
  } catch (e) {
    return { reachable: false, hasUpdate: false, error: e.message };
  }

  if (!rel || !rel.tag_name) {
    return { reachable: true, hasUpdate: false, reason: 'no-release' };
  }

  const latest = String(rel.tag_name).replace(/^[vV]/, '');
  const hasUpdate = isNewer(latest, currentVersion);
  const asset = pickInstallerAsset(rel.assets);

  return {
    reachable: true,
    hasUpdate,
    current: currentVersion,
    latest,
    tag: rel.tag_name,
    notes: rel.body || '',
    htmlUrl: rel.html_url || `https://github.com/${REPO_OWNER}/${REPO_NAME}/releases`,
    publishedAt: rel.published_at || '',
    asset: asset
      ? { name: asset.name, url: asset.browser_download_url, size: asset.size || 0 }
      : null
  };
}

/** 下载选中的安装包到临时目录。 */
async function downloadUpdate(info, tempDir, onProgress) {
  if (!info || !info.asset || !info.asset.url) {
    throw new Error('该版本没有可直接下载的 exe 安装包');
  }
  const safeName = (info.asset.name || `PacketSpy-Setup-${info.latest}.exe`)
    .replace(/[\\/:*?"<>|]/g, '_');
  const dest = path.join(tempDir, `packetspy-update-${info.latest}-${safeName}`);
  await downloadToFile(info.asset.url, dest, { onProgress });
  return dest;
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
  checkForUpdate,
  downloadUpdate,
  launchSilentInstaller,
  pickInstallerAsset
};
