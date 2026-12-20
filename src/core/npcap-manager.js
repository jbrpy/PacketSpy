/**
 * npcap-manager.js —— Npcap 安装状态 / 新版本检测 / 官方安装包下载
 *
 * 边界（与产品既有策略一致）：
 *  - 不修改、不解包、不捆绑 Npcap 驱动本体；只从 npcap.com 下载官方图形安装器。
 *  - 安装由用户在 UAC 与安装向导中确认（可勾选 WinPcap 兼容模式），不做静默强装。
 *  - 版本比较只信任卸载注册表中的 Npcap DisplayVersion；wpcap.dll 文件版本
 *    可能是 libpcap 版本，仅用于展示，不用于“是否有新版”的自动判定，避免误报。
 */
const path = require('path');
const fs = require('fs');
const { execFile } = require('child_process');
const { fetchText, downloadToFile } = require('./net-http');
const { compareVersions } = require('./version-utils');

const OFFICIAL_PAGE = 'https://npcap.com/#download';
const DIST_INDEX = 'https://npcap.com/dist/';
const HOME_PAGE = 'https://npcap.com/';

// Npcap 不同版本的卸载键名出现过 Npcap 与 NpcapInst；此外再用 PowerShell 枚举兜底。
const UNINSTALL_KEYS = [
  'HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Npcap',
  'HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Npcap',
  'HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Npcap',
  'HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\NpcapInst',
  'HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\NpcapInst',
  'HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\NpcapInst'
];

function psFindNpcapVersion() {
  return new Promise((resolve) => {
    const cmd =
      "$ErrorActionPreference='SilentlyContinue';" +
      "$p=@('HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*'," +
      "'HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*'," +
      "'HKCU:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*');" +
      "(Get-ItemProperty $p | Where-Object { $_.DisplayName -match '^Npcap' -and $_.DisplayVersion } | " +
      'Select-Object -First 1).DisplayVersion';
    execFile(
      'powershell.exe',
      ['-NoProfile', '-NonInteractive', '-Command', cmd],
      { windowsHide: true, timeout: 8000 },
      (_err, stdout) => {
        const v = String(stdout || '').trim();
        resolve(v || null);
      }
    );
  });
}

function regQueryString(key, value) {
  return new Promise((resolve) => {
    execFile(
      'reg.exe',
      ['query', key, '/v', value],
      { windowsHide: true, timeout: 4000 },
      (err, stdout) => {
        if (err || !stdout) return resolve(null);
        const m = String(stdout).match(/REG_(?:SZ|EXPAND_SZ)\s+(.+?)\s*$/im);
        resolve(m ? m[1].trim() : null);
      }
    );
  });
}

function fileVersion(file) {
  return new Promise((resolve) => {
    if (!file || !fs.existsSync(file)) return resolve(null);
    const cmd = `(Get-Item -LiteralPath '${file.replace(/'/g, "''")}').VersionInfo.FileVersion`;
    execFile(
      'powershell.exe',
      ['-NoProfile', '-NonInteractive', '-Command', cmd],
      { windowsHide: true, timeout: 6000 },
      (_err, stdout) => {
        const v = String(stdout || '').trim();
        resolve(v || null);
      }
    );
  });
}

/**
 * 返回 { version, source }。
 * source: 'registry'（可用于更新比较）| 'file'（仅展示）| null。
 */
async function getInstalledVersion() {
  for (const key of UNINSTALL_KEYS) {
    const v = await regQueryString(key, 'DisplayVersion');
    if (v) return { version: v.replace(/^[vV]/, '').trim(), source: 'registry' };
  }

  // 键名随版本变化时，枚举所有卸载项按 DisplayName 匹配。
  const psVersion = await psFindNpcapVersion();
  if (psVersion) {
    return { version: psVersion.replace(/^[vV]/, '').trim(), source: 'registry' };
  }

  const sys = process.env.SystemRoot || 'C:\\Windows';
  const pf = process.env.ProgramFiles || 'C:\\Program Files';
  const pf86 = process.env['ProgramFiles(x86)'] || 'C:\\Program Files (x86)';
  const candidates = [
    path.join(sys, 'System32', 'wpcap.dll'),
    path.join(sys, 'System32', 'Npcap', 'wpcap.dll'),
    path.join(pf, 'Npcap', 'wpcap.dll'),
    path.join(pf86, 'Npcap', 'wpcap.dll')
  ];
  for (const f of candidates) {
    const v = await fileVersion(f);
    if (v) return { version: v.trim(), source: 'file', file: f };
  }
  return { version: null, source: null };
}

function extractVersions(html) {
  const found = new Map(); // version -> 相对/绝对 href（若有）
  if (!html) return found;
  const re = /npcap-(\d+(?:\.\d+)+)\.exe/gi;
  let m;
  while ((m = re.exec(html)) !== null) {
    if (!found.has(m[1])) found.set(m[1], null);
  }
  // 尝试同时保留 href（目录列表 / 首页按钮）。
  const hrefRe = /href\s*=\s*["']([^"']*npcap-(\d+(?:\.\d+)+)\.exe)["']/gi;
  while ((m = hrefRe.exec(html)) !== null) {
    found.set(m[2], m[1]);
  }
  return found;
}

function pickHighest(versionMap) {
  let best = null;
  for (const v of versionMap.keys()) {
    if (!best || compareVersions(v, best) > 0) best = v;
  }
  return best;
}

/**
 * 抓取官网最新免费图形版安装包信息。
 * 失败时返回 { version:null, pageUrl }，调用方引导用户手动打开官网。
 */
async function getLatestInfo() {
  let map = new Map();
  try {
    map = extractVersions(await fetchText(DIST_INDEX, { timeout: 12000 }));
  } catch { /* 目录列表可能关闭，转首页 */ }

  if (map.size === 0) {
    try {
      map = extractVersions(await fetchText(HOME_PAGE, { timeout: 12000 }));
    } catch { /* 忽略，返回手动入口 */ }
  }

  const version = pickHighest(map);
  if (!version) {
    return { version: null, url: null, pageUrl: OFFICIAL_PAGE };
  }

  const href = map.get(version);
  let url = `${DIST_INDEX}npcap-${version}.exe`;
  if (href) {
    try { url = new URL(href, DIST_INDEX).toString(); } catch { /* 用默认拼接 */ }
  }
  return { version, url, pageUrl: OFFICIAL_PAGE };
}

async function downloadInstaller(info, tempDir, onProgress) {
  if (!info || !info.url) throw new Error('未获取到 Npcap 安装包下载地址');
  const dest = path.join(tempDir, `npcap-setup-${info.version || 'latest'}.exe`);
  await downloadToFile(info.url, dest, { onProgress });
  return dest;
}

module.exports = {
  OFFICIAL_PAGE,
  getInstalledVersion,
  getLatestInfo,
  downloadInstaller,
  extractVersions,
  pickHighest
};
