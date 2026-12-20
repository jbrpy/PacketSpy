/**
 * version-utils.js —— 轻量版本号比较
 * 兼容 "v0.8.0"、"1.80"（Npcap 两段式）、"1.10.7" 等形态；
 * 预发布后缀（-beta / -rc1）按正式版之前处理，本项目发布均为正式 tag，仅做兜底。
 */

function parseVersion(v) {
  return String(v == null ? '' : v)
    .trim()
    .replace(/^[vV=]/, '')
    .split(/[+]/)[0]
    .split('-')[0]
    .split('.')
    .map((n) => {
      const m = /^(\d+)/.exec(n);
      return m ? parseInt(m[1], 10) : 0;
    });
}

/** a > b => 1；a < b => -1；相等 => 0。缺失段按 0 补齐。 */
function compareVersions(a, b) {
  const pa = parseVersion(a);
  const pb = parseVersion(b);
  const len = Math.max(pa.length, pb.length);
  for (let i = 0; i < len; i += 1) {
    const x = pa[i] || 0;
    const y = pb[i] || 0;
    if (x > y) return 1;
    if (x < y) return -1;
  }
  return 0;
}

function isNewer(latest, current) {
  try {
    return compareVersions(latest, current) > 0;
  } catch {
    return false;
  }
}

module.exports = { parseVersion, compareVersions, isNewer };
