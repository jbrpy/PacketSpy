/**
 * download-manager.js —— 多线路故障转移 / 断点续传下载器
 *
 * 用于在不稳定网络下下载应用更新包：
 *  - 多个候选 URL（官方源 + 加速镜像）串行尝试；
 *  - 同一 .part 临时文件支持 Range 断点续传，换源/重试不浪费已下载部分；
 *  - 下载完成按 expectedSize 校验大小，可选 SHA256 校验；
 *  - 停滞超时（socket 长时间无数据）自动中断并重试/换源。
 *
 * 仅依赖 Node 内置模块与 net-http（禁用系统代理、不走 Chromium）。
 */
const fs = require('fs');
const crypto = require('crypto');
const { rawRequest } = require('./net-http');

const STALL_TIMEOUT = 20000;

function labelForUrl(url, index) {
  if (/gh-proxy\.com|ghfast\.|ghproxy\.|mirror|accel|cdn/i.test(String(url))) return '加速镜像';
  if (/githubusercontent\.com|github\.com/i.test(String(url))) return 'GitHub 官方源';
  return index === 0 ? '首选线路' : `备用线路 ${index + 1}`;
}

function kindForUrl(url) {
  return /gh-proxy\.com|ghfast\.|ghproxy\.|mirror|accel/i.test(String(url)) ? 'mirror' : 'official';
}

function fileSize(file) {
  try { return fs.statSync(file).size; } catch { return 0; }
}

function sha256File(file) {
  return new Promise((resolve, reject) => {
    const hash = crypto.createHash('sha256');
    const input = fs.createReadStream(file);
    input.on('error', reject);
    input.on('data', (c) => hash.update(c));
    input.on('end', () => resolve(hash.digest('hex')));
  });
}

/**
 * 单次下载（可从 startOffset 续传），数据写入 partPath。
 * 成功 resolve({ received, total })；失败 reject，已写入内容保留。
 */
function pumpOnce(url, partPath, startOffset, options = {}) {
  const timeout = options.timeout || STALL_TIMEOUT;
  const onProgress = options.onProgress || (() => {});

  return new Promise((resolve, reject) => {
    const headers = {};
    if (startOffset > 0) headers.Range = `bytes=${startOffset}-`;

    rawRequest(url, { timeout, headers })
      .then((res) => {
        let flags = 'w';
        let offset = 0;
        let total = 0;

        if (res.statusCode === 206 && startOffset > 0) {
          const m = /bytes\s+(\d+)-(\d+)\/(\d+|\*)/i.exec(res.headers['content-range'] || '');
          if (m && Number(m[1]) === startOffset) {
            flags = 'a';
            offset = startOffset;
            total = m[3] === '*' ? 0 : Number(m[3]) || 0;
          }
          // 起点不匹配则退回整包重下。
        } else if (res.statusCode === 200) {
          flags = 'w';
          offset = 0;
          total = parseInt(res.headers['content-length'] || '0', 10) || 0;
        } else {
          res.resume();
          reject(new Error(`HTTP ${res.statusCode}`));
          return;
        }

        const out = fs.createWriteStream(partPath, { flags });
        let received = offset;
        let lastEmit = 0;
        let stallTimer = null;
        let settled = false;

        const clearStall = () => { if (stallTimer) clearTimeout(stallTimer); };
        const armStall = () => {
          clearStall();
          stallTimer = setTimeout(() => {
            try { res.destroy(new Error('下载停滞超时')); } catch { /* 忽略 */ }
          }, timeout);
        };

        const emit = (force, phase) => {
          const now = Date.now();
          if (force || now - lastEmit > 150) {
            lastEmit = now;
            onProgress({
              phase: phase || 'data',
              received,
              total,
              percent: total ? Math.min(100, Math.round((received / total) * 100)) : null
            });
          }
        };

        armStall();
        res.on('data', (chunk) => {
          received += chunk.length;
          armStall();
          emit(false);
        });
        res.on('error', (err) => {
          clearStall();
          if (settled) return;
          settled = true;
          out.close(() => reject(err));
        });
        out.on('error', (err) => {
          clearStall();
          if (settled) return;
          settled = true;
          reject(err);
        });
        out.on('finish', () => {
          clearStall();
          if (settled) return;
          settled = true;
          emit(true, 'data');
          resolve({ received, total });
        });
        res.on('end', clearStall);
        res.pipe(out);
      })
      .catch((err) => reject(err));
  });
}

/**
 * 多源故障转移下载。
 *
 * @param {string[]} urls 候选下载地址（按优先级）
 * @param {string} dest 最终文件路径（临时 .part 为 dest + '.part'）
 * @param {object} opts expectedSize / expectedSha256 / retriesPerSource / onProgress
 * @returns {Promise<{path:string,size:number,source:string,sourceLabel:string,sourceKind:string}>}
 */
async function downloadWithFailover(urls, dest, opts = {}) {
  const list = (urls || []).filter(Boolean);
  if (!list.length) throw new Error('没有可用的下载地址');

  const expectedSize = opts.expectedSize || 0;
  const expectedSha = (opts.expectedSha256 || '').trim().toLowerCase();
  const retriesPerSource = Number.isInteger(opts.retriesPerSource) ? opts.retriesPerSource : 2;
  const onProgress = opts.onProgress || (() => {});
  const part = `${dest}.part`;

  let lastError = null;

  for (let i = 0; i < list.length; i += 1) {
    const url = list[i];
    const sourceLabel = labelForUrl(url, i);
    const sourceKind = kindForUrl(url);

    for (let attempt = 0; attempt <= retriesPerSource; attempt += 1) {
      let offset = fileSize(part);
      try {
        if (expectedSize && offset > expectedSize) {
          // 异常偏大，丢弃后由本源自检重下。
          try { fs.unlinkSync(part); } catch { /* 忽略 */ }
          offset = 0;
        }

        if (!(expectedSize && offset >= expectedSize)) {
          onProgress({
            phase: 'connect',
            source: url,
            sourceLabel,
            sourceKind,
            attempt,
            received: offset,
            total: expectedSize,
            percent: expectedSize ? Math.min(99, Math.round((offset / expectedSize) * 100)) : null,
            message: offset > 0
              ? `${sourceLabel}断线，正在从 ${Math.round(offset / 1048576)} MB 处续传…`
              : `正在连接${sourceLabel}…`
          });
          const r = await pumpOnce(url, part, offset, { timeout: opts.stallTimeout, onProgress: (p) => {
            onProgress({ ...p, source: url, sourceLabel, sourceKind, attempt });
          } });
          offset = r.received;
        }

        const size = fileSize(part);

        if (expectedSize && size !== expectedSize) {
          if (size < expectedSize) {
            lastError = new Error(`下载不完整（${size}/${expectedSize} 字节）`);
            onProgress({ phase: 'retry', sourceLabel, sourceKind, message: `${sourceLabel}数据不完整，准备续传…` });
            continue; // 保留 .part，下一次尝试续传
          }
          try { fs.unlinkSync(part); } catch { /* 忽略 */ }
          lastError = new Error('下载大小超出预期，已丢弃损坏文件');
          break; // 换源
        }

        if (expectedSha) {
          onProgress({ phase: 'verify', sourceLabel, sourceKind, received: size, total: size, percent: 100, message: '正在校验安装包 SHA256…' });
          const actual = await sha256File(part);
          if (actual !== expectedSha) {
            try { fs.unlinkSync(part); } catch { /* 忽略 */ }
            lastError = new Error('SHA256 校验失败，文件可能损坏或被篡改，已删除并切换线路');
            onProgress({
              phase: 'retry',
              sourceLabel,
              sourceKind,
              message: `${sourceLabel}文件校验未通过，已删除并切换线路重新下载…`
            });
            break; // 换源重下
          }
        }

        fs.renameSync(part, dest);
        onProgress({ phase: 'done', sourceLabel, sourceKind, received: size, total: size, percent: 100, message: '下载完成' });
        return { path: dest, size, source: url, sourceLabel, sourceKind };
      } catch (err) {
        lastError = err;
        onProgress({
          phase: 'retry',
          sourceLabel,
          sourceKind,
          attempt,
          message: attempt < retriesPerSource
            ? `${sourceLabel}连接中断，正在断点续传…`
            : `${sourceLabel}多次失败，正在切换线路…`,
          error: err && err.message
        });
        // .part 保留，下一次尝试 / 下一源可续传。
      }
    }
  }

  const e = new Error(`所有下载线路均失败：${lastError ? lastError.message : '未知错误'}`);
  e.cause = lastError;
  throw e;
}

module.exports = {
  downloadWithFailover,
  sha256File,
  labelForUrl,
  kindForUrl,
  fileSize
};
