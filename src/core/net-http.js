/**
 * net-http.js —— 更新检查专用的极简 HTTP(S) 客户端
 *
 * 刻意不读取 HTTP_PROXY/HTTPS_PROXY，也不走 Chromium 会话：
 * 更新检查发生在本机 MITM 代理运行期间时，避免请求被自己的根证书拦截；
 * 同时不依赖任何第三方库。自动跟随重定向（GitHub 资产会 302 到 CDN）。
 */
const http = require('http');
const https = require('https');
const zlib = require('zlib');
const { URL } = require('url');

const USER_AGENT = 'PacketSpy-Updater';
const MAX_REDIRECTS = 6;

function rawRequest(targetUrl, options = {}, redirects = 0) {
  return new Promise((resolve, reject) => {
    let u;
    try {
      u = new URL(targetUrl);
    } catch (e) {
      reject(e);
      return;
    }
    const lib = u.protocol === 'http:' ? http : https;
    const req = lib.request(
      u,
      {
        method: options.method || 'GET',
        headers: { 'User-Agent': USER_AGENT, ...(options.headers || {}) },
        timeout: options.timeout || 15000
      },
      (res) => {
        const isRedirect = res.statusCode >= 300 && res.statusCode < 400 && res.headers.location;
        if (isRedirect && options.followRedirect === false) {
          resolve(res);
          return;
        }
        if (isRedirect) {
          res.resume();
          if (redirects >= MAX_REDIRECTS) {
            reject(new Error('重定向次数过多'));
            return;
          }
          const next = new URL(res.headers.location, u).toString();
          resolve(rawRequest(next, options, redirects + 1));
          return;
        }
        resolve(res);
      }
    );
    req.on('timeout', () => req.destroy(new Error('网络请求超时')));
    req.on('error', reject);
    if (options.body) req.write(options.body);
    req.end();
  });
}

/** 读取完整响应文本，自动解压 gzip/deflate/br（部分镜像会强制压缩）。 */
async function fetchText(url, options = {}) {
  const res = await rawRequest(url, options);
  if (res.statusCode !== 200) {
    res.resume();
    throw new Error(`HTTP ${res.statusCode}`);
  }
  const chunks = [];
  for await (const chunk of res) chunks.push(chunk);
  let buf = Buffer.concat(chunks);
  const enc = String(res.headers['content-encoding'] || '').toLowerCase();
  try {
    if (enc.includes('gzip')) buf = zlib.gunzipSync(buf);
    else if (enc.includes('deflate')) buf = zlib.inflateSync(buf);
    else if (enc.includes('br')) buf = zlib.brotliDecompressSync(buf);
  } catch {
    // 解压失败时退回原始字节，交由上层 JSON/正则报错。
  }
  return buf.toString('utf8');
}

async function fetchJson(url, options = {}) {
  const text = await fetchText(url, {
    ...options,
    headers: { Accept: 'application/vnd.github+json', ...(options.headers || {}) }
  });
  return JSON.parse(text);
}

/**
 * 流式下载到文件（整包下载，失败删除半成品）。
 * onProgress({ received, total, percent })。
 */
async function downloadToFile(url, dest, options = {}) {
  const res = await rawRequest(url, options);
  if (res.statusCode !== 200) {
    res.resume();
    throw new Error(`下载失败：HTTP ${res.statusCode}`);
  }
  const total = parseInt(res.headers['content-length'] || '0', 10) || 0;
  let received = 0;
  let lastEmit = 0;

  await new Promise((resolve, reject) => {
    const out = require('fs').createWriteStream(dest);
    const cleanup = (err) => {
      out.close(() => {
        try { require('fs').unlinkSync(dest); } catch { /* 忽略 */ }
        reject(err);
      });
    };
    res.on('error', cleanup);
    out.on('error', cleanup);
    out.on('finish', resolve);

    res.on('data', (chunk) => {
      received += chunk.length;
      const now = Date.now();
      if (options.onProgress && (now - lastEmit > 120 || received === total)) {
        lastEmit = now;
        options.onProgress({
          received,
          total,
          percent: total ? Math.min(100, Math.round((received / total) * 100)) : null
        });
      }
    });
    res.pipe(out);
  });

  return dest;
}

module.exports = { rawRequest, fetchText, fetchJson, downloadToFile };
