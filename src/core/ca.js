/**
 * ca.js —— 证书管理模块
 *
 * 职责：
 *  1. 首次启动自动生成自签根 CA（RSA 4096，有效期 10 年），持久化到本地目录；
 *  2. 检测根 CA 是否已安装到「当前用户 / 受信任的根证书颁发机构」；
 *  3. 一键把根 CA 安装到当前用户根证书存储（certutil -user -addstore Root）；
 *  4. 为每个被访问的域名动态签发由根 CA 签名的站点证书（含 SAN），并缓存复用。
 *
 * 说明：本模块不依赖系统 openssl，全部基于 node-forge 在纯 JS 内完成证书生成。
 */

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { spawnSync, spawn } = require('child_process');
const forge = require('node-forge');
const { sys32 } = require('./win-bin');

const ROOT_CA_CN = 'PacketSpy Root CA';
const ROOT_VALID_YEARS = 10;
const HOST_VALID_YEARS = 1;

class CertificateManager {
  /**
   * @param {string} baseDir 应用数据目录（根 CA 与站点证书都存放在其下）
   */
  constructor(baseDir) {
    this.baseDir = baseDir;
    this.caDir = path.join(baseDir, 'certs');
    this.hostDir = path.join(baseDir, 'hosts');
    this.rootCert = null;      // forge Certificate
    this.rootKey = null;       // forge PrivateKey
    this.rootCertPem = null;
    this.rootKeyPem = null;
    this._hostCache = new Map(); // host -> { certPem, keyPem, context }
    this._ensureDirs();
  }

  _ensureDirs() {
    fs.mkdirSync(this.caDir, { recursive: true });
    fs.mkdirSync(this.hostDir, { recursive: true });
  }

  // ---------------------------------------------------------------- 根 CA

  /** 确保根 CA 已存在；不存在则生成，存在则加载。返回根 CA 信息。 */
  ensureRootCa() {
    const caCrtPath = path.join(this.caDir, 'ca.crt');
    const caKeyPath = path.join(this.caDir, 'ca.key');

    if (fs.existsSync(caCrtPath) && fs.existsSync(caKeyPath)) {
      this.rootCertPem = fs.readFileSync(caCrtPath, 'utf8');
      this.rootKeyPem = fs.readFileSync(caKeyPath, 'utf8');
      this.rootCert = forge.pki.certificateFromPem(this.rootCertPem);
      this.rootKey = forge.pki.privateKeyFromPem(this.rootKeyPem);
    } else {
      this._generateRootCa();
      fs.writeFileSync(caCrtPath, this.rootCertPem, 'utf8');
      fs.writeFileSync(caKeyPath, this.rootKeyPem, 'utf8');
    }
    return this.getRootCaDetails();
  }

  _generateRootCa() {
    const keys = forge.pki.rsa.generateKeyPair(4096);
    const cert = forge.pki.createCertificate();

    cert.publicKey = keys.publicKey;
    cert.serialNumber = forge.util.bytesToHex(forge.random.getBytesSync(16));
    cert.validity.notBefore = new Date(Date.now() - 24 * 3600 * 1000);
    cert.validity.notAfter = new Date(Date.now() + ROOT_VALID_YEARS * 365 * 24 * 3600 * 1000);

    const attrs = [{ name: 'commonName', value: ROOT_CA_CN }];
    cert.setSubject(attrs);
    cert.setIssuer(attrs);
    cert.setExtensions([
      { name: 'basicConstraints', cA: true },
      { name: 'keyUsage', keyCertSign: true, cRLSign: true },
      { name: 'subjectKeyIdentifier' }
    ]);
    cert.sign(keys.privateKey, forge.md.sha256.create());

    this.rootCert = cert;
    this.rootKey = keys.privateKey;
    this.rootCertPem = forge.pki.certificateToPem(cert);
    this.rootKeyPem = forge.pki.privateKeyToPem(keys.privateKey);
  }

  /** 根 CA 详细信息（供界面展示） */
  getRootCaDetails() {
    if (!this.rootCert) return null;
    const derB64 = this.rootCertPem.replace(/-----[^-]+-----|\s/g, '');
    const der = Buffer.from(derB64, 'base64');
    const fingerprint = crypto.createHash('sha1').update(der).digest('hex').toUpperCase();
    return {
      subject: this.rootCert.subject.attributes.map((a) => `${a.shortName || a.name}=${a.value}`).join(', '),
      issuer: this.rootCert.issuer.attributes.map((a) => `${a.shortName || a.name}=${a.value}`).join(', '),
      serialNumber: this.rootCert.serialNumber,
      notBefore: this.rootCert.validity.notBefore,
      notAfter: this.rootCert.validity.notAfter,
      fingerprintSha1: fingerprint,
      pem: this.rootCertPem
    };
  }

  // ----------------------------------------------------- 信任检测 / 安装

  _certutil() {
    return sys32('certutil.exe');
  }

  /**
   * 按 SHA1 指纹在指定根存储中精确查询（不依赖本地化输出文本解析）。
   * @param {string} thumb 40 位十六进制指纹
   * @param {boolean} user true=当前用户 Root；false=本机 Root
   */
  _thumbExists(thumb, user) {
    if (!thumb) return false;
    const args = user
      ? ['-user', '-store', 'Root', thumb]
      : ['-store', 'Root', thumb];
    try {
      const res = spawnSync(this._certutil(), args, {
        encoding: 'utf8',
        windowsHide: true,
        timeout: 15000
      });
      // 找到证书时 certutil 返回 0；找不到 / 参数错误返回非 0。
      return res.status === 0;
    } catch {
      return false;
    }
  }

  /** 根 CA 是否被当前用户或本机受信任根存储信任 */
  isRootTrusted() {
    if (!this.rootCert) this.ensureRootCa();
    const details = this.getRootCaDetails();
    if (!details) return false;
    const thumb = details.fingerprintSha1;
    return this._thumbExists(thumb, true) || this._thumbExists(thumb, false);
  }

  /** 导出用于手动导入的 PEM 证书文件，返回其路径 */
  getInstallerCertPath() {
    if (!this.rootCert) this.ensureRootCa();
    const crtPath = path.join(this.caDir, 'ca-install.crt');
    fs.writeFileSync(crtPath, this.rootCertPem, 'utf8');
    return crtPath;
  }

  /**
   * 导出 DER 编码的 .cer（Windows 双击必然识别为证书，可直接进入导入向导）。
   * 根 CA 仅在首次缺失时生成一次；这里只是同一证书的不同编码导出，不会新建 CA。
   */
  getInstallerCerPath() {
    if (!this.rootCert) this.ensureRootCa();
    const cerPath = path.join(this.caDir, 'PacketSpy-Root-CA.cer');
    const derBytes = forge.asn1.toDer(forge.pki.certificateToAsn1(this.rootCert)).getBytes();
    fs.writeFileSync(cerPath, Buffer.from(derBytes, 'binary'));
    return cerPath;
  }

  /**
   * 把根 CA 安装到当前用户「受信任的根证书颁发机构」。
   * 注意：Windows 一定会弹出系统安全确认框，这是 OS 防静默装根证书的机制，
   * 必须由用户在弹窗中点“是”，任何程序都无法代替点击。
   * @returns {Promise<{ok:boolean, code:string, message:string, detail?:string, crtPath:string}>}
   */
  installRootCa() {
    return new Promise((resolve) => {
      if (!this.rootCert) this.ensureRootCa();
      const crtPath = this.getInstallerCertPath();

      if (this.isRootTrusted()) {
        resolve({ ok: true, code: 'already', message: '根证书已处于受信任状态。', crtPath });
        return;
      }

      const child = spawn(
        this._certutil(),
        ['-user', '-addstore', '-f', 'Root', crtPath],
        { windowsHide: true }
      );

      const chunks = [];
      const collect = (d) => chunks.push(Buffer.from(d));
      child.stdout.on('data', collect);
      child.stderr.on('data', collect);

      child.on('error', (err) => {
        resolve({
          ok: false,
          code: 'spawn_error',
          message: `无法启动证书工具：${err.message}`,
          crtPath
        });
      });

      child.on('close', (code) => {
        // 中文系统 certutil 输出为 GBK，用 TextDecoder 解码，避免诊断信息乱码。
        let raw = '';
        try {
          raw = new TextDecoder('gbk').decode(Buffer.concat(chunks));
        } catch {
          raw = Buffer.concat(chunks).toString('utf8');
        }

        // 以证书存储的实际状态为最终依据（certutil 偶发返回非 0 但已写入）。
        if (this.isRootTrusted()) {
          resolve({ ok: true, code: 'installed', message: '根证书安装成功，已受信任。', crtPath });
          return;
        }

        const cancelled =
          code === 1223 || /cancel|取消|0x800704[cC]7|1223/i.test(raw);

        if (cancelled) {
          resolve({
            ok: false,
            code: 'cancelled',
            message: '系统证书确认被取消，证书尚未安装。请在弹出的安全警告中点击“是”。',
            detail: raw.trim().slice(-1200),
            crtPath
          });
          return;
        }

        resolve({
          ok: false,
          code: 'install_failed',
          message:
            `自动安装未成功（退出码 ${code}）。可点“手动安装证书”，在导入向导中选择` +
            '“当前用户 → 受信任的根证书颁发机构”。',
          detail: raw.trim().slice(-1200),
          crtPath
        });
      });
    });
  }

  /** 从当前用户根存储移除根 CA */
  uninstallRootCa() {
    if (!this.rootCert) this.ensureRootCa();
    const details = this.getRootCaDetails();
    const res = spawnSync(
      this._certutil(),
      ['-user', '-delstore', 'Root', details.fingerprintSha1],
      { encoding: 'utf8', windowsHide: true }
    );
    return {
      ok: res.status === 0,
      message: res.status === 0
        ? '已移除根证书。'
        : '移除未完成，可在 certmgr.msc 的“受信任的根证书颁发机构”中手动删除 PacketSpy Root CA。'
    };
  }

  // ----------------------------------------------------- 站点证书签发

  /**
   * 获取（必要时签发）指定域名的站点证书。
   * @param {string} host 域名（不含端口）
   * @returns {{certPem:string, keyPem:string, context:import('tls').SecureContext}}
   */
  getHostCertificate(host) {
    if (!this.rootCert) this.ensureRootCa();
    const cached = this._hostCache.get(host);
    if (cached) return cached;

    const hostFile = path.join(this.hostDir, `${this._safeName(host)}.json`);
    if (fs.existsSync(hostFile)) {
      const saved = JSON.parse(fs.readFileSync(hostFile, 'utf8'));
      const entry = this._buildEntry(saved.certPem, saved.keyPem);
      this._hostCache.set(host, entry);
      return entry;
    }

    const { certPem, keyPem } = this._issueHostCert(host);
    fs.writeFileSync(hostFile, JSON.stringify({ host, certPem, keyPem }), 'utf8');
    const entry = this._buildEntry(certPem, keyPem);
    this._hostCache.set(host, entry);
    return entry;
  }

  _issueHostCert(host) {
    const keys = forge.pki.rsa.generateKeyPair(2048);
    const cert = forge.pki.createCertificate();

    cert.publicKey = keys.publicKey;
    cert.serialNumber = forge.util.bytesToHex(forge.random.getBytesSync(16));
    cert.validity.notBefore = new Date(Date.now() - 24 * 3600 * 1000);
    cert.validity.notAfter = new Date(Date.now() + HOST_VALID_YEARS * 365 * 24 * 3600 * 1000);

    cert.setSubject([{ name: 'commonName', value: host }]);
    cert.setIssuer(this.rootCert.subject.attributes);

    const alt = [{ type: 2, value: host }];
    // 单标签域名（如 localhost）不签发通配符
    if (!host.startsWith('*.') && host.indexOf('.') !== -1) {
      alt.push({ type: 2, value: `*.${host}` });
    }

    cert.setExtensions([
      { name: 'basicConstraints', cA: false },
      { name: 'keyUsage', digitalSignature: true, keyEncipherment: true },
      { name: 'extKeyUsage', serverAuth: true },
      { name: 'subjectAltName', altNames: alt },
      { name: 'authorityKeyIdentifier', authorityCert: this.rootCert }
    ]);
    cert.sign(this.rootKey, forge.md.sha256.create());

    return {
      certPem: forge.pki.certificateToPem(cert),
      keyPem: forge.pki.privateKeyToPem(keys.privateKey)
    };
  }

  _buildEntry(certPem, keyPem) {
    const tls = require('tls');
    return {
      certPem,
      keyPem,
      context: tls.createSecureContext({ cert: certPem, key: keyPem })
    };
  }

  _safeName(host) {
    return host.replace(/[^a-zA-Z0-9.-]/g, '_');
  }
}

module.exports = { CertificateManager };
