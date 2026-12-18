/**
 * settings-store.js —— 轻量 JSON 设置持久化
 *
 * 保存在 %APPDATA%\PacketSpy\settings.json，损坏时自动回退默认值，
 * 不影响抓包主流程启动。
 */
const fs = require('fs');
const path = require('path');

class SettingsStore {
  constructor(file, defaults = {}) {
    this.file = file;
    this.defaults = defaults;
    this.data = { ...defaults };
    this._load();
  }

  _load() {
    try {
      if (fs.existsSync(this.file)) {
        const raw = JSON.parse(fs.readFileSync(this.file, 'utf8'));
        if (raw && typeof raw === 'object') this.data = { ...this.defaults, ...raw };
      }
    } catch {
      this.data = { ...this.defaults };
    }
  }

  getAll() {
    return { ...this.data };
  }

  get(key, fallback) {
    return Object.prototype.hasOwnProperty.call(this.data, key) ? this.data[key] : fallback;
  }

  set(patch) {
    this.data = { ...this.data, ...(patch || {}) };
    try {
      fs.mkdirSync(path.dirname(this.file), { recursive: true });
      fs.writeFileSync(this.file, JSON.stringify(this.data, null, 2), 'utf8');
    } catch {
      /* 磁盘不可写时仅保留内存态 */
    }
    return this.getAll();
  }
}

module.exports = { SettingsStore };
