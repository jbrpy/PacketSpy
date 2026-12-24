/**
 * 构建后生成“安装后代码文件指纹清单”。
 *
 * 用法：node scripts/gen-install-manifest.cjs [resourcesDir] [outFile]
 * 默认扫描 dist/win-unpacked/resources，输出 dist/installed-manifest.json。
 * 该文件随 Release 上传，供同版本补丁检测比对。
 */
const fs = require('fs');
const path = require('path');
const { buildManifest } = require('../src/core/install-fingerprint');

const root = path.resolve(__dirname, '..');
const version = require('../package.json').version;
const resourcesDir = process.argv[2]
  ? path.resolve(process.argv[2])
  : path.join(root, 'dist', 'win-unpacked', 'resources');
const outFile = process.argv[3]
  ? path.resolve(process.argv[3])
  : path.join(root, 'dist', 'installed-manifest.json');

(async () => {
  if (!fs.existsSync(resourcesDir)) {
    console.error(`resources 目录不存在：${resourcesDir}`);
    process.exit(1);
  }
  const manifest = await buildManifest(resourcesDir, version);
  fs.writeFileSync(outFile, JSON.stringify(manifest, null, 2), 'utf8');
  const count = Object.keys(manifest.files).length;
  console.log(`manifest v${version}: ${count} files -> ${outFile}`);
})().catch((e) => {
  console.error(e);
  process.exit(1);
});
