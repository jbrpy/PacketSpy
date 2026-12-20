/* 开发自检：renderer.js 中 $('id') 引用的元素是否都存在于 index.html。 */
const fs = require('fs');
const path = require('path');
const root = path.join(__dirname, '..');
const js = fs.readFileSync(path.join(root, 'src/renderer/renderer.js'), 'utf8');
const html = fs.readFileSync(path.join(root, 'src/renderer/index.html'), 'utf8');

const ids = new Set();
let m;
const re = /\$\('([A-Za-z0-9_]+)'\)/g;
while ((m = re.exec(js))) ids.add(m[1]);

const missing = [...ids].filter((id) => !html.includes(`id="${id}"`));
console.log(`referenced ids: ${ids.size}`);
console.log(missing.length ? `MISSING: ${missing.join(', ')}` : 'all ids present');
process.exit(missing.length ? 1 : 0);
