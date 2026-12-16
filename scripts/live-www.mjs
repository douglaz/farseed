import {readFile, realpath, stat} from 'node:fs/promises';
import {extname, resolve} from 'node:path';

const types = new Map(Object.entries({
  '.html': 'text/html', '.js': 'text/javascript', '.mjs': 'text/javascript', '.css': 'text/css',
  '.json': 'application/json', '.wasm': 'application/wasm', '.svg': 'image/svg+xml',
  '.png': 'image/png', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.webp': 'image/webp',
  '.gif': 'image/gif', '.ico': 'image/x-icon', '.avif': 'image/avif',
  '.woff': 'font/woff', '.woff2': 'font/woff2', '.ttf': 'font/ttf',
}));

export async function readLiveAsset(url, checkout = process.cwd()) {
  const path = url.split('?', 1)[0];
  const file = path === '/' ? 'index.html' : path.slice(1);
  if (!path.startsWith('/') || !file.split('/').every(part => /^[\w-][\w.-]*$/.test(part))) return null;
  const contentType = types.get(extname(file));
  if (!contentType || file === 'poc-defaults.json') return null;
  const root = file.startsWith('pkg/') ? 'dist/tracer' : 'www';
  const candidate = resolve(checkout, root, file);
  try {
    if (await realpath(candidate) !== candidate || !(await stat(candidate)).isFile()) return null;
    let data = await readFile(candidate);
    if (file === 'worker.js') {
      data = data.toString().replace('await fetch(wasmUrl);', 'await fetch(wasmUrl, {redirect: "error"});');
    }
    return {file, data, contentType};
  } catch (error) {
    if (error.code === 'ENOENT' || error.code === 'ENOTDIR') return null;
    throw error;
  }
}
