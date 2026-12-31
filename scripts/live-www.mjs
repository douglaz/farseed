import {readFile, realpath, stat} from 'node:fs/promises';
import {extname, resolve} from 'node:path';

const types = new Map(Object.entries({
  '.html': 'text/html', '.js': 'text/javascript', '.mjs': 'text/javascript', '.css': 'text/css',
  '.json': 'application/json', '.wasm': 'application/wasm', '.svg': 'image/svg+xml',
  '.png': 'image/png', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.webp': 'image/webp',
  '.gif': 'image/gif', '.ico': 'image/x-icon', '.avif': 'image/avif',
  '.woff': 'font/woff', '.woff2': 'font/woff2', '.ttf': 'font/ttf',
  '.txt': 'text/plain', '.webmanifest': 'application/manifest+json',
}));

export function fixtureAssetType(file) {
  if (!/^(index\.html|boot\.js|worker\.js|styles\.css|app\.webmanifest|icon\.svg|apple-touch-icon\.png|ui\/(?:workspace|goals|pairing|provider|recipes|rented|connect|voice|diagnostics)\.js|speech\/[a-z-]+\.js|pkg\/[a-zA-Z0-9_.-]+)$/.test(file)) return null;
  return types.get(extname(file)) ?? 'application/octet-stream';
}

export async function readLiveAsset(url, checkout = process.cwd()) {
  const path = url.split('?', 1)[0];
  if (!path.startsWith('/')) return null;
  let file;
  try {
    file = decodeURIComponent(path.slice(1)) || 'index.html';
  } catch {
    return null;
  }
  if (file.split('/').some(part => !part || part.startsWith('.') || /[\\\x00-\x1f\x7f]/.test(part) ||
      part === 'poc-defaults.json')) return null;
  const contentType = types.get(extname(file).toLowerCase()) ?? 'application/octet-stream';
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
