// The speech workers' files under /voice/, each checked against the SHA-256 in /voice/manifest.json
// before use. A file kept in the browser's cache is checked again every time it is read.
const VOICE = new URL('../voice/', import.meta.url);
const CACHE = 'farseed-voice-1';

let manifest;
export async function voiceManifest() {
  manifest ??= fetch(new URL('manifest.json', VOICE), {cache: 'no-store', redirect: 'error'}).then(async response => {
    if (!response.ok) throw Error(`voice manifest unavailable (${response.status})`);
    const value = await response.json();
    if (value?.schema !== 1 || !Array.isArray(value.files)) throw Error('voice manifest unreadable');
    return value;
  });
  return manifest;
}

const hex = bytes => [...new Uint8Array(bytes)].map(byte => byte.toString(16).padStart(2, '0')).join('');

async function verified(bytes, entry) {
  return bytes.byteLength === entry.size && hex(await crypto.subtle.digest('SHA-256', bytes)) === entry.sha256;
}

export async function voiceBytes(path) {
  const entry = (await voiceManifest()).files.find(file => file.path === path);
  if (!entry) throw Error(`${path} is not a pinned voice file`);
  const url = new URL(path, VOICE).href;
  const cache = await caches.open(CACHE).catch(() => null);
  const kept = await cache?.match(url).catch(() => null);
  if (kept) {
    const bytes = await kept.arrayBuffer();
    if (await verified(bytes, entry)) return bytes;
    await cache.delete(url).catch(() => {});
  }
  const response = await fetch(url, {redirect: 'error'});
  if (!response.ok) throw Error(`${path} unavailable (${response.status})`);
  const bytes = await response.arrayBuffer();
  if (!await verified(bytes, entry)) throw Error(`${path} does not match its pinned SHA-256`);
  await cache?.put(url, new Response(bytes.slice(0))).catch(() => {});
  return bytes;
}

export const voiceUrl = path => new URL(path, VOICE).href;
