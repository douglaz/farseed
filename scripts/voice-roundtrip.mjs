// The voices' listening check: each shipped voice reads sentences of the kind Farseed speaks, Whisper
// base transcribes the audio again, and the words that come back are scored against the words read.
// It runs the real speech workers (www/speech/) on the placed files (dist/voice/) in headless Chrome,
// from a loopback server. A voice passes at a word error rate of 20% or less.
// Usage: node scripts/voice-roundtrip.mjs (web shell, after python3 scripts/voice_assets.py).
import assert from 'node:assert/strict';
import {readFile, mkdtemp, rm} from 'node:fs/promises';
import {createServer} from 'node:http';
import {once} from 'node:events';
import {join, normalize} from 'node:path';
import {tmpdir} from 'node:os';
import {launchBrowser} from './offline-page.mjs';

const sentences = {
  en: ['Your server is ready, and the assistant is running.', 'Do you want to rent a new server in Europe?',
    'Nothing is charged until you confirm the payment.'],
  pt: ['Seu servidor está pronto, e o assistente está funcionando.', 'Você quer alugar um servidor novo na Europa?',
    'Nada é cobrado até você confirmar o pagamento.'],
  es: ['Tu servidor está listo y el asistente está funcionando.', '¿Quieres alquilar un servidor nuevo en Europa?',
    'No se cobra nada hasta que confirmes el pago.'],
};
const LIMIT = 0.2;
const types = {'.js': 'text/javascript', '.mjs': 'text/javascript', '.wasm': 'application/wasm', '.json': 'application/json'};

const server = createServer(async (request, response) => {
  const path = normalize(new URL(request.url, 'http://x').pathname);
  const file = path === '/' ? null : path.startsWith('/speech/') ? join('www', path) : path.startsWith('/voice/') ? join('dist', path) : undefined;
  if (file === undefined) { response.writeHead(404).end(); return; }
  try {
    const body = file ? await readFile(file) : '<!doctype html><link rel="icon" href="data:,"><title>voice round trip</title>';
    response.writeHead(200, {'Content-Type': file ? types[path.slice(path.lastIndexOf('.'))] ?? 'application/octet-stream' : 'text/html'}).end(body);
  } catch { response.writeHead(404).end(); }
});
server.listen(0, '127.0.0.1');
await once(server, 'listening');

// In the page: each sentence spoken by the voice, resampled to 16 kHz and transcribed.
async function roundTrip(sentences) {
  const client = file => {
    const worker = new Worker(file, {type: 'module'});
    let next = 0;
    const pending = new Map();
    worker.onmessage = ({data}) => {
      const waiting = pending.get(data.id);
      pending.delete(data.id);
      data.error ? waiting.reject(Error(data.error)) : waiting.resolve(data.ok);
    };
    return (type, extra = {}, transfer = []) => new Promise((resolve, reject) => {
      const id = ++next;
      pending.set(id, {resolve, reject});
      worker.postMessage({id, type, ...extra}, transfer);
    });
  };
  const tts = client('/speech/tts-worker.js');
  const asr = client('/speech/asr-worker.js');
  await tts('load');
  await asr('load');
  const results = {};
  for (const [lang, list] of Object.entries(sentences)) {
    await tts('voice', {lang});
    results[lang] = [];
    for (const text of list) {
      const {audio, rate} = await tts('speak', {text, lang});
      const context = new OfflineAudioContext(1, Math.ceil(audio.length * 16000 / rate), 16000);
      const buffer = context.createBuffer(1, audio.length, rate);
      buffer.copyToChannel(audio, 0);
      const source = context.createBufferSource();
      source.buffer = buffer;
      source.connect(context.destination);
      source.start();
      const pcm = new Float32Array((await context.startRendering()).getChannelData(0));
      const heard = await asr('transcribe', {pcm, lang}, [pcm.buffer]);
      results[lang].push({text, heard: heard.text, seconds: audio.length / rate});
    }
  }
  return results;
}

const words = text => text.normalize('NFD').replace(/\p{M}/gu, '').toLowerCase().replace(/[^a-z0-9 ]+/g, ' ').split(/\s+/).filter(Boolean);
function errorRate(expected, heard) {
  const a = words(expected), b = words(heard);
  const row = Array.from({length: b.length + 1}, (_, j) => j);
  for (let i = 1; i <= a.length; i++) {
    let previous = row[0];
    row[0] = i;
    for (let j = 1; j <= b.length; j++) {
      const kept = row[j];
      row[j] = Math.min(row[j] + 1, row[j - 1] + 1, previous + (a[i - 1] === b[j - 1] ? 0 : 1));
      previous = kept;
    }
  }
  return {errors: row[b.length], words: a.length};
}

const directory = await mkdtemp(join(process.env.TMPDIR ?? tmpdir(), 'voice-roundtrip-'));
const browser = await launchBrowser(directory, 'profile', ['--no-proxy-server']);
const failures = [];
try {
  const page = await browser.open({url: `http://127.0.0.1:${server.address().port}/`, script: '', width: 390});
  const results = await page.afterLoad(`(${roundTrip.toString()})(${JSON.stringify(sentences)})`);
  assert(!results.error, results.error);
  for (const [lang, list] of Object.entries(results)) {
    const total = list.reduce((sum, item) => {
      const {errors, words: count} = errorRate(item.text, item.heard);
      console.log(`${lang}: "${item.text}" -> "${item.heard}" (${errors}/${count} word errors, ${item.seconds.toFixed(1)} s of audio)`);
      return {errors: sum.errors + errors, words: sum.words + count};
    }, {errors: 0, words: 0});
    const rate = total.errors / total.words;
    console.log(`${lang}: word error rate ${(100 * rate).toFixed(1)}% ${rate <= LIMIT ? 'PASS' : 'FAIL'}`);
    if (rate > LIMIT) failures.push(lang);
  }
  assert.deepEqual(page.issues, [], 'no page errors');
  await page.close();
} finally {
  await browser.close();
  server.close();
  await rm(directory, {recursive: true, force: true});
}
assert.deepEqual(failures, [], `voices above ${LIMIT * 100}% word error rate`);
console.log('voice-roundtrip: every voice passed');
