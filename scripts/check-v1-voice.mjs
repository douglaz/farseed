// The AI gate as the first screen, and the voice: the real page at 390x844 against the lab stack
// (reproduce-local.sh serve --live-www --credit), its synthetic credit and its HTTPS stand-in
// model. Asset fetches are counted from the lab server's own request log, which sees the requests
// the speech workers make. 0 sat, no internet, loopback only.
//
// Credit vault: the gate (one card, two choices of 44 px or more, who pays, the price from the
// deployment's credit amount and no figure without a valid one, the "I already have a server" link
// in EN, PT and ES); boot fetches
// no voice file; Listen loads speech output only; credit -> invoice -> paid -> the AI asks its
// opening question; the first microphone tap loads speech recognition; a typed turn answered
// through the worker; a proposed action waits for a tap; a secret-shaped turn never reaches the
// model; spent credit returns to the gate with the conversation kept and no new invoice, and more
// credit continues it; lock clears it, and unlock with credit opens the conversation again.
//
// Own-AI vault: the link reaches pairing with no invoice and no model call; http:// is refused
// with the HTTPS proxy hint; the HTTPS stand-in turns on; a silent endpoint returns to the gate;
// lock from the AI returns to the gate; a vault with a saved server and no AI unlocks on Home.
// Usage: node scripts/check-v1-voice.mjs (web shell, after python3 scripts/voice_assets.py).
import assert from 'node:assert/strict';
import {once} from 'node:events';
import {existsSync} from 'node:fs';
import {mkdtemp, readFile, rm} from 'node:fs/promises';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {serveBrowserHarness} from './serve-browser.mjs';

const root = fileURLToPath(new URL('..', import.meta.url));
const {CHROME, TMPDIR} = process.env;
assert(CHROME && TMPDIR, 'enter the web development shell with a temporary directory');
assert(existsSync(join(root, 'dist/voice/manifest.json')), 'place the voice files first: python3 scripts/voice_assets.py');
const scratch = await mkdtemp(join(TMPDIR, 'v1-voice-'));
const children = new Set();
const {startServe, stopServe, browserFor} = serveBrowserHarness(root, scratch, children);
const passphrase = 'voice gate passphrase';
let serve;
const pages = [];

// What the lab server saw: voice files by path, and the model's conversation requests.
const voiceRequests = () => serve.lines.filter(line => line.startsWith('Fixture voice request GET /voice/'))
  .map(line => line.split(' ')[4]);
const fetched = prefix => voiceRequests().filter(path => path.startsWith('/voice/' + prefix));
const times = file => voiceRequests().filter(path => path === '/voice/' + file).length;
const conversations = () => serve.lines.filter(line => line.startsWith('Fixture conversation request '));
const settle = page => page.evaluate("fetch('/fixture-credit-payment', {method: 'POST', redirect: 'error'}).then(r => r.status)");
const script = (page, replies) => page.evaluate(`fetch('/fixture-conversation-script', {method: 'POST', redirect: 'error',
  headers: {'Content-Type': 'application/json'}, body: ${JSON.stringify(JSON.stringify({version: 1, replies}))}}).then(r => r.status)`);

// The browser's microphone request under this check's control. Each start waits here until the check
// lets it succeed, with a real audio track, or fail.
const holdMicrophone = page => page.invoke(() => {
  window.micRequests = [];
  // The engine makes this node when a recording starts.
  window.recordings = 0;
  window.AudioWorkletNode = class extends AudioWorkletNode {
    constructor(...options) { super(...options); recordings++; }
  };
  navigator.mediaDevices.getUserMedia = () => new Promise((resolve, reject) => micRequests.push({resolve, reject}));
});
const startMicrophone = async page => {
  const index = await page.evaluate('micRequests.length');
  await page.tap('#v1-mic');
  await page.wait(`micRequests.length === ${index + 1}`);
  return index;
};
const answerMicrophone = (page, index, granted) => page.invoke(async (index, granted) => {
  const request = micRequests[index];
  if (granted) {
    const stream = new AudioContext().createMediaStreamDestination().stream;
    request.track = stream.getTracks()[0];
    request.resolve(stream);
  } else request.reject(new DOMException('Requested device not found', 'NotFoundError'));
  // Long enough for a start that was not cancelled to reach the recorder or the status line.
  await new Promise(done => setTimeout(done, 300));
}, index, granted);
const trackState = (page, index) => page.evaluate(`micRequests[${index}].track.readyState`);

// Each way of turning the microphone off while its start is pending, then a late success and a late failure.
async function checkCancelledStarts(chat) {
  const {page} = chat;
  await holdMicrophone(page);
  const requests = () => page.evaluate('micRequests.length');
  const start = () => startMicrophone(page);
  const click = selector => () => page.invoke(selector => document.querySelector(selector).click(), selector);
  const problems = [];
  for (const [name, cancel, back] of [
    ['Stop', click('#v1-stop')],
    ['Dismiss', click('#v1-proposal-dismiss')],
    ['leaving the chat', click('#v1-chat-typed'), async () => { await page.tap('#v1-open-ai'); await page.screen('ai-chat'); }],
    ['a second microphone tap', click('#v1-mic')],
  ]) {
    for (const granted of [true, false]) {
      const index = await start();
      await cancel();
      const before = await chat.text('#v1-chat-status');
      const label = `${name}, then a late ${granted ? 'success' : 'failure'}`;
      if (before !== '') problems.push(`${label}: the status line kept ${JSON.stringify(before)}`);
      await page.invoke(() => { document.querySelector('#v1-chat-status').textContent = 'kept'; });
      await answerMicrophone(page, index, granted);
      if (granted && await trackState(page, index) !== 'ended') problems.push(`${label}: the microphone stayed on`);
      const after = await chat.text('#v1-chat-status');
      if (after !== 'kept') problems.push(`${label}: the status line became ${JSON.stringify(after)}`);
      if (await requests() !== index + 1) problems.push(`${label}: the microphone was asked for again`);
      await page.invoke(() => {
        document.querySelector('#v1-stop').click();
        document.querySelector('#v1-chat-status').textContent = '';
      });
      await back?.();
    }
  }
  assert.deepEqual(problems, [], 'a cancelled microphone start stays cancelled');

  // A start nobody cancelled still records, and its own failure is still shown.
  const kept = await start();
  await answerMicrophone(page, kept, true);
  assert.equal(await trackState(page, kept), 'live', 'an uncancelled start records');
  assert.equal(await chat.text('#v1-mic'), 'Stop');
  await page.tap('#v1-stop');
  assert.equal(await trackState(page, kept), 'ended', 'Stop ends the recording');
  assert.equal(await chat.text('#v1-mic'), 'Speak');
  // The second tap ends a recording with no speech in it, and its note goes too.
  const recordings = await page.evaluate('recordings');
  await answerMicrophone(page, await start(), true);
  await page.wait(`recordings === ${recordings + 1}`);
  assert.match(await chat.text('#v1-chat-status'), /^Listening/);
  await page.tap('#v1-mic');
  await page.wait("document.querySelector('#v1-mic').textContent === 'Speak'");
  assert.equal(await chat.text('#v1-chat-status'), '', 'an ended recording takes its note along');
  await answerMicrophone(page, await start(), false);
  assert.equal(await chat.text('#v1-chat-status'), 'The microphone is unavailable. You can type instead.');
}

async function open(name) {
  const page = await browserFor(serve, join(scratch, name), {captureIssues: true, flags: ['--autoplay-policy=no-user-gesture-required']});
  pages.push(page);
  const cdp = (method, params = {}) => page.call(method, params, page.sessionId);
  await cdp('Emulation.setDeviceMetricsOverride', {width: 390, height: 844, deviceScaleFactor: 1, mobile: true});
  // The messages behind any uncaught page error, for the failure report.
  await cdp('Page.addScriptToEvaluateOnNewDocument', {source: `window.pageErrors = [];
    addEventListener('error', event => pageErrors.push(String(event.message)));
    addEventListener('unhandledrejection', event => pageErrors.push('rejection: ' + String(event.reason?.stack ?? event.reason)));`});
  await cdp('Page.navigate', {url: serve.addresses.page + '/'});
  await page.wait("reports.at(-1)?.store_state === 'none' && !document.querySelector('#tau-store').inert", 90000);
  const enter = (selector, value) => page.invoke((selector, value) => {
    const field = document.querySelector(selector);
    field.value = value;
    field.dispatchEvent(new Event('input', {bubbles: true}));
  }, selector, value);
  const visible = selector => page.invoke(selector => document.querySelector(selector)?.checkVisibility() ?? false, selector);
  const text = selector => page.invoke(selector => document.querySelector(selector)?.textContent ?? '', selector);
  const transcript = () => page.invoke(() => [...document.querySelectorAll('#v1-transcript li')].map(li => [li.className, li.textContent]));
  const say = async value => {
    await enter('#v1-text', value);
    await page.invoke(() => document.querySelector('#v1-text-form').requestSubmit());
  };
  const unlock = async () => {
    await page.screen('vault-unlock');
    await enter('#tau-passphrase', passphrase);
    await page.tap('#tau-unlock');
  };
  await page.tap('#welcome-start');
  await enter('#tau-passphrase', passphrase);
  await enter('#tau-confirm', passphrase);
  await page.tap('#tau-create');
  await page.tap('#tau-seed-backup-answer');
  await page.tap('#tau-seed-backup-skip');
  return {page, cdp, enter, visible, text, transcript, say, unlock};
}

try {
  serve = await startServe(['--live-www', '--credit']);
  const price = serve.settings.topup_sat;

  // ---- The own-AI vault --------------------------------------------------------------------------
  const b = await open('own');
  await b.page.screen('home');
  await b.page.tap('#v1-open-ai');
  await b.page.screen('ai-gate');
  const calls = conversations().length;
  await b.page.tap('#v1-have-server');
  await b.page.screen('pair-connect');
  assert.equal((await b.page.report()).credit?.invoices?.length ?? 0, 0, 'no invoice on the free path');
  assert.equal(conversations().length, calls, 'no model call on the free path');
  await b.page.tap('#m4-back');
  await b.page.screen('ai-gate');
  await b.page.tap('#v1-choose-own');
  await b.page.screen('ai-own');
  const own = (endpoint, key) => b.page.invoke((endpoint, key) => {
    document.querySelector('#tau-poc-endpoint').value = endpoint;
    document.querySelector('#tau-poc-model').value = 'fixture-a';
    document.querySelector('#tau-poc-key').value = key;
    document.querySelector('#tau-poc-inference-form').requestSubmit();
  }, endpoint, key);
  await own('http://127.0.0.1:11434/v1/chat/completions', 'local-server-no-key');
  assert.match(await b.text('#tau-step-credit-error'), /tailscale serve https \/ http:\/\/127\.0\.0\.1:11434/);
  assert(await b.visible('#v1-own-hint'));
  assert.equal(await b.page.evaluate("document.querySelector('#tau-poc-key').value"), '', 'the key field was cleared');
  assert.equal((await b.page.report()).poc_configuration?.key_set ?? false, false, 'nothing was configured');
  await b.page.screen('ai-own');
  assert.equal(await script(b.page, [{refuse: 'key'}]), 200);
  await own(serve.settings.chat_endpoint, serve.inference);
  await b.page.wait("document.querySelector('#tau-step-credit-error').textContent.startsWith('Your AI answered but refused')");
  await b.page.screen('ai-own');
  assert.equal(await script(b.page, [{speak: 'Your own AI is on. What do you want to set up?'}, {refuse: 'down'}]), 200);
  await own(serve.settings.chat_endpoint, serve.inference);
  await b.page.screen('ai-chat');
  await b.page.wait("document.querySelectorAll('#v1-transcript li.assistant').length === 1");
  assert.equal(await b.text('#v1-chat-source'), 'Using your own AI.');
  assert.match(conversations().at(-1), /with the synthetic inference key: "\[The user has just turned on the AI\./);
  console.log('PASS own AI: http:// refused with the proxy hint, a 403 named as a refusal, HTTPS turned on after its connection test');

  await b.say('Can you check my servers?');
  await b.page.screen('ai-gate');
  assert.match(await b.text('#v1-gate-status'), /^Your AI isn’t answering\./);
  assert.equal((await b.page.report()).credit?.invoices?.length ?? 0, 0, 'no invoice');
  await b.page.invoke(() => {
    document.querySelector('#v1-listen').click();
    document.querySelector('#tau-lock').click();
  });
  await b.page.screen('vault-unlock');
  assert.equal(await b.page.evaluate('document.body.dataset.speech'), undefined);
  assert.deepEqual(voiceRequests(), [], 'a lock during startup prevented voice fetches');
  await b.unlock();
  await b.page.screen('home');
  console.log('PASS own AI lost: gate with the plain message; after a lock the vault opens on Home');

  // A vault with a saved server and no AI unlocks on Home too: rent one with the lab's provider.
  await b.page.tap('#m2-new');
  await b.page.screen('rent-server');
  await b.page.wait("reports.at(-1)?.provider_catalogue && document.querySelector('#tau-provider-selection-form').checkVisibility()");
  await b.page.tap('#m4-offer-cards button:not(:disabled)');
  await b.page.invoke(() => {
    const image = document.querySelector('#tau-provider-image');
    image.value = [...image.options].find(option => option.value && !option.disabled).value;
    image.dispatchEvent(new Event('input', {bubbles: true}));
  });
  const providerTap = async selector => { await new Promise(done => setTimeout(done, 1100)); await b.page.tap(selector); };
  await providerTap('#tau-provider-selection-form button[type=submit]');
  await b.page.screen('rent-confirm');
  await b.enter('#tau-provider-machine', 'machine-v');
  await b.page.tap('#tau-provider-approve-charge');
  await b.page.tap('#tau-provider-approve-access');
  await providerTap('#tau-provider-approval-form button[type=submit]');
  await b.page.screen('rent-pay');
  await b.page.wait("reports.at(-1)?.procurement?.phase === 'initial_invoice'");
  await providerTap('#tau-provider-invoice');
  await b.page.wait('reports.at(-1)?.procurement?.payment?.data?.lightning');
  await b.page.tap('#fixture-pay');
  await b.page.screen('installing');
  await b.page.wait("reports.at(-1)?.poc_targets?.some(target => target.machine === 'machine-v')");
  await b.page.tap('#m4-back');
  await b.page.screen('home');
  await b.page.tap('#tau-lock');
  await b.unlock();
  await b.page.screen('home');
  assert(await b.visible('#v1-open-ai'), 'the AI is one tap away');
  await b.page.tap('#v1-open-ai');
  await b.page.screen('ai-gate');
  assert.deepEqual(b.page.issues, [], `no console, CSP, browser or uncaught page errors (own-AI vault): ${await b.page.evaluate('JSON.stringify(pageErrors)')}`);
  console.log('PASS saved server and no AI: unlock lands on Home, the gate one tap away');
  // ---- The credit vault --------------------------------------------------------------------------
  const a = await open('credit');
  const {page} = a;
  const earlier = conversations().length;
  await page.screen('home');
  await page.tap('#v1-open-ai');
  await page.screen('ai-gate');
  const gate = await page.invoke(() => {
    const shown = node => node.checkVisibility();
    const cards = [...document.querySelectorAll('.gate-card, .action-card, .step')].filter(shown);
    const choices = [...document.querySelectorAll('#tau-poc button.choice')].filter(shown);
    const inputs = [...document.querySelectorAll('#tau-poc textarea, #tau-poc input')].filter(shown);
    return {cards: cards.map(node => node.id), choices: choices.map(node => [node.id, node.getBoundingClientRect().height]),
      inputs: inputs.length, mic: shown(document.querySelector('#v1-mic')), intro: document.querySelector('#v1-gate-intro').textContent,
      whoPays: document.querySelector('#v1-who-pays').textContent, note: document.querySelector('#v1-credit-note').textContent,
      link: shown(document.querySelector('#v1-have-server')) && document.querySelector('#v1-have-server').textContent};
  });
  assert.deepEqual(gate.cards, ['v1-gate'], 'the gate is one card');
  assert.deepEqual(gate.choices.map(([id]) => id), ['v1-choose-credit', 'v1-choose-own'], 'two choices');
  assert(gate.choices.every(([, height]) => height >= 44), `choices are 44 px or taller: ${JSON.stringify(gate.choices)}`);
  assert.equal(gate.inputs, 0, 'no text box before an AI is active');
  assert.equal(gate.mic, false, 'no microphone before an AI is active');
  assert.match(gate.intro, /once you approve it/);
  assert.match(gate.intro, /standard setup also work without one/);
  assert.match(gate.intro, /Nothing is charged without your tap/);
  assert.match(gate.whoPays, /^Who pays: you/);
  assert(gate.note.includes(`${price.toLocaleString('en-US')} sats`), `the price is the deployment's credit amount: ${gate.note}`);
  assert.equal(gate.link, 'I already have a server');
  for (const [lang, link] of [['pt', 'Já tenho um servidor'], ['es', 'Ya tengo un servidor'], ['en', 'I already have a server']]) {
    await page.invoke(lang => {
      const select = document.querySelector('#v1-language');
      select.value = lang;
      select.dispatchEvent(new Event('change', {bubbles: true}));
    }, lang);
    assert.equal(await a.text('#v1-have-server'), link, `the link in ${lang}`);
  }
  // Without a valid credit amount the gate shows no figure, only that the invoice states the price.
  const gateWith = (amount, lang) => page.invoke((amount, lang) => {
    document.querySelector('#tau-credit-amount').value = amount;
    const select = document.querySelector('#v1-language');
    select.value = lang;
    select.dispatchEvent(new Event('change', {bubbles: true}));
    return [document.querySelector('#v1-credit-note').textContent, document.querySelector('#v1-gate-price').value];
  }, amount, lang);
  for (const amount of ['', '0', '-5']) {
    for (const [lang, phrase] of [['en', /the invoice shows the price/], ['pt', /a fatura mostra o preço/], ['es', /la factura muestra el precio/]]) {
      const [note, value] = await gateWith(amount, lang);
      assert.match(note, phrase, `the ${lang} note without a valid amount (${JSON.stringify(amount)}): ${note}`);
      assert.doesNotMatch(note, /\d/, `no figure on the ${lang} gate without a valid amount (${JSON.stringify(amount)}): ${note}`);
      assert.equal(value, '', `no figure recorded without a valid amount (${JSON.stringify(amount)})`);
    }
  }
  const [restored, restoredValue] = await gateWith(String(price), 'en');
  assert(restored.includes(`${price.toLocaleString('en-US')} sats`), `the price returns with the credit amount: ${restored}`);
  assert.equal(restoredValue, String(price));
  assert.deepEqual(voiceRequests(), [], 'boot fetched no voice file');
  assert.equal(conversations().length, earlier, 'no model call before an AI is active');
  console.log('PASS gate: one card, two choices, who pays, price, link in EN/PT/ES, no voice fetch at boot');

  // Stop before the speech module is there: no voice is loaded when it arrives.
  assert.equal(await page.invoke(async () => {
    document.querySelector('#v1-listen').click();
    document.querySelector('#v1-stop').click();
    await import('/speech/engine.js');
    await new Promise(done => setTimeout(done, 100));
    return document.body.dataset.speech ?? '';
  }), '', 'Stop during the module load ends that Listen');

  // Listen loads speech output only: the runtime, eSpeak NG and the English voice.
  await page.tap('#v1-listen');
  await page.wait("document.body.dataset.speech === 'ready' || document.body.dataset.speech === 'failed'", 180000);
  assert.equal(await page.evaluate('document.body.dataset.speech'), 'ready', await a.text('#v1-gate-status'));
  assert(times('ort/ort-wasm-simd-threaded.wasm') === 1 && times('espeak-ng/espeak-ng.data') === 1, 'speech runtime fetched once');
  assert(times('piper/en_US-ljspeech-medium.onnx') === 1, 'the English voice fetched once');
  assert.deepEqual([fetched('piper/pt_BR'), fetched('piper/es_ES'), fetched('whisper-base')], [[], [], []], 'nothing else fetched');
  // A message that arrives while the voice loads stays. Only promise callbacks run between the tap and
  // the message, so the load cannot end first.
  await page.invoke(async () => {
    document.body.dataset.speech = 'waiting';
    document.querySelector('#v1-listen').click();
    for (let turn = 0; turn < 50; turn++) await null;
    document.querySelector('#v1-chat-status').textContent = 'kept';
  });
  await page.wait("document.body.dataset.speech !== 'waiting'", 180000);
  assert.equal(await page.evaluate('document.body.dataset.speech'), 'ready');
  assert.equal(await a.text('#v1-chat-status'), 'kept', 'the end of a voice load clears only its own message');
  // Stop while the voice loads: nothing is spoken when the load ends.
  const spoken = await page.invoke(async () => {
    document.querySelector('#v1-chat-status').textContent = '';
    window.spoken = 0;
    const post = Worker.prototype.postMessage;
    Worker.prototype.postMessage = function (message, ...rest) {
      if (message?.type === 'speak') window.spoken++;
      return post.call(this, message, ...rest);
    };
    document.body.dataset.speech = 'waiting';
    document.querySelector('#v1-listen').click();
    for (let turn = 0; turn < 50; turn++) await null;
    document.querySelector('#v1-stop').click();
    return window.spoken;
  });
  await page.wait("document.body.dataset.speech !== 'waiting'", 180000);
  assert.equal(await page.evaluate('document.body.dataset.speech'), 'ready');
  assert.deepEqual([spoken, await page.evaluate('window.spoken')], [0, 0], 'Stop during a voice load keeps it silent');
  for (const [lang, model] of [['pt', 'pt_BR-faber-medium'], ['es', 'es_ES-davefx-medium']]) {
    await page.invoke(lang => {
      const select = document.querySelector('#v1-language');
      select.value = lang;
      select.dispatchEvent(new Event('change', {bubbles: true}));
    }, lang);
    const count = fetched('piper/').length;
    await page.tap('#v1-listen');
    const file = `piper/${model}.onnx`;
    // The server sees worker fetches that the page's resource timeline omits.
    for (let attempt = 0; attempt < 300 && !times(file); attempt++) {
      await new Promise(resolve => setTimeout(resolve, 100));
    }
    assert.equal(times(file), 1, `Listen fetched the ${lang} model`);
    assert(fetched('piper/').slice(count).every(path => path.startsWith(`/voice/piper/${model}.`)));
    assert.deepEqual(fetched('whisper-base'), [], 'Listen never requests recognition');
  }
  await page.invoke(() => {
    const select = document.querySelector('#v1-language');
    select.value = 'en';
    select.dispatchEvent(new Event('change', {bubbles: true}));
  });
  console.log('PASS listen: each language fetched just its own voice and no recognition');
  const manifest = JSON.parse(await readFile(join(root, 'dist/voice/manifest.json')));
  const source = manifest.files.find(file => file.path === 'espeak-ng/corresponding-source.tar.gz');
  assert(source, 'Corresponding Source is pinned in the served manifest');
  const sourceHash = await page.invoke(async path => {
    const response = await fetch('/voice/' + path);
    if (!response.ok) return response.status;
    const digest = await crypto.subtle.digest('SHA-256', await response.arrayBuffer());
    return [...new Uint8Array(digest)].map(byte => byte.toString(16).padStart(2, '0')).join('');
  }, source.path);
  assert.equal(sourceHash, source.sha256, 'the pinned source archive is downloadable from the app origin');


  // Prepaid credit: invoice, payment, and the AI's opening question.
  assert.equal(await script(page, [{speak: 'AI active. What do you want to set up?'},
    {speak: 'A new server, then. Review the choices when you are ready.', proposed_action: 'rent_server',
      card_payload: {region: 'Europe', image: 'Debian 12', tools: ['hermes']}}]), 200);
  await page.tap('#v1-choose-credit');
  await page.screen('ai-credit');
  await page.tap('#tau-credit-invoice');
  await page.wait("document.querySelector('#tau-credit-invoices .invoice-qr')?.checkVisibility()");
  assert.equal(await settle(page), 200);
  await page.invoke(() => document.querySelector('#tau-credit-check')?.checkVisibility() && document.querySelector('#tau-credit-check').click());
  await page.screen('ai-chat');
  await page.wait("document.querySelectorAll('#v1-transcript li.assistant').length === 1");
  assert.deepEqual(await a.transcript(), [['assistant', 'AI active. What do you want to set up?']]);
  assert.match(conversations()[earlier], / with the credit account key: "\[The user has just turned on the AI\./, 'the opening turn used the worker-held credit');
  assert(await a.visible('#v1-mic') && await a.visible('#v1-text'), 'mic and text box after activation');
  assert.equal(await a.text('#v1-chat-source'), 'Using your prepaid AI credit.');
  const invoices = async () => (await page.report()).credit?.invoices?.length ?? 0;
  assert.equal(await invoices(), 1);
  console.log('PASS credit: invoice, payment, opening question through the worker');

  // The first microphone tap loads speech recognition.
  assert.deepEqual(fetched('whisper-base'), [], 'no recognition before the mic tap');
  await page.tap('#v1-mic');
  await page.wait("document.body.dataset.recognition === 'ready' || document.body.dataset.recognition === 'failed'", 180000);
  assert.equal(await page.evaluate('document.body.dataset.recognition'), 'ready');
  assert.equal(times('whisper-base/encoder_model_quantized.onnx'), 1, 'recognition fetched on the mic tap');
  await page.invoke(() => document.querySelector('#v1-stop').click());
  console.log('PASS mic: recognition loads on the first tap after activation');

  const longTurn = 'é'.repeat(800);
  await a.say(longTurn);
  assert.equal(await a.text('#v1-chat-status'), 'That message is too long. Shorten it and try again.');
  assert.equal(await page.evaluate("document.querySelector('#v1-text').value"), longTurn);
  assert.equal(conversations().length, earlier + 1, 'the over-limit draft was kept locally');

  await checkCancelledStarts(a);
  console.log('PASS cancelled microphone start: Stop, Dismiss, leaving and a second tap, with a late success and a late failure');

  // A typed turn, and a proposed action that waits for a tap.
  await a.say('I want to rent a server');
  await page.wait("document.querySelectorAll('#v1-transcript li').length === 3");
  assert.equal(conversations().length, earlier + 2);
  assert(await a.visible('#v1-proposal'), 'the proposal card is shown');
  assert.equal(await a.text('#v1-proposal-title'), 'Choose a new server');
  await page.screen('ai-chat');
  assert.equal((await page.report()).procurement?.phase ?? null, null, 'nothing was ordered');
  await page.tap('#v1-proposal-open');
  await page.screen('rent-server');
  await page.tap('#m4-back');
  await page.screen('ai-chat');
  console.log('PASS typed turn and proposal: answered through the worker, acts only on a tap');

  // A secret-shaped turn is dropped before it is sent or kept.
  const before = conversations().length;
  await a.say('my password is correct-horse-battery-staple');
  assert(await a.visible('#v1-masked'), 'the protected field is offered');
  assert.equal(await page.evaluate("document.querySelector('#v1-text').value"), '');
  assert.equal(conversations().length, before, 'the secret never reached the model');
  assert(!(await a.transcript()).some(([, line]) => line.includes('correct-horse')), 'nor the transcript');
  console.log('PASS secret guard');

  // Spent credit: back to the gate, the conversation kept, no invoice created.
  assert.equal(await script(page, [{refuse: 'credit'}, {speak: 'Welcome back. Which region do you prefer?'}]), 200);
  await a.say('Europe, please');
  await page.screen('ai-gate');
  assert.match(await a.text('#v1-gate-status'), /^Your AI credit ran out\./);
  assert.equal(await invoices(), 1, 'no invoice was created by itself');
  const kept = await a.transcript();
  assert.deepEqual([kept.length, kept.at(-1)], [4, ['user', 'Europe, please']], 'the conversation is kept, with the unanswered line last');
  await page.tap('#v1-choose-credit');
  await page.screen('ai-credit');
  await page.tap('#tau-credit-invoice');
  await page.wait('reports.at(-1)?.credit?.invoices?.length === 2');
  assert.equal(await settle(page), 200);
  await page.invoke(() => document.querySelector('#tau-credit-check')?.checkVisibility() && document.querySelector('#tau-credit-check').click());
  await page.screen('ai-chat');
  await page.wait("document.querySelectorAll('#v1-transcript li').length === 5");
  assert.deepEqual((await a.transcript()).slice(3), [['user', 'Europe, please'], ['assistant', 'Welcome back. Which region do you prefer?']]);
  console.log('PASS spent credit: gate with the plain message, conversation kept, continued after more credit');

  // Lock clears the conversation; unlock with credit goes straight to the AI, which asks again.
  assert.equal(await script(page, [{speak: 'Welcome back. What do you want to set up?'}]), 200);
  // A microphone start is pending when the lock comes.
  const locked = await startMicrophone(page);
  await page.tap('#tau-lock');
  await page.screen('vault-unlock');
  assert.deepEqual(await a.transcript(), [], 'lock cleared the conversation');
  await answerMicrophone(page, locked, true);
  assert.equal(await trackState(page, locked), 'ended', 'a microphone that arrives after the lock is stopped');
  assert.equal(await a.text('#v1-chat-status'), '', 'nothing is written after the lock');
  await a.unlock();
  await page.screen('ai-chat');
  await page.wait("document.querySelectorAll('#v1-transcript li.assistant').length === 1");
  assert.deepEqual(await a.transcript(), [['assistant', 'Welcome back. What do you want to set up?']]);
  // The chat names saved servers above the conversation; this vault has none, so nothing stands there.
  assert(!await a.visible('#m4-chat-servers'), 'no server line without a server');

  // Stop while the speech code, then speech recognition, is still loading: the microphone is never asked for.
  await page.invoke(() => {
    document.querySelector('#v1-mic').click();
    document.querySelector('#v1-stop').click();
  });
  await new Promise(done => setTimeout(done, 300));
  assert.equal(await page.evaluate('document.body.dataset.recognition'), undefined, 'Stop came before recognition was loaded');
  await page.tap('#v1-mic');
  await page.wait("document.body.dataset.recognition === 'loading'");
  await page.tap('#v1-stop');
  await page.wait("document.body.dataset.recognition === 'ready'", 180000);
  await new Promise(done => setTimeout(done, 300));
  assert.equal(await page.evaluate('micRequests.length'), locked + 1, 'Stop during loading cancelled the start');
  assert.equal(await a.text('#v1-chat-status'), '');
  const failing = await startMicrophone(page);
  await page.tap('#tau-lock');
  await page.screen('vault-unlock');
  await answerMicrophone(page, failing, false);
  assert.equal(await a.text('#v1-chat-status'), '', 'a late failure writes nothing after the lock');
  console.log('PASS cancelled microphone start: lock, and Stop while recognition loads');
  assert.deepEqual(page.issues, [], `no console, CSP, browser or uncaught page errors (credit vault): ${await page.evaluate('JSON.stringify(pageErrors)')}`);
  console.log('PASS lock and unlock with credit: no gate, a fresh opening question');

  console.log('check-v1-voice: passed');
} finally {
  try {
    for (const page of pages) await page.close();
    if (serve) assert.equal((await stopServe(serve)).code, 130, 'fixture shutdown');
  } finally {
    for (const child of children) {
      if (child.exitCode === null && child.signalCode === null) {
        const exited = once(child, 'exit');
        child.kill('SIGTERM');
        await exited;
      }
    }
    await rm(scratch, {recursive: true, force: true});
  }
}
