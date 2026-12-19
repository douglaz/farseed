// Speech output: a Piper voice on ONNX Runtime Web, with phonemes from eSpeak NG. eSpeak NG is
// GPL-3.0 and a separate program: it is loaded here, in this worker only, and used through calls
// on text (voice/espeak-ng/SOURCE.md).
import ESpeak from '../voice/espeak-ng/espeak-ng.js';
import {voiceBytes, voiceManifest, voiceUrl} from './assets.js';
import {runtime, serve, session} from './runtime.js';
import {spokenForm} from './spoken.js';

let espeak;
const voices = new Map();

async function loadEspeak() {
  const data = await voiceBytes('espeak-ng/espeak-ng.data');
  const module = await ESpeak({
    locateFile: name => voiceUrl('espeak-ng/' + name),
    getPreloadedPackage: () => data,
  });
  return new module.eSpeakNGWorker();
}

async function loadVoice(lang) {
  if (voices.has(lang)) return voices.get(lang);
  const voice = (await voiceManifest()).voices[lang];
  if (!voice) throw Error(`no voice for ${lang}`);
  const [config, model] = await Promise.all([
    voiceBytes(voice.config).then(bytes => JSON.parse(new TextDecoder().decode(bytes))),
    session(voice.model),
  ]);
  const loaded = {config, model};
  voices.set(lang, loaded);
  return loaded;
}

// Piper expects eSpeak's IPA with the punctuation kept; eSpeak drops it, so each clause is
// phonemized on its own and its punctuation put back.
function phonemes(text, voice) {
  espeak.set_voice(voice);
  return (text.match(/[^.,!?;:]+[.,!?;:]*/g) ?? []).map(part => {
    const mark = (/[.,!?;:]+$/.exec(part) ?? [''])[0].slice(0, 1);
    const ipa = espeak.synthesize_ipa(part.replace(/[.,!?;:]+$/, '')).ipa.replace(/_/g, '').split('\n').filter(Boolean).join(' ');
    return ipa + mark;
  }).join(' ');
}

function ids(text, map) {
  const out = [...map['^'], ...map['_']];
  for (const symbol of text) if (map[symbol]) out.push(...map[symbol], ...map['_']);
  out.push(...map['$']);
  return out;
}

serve({
  async load() {
    await runtime();
    espeak ??= await loadEspeak();
    return [{}];
  },
  async voice({lang}) {
    await loadVoice(lang);
    return [{}];
  },
  async speak({text, lang}) {
    const {config, model} = await loadVoice(lang);
    const ort = await runtime();
    const spoken = spokenForm(String(text).slice(0, 700), lang);
    const sequence = ids(phonemes(spoken, config.espeak.voice), config.phoneme_id_map);
    const {noise_scale: noise, length_scale: length, noise_w: width} = config.inference;
    const out = await model.run({
      input: new ort.Tensor('int64', BigInt64Array.from(sequence, BigInt), [1, sequence.length]),
      input_lengths: new ort.Tensor('int64', BigInt64Array.from([BigInt(sequence.length)]), [1]),
      scales: new ort.Tensor('float32', Float32Array.from([noise, length, width]), [3]),
    });
    const audio = Float32Array.from(out.output.data);
    return [{audio, rate: config.audio.sample_rate}, [audio.buffer]];
  },
});
