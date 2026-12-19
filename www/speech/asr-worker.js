// Speech recognition: Whisper base (8-bit ONNX) on ONNX Runtime Web, in English, Portuguese or
// Spanish. Audio arrives as 16 kHz samples and leaves as text; nothing is sent anywhere.
import {voiceBytes} from './assets.js';
import {runtime, serve, session} from './runtime.js';
import {features, tokenDecoder} from './whisper-audio.js';

// A short prompt of product words (Farseed, Hermes, OpenClaw, SSH, Lightning…) that steers spelling.
const GLOSSARY_PREFIX = [
  50361, 9067, 405, 292, 11, 1658, 29718, 11, 30230, 45605, 11, 1346, 20196, 11, 10984, 11, 21842, 279, 11, 7238, 34, 5901,
  11, 12947, 2303, 15549, 11, 15549, 87, 11, 5130, 328, 13404, 507, 11, 28848, 11, 47919, 11, 262, 1720, 11, 422,
  285, 2404, 11, 46529, 13500, 11, 11751, 51, 6273, 11, 12238, 39, 13,
];
const json = async path => JSON.parse(new TextDecoder().decode(await voiceBytes(path)));
let transcribe;

async function load() {
  const ort = await runtime();
  const [encoder, decoder, config, tokenizer] = await Promise.all([
    session('whisper-base/encoder_model_quantized.onnx'), session('whisper-base/decoder_model_merged_quantized.onnx'),
    json('whisper-base/generation_config.json'), json('whisper-base/tokenizer.json'),
  ]);
  const decode = tokenDecoder(tokenizer.model.vocab);
  const suppress = new Set(config.suppress_tokens);
  const beginSuppress = new Set(config.begin_suppress_tokens);
  const cacheNames = decoder.inputNames.filter(name => name.startsWith('past_key_values.'));
  const empty = new ort.Tensor('float32', new Float32Array(), [1, 8, 0, 64]);
  const languageIds = Object.fromEntries(['pt', 'en', 'es'].map(lang => [lang, config.lang_to_id[`<|${lang}|>`]]));
  const int64 = ids => new ort.Tensor('int64', BigInt64Array.from(ids, BigInt), [1, ids.length]);
  return async (pcm, language) => {
    const {last_hidden_state: hidden} = await encoder.run({input_features: new ort.Tensor('float32', features(pcm), [1, 80, 3000])});
    const past = Object.fromEntries(cacheNames.map(name => [name, empty]));
    let useCache = false;
    const step = async ids => {
      const out = await decoder.run({input_ids: int64(ids), encoder_hidden_states: hidden,
        use_cache_branch: new ort.Tensor('bool', Uint8Array.of(Number(useCache)), [1]), ...past});
      for (const name of cacheNames) {
        if (!useCache || name.includes('.decoder.')) past[name] = out[name.replace('past_key_values.', 'present.')];
      }
      useCache = true;
      return out.logits.data.subarray((ids.length - 1) * out.logits.dims[2]);
    };
    let logits = await step([...GLOSSARY_PREFIX, config.decoder_start_token_id, languageIds[language] ?? languageIds.en,
      config.task_to_id.transcribe, config.no_timestamps_token_id]);
    const ids = [];
    for (let i = 0; i < 100; i++) {
      let best = config.eos_token_id;
      let score = -Infinity;
      for (let id = 0; id <= config.eos_token_id; id++) {
        if (logits[id] > score && !suppress.has(id) && (i || !beginSuppress.has(id))) { best = id; score = logits[id]; }
      }
      if (best === config.eos_token_id) break;
      ids.push(best);
      logits = await step([best]);
    }
    return decode(ids);
  };
}

serve({
  async load() {
    transcribe ??= await load();
    return [{}];
  },
  async transcribe({pcm, lang}) {
    return [{text: await transcribe(pcm, lang)}];
  },
});
