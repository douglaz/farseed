// Speech on this device, loaded only on a tap: speech output (Piper voices with eSpeak NG
// phonemes) on the first Listen, speech recognition (Whisper base) on the first microphone tap.
// Both run in their own module workers from this origin; the harness worker never sees them, and
// audio never leaves the device.
class WorkerClient {
  constructor(file, onEvent) {
    this.worker = new Worker(new URL(file, import.meta.url), {type: 'module'});
    this.next = 0;
    this.pending = new Map();
    this.worker.onmessage = ({data}) => {
      if (data.event) { onEvent(data); return; }
      const waiting = this.pending.get(data.id);
      this.pending.delete(data.id);
      if (data.error) waiting?.reject(new Error(data.error));
      else waiting?.resolve(data.ok);
    };
    this.worker.onerror = event => {
      event.preventDefault();
      this.fail(new Error('the speech worker stopped'));
    };
  }
  call(type, extra = {}, transfer = []) {
    const id = ++this.next;
    return new Promise((resolve, reject) => {
      this.pending.set(id, {resolve, reject});
      this.worker.postMessage({id, type, ...extra}, transfer);
    });
  }
  fail(error) {
    for (const waiting of this.pending.values()) waiting.reject(error);
    this.pending.clear();
  }
  terminate() {
    this.worker.terminate();
    this.fail(new Error('stopped'));
  }
}

// 16 kHz mono for Whisper, from whatever rate the microphone gives.
async function resample(chunks, rate) {
  const merged = new Float32Array(chunks.reduce((sum, chunk) => sum + chunk.length, 0));
  let offset = 0;
  for (const chunk of chunks) { merged.set(chunk, offset); offset += chunk.length; }
  if (!merged.length || rate === 16000) return merged;
  const context = new OfflineAudioContext(1, Math.max(1, Math.ceil(merged.length * 16000 / rate)), 16000);
  const buffer = context.createBuffer(1, merged.length, rate);
  buffer.copyToChannel(merged, 0);
  const source = context.createBufferSource();
  source.buffer = buffer;
  source.connect(context.destination);
  source.start();
  return new Float32Array((await context.startRendering()).getChannelData(0));
}

const MAX_SECONDS = 28;
const SILENCE_SECONDS = 1.4;

export function createVoice({lang, onText, onChange}) {
  let language = lang;
  let tts = null;
  let ttsLoading = null;
  let asr = null;
  let asrLoading = null;
  let context = null;
  let worklet = null;
  let disposed = false;
  let mic = null;
  let openingStream = null;
  let speechEpoch = 0;
  let micEpoch = 0;
  let playing = null;
  const state = {ttsReady: false, recording: false, transcribing: false};
  const changed = () => onChange?.();
  const audio = () => (context ??= new AudioContext());


  function stopSpeech() {
    speechEpoch++;
    if (playing) {
      try { playing.stop(); } catch { /* Already stopped. */ }
      playing = null;
    }
  }

  async function play(samples, rate, epoch) {
    const output = audio();
    await output.resume();
    if (epoch !== speechEpoch) return;
    const buffer = output.createBuffer(1, samples.length, rate);
    buffer.copyToChannel(samples, 0);
    const source = output.createBufferSource();
    source.buffer = buffer;
    source.connect(output.destination);
    playing = source;
    await new Promise(resolve => {
      source.onended = resolve;
      source.start();
    });
    if (playing === source) playing = null;
  }

  async function finishMic(submit) {
    const current = mic;
    const epoch = ++micEpoch;
    mic = null;
    openingStream?.getTracks().forEach(track => track.stop());
    openingStream = null;
    state.recording = state.transcribing = false;
    changed();
    if (!current) return;
    current.stream.getTracks().forEach(track => track.stop());
    current.source.disconnect();
    current.node.disconnect();
    current.sink.disconnect();
    current.node.port.close();
    if (!submit || !current.heard) return;
    const pcm = await resample(current.chunks, audio().sampleRate);
    if (epoch !== micEpoch || pcm.length < 4000) return;
    state.transcribing = true;
    changed();
    try {
      const result = await asr.call('transcribe', {pcm, lang: current.lang}, [pcm.buffer]);
      if (epoch === micEpoch && result.text) onText(result.text);
    } finally {
      if (epoch === micEpoch) { state.transcribing = false; changed(); }
    }
  }

  return {
    get ttsReady() { return state.ttsReady; },
    get recording() { return state.recording; },
    get transcribing() { return state.transcribing; },
    setLanguage(next) { language = next; },
    // Speech output: the runtime, eSpeak NG and the chosen language's voice.
    async loadTts(next = language) {
      language = next;
      if (disposed) return;
      if (!ttsLoading) {
        const client = tts = new WorkerClient('./tts-worker.js', () => {});
        ttsLoading = client.call('load').catch(error => {
          client.terminate();
          tts = ttsLoading = null;
          throw error;
        });
      }
      await ttsLoading;
      if (disposed) return;
      await tts.call('voice', {lang: next});
      if (disposed) return;
      state.ttsReady = true;
      changed();
    },
    // Loads the voice first. A stop during the load keeps it silent; onReady tells the end of the load.
    async speak(sentences, next = language, onReady) {
      stopSpeech();
      const epoch = speechEpoch;
      await this.loadTts(next);
      onReady?.();
      if (!tts || epoch !== speechEpoch) return;
      try {
        for (const sentence of sentences.flatMap(text => text.split(/(?<=[.!?])\s+/u))) {
          if (!sentence.trim()) continue;
          const result = await tts.call('speak', {text: sentence.trim(), lang: next});
          if (epoch !== speechEpoch) return;
          await play(result.audio, result.rate, epoch);
          if (epoch !== speechEpoch) return;
        }
      } catch (error) {
        // Stopped, or the worker ended with a lock: that is not a failure.
        if (epoch === speechEpoch) throw error;
      }
    },
    stopSpeech,
    // Speech recognition: Whisper base, which covers English, Portuguese and Spanish.
    async loadAsr() {
      if (disposed) return;
      if (!asrLoading) {
        const client = asr = new WorkerClient('./asr-worker.js', () => {});
        asrLoading = client.call('load').catch(error => {
          client.terminate();
          asr = asrLoading = null;
          throw error;
        });
      }
      await asrLoading;
    },
    async listen(next = language) {
      stopSpeech();
      if (disposed || mic || openingStream || !asr) return;
      const epoch = ++micEpoch;
      const output = audio();
      await output.resume();
      if (epoch !== micEpoch) return;
      const stream = await navigator.mediaDevices.getUserMedia({audio: {channelCount: 1, echoCancellation: true, noiseSuppression: true, autoGainControl: true}});
      let current;
      try {
        if (epoch !== micEpoch) return;
        openingStream = stream;
        worklet ??= output.audioWorklet.addModule(new URL('./mic-worklet.js', import.meta.url)).catch(error => {
          worklet = null;
          throw error;
        });
        await worklet;
        if (epoch !== micEpoch) return;
        const node = new AudioWorkletNode(output, 'farseed-mic');
        const source = output.createMediaStreamSource(stream);
        const sink = output.createGain();
        sink.gain.value = 0;
        source.connect(node).connect(sink).connect(output.destination);
        current = {node, stream, source, sink, chunks: [], frames: 0, lastVoice: 0, heard: false, lang: next};
      } finally {
        if (openingStream === stream) openingStream = null;
        if (!current) stream.getTracks().forEach(track => track.stop());
      }
      mic = current;
      state.recording = true;
      changed();
      current.node.port.onmessage = ({data}) => {
        if (mic !== current) return;
        current.chunks.push(data);
        current.frames += data.length;
        const level = Math.sqrt(data.reduce((sum, sample) => sum + sample * sample, 0) / data.length);
        if (level > 0.008) { current.heard = true; current.lastVoice = current.frames; }
        const rate = output.sampleRate;
        if (current.frames >= rate * MAX_SECONDS || (current.heard && current.frames - current.lastVoice > rate * SILENCE_SECONDS)) {
          void finishMic(true).catch(() => {});
        }
      };
    },
    finishMic,
    dispose() {
      disposed = true;
      stopSpeech();
      void finishMic(false);
      tts?.terminate();
      asr?.terminate();
      tts = asr = ttsLoading = asrLoading = null;
      state.ttsReady = false;
      void context?.close().catch(() => {});
      context = null;
      worklet = null;
    },
  };
}
