// Whisper's input: an 80-band log-mel spectrogram of 30 s of 16 kHz audio, and a byte-level token decoder.
const fftSize = 400;
const frames = 3000;
const hop = 160;
const bins = fftSize / 2 + 1;
const bands = 80;
const melStep = 200 / 3;
const logStep = Math.log(6.4) / 27;
const edge = i => {
  const mel = i * (15 + Math.log(8) / logStep) / (bands + 1);
  return mel <= 15 ? mel * melStep : 1000 * Math.exp(logStep * (mel - 15));
};

const filters = Array.from({ length: bands }, (_, band) => {
  const left = edge(band), center = edge(band + 1), right = edge(band + 2);
  const weights = [];
  for (let bin = 0; bin < bins; bin++) {
    const hz = bin * 40;
    const weight = Math.min((hz - left) / (center - left), (right - hz) / (right - center));
    if (weight > 0) weights.push([bin, weight * 2 / (right - left)]);
  }
  return weights;
});
const basis = Array.from({ length: bins }, (_, bin) => {
  const real = new Float32Array(fftSize), imaginary = new Float32Array(fftSize);
  for (let n = 0; n < fftSize; n++) {
    const angle = 2 * Math.PI * n / fftSize;
    const hann = 0.5 - 0.5 * Math.cos(angle);
    real[n] = hann * Math.cos(bin * angle);
    imaginary[n] = hann * Math.sin(bin * angle);
  }
  return [real, imaginary];
});

export function features(pcm) {
  const result = new Float32Array(bands * frames).fill(-10);
  const signal = new Float32Array(fftSize);
  const power = new Float32Array(bins);
  const active = Math.min(frames, Math.ceil((pcm.length + fftSize / 2) / hop));
  let max = -10;
  for (let frame = 0; frame < active; frame++) {
    const offset = frame * hop - fftSize / 2;
    for (let n = 0; n < fftSize; n++) {
      const i = offset + n;
      const reflected = i >= frames * hop ? 2 * frames * hop - i - 2 : Math.abs(i);
      signal[n] = pcm[reflected] ?? 0;
    }
    for (let bin = 0; bin < bins; bin++) {
      const [real, imaginary] = basis[bin];
      let re = 0, im = 0;
      for (let n = 0; n < fftSize; n++) {
        re += signal[n] * real[n];
        im += signal[n] * imaginary[n];
      }
      power[bin] = re * re + im * im;
    }
    filters.forEach((weights, band) => {
      let energy = 1e-10;
      for (const [bin, weight] of weights) energy += power[bin] * weight;
      const log = Math.log10(energy);
      result[band * frames + frame] = log;
      max = Math.max(max, log);
    });
  }
  for (let i = 0; i < result.length; i++) result[i] = (Math.max(max - 8, result[i]) + 4) / 4;
  return result;
}

export function tokenDecoder(vocab) {
  const allowed = new Set([...Array.from({ length: 94 }, (_, i) => i + 33),
    ...Array.from({ length: 12 }, (_, i) => i + 161), ...Array.from({ length: 82 }, (_, i) => i + 174)]);
  let next = 256;
  const byteFor = new Map(Array.from({ length: 256 }, (_, byte) =>
    [String.fromCharCode(allowed.has(byte) ? byte : next++), byte]));
  const tokens = [];
  for (const [piece, id] of Object.entries(vocab)) tokens[id] = piece;
  return ids => new TextDecoder().decode(Uint8Array.from(ids.flatMap(id => Array.from(tokens[id] ?? '', ch => byteFor.get(ch))))).trim();
}
