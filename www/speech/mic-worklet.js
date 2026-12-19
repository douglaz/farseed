// Hands the microphone's samples to the page in blocks of 1024.
class FarseedMic extends AudioWorkletProcessor {
  buffer = new Float32Array(1024);
  offset = 0;
  process(inputs) {
    const samples = inputs[0]?.[0];
    if (!samples) return true;
    this.buffer.set(samples, this.offset);
    this.offset += samples.length;
    if (this.offset === this.buffer.length) {
      this.port.postMessage(this.buffer, [this.buffer.buffer]);
      this.buffer = new Float32Array(1024);
      this.offset = 0;
    }
    return true;
  }
}
registerProcessor('farseed-mic', FarseedMic);
