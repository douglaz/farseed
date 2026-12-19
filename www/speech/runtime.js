// ONNX Runtime Web for the speech workers: one thread (the page is not cross-origin isolated),
// no proxy worker, and the WebAssembly binary handed over only after its hash is checked.
import * as ort from '../voice/ort/ort.wasm.min.mjs';
import {voiceBytes, voiceUrl} from './assets.js';

let ready;
export function runtime() {
  ready ??= voiceBytes('ort/ort-wasm-simd-threaded.wasm').then(binary => {
    ort.env.wasm.numThreads = 1;
    ort.env.wasm.proxy = false;
    ort.env.wasm.wasmBinary = binary;
    ort.env.wasm.wasmPaths = {mjs: voiceUrl('ort/ort-wasm-simd-threaded.mjs'), wasm: voiceUrl('ort/ort-wasm-simd-threaded.wasm')};
    return ort;
  });
  return ready;
}

export async function session(path) {
  const runtimeApi = await runtime();
  return runtimeApi.InferenceSession.create(new Uint8Array(await voiceBytes(path)), {executionProviders: ['wasm'], graphOptimizationLevel: 'all'});
}

// One request at a time per worker; a failure is reported, never thrown into the worker.
export function serve(handlers) {
  let queue = Promise.resolve();
  self.onmessage = ({data}) => {
    queue = queue.then(async () => {
      try {
        const [ok, transfer = []] = await handlers[data.type](data);
        postMessage({id: data.id, ok}, transfer);
      } catch (error) {
        postMessage({id: data.id, error: String(error?.message ?? error)});
      }
    });
  };
}
