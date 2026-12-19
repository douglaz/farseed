# eSpeak NG: Corresponding Source

Farseed serves `/voice/espeak-ng/espeak-ng.js` and `/voice/espeak-ng/espeak-ng.data`: eSpeak NG compiled
to WebAssembly with Emscripten, licensed under the GNU General Public License, version 3 or later
(`COPYING`, beside this file).

They are the package below with one change: the data holds only the English, Spanish and Portuguese
dictionaries, and the package list inside `espeak-ng.js` names only the files kept. The change is made
by the `espeak-trim` recipe in Farseed's `scripts/voice_assets.py`, from the unmodified package files,
and both results are pinned by SHA-256 in `voice/assets.json`.

The files run only inside Farseed's speech worker (`/speech/tts-worker.js`), which loads them as a
separate program and talks to them by function calls on text. They are not linked into Farseed's
own MIT/Apache-2.0 code, and the harness worker never loads them.

## Where the source is

- Binary package: npm `@echogarden/espeak-ng-emscripten` 0.3.5
  (`sha512-Izbkm7NWccwb//RKgOp1/0k21StKN1DFIn+K7GU1XN7n6pmSi4bsk/0tYUsgQbysC4GVyrVompNmLInU/BFE+A==`).
  `espeak-ng.js` SHA-256 `3502d997af2640e54518a06845776c8507bfeebd8ff75f80176370e35de9896b`,
  `espeak-ng.data` SHA-256 `f7f8eff5685c709db9dae81e88a0e0556867d60514f7308ae99e0579369397b5`.
- Source: the Echogarden fork of eSpeak NG, <https://github.com/echogarden-project/espeak-ng>, branch
  `fork`, which carries the build script `build-emscripten.sh`. Upstream eSpeak NG is
  <https://github.com/espeak-ng/espeak-ng>.
- Packaging repository: <https://github.com/echogarden-project/espeak-ng-emscripten>.

The fork's exact commit for the 0.3.5 package isn't recorded yet, and neither is a copy of that
source on Farseed's own origin. Both are open items: see the tracker entry for the eSpeak NG source
pin. Until it closes, this deployment points to the fork's `fork` branch.

## How to rebuild

On Linux with Emscripten's SDK active (`emsdk install latest && emsdk activate latest`):

    git clone --branch fork https://github.com/echogarden-project/espeak-ng
    cd espeak-ng
    ./build-emscripten.sh

The build writes `emscripten/espeak-ng.js` and `emscripten/espeak-ng.data`.
