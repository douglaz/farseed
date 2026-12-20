# Voice files under /voice/

Farseed's speech runs in the browser, on files served from Farseed's own origin under `/voice/`.
The asset manifest pins each delivered file by size and SHA-256. To prepare them on x86-64 Linux
with Nix and Python 3.12–3.14:

```sh
espeak=$(nix --extra-experimental-features 'nix-command flakes' build .#espeak-ng-voice --no-link --print-out-paths)
python3 -m venv .venv-voice
.venv-voice/bin/python -m pip install --require-hashes --only-binary=:all: -r voice/piper-requirements.txt
.venv-voice/bin/python scripts/voice_assets.py --from "$espeak"
```

Serve the generated `dist/voice/` tree at `/voice/`, including the eSpeak NG Corresponding Source
beside its program. `docs/install.md` ("Voice") says where to put it for each host. The preparer can reuse pinned files from `--from DIR` or `FARSEED_VOICE_DIR`. It
downloads missing input models from Hugging Face and the runtime from npm. The Piper conversion
stores large FLOAT initializers as float16 and prepends casts back to float32. The model still
calculates in float32. Run `python3 scripts/voice_assets.py --offline` to validate an existing
bundle with all of its pinned outputs.

With one voice selected, speech output is about 34 MB gzipped and speech recognition adds
about 52 MB. An additional language adds about 29 MB gzipped. The 18.6 MB eSpeak NG source
archive downloads separately from its link.

Nothing here loads at boot. Speech output loads on the first Listen tap. Speech recognition loads
on the first microphone tap, and only once an AI is active. Only the voice for the chosen language
downloads.

| Part | Files | Size (raw) | License |
|---|---|---|---|
| ONNX Runtime Web 1.31.0-dev.20260914-8d85527a0 | `ort/` | 14.3 MB | MIT |
| eSpeak NG (pinned Echogarden source, Emscripten 6.0.9), with English, Spanish and Portuguese dictionaries | `espeak-ng/` | about 2 MB | GPL-3.0-or-later; source in `espeak-ng/SOURCE.md` |
| English voice `en_US-ljspeech-medium` | `piper/en_US-*` | 32.4 MB | Piper voices MIT; LJ Speech dataset public domain, trained from scratch |
| Spanish voice `es_ES-davefx-medium` | `piper/es_ES-*` | 32.1 MB | Piper voices MIT; davefx dataset CC0, fine-tuned from the CC0 `rdh` base |
| Portuguese voice `pt_BR-faber-medium` | `piper/pt_BR-*` | 32.1 MB | Piper voices MIT; faber dataset CC0, fine-tuned from the `hifi_tts_92` base |
| Whisper base (q8 ONNX) | `whisper-base/` | 79.4 MB | Apache-2.0 (onnx-community model card); OpenAI Whisper weights MIT |

Each voice's model card is served beside it (`piper/*.MODEL_CARD`).

`licenses/LICENSES.txt` in the prepared tree holds the MIT, Apache-2.0, musl and Emscripten texts and
the attribution below; the GPL text and source are in `espeak-ng/`.
`licenses/onnxruntime-ThirdPartyNotices.txt` is ONNX Runtime's own list. The npm package of the
pinned development build ships no licence files, so the list comes from the 1.32.0 release.

## Attribution

- The Portuguese voice `pt_BR-faber-medium` was fine-tuned from a base model trained on reader 92
  (Cori Samuel) of the Hi-Fi TTS dataset, by Evelina Bakhturina, Vitaly Lavrukhin, Boris Ginsburg
  and Yang Zhang, licensed under CC BY 4.0 (<https://www.openslr.org/109/>).
- Piper voices: <https://huggingface.co/rhasspy/piper-voices> (MIT).
- The LJ Speech dataset, by Keith Ito and Linda Johnson, is in the public domain.
- Whisper: OpenAI, <https://github.com/openai/whisper> (MIT). The ONNX conversion is by onnx-community.
- ONNX Runtime: Microsoft, <https://github.com/microsoft/onnxruntime> (MIT).

## How the voices were chosen

License first: a voice ships only when its dataset and base model allow redistribution next to
Farseed, and the license is recorded above and in `assets.json`. Voices with non-commercial,
share-alike or unclear terms were left out (for English, for example, `hfc_female` (CC BY-NC-SA),
`lessac` and `amy`). Quality second: each voice's own sentences are synthesized and recognized again
by Whisper base, and the voice passes when the words come back.

`node scripts/voice-roundtrip.mjs` (web shell, after `python3 scripts/voice_assets.py`) runs that
check on the placed files with the page's own speech workers: three sentences per language, scored
by word error rate, passing at 20% or less. Synthesis is not deterministic, so the rates move a
little between runs. With the converted weights and the pinned eSpeak NG build, the check
on 2026-12-19 measured 0% for English, 0% for Portuguese, and 16% for Spanish.
