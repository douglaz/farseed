# Voice files under /voice/

Farseed's speech runs in the browser, on files served from Farseed's own origin under `/voice/`.
They are third-party files and none is in this repository. `voice/assets.json` pins each one by URL,
size and SHA-256, and `python3 scripts/voice_assets.py` places them in `dist/voice/`. It takes a file
from a local directory (`--from DIR`, or `FARSEED_VOICE_DIR`) when one holds a file of the same size
and hash, and otherwise downloads it from the pinned URL. The speech workers check each file's hash
again before using it.

Nothing here loads at boot. Speech output loads on the first Listen tap. Speech recognition loads
on the first microphone tap, and only once an AI is active. Only the voice for the chosen language
downloads.

| Part | Files | Size (raw) | License |
|---|---|---|---|
| ONNX Runtime Web 1.31.0-dev.20260914-8d85527a0 | `ort/` | 14.3 MB | MIT |
| eSpeak NG (Emscripten build, Echogarden 0.3.5), trimmed to the English, Spanish and Portuguese dictionaries | `espeak-ng/` | 1.9 MB (24.9 MB before trimming) | GPL-3.0-or-later; source in `espeak-ng/SOURCE.md` |
| English voice `en_US-ljspeech-medium` | `piper/en_US-*` | 63.5 MB | Piper voices MIT; LJ Speech dataset public domain, trained from scratch |
| Spanish voice `es_ES-davefx-medium` | `piper/es_ES-*` | 63.2 MB | Piper voices MIT; davefx dataset CC0, fine-tuned from the CC0 `rdh` base |
| Portuguese voice `pt_BR-faber-medium` | `piper/pt_BR-*` | 63.2 MB | Piper voices MIT; faber dataset CC0, fine-tuned from the `hifi_tts_92` base |
| Whisper base (q8 ONNX) | `whisper-base/` | 79.4 MB | Apache-2.0 (onnx-community model card); OpenAI Whisper weights MIT |

Each voice's model card is served beside it (`piper/*.MODEL_CARD`).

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
little between runs. Two runs on 2026-12-19:

| Voice | Word error rate | Words misheard |
|---|---|---|
| `en_US-ljspeech-medium` | 0%, 0% | none |
| `pt_BR-faber-medium` | 12%, 16% | "pronto", "alugar", "Europa", "cobrado", "confirmar" |
| `es_ES-davefx-medium` | 4%, 12% | "confirmes", "servidor", "cobra" |

The Portuguese voice is the weakest of the three. Each misheard word differs from the sentence by
one or two sounds, and the check cannot tell whether the voice or the recognizer dropped them.
