#!/bin/sh
# Build from the unpacked, pinned eSpeak NG tree.
set -eu
export LC_ALL=C SOURCE_DATE_EPOCH=0

python3 - <<'PY'
from pathlib import Path

makefile = Path("emscripten/Makefile")
text = makefile.read_text()
flag = "-s SINGLE_FILE=1"
assert text.count(flag) == 1
makefile.write_text(text.replace(flag, flag + " -s DYNAMIC_EXECUTION=0"))

# Both builds pass USE_LIBSONIC=OFF. Prevent the dependency probe from fetching it anyway.
deps = Path("cmake/deps.cmake")
text = deps.read_text()
start = text.index("if (SONIC_LIB AND SONIC_INC)")
end = text.index("if (PCAUDIO_LIB AND PCAUDIO_INC)", start)
deps.write_text(text[:start] + text[end:])

build = Path("build-emscripten.sh")
text = build.read_text()
pack = "cd emscripten"
assert text.count(pack) == 1
# Keep all shared phoneme tables and language/voice rules. Drop only unshipped dictionaries.
trim = """
for language in en es pt; do
    test -s "build-native/espeak-ng-data/${language}_dict"
done
for dictionary in build-native/espeak-ng-data/*_dict; do
    case "$dictionary" in
        */en_dict|*/es_dict|*/pt_dict) ;;
        *) unlink "$dictionary" ;;
    esac
done
"""
build.write_text(text.replace(pack, trim + pack))
PY
exec sh -eu build-emscripten.sh
