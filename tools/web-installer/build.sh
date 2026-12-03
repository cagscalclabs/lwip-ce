#!/usr/bin/env bash
# Builds the browser installer's WebAssembly module (lwip-installer.js + .wasm).
#
# Usage: build.sh <tilibs checkout> <output dir>
#
# The tilibs checkout must already hold the Emscripten build that its
# build_wasm_deps.sh and build_wasm.sh produce (wasm-deps/ and
# build-emscripten/). The documentation workflow checks out the pinned
# exp2-full-emscripten branch and runs those scripts first.
# Emscripten must be on PATH (source emsdk_env.sh).
set -euo pipefail

TILIBS="$(cd "${1:?tilibs checkout}" && pwd)"
OUT="${2:?output dir}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEPS="$TILIBS/wasm-deps"
BUILD="$TILIBS/build-emscripten"

mkdir -p "$OUT"

em++ -O3 -std=gnu++17 -flto -pthread \
    "$HERE/installer_bridge.cpp" \
    -I"$TILIBS/libticables/trunk/src" \
    -I"$TILIBS/libticalcs/trunk/src" \
    -I"$TILIBS/libtifiles/trunk/src" \
    -I"$TILIBS/libticonv/trunk/src" \
    -I"$DEPS/include/libusb-1.0" \
    -I"$DEPS/include/glib-2.0" \
    -I"$DEPS/lib/glib-2.0/include" \
    "$BUILD/libticalcs/trunk/libticalcs2.a" \
    "$BUILD/libtifiles/trunk/libtifiles2.a" \
    "$BUILD/libticables/trunk/libticables2.a" \
    "$BUILD/libticonv/trunk/libticonv.a" \
    "$DEPS/lib/libusb-1.0.a" \
    "$DEPS/lib/libarchive.a" \
    "$DEPS/lib/libglib-2.0.a" \
    "$DEPS/lib/libz.a" \
    -o "$OUT/lwip-installer.mjs" \
    -s EXPORT_ES6=1 \
    -s MODULARIZE=1 \
    -s EXPORT_NAME=createInstaller \
    -s EXPORTED_RUNTIME_METHODS='["ccall","FS","UTF8ToString"]' \
    -s ASYNCIFY=1 \
    -s ALLOW_MEMORY_GROWTH=1 \
    -s INITIAL_MEMORY=33554432 \
    -s STACK_SIZE=5242880 \
    -s PTHREAD_POOL_SIZE=4 \
    -s PROXY_TO_PTHREAD=1 \
    -s FORCE_FILESYSTEM=1 \
    -s INVOKE_RUN=0 \
    -s EXIT_RUNTIME=0 \
    -s ENVIRONMENT=web,worker \
    --bind

ls -l "$OUT"
