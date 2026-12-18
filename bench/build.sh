#!/usr/bin/env bash
# Builds bench/build/hkdfguard-bench: hkdfguard_encrypt and hkdfguard_decrypt
# against the platform AEAD plus base64 called directly (spec
# docs/specs/aead-sessions-v1.md section 11.6). The library's sources are
# compiled in with HKDFGUARD_BENCH, so its KEK is a software ML-KEM-1024 key
# (fuzz/Sources/Support/FuzzKEKStore.swift, as in the fuzz build) and the
# benchmark needs no Secure Enclave and touches no keychain. Unlike
# HKDFGUARD_FUZZING, HKDFGUARD_BENCH compiles in no test seams, so the
# calls timed are the ones a Release build makes. Optimized (-O), no
# sanitizer. The first-call cost is the software KEK's, not the enclave's.
#
# Usage: bench/build.sh && bench/build/hkdfguard-bench [--seconds <s>]
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p bench/build
xcrun swiftc -O -swift-version 6 -module-name HkdfGuardBench \
    -target "$(uname -m)-apple-macos26.0" \
    -D HKDFGUARD_BENCH -parse-as-library \
    HkdfGuardNativeMacOS/*.swift fuzz/Sources/Support/FuzzKEKStore.swift bench/main.swift \
    -o bench/build/hkdfguard-bench
echo "build: bench/build/hkdfguard-bench"
