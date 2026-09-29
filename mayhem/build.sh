#!/usr/bin/env bash
#
# mayhem/build.sh — build fast_rsync's cargo-fuzz target as a sanitized libFuzzer
# binary (OSS-Fuzz Rust path: cargo-fuzz + ASan via RUSTFLAGS), plus the additive
# self-contained behavioral-oracle binary that mayhem/test.sh runs (built through the
# same `cargo fuzz build`, so it tests the same library build the fuzz binary links).
#
# Runs inside the commit image (RUST mayhem/Dockerfile) as `mayhem` in /mayhem.
# The Rust toolchain + cargo registry live at $CARGO_HOME=/opt/toolchains/rust/cargo
# (pinned by the Dockerfile ENV — absolute, $HOME-independent).
#
# AIR-GAPPED CONTRACT (SPEC §6.5): the PATCH tier re-runs THIS script OFFLINE.
#   - This FIRST build (in CI, online) populates the cargo registry under $CARGO_HOME.
#   - The PATCH re-run resolves crates from that cache. The rlenv runtime exports
#     CARGO_NET_OFFLINE=true for the re-run, so do NOT hard-code `--offline` here.
set -euo pipefail

# clang rejects SOURCE_DATE_EPOCH='' — must be unset or a valid integer.
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${MAYHEM_JOBS:=$(nproc)}"
# cargo-fuzz has no --jobs flag; cargo reads parallelism from CARGO_BUILD_JOBS.
export CARGO_BUILD_JOBS="$MAYHEM_JOBS"

cd "$SRC"

# Upstream ships a `rust-toolchain` file pinning STABLE 1.76.0. A toolchain file
# overrides the image's default (nightly), and cargo-fuzz needs nightly for
# -Zsanitizer=address (stable rejects any -Z flag). Force the image's pinned nightly
# via RUSTUP_TOOLCHAIN (highest-precedence override) WITHOUT editing the upstream
# file — keeps the mayhem layer purely additive. Discover the installed nightly by
# name (the Dockerfile pinned exactly one).
NIGHTLY_TC="$(ls -1 /opt/toolchains/rust/rustup/toolchains/ | grep -m1 '^nightly-')"
[ -n "$NIGHTLY_TC" ] || { echo "ERROR: no nightly toolchain installed under RUSTUP_HOME" >&2; exit 1; }
export RUSTUP_TOOLCHAIN="$NIGHTLY_TC"
echo "forcing RUSTUP_TOOLCHAIN=$RUSTUP_TOOLCHAIN (overrides upstream rust-toolchain pin)"

# Honor the $SANITIZER_FLAGS contract (SPEC): rustc ignores the clang-oriented
# $SANITIZER_FLAGS, so we map the ASan intent to the rustc flag. ASan is the default
# halting sanitizer.
RUST_SANITIZER="-Zsanitizer=address"

# Debug-info contract (SPEC 6.2 item 10): Mayhem triage cannot read DWARF >= 4, and
# LLVM default -Cdebuginfo emits DWARF-5, so pin DWARF < 4 explicitly. Overridable
# via $RUST_DEBUG_FLAGS (the rust arm of the DEBUG_FLAGS contract verify-repo checks).
export RUST_DEBUG_FLAGS="${RUST_DEBUG_FLAGS:--Cdebuginfo=1 -Zdwarf-version=3}"

export RUSTFLAGS="${RUSTFLAGS:-} --cfg fuzzing ${RUST_SANITIZER} ${RUST_DEBUG_FLAGS} -Cforce-frame-pointers"

# The precompiled Rust ASan runtime archive (librustc-nightly_rt.asan.a) ships with
# DWARF-5 debug CUs from the toolchain build. rustc's -Zdwarf-version only governs
# OUR Rust CUs, so those runtime CUs would land in the linked binary as DWARF-5 and
# fail the DWARF < 4 gate (SPEC 6.2 item 10). Triage does not need runtime debug
# symbols; strip debug info from that archive (writable: the Dockerfile chowned
# /opt/toolchains/rust to 2000).
for _asan in $(find /opt/toolchains/rust -name 'librustc-*_rt.asan.a' 2>/dev/null); do
  echo "stripping DWARF-5 debug info from runtime archive: $_asan"
  objcopy --strip-debug "$_asan" "$_asan.tmp" && mv "$_asan.tmp" "$_asan"
done

# Additive mayhem/fuzz/ cargo-fuzz crate (leaves upstream fuzz/ untouched).
FUZZ_DIR="mayhem/fuzz"
TRIPLE="x86_64-unknown-linux-gnu"

# Discover every target from the crate's fuzz_targets/ dir (one binary per target).
FUZZ_TARGETS=()
for f in "$FUZZ_DIR"/fuzz_targets/*.rs; do
  FUZZ_TARGETS+=("$(basename "${f%.*}")")
done
[ "${#FUZZ_TARGETS[@]}" -gt 0 ] || { echo "ERROR: no fuzz targets under $FUZZ_DIR/fuzz_targets/" >&2; exit 1; }

echo "=== cargo fuzz build (image nightly, ASan via RUSTFLAGS) ==="
echo "RUSTFLAGS=$RUSTFLAGS"
echo "targets: ${FUZZ_TARGETS[*]}"

for t in "${FUZZ_TARGETS[@]}"; do
  echo "--- building fuzz target: $t ---"
  cargo fuzz build --fuzz-dir "$FUZZ_DIR" -O --debug-assertions "$t"
  bin="$SRC/$FUZZ_DIR/target/$TRIPLE/release/$t"
  [ -x "$bin" ] || { echo "ERROR: expected fuzz binary not found at $bin" >&2; exit 1; }
  cp "$bin" "/mayhem/$t"
  echo "built /mayhem/$t"
done

# Build the additive behavioral oracle (the `oracle` [[bin]] of the same mayhem/fuzz
# crate; source mayhem/fuzz/oracle/main.rs) so mayhem/test.sh only RUNS it. It depends
# only on fast_rsync, so it is air-gapped-safe.
#
# It is built with the SAME `cargo fuzz build -O --debug-assertions` invocation as the
# fuzz target, NOT with plain cargo and "normal" flags. That is a deliberate exception
# to the usual SPEC 6.2 item 10 advice, for Rust (#1122): the fuzz binary's library is
# compiled with cfg(fuzzing), debug_assertions and sanitize="address", and cargo-fuzz
# also puts its own RUSTFLAGS/ASAN_OPTIONS into the compiler's environment (readable
# via option_env!). An oracle built any other way is a different program, so a patch
# gated on any of those could neuter the library inside the graded fuzz binary while
# the oracle still passed. Building through cargo-fuzz links the identical fast_rsync
# artifact (same Cargo.lock, same flags, same --target), and stays correct if a future
# cargo-fuzz adds flags. The oracle does not link libFuzzer (it has its own main()),
# and fuzz targets are still discovered only from fuzz_targets/ above.
echo "=== building behavioral oracle (same cargo fuzz build as the fuzz target) ==="
cargo fuzz build --fuzz-dir "$FUZZ_DIR" -O --debug-assertions oracle
oracle_bin="$SRC/$FUZZ_DIR/target/$TRIPLE/release/oracle"
[ -x "$oracle_bin" ] || { echo "ERROR: oracle binary not found at $oracle_bin" >&2; exit 1; }
cp "$oracle_bin" /mayhem/oracle
echo "built /mayhem/oracle"

echo "build.sh complete"
