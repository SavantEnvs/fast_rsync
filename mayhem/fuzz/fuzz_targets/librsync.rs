// Additive libFuzzer harness for fast_rsync — replaces the upstream honggfuzz
// harness (fuzz/src/bin/fuzz.rs) with a libfuzzer-sys target so Mayhem drives it
// as a real libFuzzer binary. Leaves the upstream fuzz/ crate untouched.
//
// The original honggfuzz target ("librsync") fuzzed the patch-apply path
// (`apply_limited`) differentially against the C `librsync` library. We keep the
// same intent (stress the delta-apply parser) and the same target NAME, but drive
// the pure-Rust crate directly so the image stays self-contained / air-gapped
// (no C librsync git dependency). We split the fuzz surface two ways:
//
//   1. RAW APPLY: treat the input as an untrusted (base_len || delta) blob and run
//      `apply_limited` over it — exactly the byte layout the upstream harness used
//      (first 4 bytes big-endian = base length, remainder = delta). This exercises
//      the delta bytecode parser on arbitrary/adversarial input.
//
//   2. ROUND-TRIP: use part of the input as `base` and part as `data`, compute a
//      Signature, diff, then apply, and ASSERT the reconstruction equals `data`.
//      This is a real behavioral oracle for the signature/diff/apply pipeline. The
//      equality is asserted against a FULL-length (16-byte MD4) signature only; see
//      the comment at the assertion for why.
#![no_main]

use fast_rsync::{apply_limited, diff, Signature, SignatureOptions};
use libfuzzer_sys::fuzz_target;
use rand::rngs::SmallRng;
use rand::{RngCore, SeedableRng};
use std::sync::OnceLock;

// RAW_MAX_LEN/RAW_MAX_OUT match the ORIGINAL honggfuzz harness's static base buffer
// size EXACTLY (fuzz/src/bin/fuzz.rs @ b69b1f4: `const MAX_LEN: usize = 1 << 28;`,
// `let mut base_data = vec![0; MAX_LEN]; SmallRng::seed_from_u64(0).fill_bytes(...)`).
// The original defect this backport reproduces (mayhemheroes fast-rsync/librsync run
// 4, defect 277465) crashed with a backtrace rooted in that exact setup
// (`rand_core::SeedableRng::seed_from_u64` called from `fuzz::main`, before the fuzz
// loop's own body). A smaller synthetic buffer here would change the memory
// footprint of that setup and could hide the same crash, so RAW APPLY keeps the
// original 256 MiB size instead of a scaled-down one.
const RAW_MAX_LEN: usize = 1 << 28;
const RAW_MAX_OUT: usize = 1 << 28;
const MAX_OUT: usize = 1 << 22; // 4 MiB cap on the round-trip oracle's apply output
const FULL_HASH_SIZE: u32 = 16; // untruncated MD4 digest length

/// The RAW APPLY base buffer: allocated and filled with pseudo-random bytes ONCE
/// (matching the original harness, where this happened outside its `fuzz!` loop),
/// then reused as a slice per input.
fn raw_base_buffer() -> &'static [u8] {
    static BASE: OnceLock<Vec<u8>> = OnceLock::new();
    BASE.get_or_init(|| {
        let mut base_data = vec![0u8; RAW_MAX_LEN];
        SmallRng::seed_from_u64(0).fill_bytes(&mut base_data);
        base_data
    })
}

/// signature -> diff -> apply. `None` when diff or apply returns an error (malformed
/// or over-cap cases are allowed to fail; they must just not crash).
///
/// At this frozen commit `Signature::calculate` takes an explicit `&mut Vec<u8>`
/// storage buffer (the API later dropped that parameter); the signature borrows it.
fn round_trip(base: &[u8], new: &[u8], opts: SignatureOptions) -> Option<Vec<u8>> {
    let mut storage = Vec::new();
    let sig = Signature::calculate(base, &mut storage, opts);
    let indexed = sig.index();
    let mut delta_buf = Vec::new();
    diff(&indexed, new, &mut delta_buf).ok()?;
    let mut reconstructed = Vec::new();
    apply_limited(base, &delta_buf, &mut reconstructed, MAX_OUT).ok()?;
    Some(reconstructed)
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 4 {
        return;
    }

    // (1) RAW APPLY — mirror the upstream harness byte layout: first 4 bytes are a
    // big-endian base length (mod RAW_MAX_LEN), the rest is the delta bytecode.
    let (base_len_bytes, delta) = data.split_at(4);
    let base_len = u32::from_be_bytes([
        base_len_bytes[0],
        base_len_bytes[1],
        base_len_bytes[2],
        base_len_bytes[3],
    ]) as usize
        % RAW_MAX_LEN;
    let base_data = &raw_base_buffer()[..base_len];
    let mut out_data = Vec::new();
    // apply_limited must never panic / OOB on arbitrary delta bytes — it returns
    // Err on malformed input. We only care that it does not crash and honors the
    // output cap.
    if apply_limited(base_data, delta, &mut out_data, RAW_MAX_OUT).is_ok() {
        assert!(out_data.len() <= RAW_MAX_OUT);
    }

    // (2) ROUND-TRIP oracle over the signature/diff/apply pipeline. Use the first
    // half of the input as the "base" (block A) and the whole input as the "new"
    // data (block B). Reconstructing B from A + delta MUST reproduce B exactly when
    // the signature's strong hash is full length (see the assertion below).
    let split = data.len() / 2;
    let base = &data[..split];
    let new = data;

    // block_size in [1, 1024]; crypto_hash_size in [1, 16] (MD4 length).
    let block_size = 1 + (data[0] as u32 % 1024);
    let crypto_hash_size = 1 + (data[data.len() - 1] as u32 % 16);
    let opts = SignatureOptions {
        block_size,
        crypto_hash_size,
    };

    // Drive the pipeline with the fuzzer-chosen (possibly truncated) strong hash, for
    // coverage of the truncated-digest matching paths.
    let reconstructed = round_trip(base, new, opts);

    // Byte-exact reconstruction is only a library guarantee when the strong hash is
    // not truncated. fast_rsync documents (src/diff.rs, `diff`, "# Security") that the
    // delta "might fail to apply or produce the wrong data entirely": with
    // crypto_hash_size < 16 a rolling-checksum collision plus a matching
    // crypto_hash_size-byte MD4 prefix makes diff() copy the wrong block, by design.
    // Asserting equality there made this harness report its own false positive
    // (Mayhem defect 3271729: block_size=9, hash_size=1; QA #1122). So the equality
    // check always uses a full 16-byte signature: the first pass when the fuzzer
    // already chose 16, otherwise a second pass over the same base/new with
    // crypto_hash_size = 16. A wrong result there needs a full MD4 collision, so a
    // mismatch is a real signature/diff/apply bug. Every input is still checked, and
    // library panics/out-of-bounds still abort as before (nothing is caught here).
    let (checked, checked_hash_size) = if crypto_hash_size == FULL_HASH_SIZE {
        (reconstructed, crypto_hash_size)
    } else {
        let full = SignatureOptions {
            block_size,
            crypto_hash_size: FULL_HASH_SIZE,
        };
        (round_trip(base, new, full), FULL_HASH_SIZE)
    };
    if let Some(reconstructed) = checked {
        assert_eq!(
            reconstructed, new,
            "round-trip mismatch: base_len={}, new_len={}, block_size={}, hash_size={}",
            base.len(),
            new.len(),
            block_size,
            checked_hash_size
        );
    }

    // (3) Exercise the signature deserializer on the raw bytes too — it must reject
    // or accept without panicking. At this frozen commit `deserialize` borrows the
    // buffer (`&[u8]`) rather than taking it by value.
    let _ = Signature::deserialize(data);
});
