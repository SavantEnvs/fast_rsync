// Additive behavioral oracle for fast_rsync (mayhem/test.sh runs this). Self-contained
// known-answer / round-trip assertions over the pure-Rust signature/diff/apply
// pipeline — NO external C librsync dependency (unlike the upstream unit tests), so
// it builds and runs air-gapped. A PATCH that no-ops the crate (e.g. makes apply a
// no-op or diff produce empty deltas) FAILS these assertions.
//
// Exit code 0 = all asserts passed; non-zero = a failure (test.sh maps to CTRF).
//
// Built by mayhem/build.sh as the `oracle` bin of the mayhem/fuzz crate, through the same
// `cargo fuzz build` as the graded fuzz target, so it exercises the exact library build the
// fuzz binary links (see the comments there and in mayhem/fuzz/Cargo.toml; #1122).

use fast_rsync::{apply, diff, Signature, SignatureOptions};

fn round_trip(base: &[u8], new: &[u8], block_size: u32, hash: u32) -> Vec<u8> {
    // At this frozen commit `Signature::calculate` takes an explicit `&mut Vec<u8>`
    // storage buffer (the API later dropped that parameter); the signature borrows it.
    let mut storage = Vec::new();
    let sig = Signature::calculate(base, &mut storage, SignatureOptions { block_size, crypto_hash_size: hash });
    let indexed = sig.index();
    let mut delta = Vec::new();
    diff(&indexed, new, &mut delta).expect("diff should succeed");
    let mut out = Vec::new();
    apply(base, &delta, &mut out).expect("apply should succeed");
    assert_eq!(out, new, "round-trip must reconstruct `new` exactly");
    delta
}

fn main() {
    let mut failures = 0usize;
    let mut run = |name: &str, f: &dyn Fn()| {
        // catch_unwind so one failing case doesn't abort the whole run; report all.
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
        if res.is_ok() {
            println!("PASS {name}");
        } else {
            println!("FAIL {name}");
            failures += 1;
        }
    };

    // 1. Identical base and new → round-trips and produces a small delta.
    run("identical", &|| {
        let data = b"the quick brown fox jumps over the lazy dog".repeat(20);
        let delta = round_trip(&data, &data, 16, 8);
        // A delta of identical data must be strictly smaller than re-sending it.
        assert!(delta.len() < data.len(), "delta of identical data should be compact");
    });

    // 2. Empty base, non-empty new → new is entirely literal, still reconstructs.
    run("empty_base", &|| {
        let base: &[u8] = b"";
        let new = b"hello fast_rsync round trip".repeat(10);
        round_trip(base, &new, 8, 16);
    });

    // 3. Small edit in the middle of a large buffer reconstructs exactly.
    run("small_edit", &|| {
        let mut base = vec![0u8; 4096];
        for (i, b) in base.iter_mut().enumerate() {
            *b = (i % 251) as u8;
        }
        let mut new = base.clone();
        new[2000] ^= 0xFF;
        new[2001] ^= 0xAA;
        let delta = round_trip(&base, &new, 64, 8);
        assert!(delta.len() < new.len(), "small edit should yield a compact delta");
    });

    // 4. Signature serialize/deserialize is a stable round-trip. At this frozen
    // commit `Signature` exposes `serialize(&self, out: &mut Vec<u8>)` and
    // `deserialize(buf: &[u8])`, not the later `serialized()`/owned-`Vec` API.
    run("signature_serde", &|| {
        let data = b"signature serialization known-answer test".repeat(5);
        let mut storage = Vec::new();
        let sig = Signature::calculate(&data, &mut storage, SignatureOptions { block_size: 32, crypto_hash_size: 8 });
        let mut bytes = Vec::new();
        sig.serialize(&mut bytes);
        let sig2 = Signature::deserialize(&bytes).expect("deserialize should succeed");
        let mut bytes2 = Vec::new();
        sig2.serialize(&mut bytes2);
        assert_eq!(bytes2, bytes, "serialize/deserialize must be stable");
    });

    // 5. Fully different new data reconstructs exactly (no false matches).
    run("disjoint", &|| {
        let base = vec![0xAAu8; 2048];
        let new = vec![0x55u8; 3000];
        round_trip(&base, &new, 128, 16);
    });

    if failures == 0 {
        println!("ORACLE: all 5 tests passed");
        std::process::exit(0);
    } else {
        eprintln!("ORACLE: {failures} test(s) failed");
        std::process::exit(1);
    }
}
