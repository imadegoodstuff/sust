//! Differential tests for `sust-slh`.
//!
//!   sust-difftest random <signatures> [mutations-per-signature]
//!       Sign with RustCrypto `slh-dsa`, then verify the signature and many
//!       damaged copies with both `sust-slh` and RustCrypto. Every case where
//!       the two verifiers disagree is printed.
//!
//!   sust-difftest acvp <sigVer.json> <sigGen.json>
//!       Run the SLH-DSA-SHA2-128s cases of the NIST ACVP vectors through
//!       `sust-slh` and RustCrypto and compare with the expected result.
//!
//!   sust-difftest export <count> <out.json>
//!       Write signatures made by RustCrypto, for js/interop.js to verify
//!       with noble.
//!
//!   sust-difftest check <cases.json>
//!       Verify cases made by noble (js/interop.js) with `sust-slh` and
//!       RustCrypto and compare all three verdicts.
//!
//! All modes use every core (rayon).

use rand::{Rng, RngExt};
use rayon::prelude::*;
use sha2::{Digest, Sha256 as Sha2_256};
use slh_dsa::{Sha2_128s, Signature, SigningKey, VerifyingKey};
use std::sync::atomic::{AtomicU64, Ordering};
use sust_slh::{Sha256, PK_LEN, SIG_LEN};

struct Native;
impl Sha256 for Native {
    fn hashv(parts: &[&[u8]]) -> [u8; 32] {
        let mut h = Sha2_256::new();
        for p in parts {
            h.update(p);
        }
        h.finalize().into()
    }
}

fn sust_verify(pk: &[u8], sig: &[u8], msg: &[u8], ctx: &[u8]) -> bool {
    let (Ok(pk), Ok(sig)) = (<&[u8; PK_LEN]>::try_from(pk), <&[u8; SIG_LEN]>::try_from(sig))
    else {
        return false;
    };
    sust_slh::verify::<Native>(pk, sig, msg, ctx)
}

fn sust_verify_internal(pk: &[u8], sig: &[u8], msg: &[u8]) -> bool {
    let (Ok(pk), Ok(sig)) = (<&[u8; PK_LEN]>::try_from(pk), <&[u8; SIG_LEN]>::try_from(sig))
    else {
        return false;
    };
    sust_slh::verify_internal::<Native>(pk, sig, &[msg, &[], &[], &[]])
}

fn rc_verify(pk: &[u8], sig: &[u8], msg: &[u8], ctx: &[u8]) -> bool {
    let Ok(vk) = VerifyingKey::<Sha2_128s>::try_from(pk) else { return false };
    let Ok(sig) = Signature::<Sha2_128s>::try_from(sig) else { return false };
    vk.try_verify_with_context(msg, ctx, &sig).is_ok()
}

fn rc_verify_internal(pk: &[u8], sig: &[u8], msg: &[u8]) -> bool {
    let Ok(vk) = VerifyingKey::<Sha2_128s>::try_from(pk) else { return false };
    let Ok(sig) = Signature::<Sha2_128s>::try_from(sig) else { return false };
    vk.slh_verify_internal(&[msg], &sig).is_ok()
}

struct Signed {
    pk: Vec<u8>,
    msg: Vec<u8>,
    ctx: Vec<u8>,
    sig: Vec<u8>,
}

fn make_signed<R: Rng>(rng: &mut R) -> Signed {
    let mut seeds = [0u8; 48];
    rng.fill_bytes(&mut seeds);
    let sk = SigningKey::<Sha2_128s>::slh_keygen_internal(
        &seeds[..16],
        &seeds[16..32],
        &seeds[32..],
    );
    let vk: &VerifyingKey<Sha2_128s> = sk.as_ref();
    let mut msg = vec![0u8; rng.random_range(0..200)];
    rng.fill_bytes(&mut msg);
    let mut ctx = vec![0u8; if rng.random_bool(0.5) { 0 } else { rng.random_range(1..=255) }];
    rng.fill_bytes(&mut ctx);
    let mut opt_rand = [0u8; 16];
    rng.fill_bytes(&mut opt_rand);
    let sig = sk
        .try_sign_with_context(&msg, &ctx, Some(&opt_rand))
        .expect("context is at most 255 bytes");
    Signed { pk: vk.to_vec(), msg, ctx, sig: sig.to_vec() }
}

fn flip_bit<R: Rng>(rng: &mut R, v: &mut [u8], range: std::ops::Range<usize>) {
    let i = rng.random_range(range);
    v[i] ^= 1 << rng.random_range(0..8);
}

fn cmd_random(signatures: usize, mutations: usize) {
    let cases = AtomicU64::new(0);
    let accepted = AtomicU64::new(0);
    let rejected = AtomicU64::new(0);
    let diffs = AtomicU64::new(0);
    let t = std::time::Instant::now();

    (0..signatures).into_par_iter().for_each(|_| {
        let mut rng = rand::rng();
        let s = make_signed(&mut rng);

        let check = |pk: &[u8], sig: &[u8], msg: &[u8], ctx: &[u8], what: &str| {
            let a = sust_verify(pk, sig, msg, ctx);
            let b = rc_verify(pk, sig, msg, ctx);
            cases.fetch_add(1, Ordering::Relaxed);
            if a { &accepted } else { &rejected }.fetch_add(1, Ordering::Relaxed);
            if a != b {
                diffs.fetch_add(1, Ordering::Relaxed);
                println!(
                    "DIFFERENCE ({what}): sust={a} rustcrypto={b}\n  pk={}\n  msg={}\n  ctx={}\n  sig={}",
                    hex::encode(pk), hex::encode(msg), hex::encode(ctx), hex::encode(sig)
                );
            }
        };

        // The untouched signature must be accepted by both.
        check(&s.pk, &s.sig, &s.msg, &s.ctx, "valid");

        for m in 0..mutations {
            let mut pk = s.pk.clone();
            let mut sig = s.sig.clone();
            let mut msg = s.msg.clone();
            let mut ctx = s.ctx.clone();
            let what = match m % 8 {
                0 => { flip_bit(&mut rng, &mut sig, 0..16); "bit flip in R" }
                1 => { flip_bit(&mut rng, &mut sig, 16..16 + 2912); "bit flip in FORS" }
                2 | 3 | 4 => {
                    // one of the 7 XMSS layers, 704 bytes each
                    let layer = rng.random_range(0..7);
                    let start = 16 + 2912 + layer * 704;
                    flip_bit(&mut rng, &mut sig, start..start + 704);
                    "bit flip in hypertree"
                }
                5 => { flip_bit(&mut rng, &mut pk, 0..32); "bit flip in public key" }
                6 => {
                    if msg.is_empty() { msg.push(0) } else { let n = msg.len(); flip_bit(&mut rng, &mut msg, 0..n) }
                    "changed message"
                }
                _ => {
                    if ctx.is_empty() { ctx.push(0) } else { let n = ctx.len(); flip_bit(&mut rng, &mut ctx, 0..n) }
                    "changed context"
                }
            };
            check(&pk, &sig, &msg, &ctx, what);
        }
    });

    println!(
        "random: signatures={signatures} cases={} accepted={} rejected={} differences={} threads={} seconds={:.1}",
        cases.load(Ordering::Relaxed),
        accepted.load(Ordering::Relaxed),
        rejected.load(Ordering::Relaxed),
        diffs.load(Ordering::Relaxed),
        rayon::current_num_threads(),
        t.elapsed().as_secs_f64()
    );
    if diffs.load(Ordering::Relaxed) != 0 {
        std::process::exit(1);
    }
}

fn hexfield(t: &serde_json::Value, k: &str) -> Vec<u8> {
    hex::decode(t.get(k).and_then(|v| v.as_str()).unwrap_or("")).expect("hex")
}

fn cmd_acvp(sigver: &str, siggen: &str) {
    let mut total = 0u64;
    let mut wrong_sust = 0u64;
    let mut wrong_rc = 0u64;
    let mut skipped_prehash = 0u64;

    for (path, is_ver) in [(sigver, true), (siggen, false)] {
        let doc: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(path).expect("read vectors")).expect("json");
        for g in doc["testGroups"].as_array().expect("testGroups") {
            if g["parameterSet"] != "SLH-DSA-SHA2-128s" {
                continue;
            }
            let internal = g["signatureInterface"] == "internal";
            let tests = g["tests"].as_array().expect("tests");
            if !internal && g["preHash"] != "pure" {
                skipped_prehash += tests.len() as u64;
                continue;
            }
            for t in tests {
                let pk = hexfield(t, "pk");
                let msg = hexfield(t, "message");
                let sig = hexfield(t, "signature");
                let ctx = hexfield(t, "context");
                // Every sigGen signature is valid by construction.
                let expected = if is_ver { t["testPassed"].as_bool().expect("testPassed") } else { true };
                let (a, b) = if internal {
                    (sust_verify_internal(&pk, &sig, &msg), rc_verify_internal(&pk, &sig, &msg))
                } else {
                    (sust_verify(&pk, &sig, &msg, &ctx), rc_verify(&pk, &sig, &msg, &ctx))
                };
                total += 1;
                if a != expected {
                    wrong_sust += 1;
                    println!("ACVP MISMATCH sust: {} tg={} tc={} expected={expected} got={a}", path, g["tgId"], t["tcId"]);
                }
                if b != expected {
                    wrong_rc += 1;
                    println!("ACVP MISMATCH rustcrypto: {} tg={} tc={} expected={expected} got={b}", path, g["tgId"], t["tcId"]);
                }
            }
        }
    }
    println!(
        "acvp: cases={total} sust_wrong={wrong_sust} rustcrypto_wrong={wrong_rc} skipped_prehash={skipped_prehash}"
    );
    if wrong_sust != 0 {
        std::process::exit(1);
    }
}

fn cmd_export(count: usize, out: &str) {
    let items: Vec<serde_json::Value> = (0..count)
        .into_par_iter()
        .map(|_| {
            let mut rng = rand::rng();
            let s = make_signed(&mut rng);
            serde_json::json!({
                "pk": hex::encode(&s.pk),
                "msg": hex::encode(&s.msg),
                "ctx": hex::encode(&s.ctx),
                "sig": hex::encode(&s.sig),
            })
        })
        .collect();
    std::fs::write(out, serde_json::to_string(&items).unwrap()).expect("write");
    println!("export: wrote {count} signatures to {out}");
}

/// Cases written by js/interop.js: signatures made (and some damaged) by
/// noble, each with noble's own verdict. All three must agree.
fn cmd_check(path: &str) {
    let doc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).expect("read cases")).expect("json");
    let cases = doc.as_array().expect("array");
    let diffs: u64 = cases
        .par_iter()
        .map(|t| {
            let (pk, msg, ctx, sig) =
                (hexfield(t, "pk"), hexfield(t, "msg"), hexfield(t, "ctx"), hexfield(t, "sig"));
            let noble = t["noble"].as_bool().expect("noble");
            let a = sust_verify(&pk, &sig, &msg, &ctx);
            let b = rc_verify(&pk, &sig, &msg, &ctx);
            if a != noble || b != noble {
                println!("DIFFERENCE: noble={noble} sust={a} rustcrypto={b} pk={}", hex::encode(&pk));
                1
            } else {
                0
            }
        })
        .sum();
    let accepted = cases.iter().filter(|t| t["noble"] == true).count();
    println!(
        "check: cases={} accepted={accepted} rejected={} differences={diffs}",
        cases.len(),
        cases.len() - accepted
    );
    if diffs != 0 {
        std::process::exit(1);
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("check") => cmd_check(&args[2]),
        Some("random") => {
            let n = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(100);
            let m = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(64);
            cmd_random(n, m);
        }
        Some("acvp") => cmd_acvp(&args[2], &args[3]),
        Some("export") => cmd_export(args[2].parse().expect("count"), &args[3]),
        _ => {
            eprintln!("usage: sust-difftest random <signatures> [mutations] | acvp <sigVer.json> <sigGen.json> | export <count> <out.json> | check <cases.json>");
            std::process::exit(2);
        }
    }
}
