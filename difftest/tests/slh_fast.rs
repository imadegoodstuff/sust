//! cargo test -p sust-difftest --test slh_fast -- --include-ignored
use sha2::{Digest, Sha256 as Hash};
use std::process::Command;
use sust_slh::{pure_header, Sha256, State, FAST_SIG_LEN, FAST_STAGES, PK_LEN};

struct Native;

impl Sha256 for Native {
    fn hashv(parts: &[&[u8]]) -> [u8; 32] {
        let mut h = Hash::new();
        for part in parts {
            h.update(part);
        }
        h.finalize().into()
    }
}

fn verify(pk: &[u8], sig: &[u8], m: &[&[u8]; 4]) -> bool {
    // ACVP also exercises malformed lengths, rejected by the fixed-size API.
    let (Ok(pk), Ok(sig)) = (pk.try_into(), sig.try_into()) else {
        return false;
    };
    let mut state = State::new();
    for stage in 0..FAST_STAGES {
        assert_eq!(state.stage, stage);
        assert!(!state.accepted_fast(pk));
        assert!(state.step_fast::<Native>(pk, sig, m));
    }
    assert_eq!(state.stage, FAST_STAGES);
    let finished = state;
    assert!(!state.step_fast::<Native>(pk, sig, m));
    assert_eq!(state, finished);
    state.accepted_fast(pk)
}

#[test]
#[ignore = "requires Node and installed js dependencies"]
fn noble_deterministic() {
    let output = Command::new("node")
        .args(["../js/slh-fast-vector.js", "--pipe"])
        .output()
        .expect("run noble vector generator");
    assert!(output.status.success(), "noble vector generation failed");
    let (pk, rest) = output.stdout.split_at(PK_LEN);
    let (sig, payload) = rest.split_at(FAST_SIG_LEN);
    assert_eq!(
        hex::encode(Hash::digest(sig)),
        "b4dc5b739eef34dec2267e8e2ab51640891917ad407e29232779a86e6111d466"
    );
    let header = pure_header(payload[0]);
    let (ctx, msg) = payload[1..].split_at(payload[0] as usize);
    let m: [&[u8]; 4] = [&header, ctx, &msg[..1], &msg[1..]];
    assert!(verify(pk, sig, &m));
    assert!(!verify(pk, sig, &[&header, ctx, msg, b"!"]));
    assert!(!verify(pk, sig, &[&header, b"sust/Test", msg, &[]]));
    // R, last FORS byte, first WOTS+ byte and final XMSS authentication node.
    let mut damaged = sig.to_vec();
    for i in [0, 3711, 3712, FAST_SIG_LEN - 1] {
        damaged[i] ^= 1;
        assert!(!verify(pk, &damaged, &m));
        damaged[i] ^= 1;
    }
}

#[test]
#[ignore = "requires external NIST ACVP SLH-DSA sigGen/sigVer FIPS 205 files in difftest/vectors"]
fn acvp_128f() {
    let mut counts = [0usize; 2];
    for mode in ["sigVer", "sigGen"] {
        let path = format!("vectors/SLH-DSA-{mode}-FIPS205.json");
        let doc: serde_json::Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        for group in doc["testGroups"].as_array().unwrap() {
            let internal = group["signatureInterface"] == "internal";
            if group["parameterSet"] != "SLH-DSA-SHA2-128f"
                || (!internal && group["preHash"] != "pure")
            {
                continue;
            }
            for case in group["tests"].as_array().unwrap() {
                let decode = |name: &str| hex::decode(case[name].as_str().unwrap()).unwrap();
                let pk = decode("pk");
                let sig = decode("signature");
                let msg = decode("message");
                let ctx = if internal { vec![] } else { decode("context") };
                let header = pure_header(ctx.len().try_into().unwrap());
                let prefix: &[u8] = if internal { &[] } else { &header };
                let actual = verify(&pk, &sig, &[prefix, &ctx, &msg, &[]]);
                let expected = mode == "sigGen" || case["testPassed"].as_bool().unwrap();
                assert_eq!(actual, expected, "{mode} tcId={}", case["tcId"]);
                counts[expected as usize] += 1;
            }
        }
    }
    assert!(counts[0] > 0 && counts[1] > 0);
    println!("128f ACVP: rejected={} accepted={}", counts[0], counts[1]);
}
