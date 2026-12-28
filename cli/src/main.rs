//! `sust`: keys and signatures for Sust programs, on your own machine.
//!
//!   sust keygen                         one key pair
//!   sust keygen-batch <n>               n key pairs, on all cores
//!   sust sign <sk-hex> <msg-hex>        sign a 32-byte call message
//!   sust verify <pk-hex> <msg-hex> <sig-hex>
//!   sust bench <n>                      keygen + sign + verify, on all cores
//!
//! Signatures use the context string "sust-v1", as the on-chain runtime
//! expects. Signing uses RustCrypto `slh-dsa`; verifying uses `sust-slh`, the
//! same code that runs on chain.

use rand::Rng;
use rayon::prelude::*;
use sha2::{Digest, Sha256 as Sha2_256};
use slh_dsa::{Sha2_128s, SigningKey, VerifyingKey};
use std::time::Instant;
use sust_slh::{Sha256, PK_LEN, SIG_LEN};

const CONTEXT: &[u8] = b"sust-v1";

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

fn new_key() -> SigningKey<Sha2_128s> {
    let mut seeds = [0u8; 48];
    rand::rng().fill_bytes(&mut seeds);
    SigningKey::slh_keygen_internal(&seeds[..16], &seeds[16..32], &seeds[32..])
}

fn public(sk: &SigningKey<Sha2_128s>) -> Vec<u8> {
    let vk: &VerifyingKey<Sha2_128s> = sk.as_ref();
    vk.to_vec()
}

fn sign(sk: &SigningKey<Sha2_128s>, msg: &[u8]) -> Vec<u8> {
    let mut opt_rand = [0u8; 16];
    rand::rng().fill_bytes(&mut opt_rand);
    sk.try_sign_with_context(msg, CONTEXT, Some(&opt_rand))
        .expect("context fits")
        .to_vec()
}

fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let (Ok(pk), Ok(sig)) = (<&[u8; PK_LEN]>::try_from(pk), <&[u8; SIG_LEN]>::try_from(sig))
    else {
        return false;
    };
    sust_slh::verify::<Native>(pk, sig, msg, CONTEXT)
}

fn unhex(s: &str, what: &str) -> Vec<u8> {
    hex::decode(s.trim_start_matches("0x")).unwrap_or_else(|_| {
        eprintln!("{what} is not valid hex");
        std::process::exit(2)
    })
}

fn usage() -> ! {
    eprintln!(
        "usage: sust keygen | keygen-batch <n> | sign <sk-hex> <msg-hex> | verify <pk-hex> <msg-hex> <sig-hex> | bench <n>"
    );
    std::process::exit(2)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let arg = |i: usize| args.get(i).map(String::as_str).unwrap_or_else(|| usage());
    match arg(0) {
        "keygen" => {
            let sk = new_key();
            println!("secret {}", hex::encode(sk.to_vec()));
            println!("public {}", hex::encode(public(&sk)));
        }
        "keygen-batch" => {
            let n: usize = arg(1).parse().unwrap_or_else(|_| usage());
            let keys: Vec<(String, String)> = (0..n)
                .into_par_iter()
                .map(|_| {
                    let sk = new_key();
                    (hex::encode(sk.to_vec()), hex::encode(public(&sk)))
                })
                .collect();
            for (sk, pk) in keys {
                println!("secret {sk} public {pk}");
            }
        }
        "sign" => {
            let sk_bytes = unhex(arg(1), "secret key");
            let sk = SigningKey::<Sha2_128s>::try_from(sk_bytes.as_slice()).unwrap_or_else(|_| {
                eprintln!("secret key must be 64 bytes");
                std::process::exit(2)
            });
            println!("{}", hex::encode(sign(&sk, &unhex(arg(2), "message"))));
        }
        "verify" => {
            let ok = verify(
                &unhex(arg(1), "public key"),
                &unhex(arg(2), "message"),
                &unhex(arg(3), "signature"),
            );
            println!("{}", if ok { "valid" } else { "invalid" });
            std::process::exit(if ok { 0 } else { 1 });
        }
        "bench" => {
            let n: usize = arg(1).parse().unwrap_or_else(|_| usage());
            let threads = rayon::current_num_threads();

            let t = Instant::now();
            let keys: Vec<_> = (0..n).into_par_iter().map(|_| new_key()).collect();
            let keygen = t.elapsed().as_secs_f64();

            let msg = [7u8; 32];
            let t = Instant::now();
            let sigs: Vec<_> = keys.par_iter().map(|sk| sign(sk, &msg)).collect();
            let signing = t.elapsed().as_secs_f64();

            let pks: Vec<_> = keys.iter().map(public).collect();
            let t = Instant::now();
            let ok = pks
                .par_iter()
                .zip(&sigs)
                .filter(|(pk, sig)| verify(pk, &msg, sig))
                .count();
            let verifying = t.elapsed().as_secs_f64();

            println!("threads {threads}, {n} of each, {ok}/{n} verified");
            println!("keygen  {:>8.1} per second", n as f64 / keygen);
            println!("sign    {:>8.1} per second", n as f64 / signing);
            println!("verify  {:>8.1} per second", n as f64 / verifying);
            if ok != n {
                std::process::exit(1);
            }
        }
        _ => usage(),
    }
}
