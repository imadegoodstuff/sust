//! Anchor IDL spec 0.1.0 for the wire format in runtime/src/lib.rs.
//! The tag is the entire discriminator, not a field of the account type.

use super::{crate_name, Program, Type};
use std::fmt::Write;

// The runtime has exactly six instructions. In particular the guarded
// functions are variants of execute's argument, not top-level instructions.
const RUNTIME: &str = r#"  "instructions": [
    {
      "name": "init_vault", "discriminator": [0],
      "accounts": [
        {"name": "payer", "signer": true, "writable": true},
        {"name": "vault", "writable": true, "docs": ["PDA: ['vault', sha256(pq_pk || hybrid || ed25519_pk)]."]},
        {"name": "system_program", "address": "11111111111111111111111111111111"}
      ],
      "args": [
        {"name": "pq_pk", "type": {"array": ["u8", 32]}},
        {"name": "hybrid", "type": "bool"},
        {"name": "ed25519_pk", "type": "pubkey", "docs": ["All zeroes unless hybrid."]}
      ]
    },
    {
      "name": "open_session", "discriminator": [1],
      "accounts": [
        {"name": "authority", "signer": true, "writable": true},
        {"name": "session", "writable": true, "pda": {"seeds": [
          {"kind": "const", "value": [115, 101, 115, 115, 105, 111, 110]},
          {"kind": "account", "path": "vault"},
          {"kind": "account", "path": "authority"}
        ]}},
        {"name": "vault"},
        {"name": "system_program", "address": "11111111111111111111111111111111"}
      ],
      "args": [{"name": "call_hash", "type": {"array": ["u8", 32]}, "docs": ["SHA-256 of GuardedCall including selector, excluding the execute tag."]}]
    },
    {
      "name": "write", "discriminator": [2],
      "docs": ["Header only. Append a nonempty raw signature chunk after offset (u16 LE), without a Borsh length prefix. The header alone is invalid."],
      "accounts": [
        {"name": "authority", "signer": true},
        {"name": "session", "writable": true}
      ],
      "args": [{"name": "offset", "type": "u16"}]
    },
    {
      "name": "verify", "discriminator": [3],
      "accounts": [
        {"name": "authority", "signer": true},
        {"name": "session", "writable": true},
        {"name": "vault"}
      ],
      "args": [{"name": "max_stages", "type": "u8", "docs": ["At least one."]}]
    },
    {
      "name": "execute", "discriminator": [4],
      "docs": [
        "Append remaining accounts as needed: writable SOL recipients; token_balance accounts; writable SPL Token sources and destinations plus the SPL Token program for transfer_token.",
        "For a hybrid vault also append the Ed25519 signer if different from authority."
      ],
      "accounts": [
        {"name": "authority", "signer": true, "writable": true},
        {"name": "session", "writable": true},
        {"name": "vault", "writable": true},
        {"name": "treasury", "writable": true, "pda": {"seeds": [
          {"kind": "const", "value": [116, 114, 101, 97, 115, 117, 114, 121]},
          {"kind": "account", "path": "vault"}
        ]}},
        {"name": "system_program", "address": "11111111111111111111111111111111"}
      ],
      "args": [{"name": "call", "type": {"defined": {"name": "GuardedCall"}}}]
    },
    {
      "name": "close_session", "discriminator": [5],
      "accounts": [
        {"name": "authority", "signer": true, "writable": true},
        {"name": "session", "writable": true}
      ],
      "args": []
    }
  ],
  "accounts": [
    {"name": "Vault", "discriminator": [1]},
    {"name": "Session", "discriminator": [2]}
  ],
  "types": [
    {"name": "Vault", "type": {"kind": "struct", "fields": [
      {"name": "bump", "type": "u8"},
      {"name": "treasury_bump", "type": "u8"},
      {"name": "hybrid", "type": "bool"},
      {"name": "pq_pk", "type": {"array": ["u8", 32]}},
      {"name": "ed25519_pk", "type": "pubkey"},
      {"name": "nonce", "type": "u64"},
      {"name": "state", "type": {"defined": {"name": "VaultState"}}}
    ]}},
    {"name": "Session", "type": {"kind": "struct", "fields": [
      {"name": "status", "type": "u8"},
      {"name": "bump", "type": "u8"},
      {"name": "stage", "type": "u8"},
      {"name": "authority", "type": "pubkey"},
      {"name": "vault", "type": "pubkey"},
      {"name": "nonce", "type": "u64"},
      {"name": "call_hash", "type": {"array": ["u8", 32]}},
      {"name": "message", "type": {"array": ["u8", 32]}},
      {"name": "written", "type": "u16"},
      {"name": "node", "type": {"array": ["u8", 16]}},
      {"name": "idx_tree", "type": "u64"},
      {"name": "idx_leaf", "type": "u16"},
      {"name": "signature", "type": {"array": ["u8", 7856]}}
    ]}},
"#;

// SustError discriminants are contiguous from 0x5300.
const ERRORS: &[&str] = &[
    "BadInstruction",
    "NotSigner",
    "WrongOwner",
    "WrongAccountType",
    "WrongAddress",
    "WrongAuthority",
    "WrongStatus",
    "WrongVault",
    "OutOfOrderWrite",
    "SignatureTooLong",
    "StaleNonce",
    "WrongCall",
    "HybridSignerMissing",
    "BadConfig",
    "Overflow",
    "DivideByZero",
    "BadArguments",
    "MissingAccount",
    "NotTokenAccount",
];

fn field(name: &str, ty: Type) -> String {
    let ty = match ty {
        Type::Address => "pubkey",
        _ => ty.name(),
    };
    format!(r#"{{"name": "{name}", "type": "{ty}"}}"#)
}

/// `address` is a base58 program id validated by the CLI. All other dynamic
/// names are Sust identifiers (ASCII letters, underscores and digits).
pub fn solana_idl(p: &Program, address: &str) -> String {
    interface(p, address, false)
}

pub fn solana_idl_v2(p: &Program, address: &str) -> String {
    interface(p, address, true)
}

fn interface(p: &Program, address: &str, v2: bool) -> String {
    let mut o = format!(
        "{{\n  \"address\": \"{address}\",\n  \"metadata\": {{\"name\": \"{}\", \"version\": \"0.1.0\", \"spec\": \"0.1.0\"}},\n",
        crate_name(&p.name)
    );
    if v2 {
        o.push_str(include_str!("v2-idl.inc"));
    } else {
        o.push_str(RUNTIME);
    }
    let state: Vec<_> = p.state.iter().map(|f| field(&f.name, f.ty)).collect();
    let _ =
        writeln!(o, r#"    {{"name": "VaultState", "type": {{"kind": "struct", "fields": [{}]}}}},"#, state.join(", "));
    o.push_str("    {\"name\": \"GuardedCall\", \"type\": {\"kind\": \"enum\", \"variants\": [\n");
    // Borsh uses a one-byte variant index followed by the fields in order.
    for (i, f) in p.funcs.iter().enumerate() {
        debug_assert_eq!(i, usize::from(f.selector));
        if i != 0 {
            o.push_str(",\n");
        }
        let _ = write!(o, "      {{\"name\": \"{}\"", f.name);
        if !f.params.is_empty() {
            let params: Vec<_> = f.params.iter().map(|(n, t)| {
                if let Some(c) = f.constraints.get(n) {
                    let accounts = match c {
                        crate::parse::Constraint::Signer => "append as a signer",
                        crate::parse::Constraint::TreasuryPda => "must equal the fixed treasury PDA",
                        crate::parse::Constraint::Pda { .. } => "canonical PDA of this program with seeds [sust, seed pubkey]; address check only",
                        crate::parse::Constraint::Token { .. } => "append account; transfers require writable accounts and SPL Token",
                        crate::parse::Constraint::Token2022 { .. } => "append account and mint, no extensions; transfers require writable token accounts and Token-2022 (TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb)",
                        crate::parse::Constraint::AssociatedToken { decimals: None, .. } => "append canonical SPL Token ATA; transfers require writable accounts and SPL Token",
                        crate::parse::Constraint::AssociatedToken { decimals: Some(_), .. } => "append canonical Token-2022 ATA (base or ImmutableOwner only) and extension-free mint; transfers require writable accounts and Token-2022",
                    };
                    format!(r#"{{"name": "{n}", "type": "pubkey", "docs": ["{}: {accounts}."]}}"#, c.spelling())
                } else {
                    field(n, *t)
                }
            }).collect();
            let _ = write!(o, ", \"fields\": [{}]", params.join(", "));
        }
        o.push('}');
    }
    o.push_str("\n    ]}}\n  ],\n  \"errors\": [");
    for (i, name) in ERRORS.iter().enumerate() {
        if i != 0 {
            o.push(',');
        }
        let _ = write!(o, "\n    {{\"code\": {}, \"name\": \"{name}\"}}", 0x5300 + i);
    }
    if v2 {
        for (i, name) in ["SessionExpired", "WrongDomain", "RecoveryPending", "RecoveryNotReady", "StaleKey"].iter().enumerate() {
            let _ = write!(o, ",\n    {{\"code\": {}, \"name\": \"{name}\"}}", 0x5313 + i);
        }
    }
    for r in &p.requires {
        let _ = write!(
            o,
            ",\n    {{\"code\": {}, \"name\": \"Require{}\", \"msg\": \"require failed in {} at {}:{}\"}}",
            0x5400 + r.code,
            r.code,
            r.function,
            r.pos.line,
            r.pos.col
        );
    }
    o.push_str("\n  ]\n}\n");
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    const ADDRESS: &str = "11111111111111111111111111111111";

    #[test]
    fn runtime_dispatch_and_payloads() {
        let p = crate::compile(
            "vault Game { state { who: address, turn: bool }
             guarded fn reset() {}
             guarded fn play(player: address, count: u64) { require count > 0 } }",
        )
        .unwrap();
        let idl = solana_idl(&p, ADDRESS);
        assert_eq!(idl.matches("\"discriminator\":").count(), 8);
        for (i, name) in
            ["init_vault", "open_session", "write", "verify", "execute", "close_session"].iter().enumerate()
        {
            assert!(idl.contains(&format!(r#""name": "{name}", "discriminator": [{i}]"#)));
        }
        assert!(idl.contains(r#""name": "Vault", "discriminator": [1]"#));
        assert!(idl.contains(r#""name": "Session", "discriminator": [2]"#));
        assert!(idl.contains(r#""name": "who", "type": "pubkey""#));
        assert!(idl.contains(r#""name": "turn", "type": "bool""#));
        assert!(idl.contains(r#""code": 21504, "name": "Require0""#));
        assert!(idl.contains(r#""name": "reset"},"#));
        assert!(idl.contains(
            r#""name": "play", "fields": [{"name": "player", "type": "pubkey"}, {"name": "count", "type": "u64"}]"#
        ));
        assert!(!idl.contains("\"bytes\"")); // Not a length-prefixed write or execute.
    }

    #[test]
    fn all_selector_values_in_source_order() {
        let mut src = String::from("vault V {");
        for selector in 0..=255 {
            let _ = write!(src, " guarded fn f{selector}() {{}}");
        }
        src.push('}');
        let idl = solana_idl(&crate::compile(&src).unwrap(), ADDRESS);
        let (_, variants) = idl.split_once("\"variants\": [\n").unwrap();
        let mut lines = variants.lines();
        for selector in 0..=255 {
            let line = lines.next().unwrap().trim().trim_end_matches(',');
            assert_eq!(line, format!(r#"{{"name": "f{selector}"}}"#));
        }
    }
}
