use crate::{check, compile, fmt, gen, lex, parse, policy};

fn report(src: &str) -> String {
    let ast = parse::parse(lex::lex(src).unwrap()).unwrap();
    let program = check::check(&ast).unwrap();
    policy::analyze(&ast, &program).unwrap().json()
}

fn rejected(src: &str, reason: &str) {
    let Err(err) = compile(src) else {
        panic!("accepted: {src}")
    };
    assert!(
        err.msg.contains("invariant '") && err.msg.contains(reason),
        "{src}: {}",
        err.msg
    );
}

fn vault(rule: &str, body: &str) -> String {
    format!(
        "vault V {{
            const UNIT: u64 = 4
            state {{ used: bool, owner: address, dest: address, limit: u64 }}
            invariant test: {rule}
            guarded fn pay(a: signer, to: address, n: u64, b: bool) {{ {body} }}
        }}"
    )
}

#[test]
fn permit_has_stable_ids_and_no_runtime_or_idl_footprint() {
    let src = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../tools/proof/examples/permit.sust"
    ))
    .unwrap()
    .replace("\r\n", "\n");
    assert_eq!(fmt::format(&src).unwrap(), src);
    let json = report(&src);
    assert!(json.contains(r#""warningCount":0"#));
    assert!(json.contains(r#""invariants":[{"id":"one_use","kind":"single_use","status":"checked","scope":"Source check"#));
    assert_eq!(json.matches(r#""status":"checked""#).count(), 4);
    // Preserve line numbers: the IDL includes require locations.
    let without = src
        .lines()
        .map(|line| {
            if line.trim_start().starts_with("invariant ") {
                ""
            } else {
                line
            }
        })
        .collect::<Vec<_>>()
        .join("\n");
    assert!(!report(&without).contains("\"invariants\""));
    let a = compile(&src).unwrap();
    let b = compile(&without).unwrap();
    assert_eq!(gen::rust(&a, "p"), gen::rust(&b, "p"));
    assert_eq!(gen::idl(&a), gen::idl(&b));
    assert_eq!(gen::solana_idl(&a, ""), gen::solana_idl(&b, ""));
    assert_eq!(gen::solana_idl_v2(&a, ""), gen::solana_idl_v2(&b, ""));
}

#[test]
fn declarations_are_contextual_formatted_and_fail_closed() {
    let src =
        "vault V{guarded fn invariant(invariant:u64){} invariant i:sol_per_call(10000); // cap\n}";
    let formatted = fmt::format(src).unwrap();
    assert!(formatted.contains("invariant i: sol_per_call(10_000)  // cap"));
    assert_eq!(fmt::format(&formatted).unwrap(), formatted);
    assert_eq!(report(src), report(&formatted));
    rejected(
        &vault("sol_per_call(1) invariant test: sol_per_call(2)", ""),
        "duplicate",
    );
    rejected(&vault("arbitrary(pay)", ""), "unknown invariant kind");
    rejected(&vault("single_use(pay, used)", ""), "arguments");
    rejected(&vault("single_use(pay, self.limit)", ""), "bool state");
    rejected(&vault("recipient(pay, self.used)", ""), "address state");
    rejected(&vault("exit(missing, to)", ""), "unknown guarded");
    rejected(&vault("sol_per_call(UNIT / 0)", ""), "compile-time");
    rejected(&vault("sol_per_call(self.limit)", ""), "compile-time");
}

#[test]
fn use_requires_a_dominating_guard_and_consumption_on_both_arms() {
    let rule = "single_use(pay, self.used)";
    for body in [
        "require !self.used self.used = true",
        "require self.used != true && b self.used = true",
        "if b { require false == self.used } else { require !self.used } self.used = true",
        "require !self.used if b { self.used = true } else { self.used = true }",
    ] {
        compile(&vault(rule, body)).unwrap();
    }
    for body in [
        "self.used = true require !self.used",
        "require self.used == true self.used = true",
        "require self.used != false self.used = true",
        "require !self.used || b self.used = true",
        "if b {require !self.used} self.used = true",
        "require !self.used self.used = true self.used = true",
        "require !self.used if b {self.used = true} require !self.used self.used = true",
    ] {
        rejected(&vault(rule, body), "guard");
    }
    for body in [
        "",
        "if !self.used { self.used = true }",
        "require !self.used if b { self.used = true }",
    ] {
        rejected(&vault(rule, body), "every successful path");
    }
}

#[test]
fn resets_and_alternate_writers_are_rejected_even_in_nested_branches() {
    let rule = "single_use(pay, self.used)";
    for value in ["false", "b", "!b", "self.used"] {
        rejected(
            &vault(rule, &format!("require !self.used self.used = {value}")),
            "reset",
        );
    }
    let src = vault(rule, "require !self.used self.used = true");
    for value in ["false", "true", "flag"] {
        let other = format!("guarded fn other(flag: bool) {{ if flag {{ self.used = {value} }} }}");
        rejected(
            &src.replace("invariant test", &format!("{other} invariant test")),
            "other may write",
        );
    }
}

#[test]
fn hard_cap_uses_whole_call_bounds_for_every_function() {
    let rule = "sol_per_call(UNIT * 2 + 2)";
    compile(&vault(
        rule,
        "require n <= 8 if b {transfer(to,n)} else {transfer(to,7)} transfer(to,2)",
    ))
    .unwrap();
    for body in [
        "transfer(to, 6) transfer(to, 5)",
        "if b {require n <= 10} transfer(to,n)",
        "require self.limit <= 10 self.limit = n transfer(to,self.limit)",
        "transfer(to,18446744073709551615) transfer(to,1)",
    ] {
        rejected(&vault(rule, body), "upper bound");
    }
    let src = vault(rule, "").replace(
        "invariant test",
        "guarded fn extra() {transfer(self.dest,11)} invariant test",
    );
    rejected(&src, "extra has SOL upper bound 11");
}

#[test]
fn named_authority_and_destinations_are_not_generic_entry_trust() {
    let auth = "authority(pay, a, self.owner)";
    let dest = "recipient(pay, self.dest)";
    let src = vault(&format!("{auth} invariant payee: {dest}"),
        "require self.owner == a && to == self.dest if b { transfer(to,1) } else { transfer_token(self.owner,self.dest,2) }");
    assert_eq!(report(&src).matches(r#""status":"checked""#).count(), 2);
    rejected(
        &vault("authority(pay, to, self.owner)", "require to == self.owner"),
        "signer parameter",
    );
    for body in [
        "require a == self.dest",
        "require a == self.owner || b",
        "if b {require a == self.owner}",
        "self.owner = a require a == self.owner",
    ] {
        rejected(&vault(auth, body), "leading require");
    }
    rejected(&vault(dest, ""), "no transfer");
    rejected(
        &vault(dest, "if b {self.dest = to} transfer(self.dest,1)"),
        "may change",
    );
    for body in [
        "transfer(self.owner,1)",
        "require to == self.dest || b transfer(to,1)",
        "transfer(to,1) require to == self.dest",
        "transfer(self.dest,1) if b {transfer_token(self.dest,self.owner,1)}",
    ] {
        rejected(&vault(dest, body), "must target");
    }
}

#[test]
fn conservation_requires_a_fresh_balance_and_a_token_free_vault() {
    let rule = "conserve_sol()";
    compile(&vault(
        rule,
        "if b { require n <= balance() transfer(to,n) } else { transfer(to,balance()) }",
    ))
    .unwrap();
    rejected(&vault(rule, ""), "no SOL transfer");
    for body in [
        "transfer(to, 1)",
        "require 1 <= balance() transfer(to,2)",
        "require n <= balance() transfer(to,n) transfer(to,n)",
        "if b {require n <= balance()} transfer(to,n)",
        "require self.limit <= balance() self.limit = n transfer(to,self.limit)",
    ] {
        rejected(&vault(rule, body), "immediately preceding");
    }
    for body in [
        "transfer_token(self.dest,to,1)",
        "if false {let t = token_balance(to)}",
    ] {
        rejected(&vault(rule, body), "token-free");
    }
    rejected(
        &vault(rule, "transfer(self.dest,balance())").replace("to: address", "to: token_account"),
        "token-free",
    );
}

#[test]
fn exit_requires_an_unconditional_callable_full_balance_transfer() {
    let src = "vault V { state { locked: bool, dest: address }
        invariant out: exit(withdraw, to)
        guarded fn withdraw(to: address) { transfer(to, balance()) } }";
    let json = report(src);
    assert!(json.contains("Assumes valid authorized dispatch"));
    assert!(json.contains("S103")); // Independent policy warnings still apply.
    for body in [
        "",
        "require !self.locked transfer(to,balance())",
        "if self.locked {transfer(to,balance())}",
        "transfer(to,1)",
        "transfer(self.dest,balance())",
        "transfer(to,balance()) self.locked = true",
    ] {
        rejected(
            &src.replace("transfer(to, balance())", body),
            "expected only",
        );
    }
    for params in [
        "to: signer",
        "to: address, extra: bool",
        "to: address, m: token_account",
    ] {
        rejected(&src.replace("to: address", params), "expected only");
    }
}
