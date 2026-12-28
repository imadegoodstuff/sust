//! sustc: the Sust compiler.
//!
//!   sustc check <file.sust>              check the program
//!   sustc audit <file.sust> [--strict]   policy diagnostics and CU estimates (JSON)
//!   sustc tokens <file.sust>             count lexical tokens, excluding EOF
//!   sustc emit  <file.sust>              print the generated Rust
//!   sustc idl   <file.sust>              print the interface (JSON)
//!   sustc solana-idl <file.sust> [--program-id ADDRESS]
//!   sustc build <file.sust> [--out DIR] [--verify] [--genesis-hash BASE58]
//!   sustc fmt   <file.sust> [--write | --check]
//!                                        print the program in the standard layout,
//!                                        rewrite the file, or fail if it would change
//!
//! `build` writes a Rust crate that depends on `sust-runtime` and runs
//! `cargo build-sbf` on it, so the Solana toolchain must be installed.

mod check;
mod fmt;
mod gen;
mod lex;
mod parse;
mod policy;

use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

/// Source text to checked program.
pub fn compile(src: &str) -> Result<check::Program, lex::Error> {
    let ast = parse::parse(lex::lex(src)?)?;
    let program = check::check(&ast)?;
    if !ast.invariants.is_empty() {
        policy::analyze(&ast, &program)?;
    }
    Ok(program)
}

fn usage() -> ExitCode {
    eprintln!(
        "usage: sustc check|audit|emit|idl|solana-idl|compile <file.sust> [--strict]\n       sustc build <file.sust> [--out DIR] [--runtime DIR] [--strict] [--verify] [--genesis-hash BASE58]\n       solana-idl, compile and build accept --program-id ADDRESS\n       check, audit, compile and build accept repeated --target NETWORK:PROGRAM_ID\n       sustc tokens <file.sust>\n       sustc fmt <file.sust> [--write | --check]"
    );
    ExitCode::from(2)
}

// Count decoded bytes, including each leading base58 zero. Never silently
// substitute the System program for an IDL whose deployment is unknown.
fn program_address(address: &str) -> bool {
    decode_address(address).is_some()
}

fn decode_address(address: &str) -> Option<[u8; 32]> {
    const ALPHABET: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    if !(32..=44).contains(&address.len()) { return None; }
    let mut bytes = [0u8; 32];
    for c in address.bytes() {
        let digit = ALPHABET.iter().position(|b| *b == c)?;
        let mut carry = digit as u16;
        for b in bytes.iter_mut().rev() {
            carry += u16::from(*b) * 58;
            *b = carry as u8;
            carry >>= 8;
        }
        if carry != 0 { return None; }
    }
    (address.bytes().take_while(|&b| b == b'1').count() == bytes.iter().take_while(|&&b| b == 0).count()).then_some(bytes)
}

fn main() -> ExitCode {
    on_big_stack(run).unwrap_or(ExitCode::FAILURE)
}

/// A long chain such as `a + a + a + ...` is a deep tree; the compiler runs
/// on a thread with the stack to walk it.
fn on_big_stack<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> std::thread::Result<T> {
    std::thread::Builder::new()
        .stack_size(256 << 20)
        .spawn(f)
        .expect("starting the compiler thread")
        .join()
}

fn run() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (Some(cmd), Some(file)) = (args.first(), args.get(1)) else { return usage() };

    let mut out_dir = PathBuf::from("deploy");
    let mut address = "";
    let mut genesis = None;
    let mut verify = false;
    let mut targets = Vec::new();
    let mut check_runtime = cmd == "build";
    // Where the compiler was built, the runtime is next to it.
    let mut runtime = std::env::var("SUST_RUNTIME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("runtime"));
    let (mut write, mut check_only, mut strict) = (false, false, false);
    let mut rest = args[2..].iter();
    while let Some(flag) = rest.next() {
        match flag.as_str() {
            "--write" => write = true,
            "--check" => check_only = true,
            "--strict" if !matches!(cmd.as_str(), "tokens" | "fmt") => strict = true,
            "--verify" if cmd == "build" => verify = true,
            "--genesis-hash" if cmd == "build" && genesis.is_none() => {
                let Some(hash) = rest.next().filter(|s| decode_address(s).is_some_and(|b| b != [0; 32])) else {
                    eprintln!("expected a nonzero, 32-byte cluster genesis hash in base58");
                    return ExitCode::from(2);
                };
                genesis = Some(hash.as_str());
            }
            "--target" if matches!(cmd.as_str(), "check" | "audit" | "compile" | "build") => {
                let Some((network, id)) = rest.next().and_then(|s| s.split_once(':')) else { return usage() };
                if network.is_empty() || !network.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') || !program_address(id) {
                    return usage();
                }
                targets.push((network, id));
            }
            "--program-id" if matches!(cmd.as_str(), "build" | "solana-idl" | "compile") => {
                let Some(id) = rest.next().filter(|id| program_address(id)) else {
                    eprintln!("expected a 32-byte Solana program address in base58");
                    return ExitCode::from(2);
                };
                address = id;
            }
            "--out" | "--runtime" => match rest.next() {
                Some(v) if flag == "--out" => out_dir = PathBuf::from(v),
                Some(v) => {
                    runtime = PathBuf::from(v);
                    check_runtime = true;
                }
                None => return usage(),
            },
            _ => return usage(),
        }
    }

    let src = match std::fs::read_to_string(file) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("{file}: {e}");
            return ExitCode::FAILURE;
        }
    };
    let report = |e: lex::Error| {
        eprintln!("{file}:{}:{}: error: {}", e.pos.line, e.pos.col, e.msg);
        if let Some(line) = src.lines().nth(e.pos.line as usize - 1) {
            eprintln!("    {line}\n    {}^", " ".repeat(e.pos.col as usize - 1));
        }
        ExitCode::FAILURE
    };

    if cmd == "tokens" {
        return match lex::lex(&src) {
            Ok(tokens) => {
                println!("{}", tokens.len() - 1);
                ExitCode::SUCCESS
            }
            Err(e) => report(e),
        };
    }

    if cmd == "fmt" {
        let formatted = match fmt::format(&src) {
            Ok(f) => f,
            Err(e) => return report(e),
        };
        if check_only {
            if formatted == src {
                return ExitCode::SUCCESS;
            }
            eprintln!("{file}: not in the standard layout; run sustc fmt {file} --write");
            return ExitCode::FAILURE;
        }
        if write {
            if let Err(e) = std::fs::write(file, &formatted) {
                eprintln!("{file}: {e}");
                return ExitCode::FAILURE;
            }
        } else {
            print!("{formatted}");
        }
        return ExitCode::SUCCESS;
    }

    let ast = match lex::lex(&src).and_then(parse::parse) {
        Ok(ast) => ast,
        Err(e) => return report(e),
    };
    let program = match check::check(&ast) {
        Ok(p) => p,
        Err(e) => return report(e),
    };
    let mut analysis = match policy::analyze(&ast, &program) {
        Ok(a) => a,
        Err(e) => return report(e),
    };
    analysis.check_deployments(&targets);
    let mismatch = check_runtime && !runtime_matches(&runtime);
    if mismatch { analysis.runtime_changed(); }
    if cmd == "audit" {
        println!("{}", analysis.json());
    } else if strict || matches!(cmd.as_str(), "check" | "build") {
        analysis.print(file);
    }
    if (strict && analysis.has_warnings()) || ((verify || genesis.is_some()) && mismatch) {
        return ExitCode::FAILURE;
    }

    match cmd.as_str() {
        "audit" => ExitCode::SUCCESS,
        "compile" => {
            // One parse, one checked IR and one billing operation for all outputs.
            let rust = gen::rust(&program, file);
            let mut quoted = String::with_capacity(rust.len());
            for ch in rust.chars() {
                match ch {
                    '"' => quoted.push_str("\\\""),
                    '\\' => quoted.push_str("\\\\"),
                    '\n' => quoted.push_str("\\n"),
                    '\u{00}'..='\u{1f}' => quoted.push_str(&format!("\\u{:04x}", ch as u32)),
                    _ => quoted.push(ch),
                }
            }
            println!(r#"{{"idl":{},"solanaIdl":{},"report":{},"rust":"{}"}}"#,
                     gen::idl(&program), gen::solana_idl(&program, address), analysis.json(), quoted);
            ExitCode::SUCCESS
        }
        "check" => {
            println!(
                "{file}: ok: vault {}, {} guarded fn, {} bytes of state",
                program.name,
                program.funcs.len(),
                program.state_len
            );
            ExitCode::SUCCESS
        }
        "emit" => {
            print!("{}", gen::rust(&program, file));
            ExitCode::SUCCESS
        }
        "idl" => {
            print!("{}", gen::idl(&program));
            ExitCode::SUCCESS
        }
        "solana-idl" => {
            print!("{}", gen::solana_idl(&program, address));
            ExitCode::SUCCESS
        }
        "build" => match build(&program, file, &analysis, BuildOptions {
            out_dir: &out_dir, runtime: &runtime, verify, address, genesis,
        }) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("sustc: {e}");
                ExitCode::FAILURE
            }
        },
        _ => usage(),
    }
}

struct BuildOptions<'a> {
    out_dir: &'a Path,
    runtime: &'a Path,
    verify: bool,
    address: &'a str,
    genesis: Option<&'a str>,
}

fn runtime_matches(runtime: &Path) -> bool {
    // A source pin, not a claim about dependency resolution or emitted machine code.
    // The stock Execute checks the session, nonce and call before dispatch.
    for (rel, expected) in [
        ("src/lib.rs", include_str!("../../runtime/src/lib.rs")),
        ("src/v2.rs", include_str!("../../runtime/src/v2.rs")),
        ("src/accounts.rs", include_str!("../../runtime/src/accounts.rs")),
        ("Cargo.toml", include_str!("../../runtime/Cargo.toml")),
        ("../crates/sust-slh/src/lib.rs", include_str!("../../crates/sust-slh/src/lib.rs")),
        ("../crates/sust-slh/Cargo.toml", include_str!("../../crates/sust-slh/Cargo.toml")),
    ] {
        let matches = std::fs::read_to_string(runtime.join(rel))
            .is_ok_and(|s| s.lines().eq(expected.lines()));
        if !matches { return false; }
    }
    true
}

fn build(program: &check::Program, file: &str, analysis: &policy::Report, options: BuildOptions) -> Result<(), String> {
    let BuildOptions { out_dir, runtime, verify, address, genesis } = options;
    if genesis.is_some() && program.state_len > 9916 {
        return Err("V2 vault state exceeds 9916 bytes".into());
    }
    let name = gen::crate_name(&program.name);
    let io = |what: &str, e: std::io::Error| format!("{what}: {e}");

    std::fs::create_dir_all(out_dir).map_err(|e| io("creating the output directory", e))?;
    let out_dir = out_dir.canonicalize().map_err(|e| io("output directory", e))?;
    let runtime = runtime
        .canonicalize()
        .map_err(|e| format!("runtime crate not found at {}: {e} (use --runtime or SUST_RUNTIME)", runtime.display()))?;

    let krate = out_dir.join("gen").join(&name);
    std::fs::create_dir_all(krate.join("src")).map_err(|e| io("creating the generated crate", e))?;
    let manifest = krate.join("Cargo.toml");
    let mut cargo = gen::cargo_toml(program, &runtime.to_string_lossy());
    let pin = krate.join("src/genesis.rs");
    let domain = if let Some(hash) = genesis {
        let bytes = decode_address(hash).ok_or("invalid genesis hash")?;
        std::fs::write(&pin, format!("{bytes:?}\n")).map_err(|e| io("writing genesis pin", e))?;
        cargo.push_str("\n[features]\ndefault = [\"sust-v2\"]\nsust-v2 = []\n");
        format!(r#"{{"version":2,"genesisHash":"{hash}","programId":"{address}","context":"sust-v2","domain":"SUST-V2/call"}}"#)
    } else {
        if pin.exists() { return Err("refusing to overwrite a V2 directory with V1; use a separate --out".into()); }
        format!(r#"{{"version":1,"programId":"{address}","context":"sust-v1","domain":"SUST-V1/call"}}"#)
    };
    std::fs::write(out_dir.join(format!("{name}.domain.json")), domain).map_err(|e| io("writing domain", e))?;
    std::fs::write(&manifest, cargo)
        .map_err(|e| io("writing Cargo.toml", e))?;
    std::fs::write(krate.join("src").join("lib.rs"), gen::rust(program, file)).map_err(|e| io("writing lib.rs", e))?;
    std::fs::write(out_dir.join(format!("{name}.json")), gen::idl(program)).map_err(|e| io("writing the IDL", e))?;
    std::fs::write(out_dir.join(format!("{name}.audit.json")), analysis.json()).map_err(|e| io("writing the policy report", e))?;
    let solana = if genesis.is_some() { gen::solana_idl_v2 } else { gen::solana_idl };
    std::fs::write(out_dir.join(format!("{name}.solana.json")), solana(program, address))
        .map_err(|e| io("writing the Solana IDL", e))?;

    if verify {
        // The checker re-emits independently, requires an exact byte match
        // and checks the extracted instance in Lean before invoking the backend.
        let checker = Path::new(env!("CARGO_MANIFEST_DIR")).join("../scripts/verify-artifact.py");
        let status = Command::new("python3")
            .arg(checker)
            .arg("--idl").arg(out_dir.join(format!("{name}.json")))
            .arg("--rust").arg(krate.join("src/lib.rs"))
            .arg("--").arg(file)
            .status().map_err(|e| io("starting the Lean artifact check", e))?;
        if !status.success() {
            return Err(format!("Lean artifact check failed ({status}); sBPF build skipped"));
        }
    }

    let status = Command::new("cargo")
        .arg("build-sbf")
        // Devnet and mainnet no longer accept deployments of sBPF v0, v1 or v2 (SIMD-0500).
        .arg("--arch")
        .arg("v3")
        .arg("--manifest-path")
        .arg(&manifest)
        .arg("--sbf-out-dir")
        .arg(&out_dir)
        .status()
        .map_err(|e| format!("could not run cargo build-sbf: {e}"))?;
    if !status.success() {
        return Err(format!("cargo build-sbf failed ({status})"));
    }

    let so = out_dir.join(format!("{name}.so"));
    let size = std::fs::metadata(&so).map_err(|e| io("reading the built program", e))?.len();
    println!("{file}: built {} ({size} bytes) and {name}.json", so.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn solana_addresses_have_canonical_length() {
        assert!(program_address("11111111111111111111111111111111"));
        assert!(program_address("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"));
        assert!(!program_address("111111111111111111111111111111111"));
        assert!(!program_address(&"z".repeat(44)));
        assert!(!program_address(&"0".repeat(32)));
    }

    #[test]
    fn target_separation_and_runtime_baseline() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        assert!(runtime_matches(&root.join("../runtime")));
        assert!(!runtime_matches(root));
        let ast = parse::parse(lex::lex("vault V { guarded fn f() {} }").unwrap()).unwrap();
        let p = check::check(&ast).unwrap();
        let mut report = policy::analyze(&ast, &p).unwrap();
        report.check_deployments(&[("local", "a"), ("devnet", "b")]);
        assert!(!report.has_warnings());
        report.check_deployments(&[("local", "a"), ("devnet", "a")]);
        assert!(report.json().contains("S402"));
    }

    fn ok(src: &str) -> check::Program {
        match compile(src) {
            Ok(p) => p,
            Err(e) => panic!("{}:{}: {}", e.pos.line, e.pos.col, e.msg),
        }
    }

    /// The source must be rejected at `line:col` with a message containing `part`.
    fn bad(src: &str, line: u32, col: u32, part: &str) {
        match compile(src) {
            Ok(_) => panic!("accepted: {src}"),
            Err(e) => {
                assert!(e.msg.contains(part), "message {:?} lacks {part:?}", e.msg);
                assert_eq!((e.pos.line, e.pos.col), (line, col), "{}", e.msg);
            }
        }
    }

    fn body(stmts: &str) -> String {
        format!("vault V {{\n state {{ n: u64, on: bool, who: address }}\n guarded fn f(a: u64, b: bool, c: address) {{\n{stmts}\n }}\n}}")
    }

    #[test]
    fn examples_compile() {
        for name in ["vault", "allowance", "split", "token_vault"] {
            let path = format!("{}/../examples/{name}.sust", env!("CARGO_MANIFEST_DIR"));
            let p = ok(&std::fs::read_to_string(&path).unwrap());
            assert!(!gen::rust(&p, &path).is_empty());
        }
    }

    #[test]
    fn layout_and_selectors() {
        let p = ok("vault V { state { a: u64, b: bool, c: address, d: u64 }\n guarded fn x() {} guarded fn y(q: u64) {} }");
        let offsets: Vec<usize> = p.state.iter().map(|f| f.offset).collect();
        assert_eq!(offsets, [0, 8, 9, 41]);
        assert_eq!(p.state_len, 49);
        assert_eq!(p.funcs[1].selector, 1);
    }

    #[test]
    fn constants_fold() {
        let p = ok("vault V { const A: u64 = 2 * 3 + 1\n const B: u64 = A * 1_000\n const C: bool = B == 7000 && !false\n guarded fn f(x: u64) { require x < B  require C || x == 0 } }");
        let rust = gen::rust(&p, "t");
        assert!(rust.contains("(p_x < 7000u64)"), "{rust}");
        assert_eq!(p.requires.len(), 2);
    }

    #[test]
    fn generated_code_shape() {
        let p = ok(&body("  let t = a + self.n * 2\n  if b && t > 1 { self.n = t } else if !b { transfer(c, t) }\n  require self.who == c"));
        let rust = gen::rust(&p, "t");
        assert!(rust.contains("sust_runtime::add(p_a, sust_runtime::mul(cx.get_u64(0)?, 2u64)?)?"), "{rust}");
        assert!(rust.contains("cx.set_u64(0, v)?"));
        assert!(rust.contains("cx.transfer(&to, amount)?"));
        assert!(rust.contains("require_failed(0)"));
        assert!(gen::idl(&p).contains("\"code\": 21504"));
    }

    #[test]
    fn crate_names() {
        assert_eq!(gen::crate_name("Allowance"), "allowance");
        assert_eq!(gen::crate_name("TeamSplit2"), "team_split2");
    }

    #[test]
    fn lexer_errors() {
        bad("vault V { guarded fn f() { let x = 1 # 2 } }", 1, 38, "unexpected character");
        bad("vault V { const A: u64 = 18446744073709551616 guarded fn f() {} }", 1, 26, "does not fit");
        bad("vault V { const A: u64 = 12ab guarded fn f() {} }", 1, 26, "followed by a letter");
    }

    #[test]
    fn syntax_errors() {
        bad("vault V { fn f() {} }", 1, 11, "guarded fn");
        bad("vault V { guarded fn f() {} } vault W { guarded fn g() {} }", 1, 31, "one vault");
        bad("vault V { guarded fn let() {} }", 1, 22, "keyword");
        bad(&body("  a = 3"), 4, 3, "cannot be assigned");
        bad(&body("  let x = a < 2 < 3"), 4, 17, "chained");
        bad(&body("  let x = -a"), 4, 11, "negative");
        bad(&body("  let x = foo(a)"), 4, 11, "not a function");
        bad(&body("  self.n"), 5, 2, "expected '='");
        bad("vault V { state { a: u64 } state { b: u64 } guarded fn f() {} }", 1, 28, "one 'state' block");
        bad("vault V { guarded fn f(a: u32) {} }", 1, 27, "expected a type");
    }

    #[test]
    fn nesting_is_limited() {
        let deep = format!("  let x = {}1{}", "(".repeat(5000), ")".repeat(5000));
        bad(&body(&deep), 4, 74, "nested more than");
        let nots = format!("  let x = {}b", "!".repeat(5000));
        bad(&body(&nots), 4, 74, "nested more than");
        let ifs = format!("{}{}", "if b { ".repeat(5000), "}".repeat(5000));
        assert!(compile(&body(&ifs)).is_err());
        // A long flat chain is fine, on the stack that `main` provides.
        let chain = body(&format!("  let x = a{}", " + 1".repeat(12_000)));
        on_big_stack(move || gen::rust(&ok(&chain), "t").len()).unwrap();
    }

    #[test]
    fn type_errors() {
        bad(&body("  let x: bool = a"), 4, 17, "declared bool");
        bad(&body("  self.n = b"), 4, 12, "self.n is u64");
        bad(&body("  require a"), 4, 11, "must be bool");
        bad(&body("  if a { }"), 4, 6, "must be bool");
        bad(&body("  transfer(a, a)"), 4, 12, "must be address");
        bad(&body("  transfer(c, b)"), 4, 15, "must be u64");
        bad(&body("  let x = a + b"), 4, 13, "works on u64");
        bad(&body("  let x = c < c"), 4, 13, "compares u64");
        bad(&body("  let x = a == b"), 4, 13, "one type");
        bad(&body("  let x = a && b"), 4, 13, "works on bool");
        bad(&body("  let x = !a"), 4, 12, "must be bool");
    }

    #[test]
    fn name_errors() {
        bad(&body("  let x = y"), 4, 11, "unknown name 'y'");
        bad(&body("  let x = n"), 4, 11, "self.n");
        bad(&body("  self.zz = 1"), 4, 3, "no state field");
        bad(&body("  let a = 1"), 4, 3, "already a parameter");
        bad(&body("  let x = 1\n  if b { let x = 2 }"), 5, 10, "already a variable");
        bad(&body("  if b { let x = 2 }\n  self.n = x"), 5, 12, "unknown name 'x'");
        bad("vault V { const A: u64 = 1 const A: u64 = 2 guarded fn f() {} }", 1, 28, "declared twice");
        bad("vault V { guarded fn f() {} guarded fn f() {} }", 1, 29, "declared twice");
        bad("vault V { state { a: u64, a: bool } guarded fn f() {} }", 1, 27, "declared twice");
        bad("vault V { const A: u64 = 1 }", 1, 1, "no guarded fn");
        // Sibling blocks may reuse a name.
        ok(&body("  if b { let x = 1 } else { let x = 2 }"));
    }

    #[test]
    fn tokens() {
        let p = ok(&body("  require token_balance(c) >= a\n  transfer_token(self.who, c, a)"));
        assert!(p.tokens);
        let rust = gen::rust(&p, "t");
        assert!(rust.contains("cx.token_balance(&(p_c))?"), "{rust}");
        assert!(rust.contains("cx.transfer_token(&from, &to, amount)?"), "{rust}");
        assert!(gen::idl(&p).contains("\"tokens\": true"));
        assert!(!ok(&body("  self.n = a")).tokens);
        bad(&body("  transfer_token(c, a, a)"), 4, 21, "must be address");
        bad(&body("  transfer_token(c, c, b)"), 4, 24, "must be u64");
        bad(&body("  transfer_token(c, c)"), 4, 22, "expected ','");
        bad(&body("  let x = token_balance(a)"), 4, 25, "must be address");
        bad(&body("  let token_balance = 1"), 4, 7, "keyword");
        bad("vault V { const A: u64 = token_balance(1) guarded fn f() {} }", 1, 26, "not known at compile time");
    }

    /// Formatting keeps the program, keeps every comment, and is stable.
    #[test]
    fn fmt_keeps_the_program() {
        let dir = env!("CARGO_MANIFEST_DIR");
        for path in ["examples/vault", "examples/allowance", "examples/split", "examples/token_vault", "tests/checks", "tests/allowance_fast"] {
            let src = std::fs::read_to_string(format!("{dir}/../{path}.sust")).unwrap();
            let once = fmt::format(&src).unwrap();
            assert_eq!(fmt::format(&once).unwrap(), once, "{path}: not stable");
            assert_eq!(gen::rust(&ok(&once), "t"), gen::rust(&ok(&src), "t"), "{path}: program changed");
            assert_eq!(once.matches("//").count(), src.matches("//").count(), "{path}: comment lost");
            assert_eq!(once, src.replace("\r\n", "\n"), "{path}: not in the standard layout");
        }
    }

    #[test]
    fn fmt_layout() {
        let messy = "// top\nvault  V{const A:u64=(2*3)+10000 ;\n\n\n state{n:u64 // count\n ,on:bool}\n guarded fn f(a:u64,b:bool){let x=(a+1)*(A-(a-1));if b&&(x>1||!(a==2)){self.n=x}else if !b{require (a<2)==b}else{\n// nothing\n}} guarded fn g(){}\n}\n// end\n";
        let want = "// top\nvault V {\n    const A: u64 = 2 * 3 + 10_000\n\n    state {\n        n: u64,  // count\n        on: bool,\n    }\n    guarded fn f(a: u64, b: bool) {\n        let x = (a + 1) * (A - (a - 1))\n        if b && (x > 1 || !(a == 2)) {\n            self.n = x\n        } else if !b {\n            require (a < 2) == b\n        } else {\n            // nothing\n        }\n    }\n    guarded fn g() {}\n}\n// end\n";
        let got = fmt::format(messy).unwrap();
        assert_eq!(got, want, "\n{got}");
        assert_eq!(fmt::format(&got).unwrap(), got);
        assert_eq!(gen::rust(&ok(&got), "t"), gen::rust(&ok(messy), "t"));
    }

    #[test]
    fn constant_errors() {
        bad("vault V { const A: u64 = 1 - 2 guarded fn f() {} }", 1, 28, "below zero");
        bad("vault V { const A: u64 = 5 / 0 guarded fn f() {} }", 1, 28, "division by zero");
        bad("vault V { const A: u64 = 18446744073709551615 + 1 guarded fn f() {} }", 1, 47, "does not fit");
        bad("vault V { const A: u64 = now() guarded fn f() {} }", 1, 26, "not known at compile time");
        bad("vault V { const A: bool = 3 guarded fn f() {} }", 1, 27, "declared bool");
        bad("vault V { const A: u64 = B guarded fn f() {} }", 1, 26, "unknown name 'B'");
        bad(&body("  let x = a / (2 - 2)"), 4, 13, "division by zero");
        bad(&body("  require 1 > 2"), 4, 13, "never hold");
    }
}
