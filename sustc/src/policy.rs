//! Additional, opt-in-strict typing rules for guarded functions. Work on the
//! resolved program, keeping the parallel AST solely for source positions.
use crate::check::{Op, Program, Val};
use crate::lex::Pos;
use crate::parse::{BinOp as B, Expr, ExprKind, Stmt, Type, Vault};
use std::collections::{BTreeMap, BTreeSet};

// Heuristic weights, not prices or bounds. Reference: results.json, local
// validator 4.1.2: Verify 398557 CU; Execute (Vault.pay) 5999 CU.
const VERIFY: u64 = 398_557;
const DISPATCH: u64 = 3_500;
const SOL: u64 = 2_400;
const SPL: u64 = 14_000;

pub struct Diagnostic {
    code: &'static str,
    pos: Pos,
    message: &'static str,
    suggestion: &'static str,
}

struct Cost<'a> {
    name: &'a str,
    execute: u64,
}

pub struct Report<'a> {
    warnings: Vec<Diagnostic>,
    costs: Vec<Cost<'a>>,
}

impl Report<'_> {
    fn warn(
        &mut self,
        code: &'static str,
        pos: Pos,
        message: &'static str,
        suggestion: &'static str,
    ) {
        self.warnings.push(Diagnostic {
            code,
            pos,
            message,
            suggestion,
        });
    }

    pub fn has_warnings(&self) -> bool {
        !self.warnings.is_empty()
    }

    pub fn check_deployments(&mut self, targets: &[(&str, &str)]) {
        // SUST-V1 binds the program, not the cluster. Reject ambiguous
        // deployment configurations in strict mode before a program is built.
        let mut networks = BTreeMap::new();
        for &(network, program) in targets {
            if networks
                .insert(program, network)
                .is_some_and(|prev| prev != network)
            {
                self.warn("S402", Pos { line: 1, col: 1 },
                    "Program ID reused across clusters. The signed call does not include the cluster.",
                    "Use distinct program IDs and vault keys for separate networks.");
                break;
            }
        }
    }

    pub fn runtime_changed(&mut self) {
        self.warn("S401", Pos { line: 1, col: 1 },
            "Runtime sources differ from the build baseline. Signer, nonce and CPI assumptions are unconfirmed.",
            "Use the matching runtime, verifier and manifests.");
    }

    pub fn print(&self, file: &str) {
        for d in &self.warnings {
            eprintln!(
                "{file}:{}:{}: warning[{}]: {}\n    Suggested fix: {}",
                d.pos.line, d.pos.col, d.code, d.message, d.suggestion
            );
        }
    }

    pub fn json(&self) -> String {
        // The only user text here is a lexer-validated ASCII identifier.
        let diagnostics = self.warnings.iter().map(|d| format!(
            r#"{{"code":"{}","severity":"warning","line":{},"column":{},"message":"{}","suggestion":"{}"}}"#,
            d.code, d.pos.line, d.pos.col, d.message, d.suggestion
        )).collect::<Vec<_>>().join(",");
        let functions = self
            .costs
            .iter()
            .map(|f| {
                format!(
                    r#"{{"name":"{}","estimatedCu":{},"executeCu":{},"verifyCu":{VERIFY}}}"#,
                    f.name,
                    f.execute + VERIFY,
                    f.execute
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        format!(
            concat!(
                r#"{{"schema":1,"warningCount":{},"diagnostics":[{}],"functions":[{}],"#,
                r#""estimate":"Static Verify + Execute estimate, not a limit. Excludes session, uploads and fees.","#,
                r#""runtimeAssumptions":["Signed program, vault, nonce, selector and arguments","#,
                r#""Checked nonce increment before dispatch","System and classic SPL Token CPIs only"],"#,
                r#""scope":"Source policy checks; assumes the stock runtime. Not a proof of the deployed binary."}}"#
            ),
            self.warnings.len(),
            diagnostics,
            functions
        )
    }
}

// Facts valid on every path reaching a statement. State is indexed separately
// from bindings. Params and locals are immutable; names may be reused in siblings.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Slot {
    Binding(String),
    Field(usize),
}

fn slot(v: &Val) -> Option<Slot> {
    match v {
        Val::Param(n) | Val::Local(n) => Some(Slot::Binding(n.clone())),
        Val::State { offset, .. } => Some(Slot::Field(*offset)),
        _ => None,
    }
}

#[derive(Clone, Copy)]
struct Range(u64, u64);
const ANY: Range = Range(0, u64::MAX);

#[derive(Default, Clone)]
struct Facts {
    ranges: BTreeMap<Slot, Range>,
    // Destinations must come from, or be checked against, entry state.
    destinations: BTreeSet<Slot>,
    interacted: bool,
}

impl Facts {
    fn trusted(&self, v: &Val) -> bool {
        slot(v).is_some_and(|s| self.destinations.contains(&s))
    }

    fn bind(&mut self, s: Slot, range: Range, trusted: bool) {
        self.ranges.insert(s.clone(), range);
        if trusted {
            self.destinations.insert(s);
        } else {
            self.destinations.remove(&s);
        }
    }

    fn join(&mut self, rhs: &Self) {
        self.interacted |= rhs.interacted;
        self.destinations.retain(|s| rhs.destinations.contains(s));
        self.ranges.retain(|s, l| {
            if let Some(r) = rhs.ranges.get(s) {
                *l = Range(l.0.min(r.0), l.1.max(r.1));
                true
            } else {
                false
            }
        });
    }

    fn assume(&mut self, v: &Val, truth: bool) {
        if let Val::Not(inner) = v {
            return self.assume(inner, !truth);
        }
        let Val::Binary(op, a, b) = v else { return };
        if (*op == B::And && truth) || (*op == B::Or && !truth) {
            self.assume(a, truth);
            self.assume(b, truth);
            return;
        }
        let op = if truth {
            *op
        } else {
            match op {
                B::Eq => B::Ne,
                B::Ne => B::Eq,
                B::Lt => B::Ge,
                B::Le => B::Gt,
                B::Gt => B::Le,
                B::Ge => B::Lt,
                _ => return,
            }
        };
        if op == B::Eq {
            for (x, y) in [(a, b), (b, a)] {
                if self.trusted(x) {
                    if let Some(s) = slot(y) {
                        self.destinations.insert(s);
                    }
                }
            }
        }
        let (s, k, op) = match (&**a, &**b) {
            (v, Val::Int(k)) => (slot(v), *k, op),
            (Val::Int(k), v) => (
                slot(v),
                *k,
                match op {
                    B::Lt => B::Gt,
                    B::Le => B::Ge,
                    B::Gt => B::Lt,
                    B::Ge => B::Le,
                    x => x,
                },
            ),
            _ => return,
        };
        let Some(s) = s else { return };
        let r = self.ranges.entry(s).or_insert(ANY);
        match op {
            B::Eq => *r = Range(k, k),
            B::Lt => r.1 = r.1.min(k.saturating_sub(1)),
            B::Le => r.1 = r.1.min(k),
            B::Gt => r.0 = r.0.max(k.saturating_add(1)),
            B::Ge => r.0 = r.0.max(k),
            B::Ne if k == 0 => r.0 = r.0.max(1),
            _ => {}
        }
    }
}

impl Report<'_> {
    fn expr(&mut self, facts: &Facts, v: &Val, e: &Expr, cu: &mut u64) -> Range {
        *cu += 4;
        match (v, &e.kind) {
            (Val::Int(n), _) => Range(*n, *n),
            (Val::Binary(op, a, b), ExprKind::Binary(_, left, right)) => {
                let x = self.expr(facts, a, left, cu);
                if matches!(
                    (op, &**a),
                    (B::And, Val::Bool(false)) | (B::Or, Val::Bool(true))
                ) {
                    return ANY;
                }
                let y = if matches!(op, B::And | B::Or) {
                    let mut short = facts.clone();
                    short.assume(a, *op == B::And);
                    self.expr(&short, b, right, cu)
                } else {
                    self.expr(facts, b, right, cu)
                };
                *cu += 12;
                match op {
                    B::Add | B::Mul => {
                        let (lo, hi) = if *op == B::Add {
                            (x.0.saturating_add(y.0), x.1.checked_add(y.1))
                        } else {
                            (x.0.saturating_mul(y.0), x.1.checked_mul(y.1))
                        };
                        if hi.is_none() {
                            self.warn("S201", e.pos, "Cannot exclude u64 overflow. Checked arithmetic will abort on overflow.",
                                      "Bound the operands with require before this operation.");
                        }
                        Range(lo, hi.unwrap_or(u64::MAX))
                    }
                    B::Sub => {
                        if x.0 < y.1 {
                            self.warn("S202", e.pos, "Cannot exclude u64 underflow.",
                                      "Check that the minuend is at least the subtrahend before subtraction.");
                        }
                        Range(x.0.saturating_sub(y.1), x.1.saturating_sub(y.0))
                    }
                    B::Div | B::Rem => {
                        if y.0 == 0 {
                            self.warn(
                                "S203",
                                e.pos,
                                "Cannot exclude a zero divisor.",
                                "Require a nonzero divisor before division or remainder.",
                            );
                        }
                        Range(
                            0,
                            if *op == B::Div {
                                x.1 / y.0.max(1)
                            } else {
                                x.1.min(y.1.saturating_sub(1))
                            },
                        )
                    }
                    _ => ANY,
                }
            }
            (Val::Not(inner), ExprKind::Not(arg)) => {
                self.expr(facts, inner, arg, cu);
                ANY
            }
            (Val::TokenBalance(_), _) => {
                *cu += 650;
                ANY
            }
            (Val::Now, _) => {
                *cu += 150;
                ANY
            }
            _ => {
                if matches!(v, Val::State { .. } | Val::Balance) {
                    *cu += 60;
                }
                slot(v)
                    .and_then(|s| facts.ranges.get(&s).copied())
                    .unwrap_or(ANY)
            }
        }
    }

    fn block(&mut self, env: &mut Facts, ops: &[Op], stmts: &[Stmt]) -> u64 {
        assert_eq!(ops.len(), stmts.len());
        let mut cu = 0;
        let mut locals = Vec::new();
        for (op, stmt) in ops.iter().zip(stmts) {
            match (op, stmt) {
                (Op::Let { name, value, .. }, Stmt::Let { value: e, .. }) => {
                    let range = self.expr(env, value, e, &mut cu);
                    let local = Slot::Binding(name.clone());
                    env.bind(local.clone(), range, env.trusted(value));
                    locals.push(local);
                }
                (Op::Set { offset, value, .. }, Stmt::SetState { value: e, pos, .. }) => {
                    if env.interacted {
                        self.warn("S301", *pos, "State write after an external transfer.",
                                  "Prefer effects before interactions. The stock runtime does not allow arbitrary callbacks.");
                    }
                    let range = self.expr(env, value, e, &mut cu);
                    env.bind(Slot::Field(*offset), range, env.trusted(value));
                    cu += 100;
                }
                (Op::Require { cond, .. }, Stmt::Require { cond: e, pos, .. }) => {
                    self.expr(env, cond, e, &mut cu);
                    if matches!(cond, Val::Bool(true)) {
                        self.warn(
                            "S102",
                            *pos,
                            "This requirement is always true.",
                            "Use a runtime constraint or remove the redundant requirement.",
                        );
                    }
                    env.assume(cond, true);
                    cu += 20;
                }
                (
                    Op::If { cond, then, els },
                    Stmt::If {
                        cond: e,
                        then: left,
                        els: right,
                        ..
                    },
                ) => {
                    self.expr(env, cond, e, &mut cu);
                    if let Val::Bool(taken) = cond {
                        cu += if *taken {
                            self.block(env, then, left)
                        } else {
                            self.block(env, els, right)
                        };
                    } else {
                        let mut other = env.clone();
                        env.assume(cond, true);
                        other.assume(cond, false);
                        let yes = self.block(env, then, left);
                        let no = self.block(&mut other, els, right);
                        env.join(&other);
                        cu += yes.max(no);
                    }
                }
                (Op::Transfer { to, amount }, Stmt::Transfer { pos, amount: e, .. })
                | (
                    Op::TransferToken { to, amount, .. },
                    Stmt::TransferToken { pos, amount: e, .. },
                ) => {
                    if !env.trusted(to) {
                        self.warn("S101", *pos, "Signed transfer has no entry-state recipient constraint.",
                                  "Require the recipient to equal a configured address, e.g. require to == self.recipient, before the transfer.");
                    }
                    let r = self.expr(env, amount, e, &mut cu);
                    if r.1 == u64::MAX && !matches!(amount, Val::Int(_)) {
                        self.warn("S103", *pos, "No static transfer cap below u64::MAX was established.",
                                  "If a fixed spending limit is required, check amount <= CAP before transferring.");
                    }
                    env.interacted = true;
                    cu += if matches!(op, Op::Transfer { .. }) {
                        SOL
                    } else {
                        SPL
                    };
                }
                _ => unreachable!("checker preserves statement layout"),
            }
        }
        for local in locals {
            env.destinations.remove(&local);
            env.ranges.remove(&local);
        }
        cu
    }
}

pub fn analyze<'a>(ast: &Vault, program: &'a Program) -> Report<'a> {
    let mut report = Report {
        warnings: Vec::new(),
        costs: Vec::new(),
    };
    for (f, src) in program.funcs.iter().zip(&ast.funcs) {
        let mut env = Facts::default();
        for field in &program.state {
            if field.ty == Type::Address {
                env.destinations.insert(Slot::Field(field.offset));
            }
        }
        let execute =
            DISPATCH + 16 * f.params.len() as u64 + report.block(&mut env, &f.body, &src.body);
        report.costs.push(Cost {
            name: &f.name,
            execute,
        });
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    fn codes(body: &str) -> Vec<&'static str> {
        let src = format!("vault V {{ state {{ dest: address, n: u64 }} guarded fn pay(to: address, a: u64, flag: bool) {{ {body} }} }}");
        let ast = crate::parse::parse(crate::lex::lex(&src).unwrap()).unwrap();
        let p = crate::check::check(&ast).unwrap();
        analyze(&ast, &p).warnings.iter().map(|d| d.code).collect()
    }

    #[test]
    fn policy_facts_are_path_sensitive() {
        assert_eq!(codes("transfer(to, a)"), ["S101", "S103"]);
        assert!(codes("require a < 100 && to == self.dest transfer(to, a + 1)").is_empty());
        assert_eq!(
            codes("if flag { require to == self.dest } transfer(to, 5)"),
            ["S101"]
        );
        assert!(codes(
            "if flag { require to == self.dest } else { require self.dest == to } transfer(to, 5)"
        )
        .is_empty());
        assert_eq!(
            codes("self.dest = to require to == self.dest transfer(to, 5)"),
            ["S101"]
        );
        assert_eq!(
            codes("require true transfer_token(self.dest, to, 1) self.n = a"),
            ["S102", "S101", "S301"]
        );
        assert!(codes("if false { transfer(to, a) }").is_empty());
        assert_eq!(
            codes("if flag { let t = self.dest } else { let t = to transfer(t, 1) }"),
            ["S101"]
        );
    }

    #[test]
    fn arithmetic_bounds_follow_guards_and_writes() {
        assert_eq!(
            codes("let x = a + 1 let y = a - 1 let z = 5 % a"),
            ["S201", "S202", "S203"]
        );
        assert!(codes("require a >= 1 && a <= 100 let x = 50 / a self.n = (a - 1) * 5").is_empty());
        assert_eq!(
            codes("require self.n < 20 self.n = a let x = self.n * 2"),
            ["S201"]
        );
        assert!(codes("require a == 0 || 50 / a > 0").is_empty());
    }
}
