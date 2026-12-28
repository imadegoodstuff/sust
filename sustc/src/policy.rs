//! Additional, opt-in-strict typing rules for guarded functions. Work on the
//! resolved program, using the parallel AST for positions and the opt-in
//! budget declaration (constant declarations do not survive lowering).
#[path = "effects.rs"]
mod effects;
#[path = "invariants.rs"]
mod invariants;

use crate::check::{Function, Op, Program, StateField, Val};
use crate::lex::{Error, Pos};
use crate::parse::{BinOp as B, Expr, ExprKind, Stmt, Type, Vault};
use effects::{Budget, Effects, Kind, Spend};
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

struct FunctionReport<'a> {
    function: &'a Function,
    execute: u64,
    effects: Effects,
}

pub struct Report<'a> {
    warnings: Vec<Diagnostic>,
    functions: Vec<FunctionReport<'a>>,
    state: &'a [StateField],
    budget: Budget,
    invariants: Vec<invariants::Checked>,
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
            .functions
            .iter()
            .map(|f| {
                format!(
                    r#"{{"name":"{}","estimatedCu":{},"executeCu":{},"verifyCu":{VERIFY},"effects":{}}}"#,
                    f.function.name,
                    f.execute + VERIFY,
                    f.execute,
                    f.effects.json(self.state, self.budget, f.function)
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        let invariants = if self.invariants.is_empty() {
            String::new()
        } else {
            let items = self.invariants.iter().map(invariants::Checked::json).collect::<Vec<_>>();
            format!(r#""invariants":[{}],"#, items.join(","))
        };
        format!(
            concat!(
                r#"{{"schema":1,"warningCount":{},"diagnostics":[{}],"functions":[{}],{}"#,
                r#""estimate":"Static Verify + Execute estimate, not a limit. Excludes session, uploads and fees.","#,
                r#""runtimeAssumptions":["Signed program, vault, nonce, selector and arguments","#,
                r#""Checked nonce increment before dispatch","System and runtime-supported SPL Token CPIs only"],"#,
                r#""scope":"Source policy checks; assumes the stock runtime. Not a proof of the deployed binary."}}"#
            ),
            self.warnings.len(),
            diagnostics,
            functions,
            invariants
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

#[derive(Clone, Copy, PartialEq)]
struct Range(u64, u64);
const ANY: Range = Range(0, u64::MAX);

impl Range {
    // Enclose results of successful checked operations. A failing operation
    // has no continuation; never infer a wrapped result from an endpoint.
    fn binary(self, op: B, rhs: Self) -> Self {
        let (Range(a, b), Range(c, d)) = (self, rhs);
        match op {
            B::Add => Range(a.saturating_add(c), b.saturating_add(d)),
            B::Mul => Range(a.saturating_mul(c), b.saturating_mul(d)),
            B::Sub => Range(a.saturating_sub(d), b.saturating_sub(c)),
            B::Div => Range(a / d.max(1), b / c.max(1)),
            B::Rem => Range(0, b.min(d.saturating_sub(1))),
            _ => ANY,
        }
    }
}

#[derive(Default, Clone)]
struct Facts {
    ranges: BTreeMap<Slot, Range>,
    // (x, y) means x <= y. Copies give two edges. Keep no relation to
    // volatile reads such as balance(), or to an old version of a field.
    orders: BTreeSet<(Slot, Slot)>,
    spend: Spend,
    // Only constrained parameters and their immutable aliases select the
    // Token-2022 operation in code generation. Equality is not a type cast.
    token2022: BTreeSet<Slot>,
    // Destinations must come from, or be checked against, entry state.
    destinations: BTreeSet<Slot>,
    interacted: bool,
}

impl Facts {
    fn trusted(&self, v: &Val) -> bool {
        slot(v).is_some_and(|s| self.destinations.contains(&s))
    }

    fn forget(&mut self, s: &Slot) {
        self.ranges.remove(s);
        self.destinations.remove(s);
        self.token2022.remove(s);
        self.orders.retain(|(x, y)| x != s && y != s);
    }

    fn bind(&mut self, s: Slot, range: Range, value: &Val, ty: Type) {
        let trusted = self.trusted(value);
        if matches!(s, Slot::Field(_)) {
            self.forget(&s);
        } else if slot(value).is_some_and(|source| self.token2022.contains(&source)) {
            self.token2022.insert(s.clone());
        }
        if ty == Type::U64 {
            if let Some(source) = slot(value).filter(|source| source != &s) {
                self.orders.insert((source.clone(), s.clone()));
                self.orders.insert((s.clone(), source));
            }
        }
        self.ranges.insert(s.clone(), range);
        if trusted {
            self.destinations.insert(s);
        }
    }

    fn join(&mut self, rhs: &Self) {
        self.spend.join(rhs.spend);
        self.interacted |= rhs.interacted;
        self.orders.retain(|edge| rhs.orders.contains(edge));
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

    fn range(&self, v: &Val) -> Range {
        match v {
            Val::Int(n) => Range(*n, *n),
            Val::Binary(op, x, y) => self.range(x).binary(*op, self.range(y)),
            _ => slot(v)
                .and_then(|s| self.ranges.get(&s).copied())
                .unwrap_or(ANY),
        }
    }

    fn narrow(&mut self, s: Slot, bound: Range) {
        // Only copy endpoints along non-strict edges. In particular, a cycle
        // never increments an endpoint one u64 at a time. Ignore conflicting
        // refinements rather than treating them as a reachability decision.
        let mut pending = vec![(s, bound)];
        while let Some((s, bound)) = pending.pop() {
            let old = self.ranges.get(&s).copied().unwrap_or(ANY);
            let new = Range(old.0.max(bound.0), old.1.min(bound.1));
            if new == old || new.0 > new.1 {
                continue;
            }
            self.ranges.insert(s.clone(), new);
            for (x, y) in &self.orders {
                if *x == s && new.0 > old.0 {
                    pending.push((y.clone(), Range(new.0, u64::MAX)));
                }
                if *y == s && new.1 < old.1 {
                    pending.push((x.clone(), Range(0, new.1)));
                }
            }
        }
    }

    fn assume_le(&mut self, a: &Val, b: &Val, strict: bool) {
        let (x, y) = (self.range(a), self.range(b));
        let gap = u64::from(strict);
        if let (Some(left), Some(right)) = (slot(a), slot(b)) {
            self.orders.insert((left, right));
        }
        if let Some(s) = slot(a) {
            self.narrow(s, Range(0, y.1.saturating_sub(gap)));
        }
        if let Some(s) = slot(b) {
            self.narrow(s, Range(x.0.saturating_add(gap), u64::MAX));
        }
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
        match op {
            B::Eq => {
                self.assume_le(a, b, false);
                self.assume_le(b, a, false);
            }
            B::Lt | B::Le => self.assume_le(a, b, op == B::Lt),
            B::Gt | B::Ge => self.assume_le(b, a, op == B::Gt),
            B::Ne => {
                for (x, y) in [(a, b), (b, a)] {
                    if matches!(**y, Val::Int(0)) {
                        if let Some(s) = slot(x) {
                            self.narrow(s, Range(1, u64::MAX));
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

impl Report<'_> {
    fn expr(
        &mut self,
        facts: &Facts,
        v: &Val,
        e: &Expr,
        cu: &mut u64,
        effects: &mut Effects,
    ) -> Range {
        effects.read(v);
        *cu += 4;
        match (v, &e.kind) {
            (Val::Int(n), _) => Range(*n, *n),
            (Val::Binary(op, a, b), ExprKind::Binary(_, left, right)) => {
                let x = self.expr(facts, a, left, cu, effects);
                if matches!(
                    (op, &**a),
                    (B::And, Val::Bool(false)) | (B::Or, Val::Bool(true))
                ) {
                    return ANY;
                }
                let y = if matches!(op, B::And | B::Or) {
                    let mut short = facts.clone();
                    short.assume(a, *op == B::And);
                    self.expr(&short, b, right, cu, effects)
                } else {
                    self.expr(facts, b, right, cu, effects)
                };
                *cu += 12;
                match op {
                    B::Add | B::Mul => {
                        let upper = if *op == B::Add {
                            x.1.checked_add(y.1)
                        } else {
                            x.1.checked_mul(y.1)
                        };
                        if upper.is_none() {
                            self.warn("S201", e.pos, "Cannot exclude u64 overflow. Checked arithmetic will abort on overflow.",
                                      "Bound the operands with require before this operation.");
                        }
                    }
                    B::Sub if x.0 < y.1 => {
                        self.warn(
                            "S202",
                            e.pos,
                            "Cannot exclude u64 underflow.",
                            "Check that the minuend is at least the subtrahend before subtraction.",
                        );
                    }
                    B::Div | B::Rem if y.0 == 0 => {
                        self.warn(
                            "S203",
                            e.pos,
                            "Cannot exclude a zero divisor.",
                            "Require a nonzero divisor before division or remainder.",
                        );
                    }
                    _ => {}
                }
                x.binary(*op, y)
            }
            (Val::Not(inner), ExprKind::Not(arg)) => {
                self.expr(facts, inner, arg, cu, effects);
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
                facts.range(v)
            }
        }
    }

    fn block(&mut self, env: &mut Facts, ops: &[Op], stmts: &[Stmt], effects: &mut Effects) -> u64 {
        assert_eq!(ops.len(), stmts.len());
        let mut cu = 0;
        let mut locals = Vec::new();
        for (op, stmt) in ops.iter().zip(stmts) {
            match (op, stmt) {
                (Op::Let { name, value, ty }, Stmt::Let { value: e, .. }) => {
                    let range = self.expr(env, value, e, &mut cu, effects);
                    let local = Slot::Binding(name.clone());
                    env.bind(local.clone(), range, value, *ty);
                    locals.push(local);
                }
                (Op::Set { offset, value, ty }, Stmt::SetState { value: e, pos, .. }) => {
                    effects.writes.insert(*offset);
                    if env.interacted {
                        self.warn("S301", *pos, "State write after an external transfer.",
                                  "Prefer effects before interactions. The stock runtime does not allow arbitrary callbacks.");
                    }
                    let range = self.expr(env, value, e, &mut cu, effects);
                    env.bind(Slot::Field(*offset), range, value, *ty);
                    cu += 100;
                }
                (Op::Require { cond, code }, Stmt::Require { cond: e, pos, .. }) => {
                    effects.requires.push(*code);
                    self.expr(env, cond, e, &mut cu, effects);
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
                    self.expr(env, cond, e, &mut cu, effects);
                    if let Val::Bool(taken) = cond {
                        cu += if *taken {
                            self.block(env, then, left, effects)
                        } else {
                            self.block(env, els, right, effects)
                        };
                    } else {
                        let mut other = env.clone();
                        env.assume(cond, true);
                        other.assume(cond, false);
                        let yes = self.block(env, then, left, effects);
                        let no = self.block(&mut other, els, right, effects);
                        env.join(&other);
                        cu += yes.max(no);
                    }
                }
                (Op::Transfer { to, amount }, Stmt::Transfer { pos, amount: e, .. })
                | (
                    Op::TransferToken { to, amount, .. },
                    Stmt::TransferToken { pos, amount: e, .. },
                ) => {
                    effects.read(to);
                    let kind = if let Op::TransferToken { from, .. } = op {
                        effects.read(from);
                        if slot(from).is_some_and(|s| env.token2022.contains(&s)) {
                            Kind::Token2022
                        } else {
                            Kind::Spl
                        }
                    } else {
                        Kind::System
                    };
                    let trusted = env.trusted(to);
                    if !trusted {
                        self.warn("S101", *pos, "Cannot establish an entry-state recipient constraint for this transfer.",
                                  "Require the recipient to equal a configured address, e.g. require to == self.recipient, before the transfer.");
                    }
                    let r = self.expr(env, amount, e, &mut cu, effects);
                    if r.1 == u64::MAX && !matches!(amount, Val::Int(_)) {
                        self.warn("S103", *pos, "No static transfer cap below u64::MAX was established.",
                                  "If a fixed spending limit is required, check amount <= CAP before transferring.");
                    }
                    effects.transfer(*pos, kind, trusted, r);
                    env.interacted = true;
                    cu += if matches!(kind, Kind::System) {
                        env.spend.add(r);
                        SOL
                    } else {
                        SPL
                    };
                }
                _ => unreachable!("checker preserves statement layout"),
            }
        }
        for local in locals {
            env.forget(&local);
        }
        cu
    }
}

pub fn analyze<'a>(ast: &Vault, program: &'a Program) -> Result<Report<'a>, Error> {
    let mut report = Report {
        warnings: Vec::new(),
        functions: Vec::new(),
        state: &program.state,
        budget: Budget::Absent,
        invariants: Vec::new(),
    };
    report.budget = Budget::read(ast, &mut report);
    for (f, src) in program.funcs.iter().zip(&ast.funcs) {
        let mut env = Facts::default();
        let mut effects = Effects::default();
        for (name, constraint) in &f.constraints {
            if constraint.decimals().is_some() {
                env.token2022.insert(Slot::Binding(name.clone()));
            }
        }
        for field in &program.state {
            if field.ty == Type::Address {
                env.destinations.insert(Slot::Field(field.offset));
            }
        }
        let execute = DISPATCH
            + 16 * f.params.len() as u64
            + report.block(&mut env, &f.body, &src.body, &mut effects);
        effects.spend = env.spend;
        report.budget.check(env.spend, src.pos, &mut report);
        report.functions.push(FunctionReport {
            function: f,
            execute,
            effects,
        });
    }
    report.invariants = invariants::check(ast, program, &report.functions)?;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn codes(body: &str) -> Vec<&'static str> {
        let src = format!("vault V {{ state {{ dest: address, n: u64 }} guarded fn pay(to: address, a: u64, flag: bool) {{ {body} }} }}");
        let ast = crate::parse::parse(crate::lex::lex(&src).unwrap()).unwrap();
        let p = crate::check::check(&ast).unwrap();
        analyze(&ast, &p).unwrap().warnings.iter().map(|d| d.code).collect()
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
