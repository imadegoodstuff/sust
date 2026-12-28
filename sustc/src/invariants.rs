//! Hard source obligations on the typed IR. Never infer a property from the
//! absence of warnings, or add runtime code to make a declaration hold.
use super::{effects, FunctionReport};
use crate::check::{Function, Op, Program, Val};
use crate::lex::Error;
use crate::parse::{BinOp as B, Constraint, ExprKind, Invariant, Type, Vault};
use std::collections::{BTreeMap, BTreeSet};

#[cfg(test)]
#[path = "invariants_tests.rs"]
mod tests;

pub(super) struct Checked {
    id: String,
    kind: String,
    scope: String,
    function: Option<String>,
}

impl Checked {
    pub(super) fn json(&self) -> String {
        // Substitutions are ASCII identifiers and decimal integers only.
        format!(
            r#"{{"id":"{}","kind":"{}","status":"checked","scope":"Source check, stock runtime: {}","function":{}}}"#,
            self.id,
            self.kind,
            self.scope,
            self.function
                .as_ref()
                .map_or_else(|| "null".into(), |name| format!("\"{name}\""))
        )
    }
}

pub(super) fn check(
    ast: &Vault,
    program: &Program,
    reports: &[FunctionReport<'_>],
) -> Result<Vec<Checked>, Error> {
    let mut ids = BTreeSet::new();
    let mut constants = None;
    let mut checked = Vec::new();
    for i in &ast.invariants {
        let fail =
            |why: String| Error::new(i.pos, format!("invariant '{}' ({}): {why}", i.id, i.kind));
        if !ids.insert(&i.id) {
            return Err(fail("duplicate invariant id".into()));
        }
        let values = constants.get_or_insert_with(|| effects::constants(ast));
        let scope = obligation(i, program, reports, values).map_err(fail)?;
        // A constant name in sol_per_call is not a dispatch target.
        let function = match i.kind.as_str() {
            "sol_per_call" | "conserve_sol" => None,
            _ => match i.args.first().map(|arg| &arg.kind) {
                Some(ExprKind::Name(name)) => Some(name.clone()),
                _ => return Err(fail("missing function target".into())),
            },
        };
        checked.push(Checked {
            id: i.id.clone(),
            kind: i.kind.clone(),
            scope,
            function,
        });
    }
    Ok(checked)
}

fn obligation(
    i: &Invariant,
    program: &Program,
    reports: &[FunctionReport<'_>],
    constants: &BTreeMap<&str, u64>,
) -> Result<String, String> {
    let function = |name: &str| {
        program
            .funcs
            .iter()
            .find(|f| f.name == name)
            .ok_or_else(|| format!("unknown guarded function '{name}'"))
    };
    let field = |name: &str, ty: Type| {
        program
            .state
            .iter()
            .find(|f| f.name == name && f.ty == ty)
            .map(|f| f.offset)
            .ok_or_else(|| format!("expected self.{name} to be a {} state field", ty.name()))
    };
    use ExprKind::{Name, State};
    let args: Vec<_> = i.args.iter().map(|a| &a.kind).collect();
    match (i.kind.as_str(), args.as_slice()) {
        ("single_use", [Name(name), State(flag)]) => {
            let target = function(name)?;
            let offset = field(flag, Type::Bool)?;
            for f in &program.funcs {
                if f.name != *name && writes(&f.body, offset) {
                    return Err(format!(
                        "{} may write self.{flag}; only {name} may consume it",
                        f.name
                    ));
                }
            }
            let mut state = Consumption::default();
            state.block(&target.body, offset)?;
            if !state.must_write {
                return Err(format!(
                    "{name} must set self.{flag} = true on every successful path"
                ));
            }
            Ok(format!("{name} succeeds at most once per fresh vault; self.{flag} starts false, only a guarded write to true is allowed. No availability guarantee."))
        }
        ("sol_per_call", [_]) => {
            let limit = effects::constant(&i.args[0], constants)
                .ok_or("expected a compile-time u64 limit in lamports")?;
            for report in reports {
                let upper = report.effects.spend.upper;
                if upper > u128::from(limit) {
                    return Err(format!(
                        "{} has SOL upper bound {upper}, cannot establish limit {limit} lamports",
                        report.function.name
                    ));
                }
            }
            Ok(format!("all guarded functions, gross explicit System transfers <= {limit} lamports per completed call; excludes tokens, fees and rent."))
        }
        ("authority", [Name(name), Name(signer), State(owner)]) => {
            let f = function(name)?;
            let offset = field(owner, Type::Address)?;
            if !matches!(f.constraints.get(signer), Some(Constraint::Signer)) {
                return Err(format!("{name} needs a signer parameter '{signer}'"));
            }
            if !pinned(f, signer, offset) {
                return Err(format!(
                    "expected leading require {signer} == self.{owner} in {name}"
                ));
            }
            Ok(format!("{name} requires signer {signer} equal to entry self.{owner}; does not restrict changes to the configured authority."))
        }
        ("recipient", [Name(name), State(dest)]) => {
            let f = function(name)?;
            let offset = field(dest, Type::Address)?;
            if writes(&f.body, offset) {
                return Err(format!("{name} may change self.{dest}"));
            }
            let mut found = false;
            visit(&f.body, &mut |_, op| {
                if let Op::Transfer { to, .. } | Op::TransferToken { to, .. } = op {
                    found = true;
                    if !is_field(to, offset) && !matches!(to, Val::Param(p) if pinned(f, p, offset))
                    {
                        return Err(format!(
                            "every transfer in {name} must target entry self.{dest}"
                        ));
                    }
                }
                Ok(())
            })?;
            if !found {
                return Err(format!("no transfer in {name}"));
            }
            Ok(format!("all SOL and token transfer sites in {name} target entry self.{dest}; no claim about account ownership or prior configuration."))
        }
        ("conserve_sol", []) => {
            if program.tokens {
                return Err("conserve_sol requires a token-free vault".into());
            }
            let mut found = false;
            for f in &program.funcs {
                visit(&f.body, &mut |prev, op| {
                    if let Op::Transfer { amount, .. } = op {
                        found = true;
                        if !covered(prev, amount) {
                            return Err(format!("{}: transfer needs balance() or an immediately preceding require amount <= balance()", f.name));
                        }
                    }
                    Ok(())
                })?;
            }
            if !found {
                return Err("no SOL transfer in vault".into());
            }
            Ok("token-free vault; each payment covered by current balance. Successful System transfers preserve total lamports over treasury and distinct destination accounts; excludes fees, rent and other instructions.".into())
        }
        ("exit", [Name(name), Name(to)]) => {
            let f = function(name)?;
            if !matches!(f.params.as_slice(), [(p, Type::Address)] if p == to)
                || !f.constraints.is_empty()
                || !matches!(f.body.as_slice(), [Op::Transfer { to: Val::Param(p), amount: Val::Balance }] if p == to)
            {
                return Err(format!("expected only guarded fn {name}({to}: address) {{ transfer({to}, balance()) }}"));
            }
            Ok(format!("{name} dispatches full SOL balance to caller-selected {to} without a body guard. Assumes valid authorized dispatch, funded writable System treasury, distinct eligible writable destination and sufficient resources; not inclusion, token recovery or unconditional liveness."))
        }
        (
            "single_use" | "sol_per_call" | "authority" | "recipient" | "conserve_sol" | "exit",
            _,
        ) => Err("wrong invariant arguments; see INVARIANTS.md".into()),
        _ => Err("unknown invariant kind".into()),
    }
}

fn is_field(value: &Val, offset: usize) -> bool {
    matches!(value, Val::State { offset: n, .. } if *n == offset)
}

// A leading require sees entry state. Looking only at a conjunction's required
// terms avoids treating an equality behind an optional disjunct as a guard.
fn pinned(f: &Function, param: &str, offset: usize) -> bool {
    fn equality(v: &Val, param: &str, offset: usize) -> bool {
        match v {
            Val::Binary(B::And, a, b) => equality(a, param, offset) || equality(b, param, offset),
            Val::Binary(B::Eq, a, b) => [(a, b), (b, a)].iter().any(|(x, y)| {
                matches!(x.as_ref(), Val::Param(p) if p == param) && is_field(y, offset)
            }),
            _ => false,
        }
    }
    f.body
        .iter()
        .take_while(|op| matches!(op, Op::Require { .. }))
        .any(|op| matches!(op, Op::Require { cond, .. } if equality(cond, param, offset)))
}

// Inspect all syntactic sites, including dead branches. The previous statement
// is local to this block, never inherited from a sibling or parent.
fn visit<E>(
    ops: &[Op],
    check: &mut impl FnMut(Option<&Op>, &Op) -> Result<(), E>,
) -> Result<(), E> {
    let mut prev = None;
    for op in ops {
        check(prev, op)?;
        if let Op::If { then, els, .. } = op {
            visit(then, check)?;
            visit(els, check)?;
        }
        prev = Some(op);
    }
    Ok(())
}

fn writes(ops: &[Op], offset: usize) -> bool {
    visit(ops, &mut |_, op| {
        if matches!(op, Op::Set { offset: n, .. } if *n == offset) {
            return Err(());
        }
        Ok(())
    })
    .is_err()
}

fn covered(prev: Option<&Op>, amount: &Val) -> bool {
    if matches!(amount, Val::Balance) {
        return true;
    }
    let Some(Op::Require {
        cond: Val::Binary(op, x, y),
        ..
    }) = prev
    else {
        return false;
    };
    let checked = match op {
        B::Le | B::Lt if matches!(**y, Val::Balance) => x,
        B::Ge | B::Gt if matches!(**x, Val::Balance) => y,
        _ => return false,
    };
    match (&**checked, amount) {
        (Val::Int(a), Val::Int(b)) => a == b,
        (Val::Param(a), Val::Param(b)) | (Val::Local(a), Val::Local(b)) => a == b,
        (Val::State { offset, .. }, v) => is_field(v, *offset),
        _ => false,
    }
}

#[derive(Clone, Copy, Default)]
struct Consumption {
    fresh: bool,
    may_write: bool,
    must_write: bool,
}

impl Consumption {
    fn block(&mut self, ops: &[Op], offset: usize) -> Result<(), String> {
        for op in ops {
            match op {
                Op::Require { cond, .. } => self.fresh |= unused(cond, true, offset),
                Op::Set {
                    offset: n, value, ..
                } if *n == offset => {
                    if !matches!(value, Val::Bool(true)) {
                        return Err("possible reset; consumption must write constant true".into());
                    }
                    if !self.fresh || self.may_write {
                        return Err(
                            "each write needs an unconsumed guard and no earlier write".into()
                        );
                    }
                    self.fresh = false;
                    self.may_write = true;
                    self.must_write = true;
                }
                Op::If { cond, then, els } => {
                    let mut other = *self;
                    self.fresh |= unused(cond, true, offset);
                    other.fresh |= unused(cond, false, offset);
                    self.block(then, offset)?;
                    other.block(els, offset)?;
                    self.fresh &= other.fresh;
                    self.may_write |= other.may_write;
                    self.must_write &= other.must_write;
                }
                _ => {}
            }
        }
        Ok(())
    }
}

fn unused(value: &Val, truth: bool, offset: usize) -> bool {
    match value {
        Val::Not(inner) => unused(inner, !truth, offset),
        Val::Binary(B::And, a, b) if truth => unused(a, true, offset) || unused(b, true, offset),
        Val::Binary(op @ (B::Eq | B::Ne), a, b) => {
            let equal = (*op == B::Eq) == truth;
            [(a, b), (b, a)].iter().any(|(x, y)| {
                is_field(x, offset) && matches!(y.as_ref(), Val::Bool(b) if *b != equal)
            })
        }
        _ => !truth && is_field(value, offset),
    }
}
