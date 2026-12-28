//! Name resolution, type checking and constant folding.
//!
//! Turns the syntax tree into a small resolved form that the code generator
//! prints without making any decision of its own.

use crate::lex::{Error, Pos};
use crate::parse::{BinOp, Constraint, Expr, ExprKind, Func, Stmt, Type, Vault, KEYWORDS};
use std::collections::HashMap;

pub struct Program {
    pub name: String,
    pub state_len: usize,
    pub state: Vec<StateField>,
    pub funcs: Vec<Function>,
    pub requires: Vec<RequireInfo>,
    /// The program uses a token constraint, `transfer_token` or `token_balance`.
    pub tokens: bool,
}

pub struct StateField {
    pub name: String,
    pub ty: Type,
    pub offset: usize,
}

pub struct Function {
    pub name: String,
    pub selector: u8,
    pub params: Vec<(String, Type)>,
    pub constraints: HashMap<String, Constraint>,
    pub body: Vec<Op>,
}

pub struct RequireInfo {
    pub code: u32,
    pub function: String,
    pub pos: Pos,
}

/// A resolved statement.
pub enum Op {
    Let { name: String, ty: Type, value: Val },
    Set { offset: usize, ty: Type, value: Val },
    Require { cond: Val, code: u32 },
    If { cond: Val, then: Vec<Op>, els: Vec<Op> },
    Transfer { to: Val, amount: Val },
    TransferToken { from: Val, to: Val, amount: Val },
}

/// A resolved expression.
pub enum Val {
    Int(u64),
    Bool(bool),
    Param(String),
    Local(String),
    State { offset: usize, ty: Type },
    Now,
    Balance,
    TokenBalance(Box<Val>),
    Not(Box<Val>),
    Binary(BinOp, Box<Val>, Box<Val>),
}

#[derive(Clone)]
enum Binding {
    Const(ConstValue),
    Param(Type),
    Local(Type),
}

#[derive(Clone, Copy)]
enum ConstValue {
    Int(u64),
    Bool(bool),
}

struct Checker {
    /// Constants, then the current function's parameters and visible locals.
    names: HashMap<String, Binding>,
    state: HashMap<String, (usize, Type)>,
    /// Includes immutable local aliases while in their defining scope.
    constraints: HashMap<String, Constraint>,
    /// True while a constant's value is being checked.
    in_const: bool,
    tokens: bool,
}

pub fn check(vault: &Vault) -> Result<Program, Error> {
    let mut c = Checker {
        names: HashMap::new(), state: HashMap::new(), constraints: HashMap::new(),
        in_const: false, tokens: false,
    };

    // State layout: fields in source order, no padding.
    let mut state = Vec::new();
    let mut offset = 0usize;
    for f in &vault.state {
        if c.state.insert(f.name.clone(), (offset, f.ty)).is_some() {
            return Err(Error::new(f.pos, format!("state field '{}' is declared twice", f.name)));
        }
        state.push(StateField { name: f.name.clone(), ty: f.ty, offset });
        offset += f.ty.size();
    }
    // Solana caps the size of an account created by a program at 10,240 bytes.
    if offset > 10_240 - 76 {
        return Err(Error::new(vault.state[0].pos, "state is larger than a vault account can hold"));
    }

    // Constants are folded here; each may use the ones before it.
    for k in &vault.consts {
        if c.names.contains_key(&k.name) {
            return Err(Error::new(k.pos, format!("constant '{}' is declared twice", k.name)));
        }
        c.in_const = true;
        let (val, ty) = c.expr(&k.value)?;
        c.in_const = false;
        if ty != k.ty {
            return Err(Error::new(
                k.value.pos,
                format!("constant '{}' is declared {} but its value is {}", k.name, k.ty.name(), ty.name()),
            ));
        }
        let folded = match val {
            Val::Int(n) => ConstValue::Int(n),
            Val::Bool(b) => ConstValue::Bool(b),
            _ => return Err(Error::new(k.value.pos, "a constant must have a value known at compile time")),
        };
        c.names.insert(k.name.clone(), Binding::Const(folded));
    }

    if vault.funcs.is_empty() {
        return Err(Error::new(
            Pos { line: 1, col: 1 },
            format!("vault '{}' has no guarded fn: nothing could ever be called", vault.name),
        ));
    }
    if vault.funcs.len() > 256 {
        return Err(Error::new(vault.funcs[256].pos, "a vault has at most 256 functions"));
    }

    let consts = c.names.clone();
    let mut funcs = Vec::new();
    let mut requires = Vec::new();
    let mut seen: HashMap<&str, ()> = HashMap::new();
    for (i, f) in vault.funcs.iter().enumerate() {
        if seen.insert(&f.name, ()).is_some() {
            return Err(Error::new(f.pos, format!("function '{}' is declared twice", f.name)));
        }
        c.names = consts.clone();
        let mut params = Vec::new();
        for p in &f.params {
            c.declare(&p.name, Binding::Param(p.ty), p.pos)?;
            params.push((p.name.clone(), p.ty));
            if let Some(constraint) = &p.constraint {
                c.constraints.insert(p.name.clone(), constraint.clone());
            }
        }
        c.check_constraints(f)?;
        let body = c.block(&f.body, &f.name, &mut requires)?;
        let constraints = std::mem::take(&mut c.constraints);
        funcs.push(Function { name: f.name.clone(), selector: i as u8, params, constraints, body });
    }

    Ok(Program { name: vault.name.clone(), state_len: offset, state, funcs, requires, tokens: c.tokens })
}

impl Checker {
    fn check_constraints(&mut self, f: &Func) -> Result<(), Error> {
        let mut mints = HashMap::new();
        for p in &f.params {
            let Some(c) = &p.constraint else { continue };
            let decimals = match c {
                Constraint::Token { .. } => None,
                Constraint::Token2022 { decimals, .. } => Some(*decimals),
                _ => continue,
            };
            self.tokens = true;
            if let Some(mint) = c.mint() {
                if !matches!(self.names.get(mint), Some(Binding::Param(Type::Address)))
                    || self.constraints.contains_key(mint)
                {
                    return Err(Error::new(p.pos, format!("mint '{mint}' must name a plain address parameter")));
                }
                if mints.insert(mint, decimals).is_some_and(|prev| prev != decimals) {
                    return Err(Error::new(p.pos, format!("mint '{mint}' has inconsistent token programs or decimals")));
                }
            }
            if let Some(owner) = c.owner() {
                if !matches!(self.names.get(owner), Some(Binding::Param(Type::Address)))
                    || !matches!(self.constraints.get(owner), None | Some(Constraint::Signer | Constraint::TreasuryPda))
                {
                    return Err(Error::new(p.pos, format!("owner '{owner}' must name an address, signer or treasury_pda parameter")));
                }
            }
        }
        Ok(())
    }

    fn constraint(&self, value: &Val) -> Option<&Constraint> {
        match value {
            Val::Param(n) | Val::Local(n) => self.constraints.get(n),
            _ => None,
        }
    }

    fn check_pair(&self, from: &Val, to: &Val, pos: Pos) -> Result<(), Error> {
        use Constraint::*;
        match (self.constraint(from), self.constraint(to)) {
            (None, None) => Ok(()), // V1, always classic SPL
            (Some(Token { mint: a, .. }), Some(Token { mint: b, .. }))
                if a.is_none() || b.is_none() || a == b => Ok(()),
            (Some(Token2022 { mint: a, decimals: x, .. }), Some(Token2022 { mint: b, decimals: y, .. }))
                if a == b && x == y => Ok(()),
            _ => Err(Error::new(pos, "transfer_token requires two plain addresses or matching token accounts with the same program, mint and decimals")),
        }
    }

    fn declare(&mut self, name: &str, binding: Binding, pos: Pos) -> Result<(), Error> {
        debug_assert!(!KEYWORDS.contains(&name));
        if let Some(old) = self.names.get(name) {
            let what = match old {
                Binding::Const(_) => "a constant",
                Binding::Param(_) => "a parameter",
                Binding::Local(_) => "a variable",
            };
            return Err(Error::new(
                pos,
                format!("'{name}' is already {what} here; a name means one thing in a function"),
            ));
        }
        self.names.insert(name.to_string(), binding);
        Ok(())
    }

    /// Checks a block. Variables declared inside it end with it.
    fn block(&mut self, stmts: &[Stmt], func: &str, requires: &mut Vec<RequireInfo>) -> Result<Vec<Op>, Error> {
        let mut out = Vec::new();
        let mut declared = Vec::new();
        for s in stmts {
            out.push(match s {
                Stmt::Let { name, ty, value, pos } => {
                    let (val, found) = self.expr(value)?;
                    if let Some(want) = ty {
                        if *want != found {
                            return Err(Error::new(
                                value.pos,
                                format!("'{name}' is declared {} but its value is {}", want.name(), found.name()),
                            ));
                        }
                    }
                    self.declare(name, Binding::Local(found), *pos)?;
                    if let Some(c) = self.constraint(&val).cloned() {
                        self.constraints.insert(name.clone(), c);
                    }
                    declared.push(name.clone());
                    Op::Let { name: name.clone(), ty: found, value: val }
                }
                Stmt::SetState { field, value, pos } => {
                    let (offset, ty) = self.field(field, *pos)?;
                    let (val, found) = self.expr(value)?;
                    if found != ty {
                        return Err(Error::new(
                            value.pos,
                            format!("self.{field} is {} but the value is {}", ty.name(), found.name()),
                        ));
                    }
                    Op::Set { offset, ty, value: val }
                }
                Stmt::Require { cond, code, pos } => {
                    let val = self.expect(cond, Type::Bool, "the condition of 'require'")?;
                    if let Val::Bool(false) = val {
                        return Err(Error::new(cond.pos, "this 'require' can never hold"));
                    }
                    requires.push(RequireInfo { code: *code, function: func.to_string(), pos: *pos });
                    Op::Require { cond: val, code: *code }
                }
                Stmt::If { cond, then, els, .. } => {
                    let val = self.expect(cond, Type::Bool, "the condition of 'if'")?;
                    let then = self.block(then, func, requires)?;
                    let els = self.block(els, func, requires)?;
                    Op::If { cond: val, then, els }
                }
                Stmt::Transfer { to, amount, pos } => {
                    let to = self.expect(to, Type::Address, "the first argument of transfer")?;
                    if !matches!(self.constraint(&to), None | Some(Constraint::Signer)) {
                        return Err(Error::new(*pos, "transfer requires an address or signer recipient"));
                    }
                    let amount = self.expect(amount, Type::U64, "the second argument of transfer")?;
                    Op::Transfer { to, amount }
                }
                Stmt::TransferToken { from, to, amount, pos } => {
                    let from = self.expect(from, Type::Address, "the first argument of transfer_token")?;
                    let to = self.expect(to, Type::Address, "the second argument of transfer_token")?;
                    let amount = self.expect(amount, Type::U64, "the third argument of transfer_token")?;
                    self.check_pair(&from, &to, *pos)?;
                    self.tokens = true;
                    Op::TransferToken { from, to, amount }
                }
            });
        }
        for name in declared {
            self.names.remove(&name);
            self.constraints.remove(&name);
        }
        Ok(out)
    }

    fn field(&self, name: &str, pos: Pos) -> Result<(usize, Type), Error> {
        self.state
            .get(name)
            .copied()
            .ok_or_else(|| Error::new(pos, format!("the vault has no state field '{name}'")))
    }

    fn expect(&mut self, e: &Expr, want: Type, what: &str) -> Result<Val, Error> {
        let (val, found) = self.expr(e)?;
        if found != want {
            return Err(Error::new(e.pos, format!("{what} must be {}, found {}", want.name(), found.name())));
        }
        Ok(val)
    }

    fn expr(&mut self, e: &Expr) -> Result<(Val, Type), Error> {
        let not_const = |what: &str| Error::new(e.pos, format!("{what} is not known at compile time"));
        Ok(match &e.kind {
            ExprKind::Int(n) => (Val::Int(*n), Type::U64),
            ExprKind::Bool(b) => (Val::Bool(*b), Type::Bool),
            ExprKind::Name(name) => match self.names.get(name) {
                Some(Binding::Const(ConstValue::Int(n))) => (Val::Int(*n), Type::U64),
                Some(Binding::Const(ConstValue::Bool(b))) => (Val::Bool(*b), Type::Bool),
                Some(Binding::Param(ty)) => (Val::Param(name.clone()), *ty),
                Some(Binding::Local(ty)) => (Val::Local(name.clone()), *ty),
                None if self.state.contains_key(name) => {
                    return Err(Error::new(e.pos, format!("unknown name '{name}'; state is read as self.{name}")))
                }
                None => return Err(Error::new(e.pos, format!("unknown name '{name}'"))),
            },
            ExprKind::State(name) => {
                if self.in_const {
                    return Err(not_const("state"));
                }
                let (offset, ty) = self.field(name, e.pos)?;
                (Val::State { offset, ty }, ty)
            }
            ExprKind::Now => {
                if self.in_const {
                    return Err(not_const("now()"));
                }
                (Val::Now, Type::U64)
            }
            ExprKind::Balance => {
                if self.in_const {
                    return Err(not_const("balance()"));
                }
                (Val::Balance, Type::U64)
            }
            ExprKind::TokenBalance(account) => {
                if self.in_const {
                    return Err(not_const("token_balance()"));
                }
                let account = self.expect(account, Type::Address, "the argument of token_balance")?;
                if matches!(self.constraint(&account), Some(Constraint::Signer | Constraint::TreasuryPda)) {
                    return Err(Error::new(e.pos, "token_balance requires an address or token account"));
                }
                self.tokens = true;
                (Val::TokenBalance(Box::new(account)), Type::U64)
            }
            ExprKind::Not(inner) => {
                let val = self.expect(inner, Type::Bool, "the operand of '!'")?;
                match val {
                    Val::Bool(b) => (Val::Bool(!b), Type::Bool),
                    v => (Val::Not(Box::new(v)), Type::Bool),
                }
            }
            ExprKind::Binary(op, a, b) => {
                let (va, ta) = self.expr(a)?;
                let (vb, tb) = self.expr(b)?;
                let sym = op.symbol();
                let result = match op {
                    BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div | BinOp::Rem => {
                        if ta != Type::U64 || tb != Type::U64 {
                            return Err(Error::new(
                                e.pos,
                                format!("'{sym}' works on u64, found {} and {}", ta.name(), tb.name()),
                            ));
                        }
                        Type::U64
                    }
                    BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => {
                        if ta != Type::U64 || tb != Type::U64 {
                            return Err(Error::new(
                                e.pos,
                                format!("'{sym}' compares u64, found {} and {}", ta.name(), tb.name()),
                            ));
                        }
                        Type::Bool
                    }
                    BinOp::Eq | BinOp::Ne => {
                        if ta != tb {
                            return Err(Error::new(
                                e.pos,
                                format!("'{sym}' compares two values of one type, found {} and {}", ta.name(), tb.name()),
                            ));
                        }
                        Type::Bool
                    }
                    BinOp::And | BinOp::Or => {
                        if ta != Type::Bool || tb != Type::Bool {
                            return Err(Error::new(
                                e.pos,
                                format!("'{sym}' works on bool, found {} and {}", ta.name(), tb.name()),
                            ));
                        }
                        Type::Bool
                    }
                };
                // Operations on two known values happen now, with the same
                // rules as on chain: what would fail there is an error here.
                if matches!(op, BinOp::Div | BinOp::Rem) && matches!(vb, Val::Int(0)) {
                    return Err(Error::new(e.pos, "division by zero"));
                }
                let folded = match (&va, &vb) {
                    (Val::Int(x), Val::Int(y)) => Some(fold_int(*op, *x, *y).map_err(|m| Error::new(e.pos, m))?),
                    (Val::Bool(x), Val::Bool(y)) => Some(Val::Bool(match op {
                        BinOp::Eq => x == y,
                        BinOp::Ne => x != y,
                        BinOp::And => *x && *y,
                        _ => *x || *y,
                    })),
                    _ => None,
                };
                match folded {
                    Some(v) => (v, result),
                    None => (Val::Binary(*op, Box::new(va), Box::new(vb)), result),
                }
            }
        })
    }
}

fn fold_int(op: BinOp, x: u64, y: u64) -> Result<Val, String> {
    let overflow = || format!("{x} {} {y} does not fit in u64", op.symbol());
    Ok(match op {
        BinOp::Add => Val::Int(x.checked_add(y).ok_or_else(overflow)?),
        BinOp::Sub => Val::Int(x.checked_sub(y).ok_or_else(|| format!("{x} - {y} is below zero"))?),
        BinOp::Mul => Val::Int(x.checked_mul(y).ok_or_else(overflow)?),
        BinOp::Div => Val::Int(x.checked_div(y).ok_or("division by zero")?),
        BinOp::Rem => Val::Int(x.checked_rem(y).ok_or("division by zero")?),
        BinOp::Eq => Val::Bool(x == y),
        BinOp::Ne => Val::Bool(x != y),
        BinOp::Lt => Val::Bool(x < y),
        BinOp::Le => Val::Bool(x <= y),
        BinOp::Gt => Val::Bool(x > y),
        BinOp::Ge => Val::Bool(x >= y),
        BinOp::And | BinOp::Or => unreachable!("type checked above"),
    })
}
