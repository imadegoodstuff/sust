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

// Immutable copies share an identity. A state write changes the field's
// identity, never the identity of an earlier snapshot held by a local.
#[derive(Clone, PartialEq, Eq)]
enum Origin {
    Param(String),
    State(usize, usize),
}

struct Checker {
    /// Constants, then the current function's parameters and visible locals.
    names: HashMap<String, Binding>,
    state: HashMap<String, (usize, Type)>,
    /// Constraints are attached only to parameters, never to stored state.
    constraints: HashMap<String, Constraint>,
    aliases: HashMap<String, Origin>,
    state_versions: HashMap<usize, usize>,
    /// True while a constant's value is being checked.
    in_const: bool,
    tokens: bool,
}

pub fn check(vault: &Vault) -> Result<Program, Error> {
    let mut c = Checker {
        names: HashMap::new(), state: HashMap::new(), constraints: HashMap::new(),
        aliases: HashMap::new(), state_versions: HashMap::new(), in_const: false, tokens: false,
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
        c.state_versions.clear();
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
            if let Constraint::Pda { seed } = c {
                if !matches!(self.names.get(seed), Some(Binding::Param(Type::Address)))
                    || !matches!(self.constraints.get(seed), None | Some(Constraint::Signer))
                {
                    return Err(Error::new(p.pos, format!("PDA seed '{seed}' must name an address or signer parameter")));
                }
            }
            if !c.is_token() {
                continue;
            }
            let decimals = c.decimals();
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
                    || self.constraints.get(owner).is_some_and(Constraint::is_token)
                {
                    return Err(Error::new(p.pos, format!("owner '{owner}' must name an address, signer, treasury_pda or pda parameter")));
                }
            }
        }
        Ok(())
    }

    fn origin(&self, value: &Val) -> Origin {
        match value {
            Val::Param(n) => Origin::Param(n.clone()),
            Val::Local(n) => self.aliases[n].clone(),
            Val::State { offset, .. } => Origin::State(*offset, *self.state_versions.get(offset).unwrap_or(&0)),
            _ => unreachable!("only address expressions have an origin"),
        }
    }

    fn constraint(&self, value: &Val) -> Option<&Constraint> {
        match self.origin(value) {
            Origin::Param(n) => self.constraints.get(&n),
            Origin::State(..) => None,
        }
    }

    fn check_pair(&self, from: &Val, to: &Val, pos: Pos) -> Result<(), Error> {
        let same = || Error::new(pos, "transfer_token cannot transfer to the same account");
        if self.origin(from) == self.origin(to) {
            return Err(same());
        }
        match (self.constraint(from), self.constraint(to)) {
            (None, None) => Ok(()), // V1, always classic SPL
            (Some(a), Some(b)) if a.is_token() && b.is_token() && a.decimals() == b.decimals()
                && (a.mint().is_none() || b.mint().is_none() || a.mint() == b.mint()) =>
            {
                let treasury = |name: &str| matches!(self.constraints.get(name), Some(Constraint::TreasuryPda));
                if a.owner().is_some_and(|owner| !treasury(owner)) {
                    return Err(Error::new(pos, "transfer_token source owner must be treasury_pda when specified"));
                }
                // Two treasury names still refer to one PDA, hence one ATA.
                if matches!(a, Constraint::AssociatedToken { .. })
                    && matches!(b, Constraint::AssociatedToken { .. }) && b.owner().is_some_and(treasury)
                {
                    return Err(same());
                }
                Ok(())
            }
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
                    if found == Type::Address {
                        self.aliases.insert(name.clone(), self.origin(&val));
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
                    if ty == Type::Address {
                        *self.state_versions.entry(offset).or_default() += 1;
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
                    let entry = self.state_versions.clone();
                    let then = self.block(then, func, requires)?;
                    let left = std::mem::replace(&mut self.state_versions, entry);
                    let els = self.block(els, func, requires)?;
                    for (offset, version) in left {
                        let current = self.state_versions.entry(offset).or_default();
                        *current = (*current).max(version);
                    }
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
            self.aliases.remove(&name);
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
                if self.constraint(&account).is_some_and(|c| !c.is_token()) {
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

#[cfg(test)]
mod tests {
    fn rejected(params: &str, body: &str, reason: &str) {
        let src = format!("vault V {{ state {{ saved: address }} guarded fn f({params}) {{ {body} }} }}");
        let Err(err) = crate::compile(&src) else { panic!("accepted {src}") };
        assert!(err.msg.contains(reason), "{}: {}", src, err.msg);
    }

    #[test]
    fn derived_constraints_require_valid_references_and_consistent_types() {
        for seed in ["x:u64", "x:treasury_pda", "x:token_account", "x:pda(y),y:address"] {
            rejected(&format!("p:pda(x),{seed}"), "", "PDA seed");
        }
        rejected("p:pda(p)", "", "PDA seed");
        rejected("p:pda(missing)", "", "PDA seed");
        rejected("p:pda(x),x:signer", "let y=p require token_balance(y)>0", "token_balance requires");
        rejected("p:pda(x),x:address", "transfer(p,1)", "transfer requires");
        rejected("x:associated_token(m),m:address", "", "expected ','");
        rejected("x:associated_token2022(m,6),m:address", "", "expected ','");
        rejected("x:associated_token2022(m,256,t),m:address,t:address", "", "decimals");
        rejected("x:associated_token(m,t),m:signer,t:address", "", "plain address");
        rejected("x:associated_token(m,t),m:address", "", "owner");
        rejected("x:associated_token(m,t),m:address,t:token_account", "", "owner");
        rejected("x:associated_token(m,t),m:address,t:signer,y:token2022_account(m,6)", "", "inconsistent");
        rejected("x:associated_token2022(m,0,t),m:address,t:signer,y:token2022_account(m,6)", "", "inconsistent");
        rejected("x:associated_token(m,t),m:address,t:treasury_pda,y:address", "transfer_token(x,y,1)", "matching");
    }

    #[test]
    fn reject_known_self_transfers_and_non_treasury_sources() {
        for body in [
            "transfer_token(x,x,1)",
            "let a=x let b=a if flag { let c=x transfer_token(c,b,1) }",
            "let a=self.saved let b=a transfer_token(b,self.saved,1)",
            "let a=self.saved if flag {self.saved=x} else {transfer_token(a,self.saved,1)}",
        ] {
            rejected("x:address,flag:bool", body, "same account");
        }
        rejected("x:token_account", "let a=x transfer_token(x,a,1)", "same account");
        rejected("x:associated_token(m,t),y:associated_token(m,u),t:treasury_pda,u:treasury_pda,m:address",
                 "transfer_token(x,y,1)", "same account");
        rejected("x:associated_token(m,w),y:token_account(m),m:address,w:signer",
                 "let a=x transfer_token(a,y,1)", "source owner");
        rejected("x:token2022_account(m,6,p),y:associated_token2022(m,6,w),m:address,p:pda(w),w:address",
                 "transfer_token(x,y,1)", "source owner");
        crate::compile("vault V { state { saved: address } guarded fn f(x:address) {
            let old=self.saved self.saved=x transfer_token(old,self.saved,1)
        } }").unwrap();
    }
}
