//! Syntax tree and parser.
//!
//! ```text
//! file    := "vault" IDENT "{" member* "}"
//! member  := "const" IDENT ":" type "=" expr
//!          | "state" "{" (IDENT ":" type ","?)* "}"
//!          | "invariant" IDENT ":" IDENT "(" expr,* ")"
//!          | "guarded" "fn" IDENT "(" (IDENT ":" param_type),* ")" block
//! type    := "u64" | "bool" | "address"
//! param_type := type | "signer" | "treasury_pda" | "pda" "(" IDENT ")"
//!          | "token_account" ("(" IDENT ("," IDENT)? ")")?
//!          | "token2022_account" "(" IDENT "," INT ("," IDENT)? ")"
//!          | "associated_token" "(" IDENT "," IDENT ")"
//!          | "associated_token2022" "(" IDENT "," INT "," IDENT ")"
//! block   := "{" stmt* "}"
//! stmt    := "let" IDENT (":" type)? "=" expr
//!          | "self" "." IDENT "=" expr
//!          | "require" expr
//!          | "if" expr block ("else" (block | if-stmt))?
//!          | "transfer" "(" expr "," expr ")"
//!          | "transfer_token" "(" expr "," expr "," expr ")"
//! expr    := and ("||" and)*
//! and     := cmp ("&&" cmp)*
//! cmp     := sum (("==" | "!=" | "<" | "<=" | ">" | ">=") sum)?
//! sum     := term (("+" | "-") term)*
//! term    := unary (("*" | "/" | "%") unary)*
//! unary   := "!" unary | primary
//! primary := INT | "true" | "false" | IDENT | "self" "." IDENT
//!          | "now" "(" ")" | "balance" "(" ")" | "token_balance" "(" expr ")"
//!          | "(" expr ")"
//! ```
//! A `;` may follow any statement or member. Newlines mean nothing.

use crate::lex::{Error, Pos, Tok, Token};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Type {
    U64,
    Bool,
    Address,
}

impl Type {
    pub fn name(self) -> &'static str {
        match self {
            Type::U64 => "u64",
            Type::Bool => "bool",
            Type::Address => "address",
        }
    }
    /// Bytes in state and in encoded arguments.
    pub fn size(self) -> usize {
        match self {
            Type::U64 => 8,
            Type::Bool => 1,
            Type::Address => 32,
        }
    }
}

#[derive(Debug)]
pub struct Vault {
    pub name: String,
    pub consts: Vec<Const>,
    pub state: Vec<Field>,
    pub funcs: Vec<Func>,
    pub invariants: Vec<Invariant>,
    /// Where the `state` block starts and where its `}` is.
    pub state_span: Option<(Pos, Pos)>,
    /// The vault's closing `}`.
    pub end: Pos,
}

/// Source-only declarations. Argument roles depend on the invariant kind,
/// and are resolved after all functions and their types are known.
#[derive(Debug)]
pub struct Invariant {
    pub id: String,
    pub kind: String,
    pub args: Vec<Expr>,
    pub pos: Pos,
}

#[derive(Debug)]
pub struct Const {
    pub name: String,
    pub ty: Type,
    pub value: Expr,
    pub pos: Pos,
}

#[derive(Debug)]
pub struct Field {
    pub name: String,
    pub ty: Type,
    pub pos: Pos,
}

#[derive(Debug)]
pub struct Param {
    pub name: String,
    pub ty: Type,
    pub constraint: Option<Constraint>,
    pub pos: Pos,
}

/// Account types are contextual: existing variables named `signer`, etc.
/// stay valid. A constraint refines a signed address, not its wire type.
#[derive(Clone, Debug)]
pub enum Constraint {
    Signer,
    TreasuryPda,
    Pda { seed: String },
    Token { mint: Option<String>, owner: Option<String> },
    Token2022 { mint: String, decimals: u8, owner: Option<String> },
    AssociatedToken { mint: String, decimals: Option<u8>, owner: String },
}

impl Constraint {
    pub fn name(&self) -> &'static str {
        match self {
            Self::Signer => "signer",
            Self::TreasuryPda => "treasury_pda",
            Self::Pda { .. } => "pda",
            Self::Token { .. } => "token_account",
            Self::Token2022 { .. } => "token2022_account",
            Self::AssociatedToken { decimals: None, .. } => "associated_token",
            Self::AssociatedToken { decimals: Some(_), .. } => "associated_token2022",
        }
    }

    pub fn is_token(&self) -> bool {
        matches!(self, Self::Token { .. } | Self::Token2022 { .. } | Self::AssociatedToken { .. })
    }

    pub fn decimals(&self) -> Option<u8> {
        match self {
            Self::Token2022 { decimals, .. } => Some(*decimals),
            Self::AssociatedToken { decimals, .. } => *decimals,
            _ => None,
        }
    }

    pub fn mint(&self) -> Option<&str> {
        match self {
            Self::Token { mint, .. } => mint.as_deref(),
            Self::Token2022 { mint, .. } | Self::AssociatedToken { mint, .. } => Some(mint),
            _ => None,
        }
    }

    pub fn owner(&self) -> Option<&str> {
        match self {
            Self::Token { owner, .. } | Self::Token2022 { owner, .. } => owner.as_deref(),
            Self::AssociatedToken { owner, .. } => Some(owner),
            _ => None,
        }
    }

    pub fn spelling(&self) -> String {
        if let Self::Pda { seed } = self {
            return format!("pda({seed})");
        }
        let Some(mint) = self.mint() else { return self.name().into() };
        let mut args = mint.to_string();
        if let Some(decimals) = self.decimals() {
            args.push_str(&format!(", {decimals}"));
        }
        if let Some(owner) = self.owner() {
            args.push_str(&format!(", {owner}"));
        }
        format!("{}({args})", self.name())
    }
}

#[derive(Debug)]
pub struct Func {
    pub name: String,
    pub params: Vec<Param>,
    pub body: Vec<Stmt>,
    pub pos: Pos,
    /// The body's closing `}`.
    pub end: Pos,
}

#[derive(Debug)]
pub enum Stmt {
    Let { name: String, ty: Option<Type>, value: Expr, pos: Pos },
    SetState { field: String, value: Expr, pos: Pos },
    /// `code` numbers the program's `require`s in source order.
    Require { cond: Expr, code: u32, pos: Pos },
    /// `then_end` is the `}` of the first block. `else_end` is the `}` of an
    /// `else { }` block; it is `None` without `else` and for `else if`, where
    /// `els` is that one `if`.
    If { cond: Expr, then: Vec<Stmt>, els: Vec<Stmt>, pos: Pos, then_end: Pos, else_end: Option<Pos> },
    Transfer { to: Expr, amount: Expr, pos: Pos },
    TransferToken { from: Expr, to: Expr, amount: Expr, pos: Pos },
}

#[derive(Debug)]
pub struct Expr {
    pub kind: ExprKind,
    pub pos: Pos,
}

#[derive(Debug)]
pub enum ExprKind {
    Int(u64),
    Bool(bool),
    Name(String),
    State(String),
    Now,
    Balance,
    TokenBalance(Box<Expr>),
    Not(Box<Expr>),
    Binary(BinOp, Box<Expr>, Box<Expr>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BinOp {
    Add,
    Sub,
    Mul,
    Div,
    Rem,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    And,
    Or,
}

impl BinOp {
    pub fn symbol(self) -> &'static str {
        match self {
            BinOp::Add => "+",
            BinOp::Sub => "-",
            BinOp::Mul => "*",
            BinOp::Div => "/",
            BinOp::Rem => "%",
            BinOp::Eq => "==",
            BinOp::Ne => "!=",
            BinOp::Lt => "<",
            BinOp::Le => "<=",
            BinOp::Gt => ">",
            BinOp::Ge => ">=",
            BinOp::And => "&&",
            BinOp::Or => "||",
        }
    }
}

pub const KEYWORDS: &[&str] = &[
    "vault", "const", "state", "guarded", "fn", "let", "self", "require", "if", "else", "transfer",
    "transfer_token", "true", "false", "now", "balance", "token_balance", "u64", "bool", "address",
];

pub fn parse(tokens: Vec<Token>) -> Result<Vault, Error> {
    let mut p = Parser { tokens, at: 0, requires: 0, depth: 0 };
    let vault = p.vault()?;
    if p.peek() != &Tok::Eof {
        return Err(p.error("expected the end of the file: a file holds one vault"));
    }
    Ok(vault)
}

struct Parser {
    tokens: Vec<Token>,
    at: usize,
    requires: u32,
    /// How deep the statement or expression being parsed is nested.
    depth: u32,
}

/// Deeper nesting than this is refused.
const MAX_DEPTH: u32 = 64;

impl Parser {
    /// Runs `f` one nesting level down.
    fn nested<T>(&mut self, f: impl FnOnce(&mut Self) -> Result<T, Error>) -> Result<T, Error> {
        if self.depth >= MAX_DEPTH {
            return Err(self.error(format!("nested more than {MAX_DEPTH} levels deep")));
        }
        self.depth += 1;
        let out = f(self);
        self.depth -= 1;
        out
    }

    fn peek(&self) -> &Tok {
        &self.tokens[self.at].tok
    }
    fn pos(&self) -> Pos {
        self.tokens[self.at].pos
    }
    fn error(&self, msg: impl Into<String>) -> Error {
        Error::new(self.pos(), msg)
    }
    fn describe(&self) -> String {
        match self.peek() {
            Tok::Ident(s) => format!("'{s}'"),
            Tok::Int(n) => format!("'{n}'"),
            Tok::Sym(s) => format!("'{s}'"),
            Tok::Eof => "the end of the file".to_string(),
        }
    }
    fn is_sym(&self, s: &str) -> bool {
        matches!(self.peek(), Tok::Sym(t) if *t == s)
    }
    fn is_word(&self, w: &str) -> bool {
        matches!(self.peek(), Tok::Ident(t) if t == w)
    }
    fn eat_sym(&mut self, s: &str) -> bool {
        let hit = self.is_sym(s);
        if hit {
            self.at += 1;
        }
        hit
    }
    fn eat_word(&mut self, w: &str) -> bool {
        let hit = self.is_word(w);
        if hit {
            self.at += 1;
        }
        hit
    }
    fn expect_sym(&mut self, s: &str) -> Result<(), Error> {
        if self.eat_sym(s) {
            Ok(())
        } else {
            Err(self.error(format!("expected '{s}', found {}", self.describe())))
        }
    }
    fn expect_word(&mut self, w: &str) -> Result<(), Error> {
        if self.eat_word(w) {
            Ok(())
        } else {
            Err(self.error(format!("expected '{w}', found {}", self.describe())))
        }
    }
    /// A name chosen by the programmer: an identifier that is not a keyword.
    fn name(&mut self, what: &str) -> Result<String, Error> {
        match self.peek().clone() {
            Tok::Ident(s) if KEYWORDS.contains(&s.as_str()) => {
                Err(self.error(format!("'{s}' is a keyword and cannot be {what}")))
            }
            Tok::Ident(s) => {
                self.at += 1;
                Ok(s)
            }
            _ => Err(self.error(format!("expected {what}, found {}", self.describe()))),
        }
    }
    fn ty(&mut self) -> Result<Type, Error> {
        let t = match self.peek() {
            Tok::Ident(s) if s == "u64" => Type::U64,
            Tok::Ident(s) if s == "bool" => Type::Bool,
            Tok::Ident(s) if s == "address" => Type::Address,
            _ => {
                return Err(self.error(format!(
                    "expected a type (u64, bool or address), found {}",
                    self.describe()
                )))
            }
        };
        self.at += 1;
        Ok(t)
    }

    fn param(&mut self) -> Result<Param, Error> {
        let pos = self.pos();
        let name = self.name("a parameter name")?;
        self.expect_sym(":")?;
        let constraint = if self.eat_word("signer") {
            Constraint::Signer
        } else if self.eat_word("treasury_pda") {
            Constraint::TreasuryPda
        } else if self.eat_word("pda") {
            self.expect_sym("(")?;
            let seed = self.name("a seed parameter")?;
            self.expect_sym(")")?;
            Constraint::Pda { seed }
        } else if self.is_word("token_account") || self.is_word("token2022_account")
            || self.is_word("associated_token") || self.is_word("associated_token2022")
        {
            let associated = self.is_word("associated_token") || self.is_word("associated_token2022");
            let is_2022 = self.is_word("token2022_account") || self.is_word("associated_token2022");
            self.at += 1;
            if !associated && !is_2022 && !self.is_sym("(") {
                Constraint::Token { mint: None, owner: None }
            } else {
                self.expect_sym("(")?;
                let mint = self.name("a mint parameter")?;
                let decimals = if is_2022 {
                    self.expect_sym(",")?;
                    let Tok::Int(n @ 0..=255) = *self.peek() else {
                        return Err(self.error("Token-2022 decimals must be an integer literal in 0..=255"));
                    };
                    self.at += 1;
                    Some(n as u8)
                } else {
                    None
                };
                if associated {
                    self.expect_sym(",")?;
                    let owner = self.name("an owner parameter")?;
                    self.expect_sym(")")?;
                    Constraint::AssociatedToken { mint, decimals, owner }
                } else {
                    let owner = if self.eat_sym(",") { Some(self.name("an owner parameter")?) } else { None };
                    self.expect_sym(")")?;
                    match decimals {
                        Some(decimals) => Constraint::Token2022 { mint, decimals, owner },
                        None => Constraint::Token { mint: Some(mint), owner },
                    }
                }
            }
        } else {
            return Ok(Param { name, ty: self.ty()?, constraint: None, pos });
        };
        Ok(Param { name, ty: Type::Address, constraint: Some(constraint), pos })
    }

    fn vault(&mut self) -> Result<Vault, Error> {
        self.expect_word("vault")?;
        let name = self.name("a vault name")?;
        self.expect_sym("{")?;
        let mut v = Vault {
            name,
            consts: vec![],
            state: vec![],
            funcs: vec![],
            invariants: vec![],
            state_span: None,
            end: Pos { line: 0, col: 0 },
        };
        let mut has_state = false;
        while !self.is_sym("}") {
            let pos = self.pos();
            if self.eat_word("const") {
                let name = self.name("a constant name")?;
                self.expect_sym(":")?;
                let ty = self.ty()?;
                self.expect_sym("=")?;
                let value = self.expr()?;
                v.consts.push(Const { name, ty, value, pos });
            } else if self.eat_word("state") {
                if has_state {
                    return Err(Error::new(pos, "a vault has one 'state' block"));
                }
                has_state = true;
                self.expect_sym("{")?;
                while !self.is_sym("}") {
                    let pos = self.pos();
                    let name = self.name("a field name")?;
                    self.expect_sym(":")?;
                    let ty = self.ty()?;
                    v.state.push(Field { name, ty, pos });
                    if !self.eat_sym(",") && !self.is_sym("}") {
                        return Err(self.error(format!("expected ',' or '}}', found {}", self.describe())));
                    }
                }
                v.state_span = Some((pos, self.pos()));
                self.expect_sym("}")?;
            } else if self.eat_word("invariant") {
                // Contextual, so old bindings named `invariant` remain valid.
                let id = self.name("an invariant id")?;
                self.expect_sym(":")?;
                let kind = self.name("an invariant kind")?;
                self.expect_sym("(")?;
                let mut args = vec![];
                while !self.is_sym(")") {
                    args.push(self.expr()?);
                    if !self.eat_sym(",") {
                        break;
                    }
                }
                self.expect_sym(")")?;
                v.invariants.push(Invariant { id, kind, args, pos });
            } else if self.eat_word("guarded") {
                self.expect_word("fn")?;
                let name = self.name("a function name")?;
                self.expect_sym("(")?;
                let mut params = vec![];
                while !self.is_sym(")") {
                    params.push(self.param()?);
                    if !self.eat_sym(",") && !self.is_sym(")") {
                        return Err(self.error(format!("expected ',' or ')', found {}", self.describe())));
                    }
                }
                self.expect_sym(")")?;
                let (body, end) = self.block()?;
                v.funcs.push(Func { name, params, body, pos, end });
            } else if self.is_word("fn") {
                return Err(self.error(
                    "S100: missing authorization guard. Use 'guarded fn' so execution requires a post-quantum signature",
                ));
            } else {
                return Err(self.error(format!(
                    "expected 'const', 'state', 'invariant' or 'guarded fn', found {}",
                    self.describe()
                )));
            }
            self.eat_sym(";");
        }
        v.end = self.pos();
        self.expect_sym("}")?;
        Ok(v)
    }

    /// The statements and the position of the closing `}`.
    fn block(&mut self) -> Result<(Vec<Stmt>, Pos), Error> {
        self.expect_sym("{")?;
        let mut out = vec![];
        while !self.is_sym("}") {
            out.push(self.stmt()?);
            self.eat_sym(";");
        }
        let end = self.pos();
        self.expect_sym("}")?;
        Ok((out, end))
    }

    fn stmt(&mut self) -> Result<Stmt, Error> {
        self.nested(Self::stmt_inner)
    }

    fn stmt_inner(&mut self) -> Result<Stmt, Error> {
        let pos = self.pos();
        if self.eat_word("let") {
            let name = self.name("a variable name")?;
            let ty = if self.eat_sym(":") { Some(self.ty()?) } else { None };
            self.expect_sym("=")?;
            let value = self.expr()?;
            return Ok(Stmt::Let { name, ty, value, pos });
        }
        if self.is_word("self") {
            self.at += 1;
            self.expect_sym(".")?;
            let field = self.name("a state field")?;
            if !self.eat_sym("=") {
                return Err(self.error(format!(
                    "expected '=' to assign to self.{field}; an expression alone is not a statement"
                )));
            }
            let value = self.expr()?;
            return Ok(Stmt::SetState { field, value, pos });
        }
        if self.eat_word("require") {
            let cond = self.expr()?;
            let code = self.requires;
            self.requires += 1;
            return Ok(Stmt::Require { cond, code, pos });
        }
        if self.eat_word("if") {
            let cond = self.expr()?;
            let (then, then_end) = self.block()?;
            let (els, else_end) = if self.eat_word("else") {
                if self.is_word("if") {
                    (vec![self.stmt()?], None)
                } else {
                    let (els, end) = self.block()?;
                    (els, Some(end))
                }
            } else {
                (vec![], None)
            };
            return Ok(Stmt::If { cond, then, els, pos, then_end, else_end });
        }
        if self.eat_word("transfer") {
            self.expect_sym("(")?;
            let to = self.expr()?;
            self.expect_sym(",")?;
            let amount = self.expr()?;
            self.expect_sym(")")?;
            return Ok(Stmt::Transfer { to, amount, pos });
        }
        if self.eat_word("transfer_token") {
            self.expect_sym("(")?;
            let from = self.expr()?;
            self.expect_sym(",")?;
            let to = self.expr()?;
            self.expect_sym(",")?;
            let amount = self.expr()?;
            self.expect_sym(")")?;
            return Ok(Stmt::TransferToken { from, to, amount, pos });
        }
        if let Tok::Ident(name) = self.peek() {
            if !KEYWORDS.contains(&name.as_str()) && matches!(self.tokens[self.at + 1].tok, Tok::Sym("=")) {
                return Err(self.error(format!(
                    "'{name}' cannot be assigned: variables are fixed once set; state is written as self.<field> = ..."
                )));
            }
        }
        Err(self.error(format!(
            "expected a statement (let, self.<field> =, require, if, transfer, transfer_token), found {}",
            self.describe()
        )))
    }

    fn binary(pos: Pos, op: BinOp, a: Expr, b: Expr) -> Expr {
        Expr { kind: ExprKind::Binary(op, Box::new(a), Box::new(b)), pos }
    }

    fn expr(&mut self) -> Result<Expr, Error> {
        self.nested(Self::or)
    }

    fn or(&mut self) -> Result<Expr, Error> {
        let mut left = self.and()?;
        while self.is_sym("||") {
            let pos = self.pos();
            self.at += 1;
            left = Self::binary(pos, BinOp::Or, left, self.and()?);
        }
        Ok(left)
    }

    fn and(&mut self) -> Result<Expr, Error> {
        let mut left = self.cmp()?;
        while self.is_sym("&&") {
            let pos = self.pos();
            self.at += 1;
            left = Self::binary(pos, BinOp::And, left, self.cmp()?);
        }
        Ok(left)
    }

    fn cmp_op(&self) -> Option<BinOp> {
        Some(match self.peek() {
            Tok::Sym("==") => BinOp::Eq,
            Tok::Sym("!=") => BinOp::Ne,
            Tok::Sym("<") => BinOp::Lt,
            Tok::Sym("<=") => BinOp::Le,
            Tok::Sym(">") => BinOp::Gt,
            Tok::Sym(">=") => BinOp::Ge,
            _ => return None,
        })
    }

    fn cmp(&mut self) -> Result<Expr, Error> {
        let left = self.sum()?;
        let Some(op) = self.cmp_op() else { return Ok(left) };
        let pos = self.pos();
        self.at += 1;
        let right = self.sum()?;
        if self.cmp_op().is_some() {
            return Err(self.error("comparisons cannot be chained; use && between them"));
        }
        Ok(Self::binary(pos, op, left, right))
    }

    fn sum(&mut self) -> Result<Expr, Error> {
        let mut left = self.term()?;
        loop {
            let op = match self.peek() {
                Tok::Sym("+") => BinOp::Add,
                Tok::Sym("-") => BinOp::Sub,
                _ => return Ok(left),
            };
            let pos = self.pos();
            self.at += 1;
            left = Self::binary(pos, op, left, self.term()?);
        }
    }

    fn term(&mut self) -> Result<Expr, Error> {
        let mut left = self.unary()?;
        loop {
            let op = match self.peek() {
                Tok::Sym("*") => BinOp::Mul,
                Tok::Sym("/") => BinOp::Div,
                Tok::Sym("%") => BinOp::Rem,
                _ => return Ok(left),
            };
            let pos = self.pos();
            self.at += 1;
            left = Self::binary(pos, op, left, self.unary()?);
        }
    }

    fn unary(&mut self) -> Result<Expr, Error> {
        let pos = self.pos();
        if self.eat_sym("!") {
            let inner = self.nested(Self::unary)?;
            return Ok(Expr { kind: ExprKind::Not(Box::new(inner)), pos });
        }
        if self.is_sym("-") {
            return Err(self.error("there are no negative numbers: u64 is the only number type"));
        }
        self.primary()
    }

    fn primary(&mut self) -> Result<Expr, Error> {
        let pos = self.pos();
        let kind = match self.peek().clone() {
            Tok::Int(n) => {
                self.at += 1;
                ExprKind::Int(n)
            }
            Tok::Sym("(") => {
                self.at += 1;
                let inner = self.expr()?;
                self.expect_sym(")")?;
                return Ok(inner);
            }
            Tok::Ident(s) => match s.as_str() {
                "true" => {
                    self.at += 1;
                    ExprKind::Bool(true)
                }
                "false" => {
                    self.at += 1;
                    ExprKind::Bool(false)
                }
                "self" => {
                    self.at += 1;
                    self.expect_sym(".")?;
                    ExprKind::State(self.name("a state field")?)
                }
                "now" | "balance" => {
                    self.at += 1;
                    self.expect_sym("(")?;
                    self.expect_sym(")")?;
                    if s == "now" {
                        ExprKind::Now
                    } else {
                        ExprKind::Balance
                    }
                }
                "token_balance" => {
                    self.at += 1;
                    self.expect_sym("(")?;
                    let account = self.expr()?;
                    self.expect_sym(")")?;
                    ExprKind::TokenBalance(Box::new(account))
                }
                _ if KEYWORDS.contains(&s.as_str()) => {
                    return Err(self.error(format!("expected an expression, found the keyword '{s}'")))
                }
                _ => {
                    self.at += 1;
                    if self.is_sym("(") {
                        return Err(Error::new(
                            pos,
                            format!("'{s}' is not a function: the only calls are now(), balance(), token_balance(account), transfer(to, amount) and transfer_token(from, to, amount)"),
                        ));
                    }
                    ExprKind::Name(s)
                }
            },
            _ => return Err(self.error(format!("expected an expression, found {}", self.describe()))),
        };
        Ok(Expr { kind, pos })
    }
}
