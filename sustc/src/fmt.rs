//! `sustc fmt`: prints a program in the one standard layout.
//!
//! Four spaces per level, one statement per line, no `;`, spaces around
//! operators, only the parentheses the grammar needs, numbers of five or
//! more digits grouped in threes. Comments and single blank lines stay where
//! they are. The result parses to the same program.

use crate::lex::{self, Error, Pos};
use crate::parse::{self, BinOp, Const, Expr, ExprKind, Field, Func, Stmt, Vault};

struct Comment {
    line: u32,
    text: String,
    /// Nothing but spaces before it on its line.
    own_line: bool,
}

pub fn format(src: &str) -> Result<String, Error> {
    let tokens = lex::lex(src)?;
    let start = tokens[0].pos;
    let vault = parse::parse(tokens)?;

    let mut comments = Vec::new();
    let mut blank = Vec::new();
    for (i, line) in src.lines().enumerate() {
        blank.push(line.trim().is_empty());
        // The language has no string literals: `//` always starts a comment.
        if let Some(at) = line.find("//") {
            comments.push(Comment {
                line: i as u32 + 1,
                text: line[at..].trim_end().to_string(),
                own_line: line[..at].trim().is_empty(),
            });
        }
    }

    let mut p = Printer { out: Vec::new(), comments, next: 0, blank, fresh: true };
    p.vault(&vault, start);
    let mut text = p.out.join("\n");
    text.push('\n');
    Ok(text)
}

enum Member<'a> {
    Const(&'a Const),
    State(Pos),
    Invariant(&'a parse::Invariant),
    Func(&'a Func),
}

struct Printer {
    out: Vec<String>,
    comments: Vec<Comment>,
    next: usize,
    /// `blank[i]`: source line `i + 1` is empty.
    blank: Vec<bool>,
    /// Nothing has been printed in the current block yet.
    fresh: bool,
}

fn pad(depth: usize) -> String {
    "    ".repeat(depth)
}

impl Printer {
    fn blank_before(&self, line: u32) -> bool {
        line >= 2 && self.blank.get(line as usize - 2).copied().unwrap_or(false)
    }

    fn push(&mut self, depth: usize, text: &str) {
        self.out.push(format!("{}{text}", pad(depth)));
        self.fresh = false;
    }

    /// A line that opens a block.
    fn open(&mut self, depth: usize, text: &str) {
        self.push(depth, text);
        self.fresh = true;
    }

    fn space(&mut self) {
        if !self.fresh && self.out.last().is_some_and(|l| !l.is_empty()) {
            self.out.push(String::new());
        }
    }

    /// Prints the comments that come before source line `line`. A comment
    /// that shared its line with code stays at the end of the code before it.
    fn comments_before(&mut self, line: u32, depth: usize) {
        while self.next < self.comments.len() && self.comments[self.next].line < line {
            let (at, own_line) = (self.comments[self.next].line, self.comments[self.next].own_line);
            let text = self.comments[self.next].text.clone();
            self.next += 1;
            match self.out.last_mut() {
                Some(last) if !own_line && !last.is_empty() && !last.contains("//") => {
                    last.push_str("  ");
                    last.push_str(&text);
                }
                _ => {
                    if self.blank_before(at) {
                        self.space();
                    }
                    self.push(depth, &text);
                }
            }
        }
    }

    /// Everything that goes before an item starting on `line`.
    fn lead(&mut self, line: u32, depth: usize) {
        self.comments_before(line, depth);
        if self.blank_before(line) {
            self.space();
        }
    }

    fn close(&mut self, end: Pos, depth: usize) {
        self.comments_before(end.line, depth + 1);
        self.push(depth, "}");
    }

    /// True if a block from here to `end` has nothing to print.
    fn empty_until(&self, end: Pos) -> bool {
        !(self.next < self.comments.len() && self.comments[self.next].line < end.line)
    }

    fn vault(&mut self, v: &Vault, start: Pos) {
        self.lead(start.line, 0);
        self.open(0, &format!("vault {} {{", v.name));

        let mut members: Vec<(Pos, Member)> = Vec::new();
        members.extend(v.consts.iter().map(|c| (c.pos, Member::Const(c))));
        members.extend(v.state_span.map(|(pos, end)| (pos, Member::State(end))));
        members.extend(v.invariants.iter().map(|i| (i.pos, Member::Invariant(i))));
        members.extend(v.funcs.iter().map(|f| (f.pos, Member::Func(f))));
        members.sort_by_key(|(pos, _)| (pos.line, pos.col));

        for (pos, m) in members {
            self.lead(pos.line, 1);
            match m {
                Member::Const(c) => {
                    self.push(1, &format!("const {}: {} = {}", c.name, c.ty.name(), expr(&c.value, 0)));
                }
                Member::State(end) => self.state(&v.state, end),
                Member::Invariant(i) => {
                    let args = i.args.iter().map(|a| expr(a, 0)).collect::<Vec<_>>().join(", ");
                    self.push(1, &format!("invariant {}: {}({args})", i.id, i.kind));
                }
                Member::Func(f) => self.func(f),
            }
        }
        self.close(v.end, 0);
        // Whatever follows the vault.
        self.comments_before(u32::MAX, 0);
    }

    fn state(&mut self, fields: &[Field], end: Pos) {
        if fields.is_empty() && self.empty_until(end) {
            self.push(1, "state {}");
            return;
        }
        self.open(1, "state {");
        for f in fields {
            self.lead(f.pos.line, 2);
            self.push(2, &format!("{}: {},", f.name, f.ty.name()));
        }
        self.close(end, 1);
    }

    fn func(&mut self, f: &Func) {
        let params: Vec<String> = f.params.iter().map(|p| {
            let ty = p.constraint.as_ref().map_or_else(|| p.ty.name().to_string(), |c| c.spelling());
            format!("{}: {ty}", p.name)
        }).collect();
        let head = format!("guarded fn {}({})", f.name, params.join(", "));
        if f.body.is_empty() && self.empty_until(f.end) {
            self.push(1, &format!("{head} {{}}"));
            return;
        }
        self.open(1, &format!("{head} {{"));
        self.block(&f.body, 2);
        self.close(f.end, 1);
    }

    fn block(&mut self, stmts: &[Stmt], depth: usize) {
        for s in stmts {
            match s {
                Stmt::Let { name, ty, value, pos } => {
                    self.lead(pos.line, depth);
                    let ty = ty.map(|t| format!(": {}", t.name())).unwrap_or_default();
                    self.push(depth, &format!("let {name}{ty} = {}", expr(value, 0)));
                }
                Stmt::SetState { field, value, pos } => {
                    self.lead(pos.line, depth);
                    self.push(depth, &format!("self.{field} = {}", expr(value, 0)));
                }
                Stmt::Require { cond, pos, .. } => {
                    self.lead(pos.line, depth);
                    self.push(depth, &format!("require {}", expr(cond, 0)));
                }
                Stmt::Transfer { to, amount, pos } => {
                    self.lead(pos.line, depth);
                    self.push(depth, &format!("transfer({}, {})", expr(to, 0), expr(amount, 0)));
                }
                Stmt::TransferToken { from, to, amount, pos } => {
                    self.lead(pos.line, depth);
                    self.push(
                        depth,
                        &format!("transfer_token({}, {}, {})", expr(from, 0), expr(to, 0), expr(amount, 0)),
                    );
                }
                Stmt::If { pos, .. } => {
                    self.lead(pos.line, depth);
                    self.if_chain("", s, depth);
                }
            }
        }
    }

    /// An `if` with its `else if`s and `else`. `before` is `"} else "` for a link of the chain.
    fn if_chain(&mut self, before: &str, s: &Stmt, depth: usize) {
        let Stmt::If { cond, then, els, then_end, else_end, .. } = s else { return };
        self.open(depth, &format!("{before}if {} {{", expr(cond, 0)));
        self.block(then, depth + 1);
        self.comments_before(then_end.line, depth + 1);
        match (else_end, els.first()) {
            (Some(end), _) => {
                self.open(depth, "} else {");
                self.block(els, depth + 1);
                self.close(*end, depth);
            }
            (None, Some(next)) => self.if_chain("} else ", next, depth),
            (None, None) => self.push(depth, "}"),
        }
    }
}

fn prec(op: BinOp) -> u8 {
    match op {
        BinOp::Or => 1,
        BinOp::And => 2,
        BinOp::Eq | BinOp::Ne | BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => 3,
        BinOp::Add | BinOp::Sub => 4,
        BinOp::Mul | BinOp::Div | BinOp::Rem => 5,
    }
}

/// `e` where an operand of at least precedence `min` is expected.
fn expr(e: &Expr, min: u8) -> String {
    match &e.kind {
        ExprKind::Int(n) => int(*n),
        ExprKind::Bool(b) => b.to_string(),
        ExprKind::Name(n) => n.clone(),
        ExprKind::State(f) => format!("self.{f}"),
        ExprKind::Now => "now()".to_string(),
        ExprKind::Balance => "balance()".to_string(),
        ExprKind::TokenBalance(a) => format!("token_balance({})", expr(a, 0)),
        ExprKind::Not(inner) => format!("!{}", expr(inner, 6)),
        ExprKind::Binary(op, a, b) => {
            let p = prec(*op);
            // Operators group to the left; comparisons do not chain at all.
            let left = if p == 3 { p + 1 } else { p };
            let text = format!("{} {} {}", expr(a, left), op.symbol(), expr(b, p + 1));
            if p < min {
                format!("({text})")
            } else {
                text
            }
        }
    }
}

fn int(n: u64) -> String {
    let digits = n.to_string();
    if digits.len() < 5 {
        return digits;
    }
    let mut out = String::new();
    for (i, ch) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i) % 3 == 0 {
            out.push('_');
        }
        out.push(ch);
    }
    out
}
