//! Per-function source effects. A single collector unions possible sites;
//! Spend travels with path facts instead, so alternatives are never summed.
use super::{Range, Report};
use crate::check::{Function, StateField, Val};
use crate::lex::Pos;
use crate::parse::{BinOp as B, Expr, ExprKind, Type, Vault};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Default)]
pub(super) struct Spend {
    lower: u128,
    pub(super) upper: u128,
}

impl Spend {
    pub(super) fn add(&mut self, amount: Range) {
        // No loops or calls. At most usize::MAX distinct sites, each <= u64::MAX.
        self.lower += u128::from(amount.0);
        self.upper += u128::from(amount.1);
    }

    pub(super) fn join(&mut self, other: Self) {
        self.lower = self.lower.min(other.lower);
        self.upper = self.upper.max(other.upper);
    }
}

#[derive(Clone, Copy)]
pub(super) enum Budget {
    Absent,
    Valid(u64),
    Invalid,
}

enum Status {
    NotDeclared,
    Invalid,
    WithinBudget,
    ExceedsBudget,
    Unproven,
}

impl Status {
    fn name(self) -> &'static str {
        match self {
            Self::NotDeclared => "notDeclared",
            Self::Invalid => "invalid",
            Self::WithinBudget => "withinBudget",
            Self::ExceedsBudget => "exceedsBudget",
            Self::Unproven => "unproven",
        }
    }
}

// The checker folds uses of constants but Program does not retain declarations.
// Only evaluate the checked u64 constant grammar, never runtime expressions.
pub(super) fn constant(e: &Expr, values: &BTreeMap<&str, u64>) -> Option<u64> {
    match &e.kind {
        ExprKind::Int(n) => Some(*n),
        ExprKind::Name(n) => values.get(n.as_str()).copied(),
        ExprKind::Binary(op, a, b) => {
            let x = constant(a, values)?;
            let y = constant(b, values)?;
            match op {
                B::Add => x.checked_add(y),
                B::Sub => x.checked_sub(y),
                B::Mul => x.checked_mul(y),
                B::Div => x.checked_div(y),
                B::Rem => x.checked_rem(y),
                _ => None,
            }
        }
        _ => None,
    }
}

pub(super) fn constants(ast: &Vault) -> BTreeMap<&str, u64> {
    let mut values = BTreeMap::new();
    for k in &ast.consts {
        if k.ty == Type::U64 {
            if let Some(value) = constant(&k.value, &values) {
                values.insert(k.name.as_str(), value);
            }
        }
    }
    values
}

impl Budget {
    pub(super) fn read(ast: &Vault, report: &mut Report<'_>) -> Self {
        let Some(index) = ast.consts.iter().position(|k| k.name == "MAX_SOL_PER_CALL") else {
            return Self::Absent;
        };
        if let Some(&limit) = constants(ast).get("MAX_SOL_PER_CALL") {
            return Self::Valid(limit);
        }
        report.warn(
            "S503",
            ast.consts[index].pos,
            "MAX_SOL_PER_CALL must be a compile-time u64 amount in lamports.",
            "Declare const MAX_SOL_PER_CALL: u64 = ... or rename the unrelated constant.",
        );
        Self::Invalid
    }

    fn status(self, spend: Spend) -> Status {
        match self {
            Self::Absent => Status::NotDeclared,
            Self::Invalid => Status::Invalid,
            Self::Valid(limit) if spend.upper <= u128::from(limit) => Status::WithinBudget,
            Self::Valid(limit) if spend.lower > u128::from(limit) => Status::ExceedsBudget,
            Self::Valid(_) => Status::Unproven,
        }
    }

    pub(super) fn check(self, spend: Spend, pos: Pos, report: &mut Report<'_>) {
        match self.status(spend) {
            Status::ExceedsBudget => report.warn(
                "S501",
                pos,
                "Every completing call would spend more than MAX_SOL_PER_CALL.",
                "Reduce the total SOL transfers in this function or review the declared budget.",
            ),
            Status::Unproven => report.warn(
                "S502",
                pos,
                "Cannot establish that total SOL transfers stay within MAX_SOL_PER_CALL.",
                "Bound the amounts before each transfer and allow for earlier transfers on the same path.",
            ),
            Status::NotDeclared | Status::Invalid | Status::WithinBudget => {}
        }
    }
}

#[derive(Clone, Copy)]
pub(super) enum Kind {
    System,
    Spl,
    Token2022,
}

struct Transfer {
    pos: Pos,
    kind: Kind,
    entry_recipient: bool,
    amount: Range,
}

impl Transfer {
    fn json(&self) -> String {
        let kind = match self.kind {
            Kind::System => "systemTransfer",
            Kind::Spl => "splTransfer",
            Kind::Token2022 => "token2022Transfer",
        };
        let recipient = if self.entry_recipient {
            "entryState"
        } else {
            "unknown"
        };
        let constraint = match self.amount {
            Range(lo, hi) if lo == hi => "exact",
            Range(_, u64::MAX) => "typeOnly",
            _ => "bounded",
        };
        format!(
            concat!(
                r#"{{"kind":"{}","line":{},"column":{},"recipientConstraint":"{}","#,
                r#""amountConstraint":"{}","amountUpperBound":"{}"}}"#
            ),
            kind, self.pos.line, self.pos.col, recipient, constraint, self.amount.1
        )
    }
}

#[derive(Default)]
pub(super) struct Effects {
    reads: BTreeSet<usize>,
    pub(super) writes: BTreeSet<usize>,
    pub(super) requires: Vec<u32>,
    clock: bool,
    balance: bool,
    tokens: bool,
    transfers: Vec<Transfer>,
    pub(super) spend: Spend,
}

impl Effects {
    // Binary and Not operands are visited by the policy expression walk, with
    // short circuiting. An address operand is always a single slot.
    pub(super) fn read(&mut self, value: &Val) {
        match value {
            Val::State { offset, .. } => {
                self.reads.insert(*offset);
            }
            Val::Now => self.clock = true,
            Val::Balance => self.balance = true,
            Val::TokenBalance(account) => {
                self.tokens = true;
                self.read(account);
            }
            Val::Int(_)
            | Val::Bool(_)
            | Val::Param(_)
            | Val::Local(_)
            | Val::Not(_)
            | Val::Binary(..) => {}
        }
    }

    pub(super) fn transfer(&mut self, pos: Pos, kind: Kind, entry_recipient: bool, amount: Range) {
        self.transfers.push(Transfer {
            pos,
            kind,
            entry_recipient,
            amount,
        });
    }

    pub(super) fn json(&self, state: &[StateField], budget: Budget, f: &Function) -> String {
        let fields = |set: &BTreeSet<usize>| {
            state
                .iter()
                .filter(|f| set.contains(&f.offset))
                .map(|f| format!(r#""{}""#, f.name))
                .collect::<Vec<_>>()
                .join(",")
        };
        let transfers = self
            .transfers
            .iter()
            .map(Transfer::json)
            .collect::<Vec<_>>()
            .join(",");
        // The map is unordered. Emit checked parameter requirements in ABI order.
        let accounts = f
            .params
            .iter()
            .filter_map(|(name, _)| {
                let constraint = f.constraints.get(name)?;
                Some(format!(
                    r#"{{"parameter":"{name}","constraint":"{}"}}"#,
                    constraint.spelling()
                ))
            })
            .collect::<Vec<_>>()
            .join(",");
        let codes = self
            .requires
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let limit = match budget {
            Budget::Valid(n) => format!(r#""{n}""#),
            _ => "null".into(),
        };
        format!(
            concat!(
                r#"{{"stateReads":[{}],"stateWrites":[{}],"#,
                r#""authorization":["verifiedCall","authoritySigner","currentNonce","hybridSignerIfConfigured"],"#,
                r#""accountConstraints":[{}],"requireCodes":[{}],"readsClock":{},"readsBalance":{},"readsTokenBalance":{},"#,
                r#""transfers":[{}],"solUpperBoundLamports":"{}","solBudgetLamports":{},"solBudgetStatus":"{}"}}"#
            ),
            fields(&self.reads),
            fields(&self.writes),
            accounts,
            codes,
            self.clock,
            self.balance,
            self.tokens,
            transfers,
            self.spend.upper,
            limit,
            budget.status(self.spend).name(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inspect(src: &str, check: impl FnOnce(&Report<'_>)) {
        let ast = crate::parse::parse(crate::lex::lex(src).unwrap()).unwrap();
        let program = crate::check::check(&ast).unwrap();
        check(&super::super::analyze(&ast, &program).unwrap());
    }

    fn budget(body: &str, check: impl FnOnce(&Report<'_>)) {
        inspect(
            &format!(
                "vault V {{
 const UNIT: u64 = 4
 const MAX_SOL_PER_CALL: u64 = UNIT * 3 - 2
 state {{ dest: address, n: u64 }}
 guarded fn pay(a: u64, b: u64, flag: bool) {{ {body} }}
}}"
            ),
            check,
        );
    }

    #[test]
    fn sequences_add_branches_join_and_functions_reset() {
        inspect(
            "vault V {
            const MAX_SOL_PER_CALL: u64 = 10
            state { dest: address, from: address, n: u64, hidden: bool }
            guarded fn pay(flag: bool) {
                if false { self.hidden = true transfer(self.dest, 100) }
                let ignored = false && self.hidden
                require now() > 0 && balance() >= self.n
                self.n = token_balance(self.from)
                transfer(self.dest, 2)
                if flag { transfer(self.dest, 7) } else { transfer(self.dest, 3) }
                transfer_token(self.from, self.dest, 99)
                transfer(self.dest, 1)
            }
            guarded fn idle() {}
        }",
            |r| {
                assert!(!r.has_warnings());
                let e = &r.functions[0].effects;
                assert_eq!((e.spend.lower, e.spend.upper), (6, 10));
                assert_eq!(e.transfers.len(), 5);
                assert!(e.clock && e.balance && e.tokens);
                assert_eq!(e.requires, [0]);
                let idle = &r.functions[1].effects;
                assert!(idle.reads.is_empty() && idle.transfers.is_empty());
                assert_eq!(idle.spend.upper, 0);
                let json = r.json();
                assert!(json.contains(r#""stateReads":["dest","from","n"],"stateWrites":["n"]"#));
                assert!(json.contains(r#""kind":"splTransfer""#));
                assert!(
                    json.contains(r#""solBudgetLamports":"10","solBudgetStatus":"withinBudget""#)
                );
            },
        );
    }

    #[test]
    fn symbolic_orders_copies_and_checked_arithmetic() {
        budget(
            "let copy = a
            require copy <= b && b <= self.n
            require self.n <= 4
            transfer(self.dest, a * 2 + 2)",
            |r| {
                assert!(!r.has_warnings());
                assert_eq!(r.functions[0].effects.spend.upper, 10);
                assert!(r
                    .json()
                    .contains(r#""amountConstraint":"bounded","amountUpperBound":"10""#));
            },
        );
        budget(
            "if !(a > 9) { self.n = a } else { self.n = 6 }
                transfer(self.dest, self.n + 1)",
            |r| {
                assert!(!r.has_warnings());
                assert_eq!(r.functions[0].effects.spend.upper, 10);
            },
        );
    }

    #[test]
    fn do_not_reuse_stale_or_conditional_facts() {
        for body in [
            "require a <= self.n self.n = 2 transfer(self.dest, a)",
            "if flag { require a <= b } require b <= 10 transfer(self.dest, a)",
            "if flag { let x = a } let x = b require x <= 10 transfer(self.dest, a)",
            "require balance() <= 10 transfer(self.dest, balance())",
            "require a <= 10 || flag transfer(self.dest, a)",
        ] {
            budget(body, |r| {
                assert_eq!(r.functions[0].effects.spend.upper, u128::from(u64::MAX));
                assert_eq!(
                    r.warnings.iter().map(|d| d.code).collect::<Vec<_>>(),
                    ["S103", "S502"]
                );
                assert!(r.json().contains(r#""amountConstraint":"typeOnly""#));
            });
        }
    }

    #[test]
    fn strict_diagnostics_distinguish_lower_bound_from_uncertainty() {
        for (body, code, status) in [
            (
                "transfer(self.dest, 6) transfer(self.dest, 5)",
                "S501",
                "exceedsBudget",
            ),
            ("if flag { transfer(self.dest, 11) }", "S502", "unproven"),
            ("require a < 20 transfer(self.dest, a)", "S502", "unproven"),
        ] {
            budget(body, |r| {
                assert_eq!(r.warnings.len(), 1);
                let d = &r.warnings[0];
                assert_eq!((d.code, d.pos.line, d.pos.col), (code, 5, 2));
                assert!(r
                    .json()
                    .contains(&format!(r#""solBudgetStatus":"{status}""#)));
            });
        }
        inspect(
            "vault V {\n const MAX_SOL_PER_CALL: bool = true guarded fn f() {} }",
            |r| {
                assert_eq!(r.warnings[0].code, "S503");
                assert_eq!(r.warnings[0].pos, Pos { line: 2, col: 2 });
                assert!(r
                    .json()
                    .contains(r#""solBudgetLamports":null,"solBudgetStatus":"invalid""#));
            },
        );
    }

    #[test]
    fn totals_wider_than_u64_are_decimal_strings() {
        inspect(
            "vault V { const MAX_SOL_PER_CALL: u64 = 18446744073709551615
            state { d: address } guarded fn pay() {
                transfer(self.d, MAX_SOL_PER_CALL) transfer(self.d, 1)
            }
        }",
            |r| {
                assert_eq!(r.warnings[0].code, "S501");
                assert!(r
                    .json()
                    .contains(r#""solUpperBoundLamports":"18446744073709551616""#));
            },
        );
    }

    #[test]
    fn typed_parameters_are_reported_in_order_and_aliases_keep_token_kind() {
        inspect(
            "vault V { state { dest: address }
            guarded fn pay(z: signer, mint: address, src: token2022_account(mint, 6),
                           dst: token2022_account(mint, 6)) {
                require dst == self.dest
                let source = src
                transfer_token(source, dst, 42)
            }
        }",
            |r| {
                assert!(!r.has_warnings());
                let json = r.json();
                assert!(json.contains(r#""accountConstraints":[{"parameter":"z","constraint":"signer"},{"parameter":"src","#));
                assert!(json.contains(r#""kind":"token2022Transfer""#));
                assert!(json.contains(r#""recipientConstraint":"entryState""#));
                assert!(json.contains(r#""solUpperBoundLamports":"0","solBudgetLamports":null,"solBudgetStatus":"notDeclared""#));
            },
        );
    }

    #[test]
    fn native_constraints_keep_token_kind_and_do_not_pin_a_recipient() {
        inspect(
            "vault V { guarded fn pay(w: signer, p: pda(w), t: treasury_pda, m: address,
                src: associated_token2022(m, 6, t), dst: associated_token2022(m, 6, w)) {
                let a = src let b = a transfer_token(b, dst, 42)
            } }",
            |r| {
                assert_eq!(r.warnings.iter().map(|w| w.code).collect::<Vec<_>>(), ["S101"]);
                let json = r.json();
                assert!(json.contains(r#""constraint":"pda(w)""#));
                assert!(json.contains(r#""constraint":"associated_token2022(m, 6, t)""#));
                assert!(json.contains(r#""kind":"token2022Transfer""#));
            },
        );
    }

    #[test]
    fn sequential_branches_do_not_enumerate_paths() {
        let body =
            "if flag { transfer(self.dest, 1) } else { transfer(self.dest, 2) } ".repeat(100);
        budget(&body, |r| {
            let e = &r.functions[0].effects;
            assert_eq!(e.transfers.len(), 200);
            assert_eq!((e.spend.lower, e.spend.upper), (100, 200));
        });
    }
}
