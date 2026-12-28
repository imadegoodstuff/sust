//! Local host for one invocation. The driver only commits an `ok` snapshot.
use std::collections::BTreeMap;
use std::io::{self, Read};

extern crate self as sust_runtime;
mod emitted;

#[macro_export]
macro_rules! entrypoint {
    ($program:expr) => {
        pub(super) fn program() -> &'static Program {
            &$program
        }
    };
}

pub struct Program {
    pub state_len: usize,
    pub call: fn(&mut Call, u8, &[u8]) -> ProgramResult,
}

#[derive(Debug)]
pub enum SustError {
    BadInstruction,
    BadArguments,
    Overflow,
    DivideByZero,
    MissingAccount,
    NotTokenAccount,
    InsufficientFunds,
    WrongOwner,
    MintMismatch,
    Require(u32),
}
use SustError::*;
pub type ProgramResult = Result<(), SustError>;
pub type Pubkey = [u8; 32];

pub fn require_failed(n: u32) -> SustError {
    Require(0x5400 + n)
}

pub struct Args<'a>(&'a [u8]);

impl<'a> Args<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }
    fn take<const N: usize>(&mut self) -> Result<[u8; N], SustError> {
        let chunk = self.0.get(..N).ok_or(BadArguments)?;
        self.0 = &self.0[N..];
        Ok(chunk.try_into().unwrap())
    }
    pub fn u64(&mut self) -> Result<u64, SustError> {
        Ok(u64::from_le_bytes(self.take()?))
    }
    pub fn bool(&mut self) -> Result<bool, SustError> {
        match self.take()? {
            [0] => Ok(false),
            [1] => Ok(true),
            _ => Err(BadArguments),
        }
    }
    pub fn address(&mut self) -> Result<Pubkey, SustError> {
        self.take()
    }
    pub fn finish(self) -> ProgramResult {
        self.0.is_empty().then_some(()).ok_or(BadArguments)
    }
}

macro_rules! arithmetic {
    ($name:ident, $op:ident, $err:ident) => {
        pub fn $name(a: u64, b: u64) -> Result<u64, SustError> {
            let result = a.$op(b).ok_or($err);
            println!("trace {} {a} {b} -> {result:?}", stringify!($name));
            result
        }
    };
}
arithmetic!(add, checked_add, Overflow);
arithmetic!(sub, checked_sub, Overflow);
arithmetic!(mul, checked_mul, Overflow);
arithmetic!(div, checked_div, DivideByZero);
arithmetic!(rem, checked_rem, DivideByZero);

struct Token {
    amount: u64,
    mint: String,
    owned: bool,
}

pub struct Call {
    state: Vec<u8>,
    now: u64,
    balance: u64,
    wallets: BTreeMap<String, u64>,
    tokens: BTreeMap<String, Token>,
}

// Aliases are ASCII names padded to 32 bytes; "-" denotes the zero address.
fn alias(key: &Pubkey) -> &str {
    let s = std::str::from_utf8(key).unwrap().trim_end_matches('\0');
    if s.is_empty() {
        "-"
    } else {
        s
    }
}

impl Call {
    pub fn now(&self) -> Result<u64, SustError> {
        println!("trace now -> {}", self.now);
        Ok(self.now)
    }
    pub fn balance(&self) -> u64 {
        println!("trace balance -> {}", self.balance);
        self.balance
    }
    pub fn get_u64(&self, off: usize) -> Result<u64, SustError> {
        let n = u64::from_le_bytes(self.state[off..off + 8].try_into().unwrap());
        println!("get {off} {n}");
        Ok(n)
    }
    pub fn set_u64(&mut self, off: usize, n: u64) -> ProgramResult {
        println!("set {off} {n}");
        self.state[off..off + 8].copy_from_slice(&n.to_le_bytes());
        Ok(())
    }
    pub fn get_bool(&self, off: usize) -> Result<bool, SustError> {
        let b = self.state[off] != 0;
        println!("get {off} {b}");
        Ok(b)
    }
    pub fn set_bool(&mut self, off: usize, b: bool) -> ProgramResult {
        println!("set {off} {b}");
        self.state[off] = b as u8;
        Ok(())
    }
    pub fn get_address(&self, off: usize) -> Result<Pubkey, SustError> {
        let key = self.state[off..off + 32].try_into().unwrap();
        println!("get {off} {}", alias(&key));
        Ok(key)
    }
    pub fn set_address(&mut self, off: usize, key: Pubkey) -> ProgramResult {
        println!("set {off} {}", alias(&key));
        self.state[off..off + 32].copy_from_slice(&key);
        Ok(())
    }
    pub fn transfer(&mut self, to: &Pubkey, amount: u64) -> ProgramResult {
        let to = alias(to);
        println!("trace transfer {to} {amount}");
        let dest = self.wallets.get_mut(to).ok_or(MissingAccount)?;
        self.balance = self.balance.checked_sub(amount).ok_or(InsufficientFunds)?;
        *dest = dest.checked_add(amount).ok_or(Overflow)?;
        Ok(())
    }
    fn token(&self, name: &str) -> Result<&Token, SustError> {
        self.tokens.get(name).ok_or_else(|| {
            if self.wallets.contains_key(name) {
                NotTokenAccount
            } else {
                MissingAccount
            }
        })
    }
    pub fn token_balance(&self, key: &Pubkey) -> Result<u64, SustError> {
        let name = alias(key);
        let result = self.token(name).map(|t| t.amount);
        println!("trace token_balance {name} -> {result:?}");
        result
    }
    pub fn transfer_token(&mut self, from: &Pubkey, to: &Pubkey, amount: u64) -> ProgramResult {
        let (from, to) = (alias(from), alias(to));
        println!("trace transfer_token {from} {to} {amount}");
        let src = self.token(from)?;
        let dest = self.token(to)?;
        if !src.owned {
            return Err(WrongOwner);
        }
        if src.mint != dest.mint {
            return Err(MintMismatch);
        }
        let left = src.amount.checked_sub(amount).ok_or(InsufficientFunds)?;
        if from != to {
            let next = dest.amount.checked_add(amount).ok_or(Overflow)?;
            self.tokens.get_mut(from).unwrap().amount = left;
            self.tokens.get_mut(to).unwrap().amount = next;
        }
        Ok(())
    }
}

// Private protocol with susttest.py. Empty byte strings are encoded as "-".
fn bytes(s: &str) -> Vec<u8> {
    s.trim_start_matches('-')
        .as_bytes()
        .chunks_exact(2)
        .map(|b| u8::from_str_radix(std::str::from_utf8(b).unwrap(), 16).unwrap())
        .collect()
}

fn main() {
    let mut input = String::new();
    io::stdin().read_to_string(&mut input).unwrap();
    let mut lines = input.lines();
    let header: Vec<_> = lines.next().unwrap().split_whitespace().collect();
    let mut cx = Call {
        state: bytes(header[0]),
        now: header[1].parse().unwrap(),
        balance: header[2].parse().unwrap(),
        wallets: BTreeMap::new(),
        tokens: BTreeMap::new(),
    };
    for line in lines {
        let row: Vec<_> = line.split_whitespace().collect();
        match row.as_slice() {
            ["wallet", name, amount] => {
                cx.wallets.insert(name.to_string(), amount.parse().unwrap());
            }
            ["token", name, amount, mint, owned] => {
                cx.tokens.insert(
                    name.to_string(),
                    Token {
                        amount: amount.parse().unwrap(),
                        mint: mint.to_string(),
                        owned: *owned == "1",
                    },
                );
            }
            _ => panic!("invalid fixture row"),
        }
    }
    let program = emitted::program();
    assert_eq!(cx.state.len(), program.state_len);
    match (program.call)(&mut cx, header[3].parse().unwrap(), &bytes(header[4])) {
        Err(Require(code)) => println!("require {code}"),
        Err(e) => println!("error {e:?}"),
        Ok(()) => {
            for (name, amount) in cx.wallets {
                println!("wallet {name} {amount}");
            }
            for (name, token) in cx.tokens {
                println!("token {name} {}", token.amount);
            }
            let hex: String = cx.state.iter().map(|b| format!("{b:02x}")).collect();
            println!(
                "ok {} {}",
                cx.balance,
                if hex.is_empty() { "-" } else { &hex }
            );
        }
    }
}
