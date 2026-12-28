//! Lexer.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pos {
    pub line: u32,
    pub col: u32,
}

#[derive(Debug)]
pub struct Error {
    pub pos: Pos,
    pub msg: String,
}

impl Error {
    pub fn new(pos: Pos, msg: impl Into<String>) -> Self {
        Error { pos, msg: msg.into() }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Tok {
    Ident(String),
    Int(u64),
    Sym(&'static str),
    Eof,
}

#[derive(Clone, Debug)]
pub struct Token {
    pub tok: Tok,
    pub pos: Pos,
}

/// Longest first, so that `==` is not read as `=` `=`.
const SYMBOLS: &[&str] = &[
    "==", "!=", "<=", ">=", "&&", "||", "{", "}", "(", ")", ":", ",", ";", ".", "=", "<", ">", "+",
    "-", "*", "/", "%", "!",
];

pub fn lex(src: &str) -> Result<Vec<Token>, Error> {
    let bytes = src.as_bytes();
    let mut out = Vec::new();
    let (mut i, mut line, mut col) = (0usize, 1u32, 1u32);

    while i < bytes.len() {
        let c = bytes[i];
        let pos = Pos { line, col };

        if c == b'\n' {
            i += 1;
            line += 1;
            col = 1;
            continue;
        }
        if c == b' ' || c == b'\t' || c == b'\r' {
            i += 1;
            col += 1;
            continue;
        }
        if c == b'/' && bytes.get(i + 1) == Some(&b'/') {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }

        if c.is_ascii_alphabetic() || c == b'_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            col += (i - start) as u32;
            out.push(Token { tok: Tok::Ident(src[start..i].to_string()), pos });
            continue;
        }

        if c.is_ascii_digit() {
            let start = i;
            let mut value: u64 = 0;
            while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'_') {
                if bytes[i] != b'_' {
                    value = value
                        .checked_mul(10)
                        .and_then(|v| v.checked_add((bytes[i] - b'0') as u64))
                        .ok_or_else(|| Error::new(pos, "number does not fit in u64"))?;
                }
                i += 1;
            }
            if i < bytes.len() && (bytes[i].is_ascii_alphabetic()) {
                return Err(Error::new(pos, "a number cannot be followed by a letter"));
            }
            col += (i - start) as u32;
            out.push(Token { tok: Tok::Int(value), pos });
            continue;
        }

        if let Some(sym) = SYMBOLS.iter().find(|s| src[i..].starts_with(**s)) {
            i += sym.len();
            col += sym.len() as u32;
            out.push(Token { tok: Tok::Sym(sym), pos });
            continue;
        }

        let ch = src[i..].chars().next().unwrap();
        return Err(Error::new(pos, format!("unexpected character '{ch}'")));
    }

    out.push(Token { tok: Tok::Eof, pos: Pos { line, col } });
    Ok(out)
}
