//! A JSON walker for Intel's TCB info and QE identity: every scalar is handed to the caller with
//! its path. Strings with escapes, fractions, exponents and negative numbers are refused (Intel's
//! collateral has none), as is nesting deeper than [`MAX_DEPTH`] and anything after the value.

use crate::{Error, Result};

pub const MAX_DEPTH: usize = 8;

const BAD: Error = Error::Malformed("JSON");

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Seg<'a> {
    Key(&'a [u8]),
    Idx(usize),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Value<'a> {
    Str(&'a [u8]),
    Num(u64),
    Bool(bool),
    Null,
}

/// The path of a scalar: object keys and array indices from the root.
pub struct Path<'a> {
    segs: [Seg<'a>; MAX_DEPTH],
    len: usize,
}

impl<'a> Path<'a> {
    #[must_use]
    pub fn segs(&self) -> &[Seg<'a>] {
        &self.segs[..self.len]
    }
}

/// What [`walk`] calls with each scalar. The walker takes it as a trait object, so its code exists
/// once however many documents are walked.
type Visit<'a, 'f> = &'f mut dyn FnMut(&Path<'a>, Value<'a>) -> Result<()>;

struct Walker<'a, 'f> {
    s: &'a [u8],
    i: usize,
    path: Path<'a>,
    f: Visit<'a, 'f>,
}

impl<'a> Walker<'a, '_> {
    fn ws(&mut self) {
        while matches!(self.s.get(self.i), Some(b' ' | b'\n' | b'\r' | b'\t')) {
            self.i += 1;
        }
    }

    fn eat(&mut self, c: u8) -> Result<()> {
        self.ws();
        if self.s.get(self.i) == Some(&c) {
            self.i += 1;
            Ok(())
        } else {
            Err(BAD)
        }
    }

    fn string(&mut self) -> Result<&'a [u8]> {
        self.eat(b'"')?;
        let start = self.i;
        loop {
            match self.s.get(self.i) {
                Some(b'"') => break,
                Some(b'\\') | None => return Err(BAD),
                Some(c) if *c < 0x20 => return Err(BAD),
                Some(_) => self.i += 1,
            }
        }
        let v = &self.s[start..self.i];
        self.i += 1;
        Ok(v)
    }

    fn push(&mut self, seg: Seg<'a>) -> Result<()> {
        if self.path.len == MAX_DEPTH {
            return Err(BAD);
        }
        self.path.segs[self.path.len] = seg;
        self.path.len += 1;
        Ok(())
    }

    fn value(&mut self) -> Result<()> {
        self.ws();
        match *self.s.get(self.i).ok_or(BAD)? {
            b'{' => {
                self.i += 1;
                self.ws();
                if self.s.get(self.i) == Some(&b'}') {
                    self.i += 1;
                    return Ok(());
                }
                loop {
                    let k = self.string()?;
                    self.eat(b':')?;
                    self.push(Seg::Key(k))?;
                    self.value()?;
                    self.path.len -= 1;
                    self.ws();
                    match self.s.get(self.i) {
                        Some(b',') => self.i += 1,
                        Some(b'}') => {
                            self.i += 1;
                            return Ok(());
                        }
                        _ => return Err(BAD),
                    }
                }
            }
            b'[' => {
                self.i += 1;
                self.ws();
                if self.s.get(self.i) == Some(&b']') {
                    self.i += 1;
                    return Ok(());
                }
                let mut n = 0;
                loop {
                    self.push(Seg::Idx(n))?;
                    self.value()?;
                    self.path.len -= 1;
                    n += 1;
                    self.ws();
                    match self.s.get(self.i) {
                        Some(b',') => self.i += 1,
                        Some(b']') => {
                            self.i += 1;
                            return Ok(());
                        }
                        _ => return Err(BAD),
                    }
                }
            }
            b'"' => {
                let v = self.string()?;
                (self.f)(&self.path, Value::Str(v))
            }
            b'0'..=b'9' => {
                let start = self.i;
                while self.s.get(self.i).is_some_and(u8::is_ascii_digit) {
                    self.i += 1;
                }
                let d = &self.s[start..self.i];
                if (d.len() > 1 && d[0] == b'0') || d.len() > 19 || matches!(self.s.get(self.i), Some(b'.' | b'e' | b'E')) {
                    return Err(BAD);
                }
                let n = d.iter().fold(0u64, |a, &x| a * 10 + u64::from(x - b'0'));
                (self.f)(&self.path, Value::Num(n))
            }
            _ => {
                let (lit, v): (&[u8], _) = match self.s[self.i] {
                    b't' => (b"true", Value::Bool(true)),
                    b'f' => (b"false", Value::Bool(false)),
                    b'n' => (b"null", Value::Null),
                    _ => return Err(BAD),
                };
                if !self.s[self.i..].starts_with(lit) {
                    return Err(BAD);
                }
                self.i += lit.len();
                (self.f)(&self.path, v)
            }
        }
    }
}

/// Walk the JSON value `s`, calling `f` with every scalar and its path.
pub fn walk<'a>(s: &'a [u8], mut f: impl FnMut(&Path<'a>, Value<'a>) -> Result<()>) -> Result<()> {
    let mut w = Walker { s, i: 0, path: Path { segs: [Seg::Idx(0); MAX_DEPTH], len: 0 }, f: &mut f };
    w.value()?;
    w.ws();
    if w.i != s.len() {
        return Err(BAD);
    }
    Ok(())
}

/// The bytes a lowercase or uppercase hex string names, exactly `N` of them.
pub fn hex<const N: usize>(s: &[u8]) -> Result<[u8; N]> {
    let mut out = [0u8; N];
    hex_into(s, &mut out)?;
    Ok(out)
}

/// [`hex`] into `out`, whose length is the count of bytes `s` must name: one copy for every `N`.
#[inline(never)]
fn hex_into(s: &[u8], out: &mut [u8]) -> Result<()> {
    if s.len() != 2 * out.len() {
        return Err(Error::Malformed("hex length"));
    }
    let nib = |c: u8| match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        b'A'..=b'F' => Ok(c - b'A' + 10),
        _ => Err(Error::Malformed("hex")),
    };
    for (o, p) in out.iter_mut().zip(s.chunks_exact(2)) {
        *o = (nib(p[0])? << 4) | nib(p[1])?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_and_refusals() {
        let mut seen = 0;
        walk(br#"{"a":[{"b":1},{"b":22}],"c":"x"}"#, |p, v| {
            seen += 1;
            match (p.segs(), v) {
                ([Seg::Key(b"a"), Seg::Idx(i), Seg::Key(b"b")], Value::Num(n)) => assert_eq!(n, [1, 22][*i]),
                ([Seg::Key(b"c")], Value::Str(s)) => assert_eq!(s, b"x"),
                _ => panic!("unexpected"),
            }
            Ok(())
        })
        .unwrap();
        assert_eq!(seen, 3);
        for bad in [&br#"{"a":"\"}"#[..], br#"{"a":1.5}"#, br#"{"a":01}"#, br#"{"a":1} x"#, br#"{"a":-1}"#, br#"[[[[[[[[[1]]]]]]]]]"#] {
            assert!(walk(bad, |_, _| Ok(())).is_err(), "{}", core::str::from_utf8(bad).unwrap());
        }
    }
}
