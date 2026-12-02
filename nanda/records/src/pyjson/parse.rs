//! The two JSON readers the harness uses: CPython's `json.loads` (strict mode) and pydantic's
//! reader behind `model_validate_json`. They share one grammar and differ in two rules: how deep
//! a document may nest, and when an unpaired surrogate escape is an error.

use super::number::read_float;
use super::object::ObjectInProgress;
use super::{Int, MAX_DEPTH, MAX_INT_DIGITS, Object, PYDANTIC_READ_DEPTH, Value};
use crate::Error;

/// Where the two readers differ.
#[derive(Clone, Copy)]
struct Rules {
    max_depth: usize,
    /// Whether an empty container counts towards `max_depth`.
    empty_counts: bool,
    /// Whether an unpaired surrogate escape fails the parse at once, rather than only if it
    /// survives into the value.
    unpaired_fails_at_once: bool,
    /// Whether the [`MAX_INT_DIGITS`] limit on a number's integer part applies to floats too.
    /// `json.loads` applies it to integers only.
    float_integer_part_limited: bool,
    /// Whether an object whose keys repeat keeps every member as written (see
    /// [`Object::members_as_written`]): pydantic validates the overwritten values of a typed dict.
    keeps_overwritten: bool,
}

const JSON_LOADS: Rules = Rules {
    max_depth: MAX_DEPTH,
    empty_counts: true,
    unpaired_fails_at_once: false,
    float_integer_part_limited: false,
    keeps_overwritten: false,
};

/// pydantic counts only containers it descends into (201 nested empty arrays read, 201 arrays
/// around `1` do not), refuses any unpaired surrogate escape, and refuses any number whose
/// integer part passes [`MAX_INT_DIGITS`] digits, a float's included.
const PYDANTIC: Rules = Rules {
    max_depth: PYDANTIC_READ_DEPTH,
    empty_counts: false,
    unpaired_fails_at_once: true,
    float_integer_part_limited: true,
    keeps_overwritten: true,
};

/// Parses `text` as `json.loads(text)` does.
///
/// Python decodes an unpaired surrogate escape and only fails when encoding the result, so an
/// unpaired surrogate is reported only if the document otherwise decodes and the surrogate
/// survives into the value: a duplicate key's replaced value takes its surrogates with it.
pub fn parse(text: &str) -> Result<Value, Error> {
    parse_with(text, JSON_LOADS)
}

/// Parses `text` as pydantic's `model_validate_json` reads it before validating fields: the
/// grammar of [`parse`], but any unpaired surrogate escape is an error, and nesting stops at
/// [`PYDANTIC_READ_DEPTH`] non-empty containers.
pub fn parse_pydantic(text: &str) -> Result<Value, Error> {
    parse_with(text, PYDANTIC)
}

fn parse_with(text: &str, rules: Rules) -> Result<Value, Error> {
    if text.starts_with('\u{feff}') {
        return Err(Error::Decode {
            offset: 0,
            reason: "unexpected UTF-8 BOM",
        });
    }
    let mut parser = Parser {
        text,
        bytes: text.as_bytes(),
        pos: 0,
        rules,
    };
    parser.skip_whitespace();
    let (value, unpaired) = parser.value(0)?;
    parser.skip_whitespace();
    if parser.pos != parser.bytes.len() {
        return Err(parser.error("extra data"));
    }
    match unpaired {
        Some(offset) => Err(Error::UnpairedSurrogate { offset }),
        None => Ok(value),
    }
}

/// A parsed value and the offset of the first unpaired surrogate escape still inside it.
type Parsed<T> = Result<(T, Option<usize>), Error>;

struct Parser<'a> {
    text: &'a str,
    bytes: &'a [u8],
    pos: usize,
    rules: Rules,
}

impl Parser<'_> {
    fn error(&self, reason: &'static str) -> Error {
        Error::Decode {
            offset: self.pos,
            reason,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn rest(&self) -> &[u8] {
        &self.bytes[self.pos..]
    }

    fn skip_whitespace(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }

    fn skip_digits(&mut self) {
        while self.peek().is_some_and(|b| b.is_ascii_digit()) {
            self.pos += 1;
        }
    }

    /// One value; `depth` is how many containers enclose it. Only a dispatch: nested containers
    /// recurse through here, so its stack frame is kept small, debug builds included.
    fn value(&mut self, depth: usize) -> Parsed<Value> {
        match self.peek() {
            Some(b'{') => self.object(depth + 1),
            Some(b'[') => self.array(depth + 1),
            _ => self.scalar(),
        }
    }

    /// A value that holds no other value. Kept out of [`Parser::value`]'s frame.
    #[inline(never)]
    fn scalar(&mut self) -> Parsed<Value> {
        let scalar = |value| Ok((value, None));
        match self.peek() {
            Some(b'"') => self.string().map(|(s, unpaired)| (Value::Str(s), unpaired)),
            Some(b'n') => self.literal("null").and_then(|()| scalar(Value::Null)),
            Some(b't') => self
                .literal("true")
                .and_then(|()| scalar(Value::Bool(true))),
            Some(b'f') => self
                .literal("false")
                .and_then(|()| scalar(Value::Bool(false))),
            Some(b'N') => self
                .literal("NaN")
                .and_then(|()| scalar(Value::Float(f64::NAN))),
            Some(b'I') => self
                .literal("Infinity")
                .and_then(|()| scalar(Value::Float(f64::INFINITY))),
            Some(b'-') if self.rest().starts_with(b"-Infinity") => self
                .literal("-Infinity")
                .and_then(|()| scalar(Value::Float(f64::NEG_INFINITY))),
            Some(b'-' | b'0'..=b'9') => self.number().map(|n| (n, None)),
            _ => Err(self.error("expecting value")),
        }
    }

    fn literal(&mut self, word: &str) -> Result<(), Error> {
        if !self.rest().starts_with(word.as_bytes()) {
            return Err(self.error("expecting value"));
        }
        self.pos += word.len();
        Ok(())
    }

    /// `-?(0|[1-9]\d*)(\.\d+)?([eE][-+]?\d+)?`: an int without fraction or exponent, else a float.
    /// A `.` or `e` that does not start a complete part is left for the caller to reject.
    fn number(&mut self) -> Result<Value, Error> {
        let start = self.pos;
        let negative = self.peek() == Some(b'-');
        if negative {
            self.pos += 1;
        }
        let integer_start = self.pos;
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => self.skip_digits(),
            _ => return Err(self.error("expecting value")),
        }
        let integer = &self.text[integer_start..self.pos];
        let mut fraction = "";
        if self.peek() == Some(b'.') && self.bytes.get(self.pos + 1).is_some_and(u8::is_ascii_digit)
        {
            let fraction_start = self.pos + 1;
            self.pos += 1;
            self.skip_digits();
            fraction = &self.text[fraction_start..self.pos];
        }
        let mut exponent = None;
        if matches!(self.peek(), Some(b'e' | b'E')) {
            let mark = self.pos;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if self.peek().is_some_and(|b| b.is_ascii_digit()) {
                self.skip_digits();
                exponent = Some(&self.text[mark + 1..self.pos]);
            } else {
                self.pos = mark;
            }
        }
        let is_float = !fraction.is_empty() || exponent.is_some();
        let limited = !is_float || self.rules.float_integer_part_limited;
        if limited && integer.len() > MAX_INT_DIGITS {
            return Err(Error::IntTooLong {
                offset: start,
                limit: MAX_INT_DIGITS,
            });
        }
        if is_float {
            let x = read_float(negative, integer, fraction, exponent.unwrap_or(""));
            return Ok(Value::Float(x));
        }
        Ok(Value::Int(Int::from_token(&self.text[start..self.pos])))
    }

    fn string(&mut self) -> Parsed<String> {
        let start = self.pos;
        self.pos += 1;
        let mut out = String::new();
        let mut unpaired = None;
        loop {
            let run = self.pos;
            while self
                .peek()
                .is_some_and(|b| b != b'"' && b != b'\\' && b >= 0x20)
            {
                self.pos += 1;
            }
            // Only ASCII bytes stop the run, so both ends are char boundaries.
            out.push_str(&self.text[run..self.pos]);
            match self.peek() {
                None => {
                    return Err(Error::Decode {
                        offset: start,
                        reason: "unterminated string",
                    });
                }
                Some(b'"') => {
                    self.pos += 1;
                    return Ok((out, unpaired));
                }
                Some(b'\\') => self.escape(&mut out, &mut unpaired)?,
                Some(_) => return Err(self.error("invalid control character in string")),
            }
        }
    }

    fn escape(&mut self, out: &mut String, unpaired: &mut Option<usize>) -> Result<(), Error> {
        let at = self.pos;
        self.pos += 1;
        let c = match self.peek() {
            Some(b'"') => '"',
            Some(b'\\') => '\\',
            Some(b'/') => '/',
            Some(b'b') => '\u{8}',
            Some(b'f') => '\u{c}',
            Some(b'n') => '\n',
            Some(b'r') => '\r',
            Some(b't') => '\t',
            Some(b'u') => {
                self.pos += 1;
                return self.unicode_escape(at, out, unpaired);
            }
            _ => {
                return Err(Error::Decode {
                    offset: at,
                    reason: "invalid escape",
                });
            }
        };
        self.pos += 1;
        out.push(c);
        Ok(())
    }

    /// Four hex digits after `\u`, consumed only if all four are there.
    fn hex4(&mut self) -> Option<u32> {
        let digits = std::str::from_utf8(self.bytes.get(self.pos..self.pos + 4)?).ok()?;
        if !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        self.pos += 4;
        u32::from_str_radix(digits, 16).ok()
    }

    /// After `\u`. A high surrogate pairs with an immediately following `\u` low surrogate, as in
    /// CPython's scanner; a following `\u` with bad hex digits is a decode error there too. An
    /// unpaired surrogate becomes U+FFFD here and is recorded in `unpaired`.
    fn unicode_escape(
        &mut self,
        at: usize,
        out: &mut String,
        unpaired: &mut Option<usize>,
    ) -> Result<(), Error> {
        let invalid = |offset| Error::Decode {
            offset,
            reason: "invalid \\uXXXX escape",
        };
        let unit = self.hex4().ok_or_else(|| invalid(at))?;
        if (0xD800..0xDC00).contains(&unit) && self.rest().starts_with(b"\\u") {
            let mark = self.pos;
            self.pos += 2;
            let low = self.hex4().ok_or_else(|| invalid(mark))?;
            if (0xDC00..0xE000).contains(&low) {
                let code = 0x10000 + ((unit - 0xD800) << 10) + (low - 0xDC00);
                out.push(char::from_u32(code).expect("a surrogate pair is a scalar value"));
                return Ok(());
            }
            self.pos = mark;
        }
        match char::from_u32(unit) {
            Some(c) => out.push(c),
            None if self.rules.unpaired_fails_at_once => {
                return Err(Error::UnpairedSurrogate { offset: at });
            }
            None => {
                unpaired.get_or_insert(at);
                out.push(char::REPLACEMENT_CHARACTER);
            }
        }
        Ok(())
    }

    /// Checks a container at `depth` against the rules' limit; `empty` says it has no items.
    fn enter(&self, depth: usize, empty: bool) -> Result<(), Error> {
        let counts = self.rules.empty_counts || !empty;
        if counts && depth > self.rules.max_depth {
            return Err(Error::TooDeep {
                limit: self.rules.max_depth,
            });
        }
        Ok(())
    }

    /// After `,` or `]`/`}`; `Ok(true)` when the container closed.
    fn separator(&mut self, close: u8) -> Result<bool, Error> {
        self.skip_whitespace();
        match self.peek() {
            Some(b',') => {
                self.pos += 1;
                self.skip_whitespace();
                Ok(false)
            }
            Some(b) if b == close => {
                self.pos += 1;
                Ok(true)
            }
            _ => Err(self.error("expecting ',' delimiter")),
        }
    }

    fn array(&mut self, depth: usize) -> Parsed<Value> {
        self.pos += 1;
        let mut items = Vec::new();
        let mut unpaired = None;
        self.skip_whitespace();
        let empty = self.peek() == Some(b']');
        self.enter(depth, empty)?;
        if empty {
            self.pos += 1;
            return Ok((Value::Array(items), None));
        }
        loop {
            let (item, item_unpaired) = self.value(depth)?;
            items.push(item);
            unpaired = unpaired.or(item_unpaired);
            if self.separator(b']')? {
                return Ok((Value::Array(items), unpaired));
            }
        }
    }

    fn object(&mut self, depth: usize) -> Parsed<Value> {
        self.pos += 1;
        self.skip_whitespace();
        let empty = self.peek() == Some(b'}');
        self.enter(depth, empty)?;
        if empty {
            self.pos += 1;
            return Ok((Value::Object(Object::new()), None));
        }
        // Boxed: this frame stays on the stack for every nested level below it.
        let mut building = Box::new(ObjectInProgress::new(self.rules.keeps_overwritten));
        loop {
            let key = self.member_key(&mut building)?;
            let (value, unpaired) = self.value(depth)?;
            building.add(key, value, unpaired);
            if self.separator(b'}')? {
                return Ok(building.finish());
            }
        }
    }

    /// `"key":` before a member's value, its unpaired surrogate noted. Kept out of
    /// [`Parser::object`]'s frame.
    #[inline(never)]
    fn member_key(&mut self, building: &mut ObjectInProgress) -> Result<String, Error> {
        if self.peek() != Some(b'"') {
            return Err(self.error("expecting property name enclosed in double quotes"));
        }
        let (key, unpaired) = self.string()?;
        // Keys keep their surrogates: a repeated key is the same string, so it stays.
        building.note_key_surrogate(unpaired);
        self.skip_whitespace();
        if self.peek() != Some(b':') {
            return Err(self.error("expecting ':' delimiter"));
        }
        self.pos += 1;
        self.skip_whitespace();
        Ok(key)
    }
}

#[cfg(test)]
mod tests;
