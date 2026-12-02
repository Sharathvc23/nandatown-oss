//! Every JSON writer the harness uses, as one writer with five settings.
//!
//! | Python call                                        | keys      | separators      | non-ASCII  | floats   |
//! |----------------------------------------------------|-----------|-----------------|------------|----------|
//! | canonical: `json.dumps(sort_keys, (",", ":"), ensure_ascii=False)` | sorted | `,` `:` | literal | `repr` |
//! | `json.dumps(v)`                                    | insertion | `, ` `: `       | `\uXXXX`   | `repr`   |
//! | `json.dumps(v, indent=2)`                          | insertion | `,` newline `: `| `\uXXXX`   | `repr`   |
//! | pydantic `dump_json()`                             | insertion | `,` `:`         | literal    | pydantic |
//! | pydantic `dump_json(indent=2)`                     | insertion | `,` newline `: `| literal    | pydantic |
//!
//! All five escape `"`, `\` and C0 controls the same way (short forms where JSON has them, else
//! lowercase `\u00XX`); `ensure_ascii` additionally escapes everything outside printable ASCII,
//! astral characters as surrogate pairs. The pydantic writers also refuse what pydantic refuses
//! to write: values nested more than [`PYDANTIC_WRITE_DEPTH`] deep.

use std::fmt::Write as _;

use super::{Value, float_repr, pydantic_float};
use crate::Error;

/// The most values pydantic writes along any path from the root, the innermost one included
/// (pydantic 2.14.4: 254 arrays around `1` write, 255 raise "Maximum serialization depth
/// exceeded").
pub const PYDANTIC_WRITE_DEPTH: usize = 255;

#[derive(Clone, Copy)]
struct Format {
    sort_keys: bool,
    /// Between items; with `indent` a newline and indentation follow it.
    comma: &'static str,
    colon: &'static str,
    indent: Option<usize>,
    ensure_ascii: bool,
    floats: fn(f64) -> String,
}

const CANONICAL: Format = Format {
    sort_keys: true,
    comma: ",",
    colon: ":",
    indent: None,
    ensure_ascii: false,
    floats: float_repr,
};

const DUMPS: Format = Format {
    sort_keys: false,
    comma: ", ",
    colon: ": ",
    indent: None,
    ensure_ascii: true,
    floats: float_repr,
};

const DUMPS_INDENTED: Format = Format {
    comma: ",",
    indent: Some(2),
    ..DUMPS
};

const PYDANTIC: Format = Format {
    sort_keys: false,
    comma: ",",
    colon: ":",
    indent: None,
    ensure_ascii: false,
    floats: pydantic_float,
};

const PYDANTIC_INDENTED: Format = Format {
    colon: ": ",
    indent: Some(2),
    ..PYDANTIC
};

/// The harness's canonical JSON, which fingerprints hash.
pub(crate) fn canonical(value: &Value) -> String {
    render(value, CANONICAL)
}

/// `json.dumps(value)`: how the harness writes `intents.jsonl`.
pub fn dumps(value: &Value) -> String {
    render(value, DUMPS)
}

/// `json.dumps(value, indent=2)`: how the harness writes `manifest.json` and `attestation.json`.
pub fn dumps_indented(value: &Value) -> String {
    render(value, DUMPS_INDENTED)
}

/// pydantic's `dump_json()`: how the harness writes `events.jsonl`. Refuses, as pydantic does,
/// values nested deeper than [`PYDANTIC_WRITE_DEPTH`].
pub fn pydantic_json(value: &Value) -> Result<String, Error> {
    check_pydantic_write_depth(value)?;
    Ok(render(value, PYDANTIC))
}

/// pydantic's `dump_json(indent=2)`: how the harness writes `profile.json`, `run.json` and
/// `result.json`. Refuses, as pydantic does, values nested deeper than [`PYDANTIC_WRITE_DEPTH`].
pub fn pydantic_json_indented(value: &Value) -> Result<String, Error> {
    check_pydantic_write_depth(value)?;
    Ok(render(value, PYDANTIC_INDENTED))
}

/// A record as pydantic dumps it, compact or with `indent=2`, without the depth check: a model
/// checks each of its `Any` values on its own (see `model::Record::any_values`).
pub(crate) fn render_pydantic(value: &Value, indented: bool) -> String {
    render(
        value,
        if indented {
            PYDANTIC_INDENTED
        } else {
            PYDANTIC
        },
    )
}

/// Checks the longest root-to-leaf path holds at most [`PYDANTIC_WRITE_DEPTH`] values. Iterative,
/// so the check itself never recurses.
pub(crate) fn check_pydantic_write_depth(value: &Value) -> Result<(), Error> {
    let mut stack = vec![(value, 1_usize)];
    while let Some((value, depth)) = stack.pop() {
        if depth > PYDANTIC_WRITE_DEPTH {
            return Err(Error::TooDeepToWrite {
                limit: PYDANTIC_WRITE_DEPTH,
            });
        }
        match value {
            Value::Array(items) => stack.extend(items.iter().map(|item| (item, depth + 1))),
            Value::Object(object) => stack.extend(object.values().map(|item| (item, depth + 1))),
            _ => {}
        }
    }
    Ok(())
}

fn render(value: &Value, format: Format) -> String {
    let mut out = String::new();
    write_value(value, format, 0, &mut out);
    out
}

fn write_value(value: &Value, format: Format, level: usize, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Int(n) => out.push_str(n.as_str()),
        Value::Float(x) => out.push_str(&(format.floats)(*x)),
        Value::Str(s) => write_str(s, format.ensure_ascii, out),
        Value::Array(items) => {
            write_container(items.iter(), ('[', ']'), format, level, out, |item, out| {
                write_value(item, format, level + 1, out);
            });
        }
        Value::Object(object) => {
            let mut entries: Vec<_> = object.iter().collect();
            if format.sort_keys {
                // Python sorts str keys by code point, which is byte order for UTF-8.
                entries.sort_unstable_by(|a, b| a.0.cmp(b.0));
            }
            write_container(
                entries.into_iter(),
                ('{', '}'),
                format,
                level,
                out,
                |(key, item), out| {
                    write_str(key, format.ensure_ascii, out);
                    out.push_str(format.colon);
                    write_value(item, format, level + 1, out);
                },
            );
        }
    }
}

/// Brackets, separators and (with `indent`) one item per line; empty containers stay `[]`/`{}`.
fn write_container<T>(
    items: impl ExactSizeIterator<Item = T>,
    (open, close): (char, char),
    format: Format,
    level: usize,
    out: &mut String,
    mut write_item: impl FnMut(T, &mut String),
) {
    out.push(open);
    let empty = items.len() == 0;
    for (i, item) in items.enumerate() {
        if i > 0 {
            out.push_str(format.comma);
        }
        new_line(format, level + 1, out);
        write_item(item, out);
    }
    if !empty {
        new_line(format, level, out);
    }
    out.push(close);
}

fn new_line(format: Format, level: usize, out: &mut String) {
    if let Some(width) = format.indent {
        out.push('\n');
        out.extend(std::iter::repeat_n(' ', width * level));
    }
}

fn write_str(s: &str, ensure_ascii: bool, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if u32::from(c) < 0x20 || (ensure_ascii && !(' '..='~').contains(&c)) => {
                let mut units = [0_u16; 2];
                for unit in c.encode_utf16(&mut units) {
                    write!(out, "\\u{unit:04x}").expect("writing to a String cannot fail");
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::super::parse;
    use super::{
        PYDANTIC_WRITE_DEPTH, canonical, dumps, dumps_indented, pydantic_json,
        pydantic_json_indented,
    };
    use crate::Error;

    fn value(text: &str) -> super::Value {
        parse(text).expect("test input is valid")
    }

    /// `\u` escapes are assembled at run time so this source stays free of them.
    fn u(code: &str) -> String {
        ["\\", "u", code].concat()
    }

    #[test]
    fn canonical_sorts_keys_by_code_point_and_drops_whitespace() {
        assert_eq!(
            canonical(&value(
                r#"{ "b" : 1, "a" : [ 1 , { "é" : 2 , "z" : 3 } ] }"#
            )),
            r#"{"a":[1,{"z":3,"é":2}],"b":1}"#
        );
    }

    #[test]
    fn canonical_escapes_only_what_ensure_ascii_false_escapes() {
        let input = format!(
            r#""\"\\\/\b\f\n\r\t{}{}{}é""#,
            u("0001"),
            u("007f"),
            u("2028")
        );
        let expected = format!("\"\\\"\\\\/\\b\\f\\n\\r\\t{}\u{7f}\u{2028}é\"", u("0001"));
        assert_eq!(canonical(&value(&input)), expected);
    }

    #[test]
    fn dumps_keeps_insertion_order_and_escapes_to_ascii() {
        let input = format!(
            r#"{{"b": [1.0, 1e-05], "a": "é{}{}"}}"#,
            u("d83d"),
            u("de00")
        );
        let expected = format!(
            r#"{{"b": [1.0, 1e-05], "a": "{}{}{}"}}"#,
            u("00e9"),
            u("d83d"),
            u("de00")
        );
        assert_eq!(dumps(&value(&input)), expected);
    }

    #[test]
    fn indented_writers_put_one_item_per_line_and_keep_empties_closed() {
        let doc = value(r#"{"a": [], "b": {"c": [1, {}]}}"#);
        let layout = "{\n  \"a\": [],\n  \"b\": {\n    \"c\": [\n      1,\n      {}\n    ]\n  }\n}";
        assert_eq!(dumps_indented(&doc), layout);
        assert_eq!(pydantic_json_indented(&doc).as_deref(), Ok(layout));
    }

    #[test]
    fn pydantic_writes_compact_literal_text_and_null_for_non_finite_floats() {
        let doc = value(r#"{"z": "é", "a": [NaN, 1e-05, 1e-06]}"#);
        assert_eq!(
            pydantic_json(&doc).as_deref(),
            Ok(r#"{"z":"é","a":[null,0.00001,1e-6]}"#)
        );
    }

    /// pydantic (2.14.4) refuses to write more than 255 values along any path from the root, the
    /// innermost value included: 254 arrays around `1` write, 255 do not; 255 nested empty
    /// arrays write, 256 do not. `json.dumps` has no such limit.
    #[test]
    fn pydantic_writers_stop_where_pydantic_does() {
        let arrays_around_one = |n: usize| value(&format!("{}1{}", "[".repeat(n), "]".repeat(n)));
        let empty_arrays = |n: usize| value(&format!("{}{}", "[".repeat(n), "]".repeat(n)));
        let objects_around_one =
            |n: usize| value(&format!("{}1{}", r#"{"a":"#.repeat(n), "}".repeat(n)));
        let too_deep = Err(Error::TooDeepToWrite {
            limit: PYDANTIC_WRITE_DEPTH,
        });
        for write in [pydantic_json, pydantic_json_indented] {
            assert!(write(&arrays_around_one(254)).is_ok());
            assert_eq!(write(&arrays_around_one(255)), too_deep);
            assert!(write(&empty_arrays(255)).is_ok());
            assert_eq!(write(&empty_arrays(256)), too_deep);
            assert!(write(&objects_around_one(254)).is_ok());
            assert_eq!(write(&objects_around_one(255)), too_deep);
        }
        assert!(dumps(&arrays_around_one(400)).starts_with("[[["));
    }
}
