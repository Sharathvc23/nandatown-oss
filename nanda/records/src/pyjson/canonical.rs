//! The harness's canonical JSON:
//! `json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)`.

use std::fmt::Write as _;

use super::{Value, float_repr};

/// Appends `value` in canonical form to `out`.
pub(crate) fn write_canonical(value: &Value, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Int(n) => out.push_str(n.as_str()),
        Value::Float(x) => out.push_str(&float_repr(*x)),
        Value::Str(s) => write_str(s, out),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(item, out);
            }
            out.push(']');
        }
        Value::Object(object) => {
            // Python sorts str keys by code point, which is byte order for UTF-8.
            let mut entries: Vec<_> = object.iter().collect();
            entries.sort_unstable_by(|a, b| a.0.cmp(b.0));
            out.push('{');
            for (i, (key, item)) in entries.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_str(key, out);
                out.push(':');
                write_canonical(item, out);
            }
            out.push('}');
        }
    }
}

/// A string as `ensure_ascii=False` writes it: only `"`, `\` and C0 controls are escaped, the
/// controls without a short form as lowercase `\u00XX`. DEL, U+2028 and the rest stay literal.
fn write_str(s: &str, out: &mut String) {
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
            c if u32::from(c) < 0x20 => {
                write!(out, "\\u{:04x}", u32::from(c)).expect("writing to a String cannot fail");
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::super::parse;
    use super::write_canonical;

    fn canonical(text: &str) -> String {
        let mut out = String::new();
        write_canonical(&parse(text).expect("test input is valid"), &mut out);
        out
    }

    #[test]
    fn sorts_keys_by_code_point_and_drops_whitespace() {
        assert_eq!(
            canonical(r#"{ "b" : 1, "a" : [ 1 , { "é" : 2 , "z" : 3 } ] }"#),
            r#"{"a":[1,{"z":3,"é":2}],"b":1}"#
        );
    }

    #[test]
    fn escapes_only_what_ensure_ascii_false_escapes() {
        // `\u` escapes are assembled at run time so this source stays free of them.
        let u = |code: &str| ["\\", "u", code].concat();
        let input = format!(
            r#""\"\\\/\b\f\n\r\t{}{}{}é""#,
            u("0001"),
            u("007f"),
            u("2028")
        );
        let expected = format!("\"\\\"\\\\/\\b\\f\\n\\r\\t{}\u{7f}\u{2028}é\"", u("0001"));
        assert_eq!(canonical(&input), expected);
    }
}
