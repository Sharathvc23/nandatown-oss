//! The records of `records.py`, read the way pydantic's `model_validate_json` reads them and written
//! the way `model_dump_json` writes them: fields in declaration order, defaults filled in, lax
//! conversion of field values (see [`crate::pyjson::lax`]) and pydantic's own error types.

mod evidence;
mod run;
mod track;

pub use evidence::{
    EvidenceRecord, EvidenceResult, RecordOutcome, ReleaseKind, ReleaseRef, StageResult,
    StageStatus, Verdict,
};
pub use run::{AgentMessage, Intent, RunRecord, TownEvent};
pub use track::{Fault, QuoteTask, TaskKind, TestProfile};

use crate::Error;
use crate::pyjson::{self, Int, Object, Value, lax};

/// A JSON object in insertion order with values of one type, as pydantic keeps a `dict[str, T]`.
pub type Map<V> = indexmap::IndexMap<String, V>;

mod sealed {
    use crate::Error;
    use crate::pyjson::Value;

    /// Validating an already decoded value. Sealed, so a record is only ever read through
    /// [`super::Record::from_json`], with pydantic's own reader: a value decoded by `json.loads`
    /// rules would skip pydantic's depth, number and duplicate-key rules.
    pub trait FromValue: Sized {
        fn from_value(value: &Value) -> Result<Self, Error>;
    }
}

pub(crate) use sealed::FromValue;

/// One of the harness's record models.
pub trait Record: sealed::FromValue {
    /// The model's name in `records.py`.
    const MODEL: &'static str;

    /// The record as pydantic dumps it: fields in declaration order.
    fn to_value(&self) -> Value;

    /// The values the model types as `Any`. pydantic checks each against its write limit on its
    /// own, not the record as a whole. Required, so a new model cannot skip the check by default.
    fn any_values(&self) -> Vec<&Value>;

    /// `Model.model_validate_json(text)`.
    fn from_json(text: &str) -> Result<Self, Error> {
        Self::from_value(&pyjson::parse_pydantic(text)?)
    }

    /// `record.model_dump_json()`, as `events.jsonl` holds each event.
    fn to_json(&self) -> Result<String, Error> {
        dump(self, false)
    }

    /// `record.model_dump_json(indent=2)`, as `run.json`, `result.json` and `profile.json` hold
    /// their record.
    fn to_json_indented(&self) -> Result<String, Error> {
        dump(self, true)
    }
}

fn dump<R: Record>(record: &R, indented: bool) -> Result<String, Error> {
    for value in record.any_values() {
        pyjson::check_pydantic_write_depth(value)?;
    }
    Ok(pyjson::render_pydantic(&record.to_value(), indented))
}

/// Declares a `Literal[...]` field type: its variants and the exact strings pydantic accepts.
macro_rules! literal {
    ($(#[$doc:meta])* $name:ident { $($variant:ident = $text:literal),+ $(,)? }) => {
        $(#[$doc])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum $name {
            $(#[doc = $text] $variant),+
        }

        impl $name {
            /// The value as the harness writes it.
            pub fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $text),+
                }
            }

            /// The variant `text` names exactly, as pydantic matches a `Literal`.
            pub fn from_text(text: &str) -> Option<Self> {
                match text {
                    $($text => Some(Self::$variant),)+
                    _ => None,
                }
            }
        }
    };
}
pub(crate) use literal;

fn invalid(model: &'static str, field: impl Into<String>, error: &'static str) -> Error {
    Error::Invalid {
        model,
        field: field.into(),
        error,
    }
}

/// Puts `prefix` (a field name or list index) in front of a nested record's error path.
fn nested(model: &'static str, prefix: &str, error: Error) -> Error {
    match error {
        Error::Invalid { field, error, .. } if field.is_empty() => invalid(model, prefix, error),
        Error::Invalid { field, error, .. } => invalid(model, format!("{prefix}.{field}"), error),
        other => other,
    }
}

/// Reads the fields of one model from a decoded JSON object, reporting pydantic's error types.
pub(crate) struct Fields<'a> {
    model: &'static str,
    object: &'a Object,
}

impl<'a> Fields<'a> {
    pub(crate) fn of(model: &'static str, value: &'a Value) -> Result<Self, Error> {
        match value {
            Value::Object(object) => Ok(Self { model, object }),
            _ => Err(invalid(model, "", "model_type")),
        }
    }

    fn required(&self, name: &str) -> Result<&'a Value, Error> {
        self.object
            .get(name)
            .ok_or_else(|| invalid(self.model, name, "missing"))
    }

    fn convert<T>(
        &self,
        name: &str,
        value: &Value,
        convert: fn(&Value) -> Result<T, lax::Mismatch>,
    ) -> Result<T, Error> {
        convert(value).map_err(|mismatch| invalid(self.model, name, mismatch.0))
    }

    pub(crate) fn string(&self, name: &str) -> Result<String, Error> {
        self.convert(name, self.required(name)?, lax::string)
    }

    /// A `str` field with a default: absent is the default; present must be a string.
    pub(crate) fn string_or(&self, name: &str, default: &str) -> Result<String, Error> {
        match self.object.get(name) {
            None => Ok(default.to_owned()),
            Some(value) => self.convert(name, value, lax::string),
        }
    }

    pub(crate) fn int(&self, name: &str) -> Result<Int, Error> {
        self.convert(name, self.required(name)?, lax::int)
    }

    pub(crate) fn float(&self, name: &str) -> Result<f64, Error> {
        self.convert(name, self.required(name)?, lax::float)
    }

    /// A `T | None = None` field: absent or `null` is `None`.
    fn optional<T>(
        &self,
        name: &str,
        convert: fn(&Value) -> Result<T, lax::Mismatch>,
    ) -> Result<Option<T>, Error> {
        match self.object.get(name) {
            None | Some(Value::Null) => Ok(None),
            Some(value) => self.convert(name, value, convert).map(Some),
        }
    }

    pub(crate) fn optional_string(&self, name: &str) -> Result<Option<String>, Error> {
        self.optional(name, lax::string)
    }

    pub(crate) fn optional_float(&self, name: &str) -> Result<Option<f64>, Error> {
        self.optional(name, lax::float)
    }

    /// A `Literal[...]` field: a string naming one of its values exactly.
    pub(crate) fn literal<T>(
        &self,
        name: &str,
        from_text: fn(&str) -> Option<T>,
    ) -> Result<T, Error> {
        match self.required(name)? {
            Value::Str(text) => {
                from_text(text).ok_or_else(|| invalid(self.model, name, "literal_error"))
            }
            _ => Err(invalid(self.model, name, "literal_error")),
        }
    }

    /// The field's value, or `None` when it is absent and has a default.
    fn with_default(&self, name: &str, has_default: bool) -> Result<Option<&'a Value>, Error> {
        match self.object.get(name) {
            Some(value) => Ok(Some(value)),
            None if has_default => Ok(None),
            None => Err(invalid(self.model, name, "missing")),
        }
    }

    fn object_field(&self, name: &str, has_default: bool) -> Result<Option<&'a Object>, Error> {
        match self.with_default(name, has_default)? {
            None => Ok(None),
            Some(Value::Object(object)) => Ok(Some(object)),
            Some(_) => Err(invalid(self.model, name, "dict_type")),
        }
    }

    fn array_field(&self, name: &str, has_default: bool) -> Result<Option<&'a [Value]>, Error> {
        match self.with_default(name, has_default)? {
            None => Ok(None),
            Some(Value::Array(items)) => Ok(Some(items)),
            Some(_) => Err(invalid(self.model, name, "list_type")),
        }
    }

    /// A `dict[str, str]` field. pydantic validates every pair as written, in document order,
    /// even one a later duplicate key overwrites; the dict keeps the first position and the last
    /// value.
    pub(crate) fn str_map(&self, name: &str, has_default: bool) -> Result<Map<String>, Error> {
        let Some(object) = self.object_field(name, has_default)? else {
            return Ok(Map::new());
        };
        let mut map = Map::new();
        for (key, value) in object.members_as_written() {
            let text = self.convert(&format!("{name}.{key}"), value, lax::string)?;
            map.insert(key.clone(), text);
        }
        Ok(map)
    }

    /// A `dict[str, list[str]]` field.
    pub(crate) fn str_list_map(&self, name: &str) -> Result<Map<Vec<String>>, Error> {
        let Some(object) = self.object_field(name, false)? else {
            return Ok(Map::new());
        };
        let mut map = Map::new();
        for (key, value) in object.members_as_written() {
            map.insert(key.clone(), self.strings(&format!("{name}.{key}"), value)?);
        }
        Ok(map)
    }

    /// A `dict[str, Any]` field.
    pub(crate) fn any_map(&self, name: &str, has_default: bool) -> Result<Object, Error> {
        Ok(self
            .object_field(name, has_default)?
            .cloned()
            .unwrap_or_default())
    }

    /// A `list[str]` field.
    pub(crate) fn str_list(&self, name: &str, has_default: bool) -> Result<Vec<String>, Error> {
        match self.with_default(name, has_default)? {
            None => Ok(Vec::new()),
            Some(value) => self.strings(name, value),
        }
    }

    fn strings(&self, name: &str, value: &Value) -> Result<Vec<String>, Error> {
        let Value::Array(items) = value else {
            return Err(invalid(self.model, name, "list_type"));
        };
        items
            .iter()
            .enumerate()
            .map(|(i, item)| self.convert(&format!("{name}.{i}"), item, lax::string))
            .collect()
    }

    /// A `list[dict[str, Any]]` field.
    pub(crate) fn any_map_list(&self, name: &str) -> Result<Vec<Object>, Error> {
        let items = self.array_field(name, false)?.unwrap_or_default();
        items
            .iter()
            .enumerate()
            .map(|(i, item)| match item {
                Value::Object(object) => Ok(object.clone()),
                _ => Err(invalid(self.model, format!("{name}.{i}"), "dict_type")),
            })
            .collect()
    }

    /// A field holding another model.
    pub(crate) fn record<R: Record>(&self, name: &str) -> Result<R, Error> {
        let value = self.required(name)?;
        R::from_value(value).map_err(|error| nested(self.model, name, error))
    }

    /// A `list[Model]` field.
    pub(crate) fn records<R: Record>(&self, name: &str) -> Result<Vec<R>, Error> {
        let items = self.array_field(name, false)?.unwrap_or_default();
        items
            .iter()
            .enumerate()
            .map(|(i, item)| {
                R::from_value(item).map_err(|e| nested(self.model, &format!("{name}.{i}"), e))
            })
            .collect()
    }
}

/// Builds a record's JSON object, fields in the order given.
pub(crate) fn object<const N: usize>(fields: [(&str, Value); N]) -> Value {
    Value::Object(
        fields
            .into_iter()
            .map(|(name, value)| (name.to_owned(), value))
            .collect(),
    )
}

pub(crate) fn text(s: &str) -> Value {
    Value::Str(s.to_owned())
}

pub(crate) fn optional_text(s: Option<&String>) -> Value {
    s.map_or(Value::Null, |s| text(s))
}

pub(crate) fn optional_float(x: Option<f64>) -> Value {
    x.map_or(Value::Null, Value::Float)
}

pub(crate) fn texts(items: &[String]) -> Value {
    Value::Array(items.iter().map(|s| text(s)).collect())
}

pub(crate) fn str_map(map: &Map<String>) -> Value {
    Value::Object(map.iter().map(|(k, v)| (k.clone(), text(v))).collect())
}

pub(crate) fn str_list_map(map: &Map<Vec<String>>) -> Value {
    Value::Object(map.iter().map(|(k, v)| (k.clone(), texts(v))).collect())
}

pub(crate) fn any_map(map: &Object) -> Value {
    Value::Object(map.clone())
}
