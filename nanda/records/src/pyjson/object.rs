//! A JSON object as Python's dict holds it, plus what pydantic needs to see of repeated keys.

use indexmap::IndexMap;

use super::Value;

/// A JSON object: its members in insertion order, a repeated key keeping its first position and
/// its last value, as a Python dict does.
///
/// Read by [`super::parse_pydantic`], an object whose keys repeat also keeps every member as the
/// document wrote it, because pydantic validates every pair of a typed dict (`dict[str, str]`)
/// in document order, the overwritten ones included. Equality compares members only.
#[derive(Debug, Clone, Default)]
pub struct Object {
    members: IndexMap<String, Value>,
    /// Boxed: rare, and every `Value` carries this field's size through the parser's recursion.
    as_written: Option<Box<AsWritten>>,
}

/// How an object whose keys repeat was written: where each member's current value stands in the
/// document, and the values its repeated keys replaced. Holds no copy of a member, so every
/// value exists once in the tree and nested repeated keys cost linear memory.
#[derive(Debug, Clone)]
struct AsWritten {
    /// By member index: the document position of the member's current value.
    positions: Vec<usize>,
    /// The values repeated keys replaced, each with its document position and key.
    replaced: Vec<(usize, String, Value)>,
}

impl Object {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get(&self, key: &str) -> Option<&Value> {
        self.members.get(key)
    }

    pub fn len(&self) -> usize {
        self.members.len()
    }

    pub fn is_empty(&self) -> bool {
        self.members.is_empty()
    }

    /// Members in insertion order.
    pub fn iter(&self) -> indexmap::map::Iter<'_, String, Value> {
        self.members.iter()
    }

    pub fn keys(&self) -> indexmap::map::Keys<'_, String, Value> {
        self.members.keys()
    }

    pub fn values(&self) -> indexmap::map::Values<'_, String, Value> {
        self.members.values()
    }

    /// Adds `key`, or gives an existing key its new value in its first position; returns the
    /// value it replaced.
    pub fn insert(&mut self, key: String, value: Value) -> Option<Value> {
        // An edited object no longer reads as it was written.
        self.as_written = None;
        self.members.insert(key, value)
    }

    /// Every member as the document wrote it, in document order, repeated keys included. Only
    /// [`super::parse_pydantic`] keeps these, and only for an object whose keys repeat; for any
    /// other object they are its members.
    pub fn members_as_written(&self) -> Vec<(&String, &Value)> {
        let Some(written) = &self.as_written else {
            return self.members.iter().collect();
        };
        let current = self.members.iter().zip(&written.positions);
        let mut pairs: Vec<(usize, &String, &Value)> = current
            .map(|((key, value), &position)| (position, key, value))
            .collect();
        pairs.extend(
            written
                .replaced
                .iter()
                .map(|(position, key, value)| (*position, key, value)),
        );
        pairs.sort_unstable_by_key(|(position, _, _)| *position);
        pairs
            .into_iter()
            .map(|(_, key, value)| (key, value))
            .collect()
    }

    /// Like [`Object::insert`], also giving the member's index.
    fn insert_full(&mut self, key: String, value: Value) -> (usize, Option<Value>) {
        self.members.insert_full(key, value)
    }

    fn key_at(&self, index: usize) -> &String {
        self.members
            .get_index(index)
            .map(|(key, _)| key)
            .expect("an index the object handed out")
    }

    fn keep_as_written(&mut self, written: AsWritten) {
        self.as_written = Some(Box::new(written));
    }
}

impl PartialEq for Object {
    fn eq(&self, other: &Self) -> bool {
        self.members == other.members
    }
}

impl FromIterator<(String, Value)> for Object {
    fn from_iter<I: IntoIterator<Item = (String, Value)>>(members: I) -> Self {
        Self {
            members: members.into_iter().collect(),
            as_written: None,
        }
    }
}

impl<'a> IntoIterator for &'a Object {
    type Item = (&'a String, &'a Value);
    type IntoIter = indexmap::map::Iter<'a, String, Value>;

    fn into_iter(self) -> Self::IntoIter {
        self.members.iter()
    }
}

/// An object being read: its members, and what its surrogates and repeated keys need remembered.
pub(super) struct ObjectInProgress {
    object: Object,
    key_unpaired: Option<usize>,
    /// One per member, by index: a repeated key's new value replaces the old one's surrogates.
    value_unpaired: Vec<Option<usize>>,
    overwritten: Option<Overwritten>,
}

impl ObjectInProgress {
    pub(super) fn new(keeps_overwritten: bool) -> Self {
        Self {
            object: Object::new(),
            key_unpaired: None,
            value_unpaired: Vec::new(),
            overwritten: keeps_overwritten.then(Overwritten::default),
        }
    }

    /// Keys keep their surrogates: a repeated key is the same string, so it stays.
    pub(super) fn note_key_surrogate(&mut self, unpaired: Option<usize>) {
        self.key_unpaired = self.key_unpaired.or(unpaired);
    }

    /// A repeated key keeps its first position and takes the new value, as in a dict.
    pub(super) fn add(&mut self, key: String, value: Value, unpaired: Option<usize>) {
        let (index, replaced) = self.object.insert_full(key, value);
        if let Some(overwritten) = self.overwritten.as_mut() {
            overwritten.record(&self.object, index, replaced);
        }
        match self.value_unpaired.get_mut(index) {
            Some(slot) => *slot = unpaired,
            None => self.value_unpaired.push(unpaired),
        }
    }

    pub(super) fn finish(self) -> (Value, Option<usize>) {
        let Self {
            mut object,
            key_unpaired,
            value_unpaired,
            overwritten,
        } = self;
        if let Some(overwritten) = overwritten {
            overwritten.finish(&mut object);
        }
        let first = value_unpaired
            .into_iter()
            .flatten()
            .chain(key_unpaired)
            .min();
        (Value::Object(object), first)
    }
}

/// Where each member of an object stands in the document, and the values its repeated keys
/// overwrote, so an object whose keys repeat can keep every member as written.
#[derive(Default)]
struct Overwritten {
    /// By member index: the document position of the member's current value.
    positions: Vec<usize>,
    replaced: Vec<(usize, String, Value)>,
    next: usize,
}

impl Overwritten {
    fn record(&mut self, object: &Object, index: usize, replaced: Option<Value>) {
        let position = self.next;
        self.next += 1;
        match replaced {
            None => self.positions.push(position),
            Some(old) => {
                let key = object.key_at(index).clone();
                self.replaced.push((self.positions[index], key, old));
                self.positions[index] = position;
            }
        }
    }

    /// Keeps the positions and the replaced values, moved and never copied, and only when a
    /// key repeated.
    fn finish(self, object: &mut Object) {
        if self.replaced.is_empty() {
            return;
        }
        object.keep_as_written(AsWritten {
            positions: self.positions,
            replaced: self.replaced,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::Object;
    use crate::pyjson::Value;

    #[test]
    fn behaves_as_a_python_dict() {
        let mut object: Object = [("b".to_owned(), Value::Null)].into_iter().collect();
        assert!(object.insert("a".into(), Value::Bool(true)).is_none());
        assert_eq!(
            object.insert("b".into(), Value::Bool(false)),
            Some(Value::Null)
        );
        assert_eq!(object.len(), 2);
        assert!(!object.is_empty() && Object::new().is_empty());
        assert_eq!(object.keys().collect::<Vec<_>>(), ["b", "a"]);
        assert_eq!(object.get("b"), Some(&Value::Bool(false)));
        assert_eq!((&object).into_iter().count(), 2);
        assert_eq!(object.members_as_written().len(), 2);
    }

    /// Every value exists once in the tree: the members as written refer to the members, never
    /// to copies. Copies would double at every level of nested repeated keys.
    #[test]
    fn members_as_written_share_the_members_values() {
        let Ok(Value::Object(object)) =
            crate::pyjson::parse_pydantic(r#"{"a":{"b":1},"c":2,"a":{"d":3}}"#)
        else {
            panic!("expected an object");
        };
        let written = object.members_as_written();
        assert_eq!(
            written.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>(),
            ["a", "c", "a"]
        );
        let current = object.get("a").expect("a member");
        assert!(
            std::ptr::eq(written[2].1, current),
            "the current value, not a copy of it"
        );
    }

    /// Editing an object after reading it drops the record of how it was written, which no
    /// longer describes it.
    #[test]
    fn inserting_forgets_how_the_object_was_written() {
        let Ok(Value::Object(mut object)) = crate::pyjson::parse_pydantic(r#"{"a":1,"a":2}"#)
        else {
            panic!("expected an object");
        };
        assert_eq!(object.members_as_written().len(), 2);
        object.insert("b".into(), Value::Null);
        let keys: Vec<_> = object
            .members_as_written()
            .into_iter()
            .map(|(k, _)| k.clone())
            .collect();
        assert_eq!(keys, ["a", "b"]);
    }
}
