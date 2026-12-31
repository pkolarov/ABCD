//! Reading a JSON document while noting every key its type does not know.
//!
//! The document types ignore unknown keys on purpose, so that a newer
//! peer's policy still applies on an older node. For a person publishing a
//! file the same leniency hides typing mistakes: `"pasword_policy"`
//! publishes a policy that does nothing. Publishing therefore reads the
//! file through [`from_value`], which leaves the types alone.

use std::cell::RefCell;

use serde::de::{
    DeserializeOwned, DeserializeSeed, Deserializer, EnumAccess, Error as _, IntoDeserializer,
    MapAccess, SeqAccess, VariantAccess, Visitor,
};
use serde_json::{Error, Value};

/// A key that would have been ignored.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct UnknownKey {
    /// Where it is, e.g. `windows.local_accounts[0].fullname`.
    pub(super) path: String,
    pub(super) key: String,
    /// The keys that are understood at that place.
    pub(super) known: &'static [&'static str],
}

/// A value that has the wrong type or is missing.
#[derive(Debug)]
pub(super) struct Unreadable {
    /// The object it was found in; empty for the document itself.
    pub(super) path: String,
    pub(super) reason: String,
}

/// Deserialize `value`, also returning the keys that were ignored. Keys
/// starting with `_` are comments.
pub(super) fn from_value<T: DeserializeOwned>(
    value: &Value,
) -> Result<(T, Vec<UnknownKey>), Unreadable> {
    let notes = Notes::default();
    let node = Node {
        value,
        path: String::new(),
        notes: &notes,
    };
    match T::deserialize(node) {
        Ok(doc) => Ok((doc, notes.unknown.into_inner())),
        Err(e) => Err(Unreadable {
            path: notes.failed_at.into_inner().unwrap_or_default(),
            reason: e.to_string(),
        }),
    }
}

#[derive(Default)]
struct Notes {
    unknown: RefCell<Vec<UnknownKey>>,
    failed_at: RefCell<Option<String>>,
}

struct Node<'a> {
    value: &'a Value,
    path: String,
    notes: &'a Notes,
}

impl<'a> Node<'a> {
    fn child(&self, value: &'a Value, step: &str) -> Node<'a> {
        let dot = if self.path.is_empty() || step.starts_with('[') {
            ""
        } else {
            "."
        };
        Node {
            value,
            path: format!("{}{dot}{step}", self.path),
            notes: self.notes,
        }
    }

    /// Read a child, remembering the innermost place that failed.
    fn read<T: DeserializeSeed<'a>>(self, seed: T) -> Result<T::Value, Error> {
        let (path, notes) = (self.path.clone(), self.notes);
        seed.deserialize(self).inspect_err(|_| {
            notes.failed_at.borrow_mut().get_or_insert(path);
        })
    }

    fn note_unknown_keys(&self, known: &'static [&'static str]) {
        let Value::Object(map) = self.value else {
            return;
        };
        for (key, value) in map {
            if !key.starts_with('_') && !known.contains(&key.as_str()) {
                self.notes.unknown.borrow_mut().push(UnknownKey {
                    path: self.child(value, key).path,
                    key: key.clone(),
                    known,
                });
            }
        }
    }
}

impl<'de> Deserializer<'de> for Node<'de> {
    type Error = Error;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        self.value.deserialize_any(visitor)
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        match self.value {
            Value::Null => visitor.visit_none(),
            _ => visitor.visit_some(self),
        }
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Error> {
        visitor.visit_newtype_struct(self)
    }

    fn deserialize_seq<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        match self.value {
            Value::Array(items) => visitor.visit_seq(Items {
                rest: items.iter().enumerate(),
                parent: self,
            }),
            _ => self.value.deserialize_any(visitor),
        }
    }

    fn deserialize_map<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        match self.value {
            Value::Object(map) => visitor.visit_map(Entries {
                rest: map.iter(),
                pending: None,
                parent: self,
            }),
            _ => self.value.deserialize_any(visitor),
        }
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Error> {
        self.note_unknown_keys(fields);
        self.deserialize_map(visitor)
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        name: &'static str,
        variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Error> {
        match self.value {
            Value::Object(map) if map.len() == 1 => {
                let (variant, content) = map.iter().next().expect("one entry");
                let content = self.child(content, variant);
                visitor.visit_enum(Variant {
                    name: variant,
                    content,
                })
            }
            _ => self.value.deserialize_enum(name, variants, visitor),
        }
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 u8 u16 u32 u64 f32 f64 char str string bytes
        byte_buf unit unit_struct tuple tuple_struct identifier ignored_any
    }
}

struct Items<'a> {
    rest: std::iter::Enumerate<std::slice::Iter<'a, Value>>,
    parent: Node<'a>,
}

impl<'a> SeqAccess<'a> for Items<'a> {
    type Error = Error;

    fn next_element_seed<T: DeserializeSeed<'a>>(
        &mut self,
        seed: T,
    ) -> Result<Option<T::Value>, Error> {
        match self.rest.next() {
            None => Ok(None),
            Some((i, value)) => self
                .parent
                .child(value, &format!("[{i}]"))
                .read(seed)
                .map(Some),
        }
    }
}

struct Entries<'a> {
    rest: serde_json::map::Iter<'a>,
    pending: Option<Node<'a>>,
    parent: Node<'a>,
}

impl<'a> MapAccess<'a> for Entries<'a> {
    type Error = Error;

    fn next_key_seed<K: DeserializeSeed<'a>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, Error> {
        let Some((key, value)) = self.rest.next() else {
            return Ok(None);
        };
        self.pending = Some(self.parent.child(value, key));
        seed.deserialize(key.as_str().into_deserializer()).map(Some)
    }

    fn next_value_seed<T: DeserializeSeed<'a>>(&mut self, seed: T) -> Result<T::Value, Error> {
        match self.pending.take() {
            Some(node) => node.read(seed),
            None => Err(Error::custom("value without a key")),
        }
    }
}

struct Variant<'a> {
    name: &'a str,
    content: Node<'a>,
}

impl<'a> EnumAccess<'a> for Variant<'a> {
    type Error = Error;
    type Variant = Node<'a>;

    fn variant_seed<T: DeserializeSeed<'a>>(self, seed: T) -> Result<(T::Value, Node<'a>), Error> {
        let name = seed.deserialize(self.name.into_deserializer())?;
        Ok((name, self.content))
    }
}

impl<'a> VariantAccess<'a> for Node<'a> {
    type Error = Error;

    fn unit_variant(self) -> Result<(), Error> {
        match self.value {
            Value::Null => Ok(()),
            _ => Err(Error::custom("this choice takes no value")),
        }
    }

    fn newtype_variant_seed<T: DeserializeSeed<'a>>(self, seed: T) -> Result<T::Value, Error> {
        self.read(seed)
    }

    fn tuple_variant<V: Visitor<'a>>(self, _len: usize, visitor: V) -> Result<V::Value, Error> {
        self.deserialize_seq(visitor)
    }

    fn struct_variant<V: Visitor<'a>>(
        self,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Error> {
        self.note_unknown_keys(fields);
        self.deserialize_map(visitor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dds_domain::{
        LinuxPolicyDocument, MacOsPolicyDocument, SoftwareAssignment, WindowsPolicyDocument,
    };
    use serde_json::json;

    fn windows(section: Value) -> Value {
        json!({
            "policy_id": "p", "display_name": "P", "version": 1, "scope": {},
            "settings": [], "enforcement": "Enforce", "windows": section,
        })
    }

    fn unknown<T: DeserializeOwned>(value: &Value) -> Vec<String> {
        from_value::<T>(value)
            .unwrap_or_else(|e| panic!("{}: {}", e.path, e.reason))
            .1
            .into_iter()
            .map(|u| u.path)
            .collect()
    }

    #[test]
    fn unknown_keys_are_found_at_every_depth() {
        let mut doc = windows(json!({
            "password_policy": { "min_lenght": 12 },
            "local_accounts": [
                { "username": "a", "action": "Create" },
                { "username": "b", "action": "Create", "fullname": "B" },
            ],
            "_comment": "kept",
        }));
        doc["scope"]["tags"] = json!(["lab"]);
        doc["descripton"] = json!("x");
        assert_eq!(
            unknown::<WindowsPolicyDocument>(&doc),
            [
                "descripton",
                "scope.tags",
                "windows.local_accounts[1].fullname",
                "windows.password_policy.min_lenght",
            ]
        );
    }

    #[test]
    fn choices_with_fields_are_checked_and_free_form_values_are_not() {
        let software = json!({
            "package_id": "p", "display_name": "P", "version": "1", "source": "https://x",
            "sha256": "00", "action": "Install", "scope": {}, "silent": true,
            "publisher_identity": { "Authenticode": { "subject": "CN=X", "thumbprint": "y" } },
        });
        assert_eq!(
            unknown::<SoftwareAssignment>(&software),
            ["publisher_identity.Authenticode.thumbprint"]
        );

        let preference = json!({
            "policy_id": "p", "display_name": "P", "version": 1, "scope": {}, "settings": [],
            "enforcement": "Enforce",
            "macos": { "preferences": [{
                "domain": "com.example", "key": "k", "action": "Set", "scope": "System",
                "value": { "anything": { "goes": 1 } },
            }]},
        });
        assert_eq!(
            unknown::<dds_domain::MacOsPolicyDocument>(&preference),
            [""; 0]
        );
    }

    #[test]
    fn a_wrong_value_is_reported_where_it_is() {
        let e = from_value::<WindowsPolicyDocument>(&windows(json!({
            "local_accounts": [{ "username": "a", "action": "Make" }],
        })))
        .unwrap_err();
        assert_eq!(e.path, "windows.local_accounts[0].action");
        assert!(e.reason.contains("unknown variant `Make`"), "{}", e.reason);

        let e = from_value::<WindowsPolicyDocument>(&json!({"policy_id": "p"})).unwrap_err();
        assert_eq!(e.path, "");
        assert!(e.reason.contains("missing field"), "{}", e.reason);
    }

    /// The tracking reader must not read anything differently from serde.
    #[test]
    fn documents_read_the_same_as_without_tracking() {
        fn check<T: DeserializeOwned + PartialEq + std::fmt::Debug>(file: &str) {
            let value: Value = serde_json::from_str(file).unwrap();
            let plain: T = serde_json::from_value(value.clone()).unwrap();
            let (tracked, unknown) =
                from_value::<T>(&value).unwrap_or_else(|e| panic!("{}: {}", e.path, e.reason));
            assert_eq!(tracked, plain);
            assert_eq!(unknown, []);
        }
        // Between them these use every field and every kind of value.
        check::<WindowsPolicyDocument>(include_str!(
            "../../../platform/windows/examples/account-claim-by-tag.json"
        ));
        check::<WindowsPolicyDocument>(include_str!(
            "../../../platform/testdata/windows-policy.json"
        ));
        check::<MacOsPolicyDocument>(include_str!("../../../platform/testdata/macos-policy.json"));
        check::<LinuxPolicyDocument>(include_str!("../../../platform/testdata/linux-policy.json"));
        check::<SoftwareAssignment>(include_str!(
            "../../../platform/testdata/software-assignment.json"
        ));
    }
}
