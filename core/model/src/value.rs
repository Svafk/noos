//! Structured data whose shape is fixed by a schema outside the model.
//!
//! Tool arguments, tool results and observations are typed by the schema of
//! the tool they belong to, which the model names by digest. [`Value`] is the
//! closed set of shapes such data may take: null, booleans, integers, text,
//! lists and maps with text keys.
//!
//! Two shapes are left out on purpose. There are no floating-point numbers,
//! because their encoding is a common source of non-determinism; amounts are
//! integers in a stated unit. There are no byte strings: binary content is an
//! artefact, named by its digest, and state that is tied to a model or a
//! provider has no place to hide in.

use alloc::string::String;
use alloc::vec::Vec;
use core::cmp::Ordering;

use minicbor::data::Type;
use minicbor::decode::{self, Decoder};
use minicbor::encode::{self, Encoder, Write};
use minicbor::{Decode, Encode};

/// Nesting depth beyond which a value is rejected, so that hostile input
/// cannot exhaust the stack.
pub const MAX_DEPTH: usize = 8;

/// A structured value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    /// The absence of a value.
    Null,
    /// A boolean.
    Bool(bool),
    /// A signed 64-bit integer.
    Int(i64),
    /// Text.
    Text(String),
    /// An ordered list.
    List(Vec<Value>),
    /// A map with text keys.
    Map(ValueMap),
}

impl Value {
    /// A text value.
    pub fn text(text: &str) -> Value {
        Value::Text(String::from(text))
    }

    /// A map built from key and value pairs. A repeated key keeps the value
    /// given last.
    pub fn map<'a>(pairs: impl IntoIterator<Item = (&'a str, Value)>) -> Value {
        let mut map = ValueMap::new();
        for (key, value) in pairs {
            map.insert(key, value);
        }
        Value::Map(map)
    }

    /// The member of a map value with the given key.
    pub fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Map(map) => map.get(key),
            _ => None,
        }
    }

    /// Whether the value is nested no deeper than [`MAX_DEPTH`], which is
    /// what the decoder accepts.
    pub fn within_depth(&self) -> bool {
        fn fits(value: &Value, depth: usize) -> bool {
            depth <= MAX_DEPTH
                && match value {
                    Value::List(items) => items.iter().all(|item| fits(item, depth + 1)),
                    Value::Map(map) => map.iter().all(|(_, member)| fits(member, depth + 1)),
                    _ => true,
                }
        }
        fits(self, 0)
    }

    /// The integer, if this is an integer value.
    pub fn as_int(&self) -> Option<i64> {
        match self {
            Value::Int(int) => Some(*int),
            _ => None,
        }
    }

    /// The text, if this is a text value.
    pub fn as_text(&self) -> Option<&str> {
        match self {
            Value::Text(text) => Some(text),
            _ => None,
        }
    }
}

/// A map from text keys to values, held in the order of the deterministic
/// encoding: shorter keys first, keys of equal length in byte order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ValueMap(Vec<(String, Value)>);

/// The order of map keys in the deterministic encoding. For text keys the
/// bytewise order of the encoded keys is the order by length, then by bytes.
fn key_order(a: &str, b: &str) -> Ordering {
    a.len()
        .cmp(&b.len())
        .then_with(|| a.as_bytes().cmp(b.as_bytes()))
}

impl ValueMap {
    /// An empty map.
    pub fn new() -> ValueMap {
        ValueMap(Vec::new())
    }

    /// Sets the value of a key and returns the value it replaces.
    pub fn insert(&mut self, key: &str, value: Value) -> Option<Value> {
        match self.0.binary_search_by(|(k, _)| key_order(k, key)) {
            Ok(index) => Some(core::mem::replace(&mut self.0[index].1, value)),
            Err(index) => {
                self.0.insert(index, (String::from(key), value));
                None
            }
        }
    }

    /// The value of a key.
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.0
            .binary_search_by(|(k, _)| key_order(k, key))
            .ok()
            .map(|index| &self.0[index].1)
    }

    /// The members in encoding order.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &Value)> {
        self.0.iter().map(|(key, value)| (key.as_str(), value))
    }

    /// The number of members.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether the map has no members.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl<C> Encode<C> for Value {
    fn encode<W: Write>(
        &self,
        e: &mut Encoder<W>,
        ctx: &mut C,
    ) -> Result<(), encode::Error<W::Error>> {
        match self {
            Value::Null => e.null()?.ok(),
            Value::Bool(value) => e.bool(*value)?.ok(),
            Value::Int(value) => e.i64(*value)?.ok(),
            Value::Text(value) => e.str(value)?.ok(),
            Value::List(items) => {
                e.array(items.len() as u64)?;
                for item in items {
                    item.encode(e, ctx)?;
                }
                Ok(())
            }
            Value::Map(map) => {
                e.map(map.0.len() as u64)?;
                for (key, value) in &map.0 {
                    e.str(key)?;
                    value.encode(e, ctx)?;
                }
                Ok(())
            }
        }
    }
}

impl<'b, C> Decode<'b, C> for Value {
    fn decode(d: &mut Decoder<'b>, _: &mut C) -> Result<Self, decode::Error> {
        decode_value(d, 0)
    }
}

fn decode_value(d: &mut Decoder<'_>, depth: usize) -> Result<Value, decode::Error> {
    let position = d.position();
    let reject = |message: &'static str| decode::Error::message(message).at(position);
    if depth > MAX_DEPTH {
        return Err(reject("value is nested too deeply"));
    }
    match d.datatype()? {
        Type::Null => d.null().map(|()| Value::Null),
        Type::Bool => d.bool().map(Value::Bool),
        Type::U8
        | Type::U16
        | Type::U32
        | Type::U64
        | Type::I8
        | Type::I16
        | Type::I32
        | Type::I64
        | Type::Int => d.i64().map(Value::Int),
        Type::String => d.str().map(Value::text),
        Type::Array => {
            let Some(len) = d.array()? else {
                return Err(reject("indefinite-length list"));
            };
            let mut items = Vec::new();
            for _ in 0..len {
                items.push(decode_value(d, depth + 1)?);
            }
            Ok(Value::List(items))
        }
        Type::Map => {
            let Some(len) = d.map()? else {
                return Err(reject("indefinite-length map"));
            };
            let mut members: Vec<(String, Value)> = Vec::new();
            for _ in 0..len {
                let key = d.str()?;
                if let Some((previous, _)) = members.last()
                    && key_order(previous, key) != Ordering::Less
                {
                    return Err(reject("map keys are repeated or out of order"));
                }
                let value = decode_value(d, depth + 1)?;
                members.push((String::from(key), value));
            }
            Ok(Value::Map(ValueMap(members)))
        }
        _ => Err(reject(
            "a value is null, a boolean, an integer, text, a list or a map",
        )),
    }
}
