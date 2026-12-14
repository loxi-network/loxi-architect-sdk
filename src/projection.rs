//! Bounded, strict JSON projection. JSON syntax is parsed by serde_json; raw
//! number lexemes and duplicate keys are checked before semantic validation.
use crate::{Error, Result};
use loxi_core::{Digest, QualifiedId};
use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::value::RawValue;
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

const MAX_JSON: usize = 32 * 1024;
const MAX_DEPTH: usize = 8;
const MAX_NODES: usize = 256;
const MAX_INTEGER: i64 = 9_007_199_254_740_991;

pub(crate) fn hash(bytes: &[u8]) -> Digest {
    Digest(Sha256::digest(bytes).into())
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Json {
    Null,
    Bool(bool),
    Integer(i64),
    String(String),
    Array(Vec<Json>),
    Object(BTreeMap<String, Json>),
}

struct UniqueObject<'a>(BTreeMap<String, &'a RawValue>);
impl<'de> Deserialize<'de> for UniqueObject<'de> {
    fn deserialize<D: Deserializer<'de>>(de: D) -> std::result::Result<Self, D::Error> {
        struct ObjectVisitor;
        impl<'de> Visitor<'de> for ObjectVisitor {
            type Value = UniqueObject<'de>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("object with unique keys")
            }
            fn visit_map<M: MapAccess<'de>>(
                self,
                mut map: M,
            ) -> std::result::Result<Self::Value, M::Error> {
                let mut entries = BTreeMap::new();
                while let Some((key, value)) = map.next_entry::<String, &'de RawValue>()? {
                    if entries.len() >= 64 {
                        return Err(de::Error::custom("object limit"));
                    }
                    if entries.insert(key, value).is_some() {
                        return Err(de::Error::custom("duplicate key"));
                    }
                }
                Ok(UniqueObject(entries))
            }
        }
        de.deserialize_map(ObjectVisitor)
    }
}

struct RawArray<'a, const N: usize>(Vec<&'a RawValue>);
impl<'de, const N: usize> Deserialize<'de> for RawArray<'de, N> {
    fn deserialize<D: Deserializer<'de>>(de: D) -> std::result::Result<Self, D::Error> {
        struct ArrayVisitor<const N: usize>;
        impl<'de, const N: usize> Visitor<'de> for ArrayVisitor<N> {
            type Value = RawArray<'de, N>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "array of at most {N} values")
            }
            fn visit_seq<S: SeqAccess<'de>>(
                self,
                mut seq: S,
            ) -> std::result::Result<Self::Value, S::Error> {
                let mut values = Vec::new();
                while let Some(raw) = seq.next_element::<&'de RawValue>()? {
                    if values.len() == N {
                        return Err(de::Error::custom("array limit"));
                    }
                    values.push(raw);
                }
                Ok(RawArray(values))
            }
        }
        de.deserialize_seq(ArrayVisitor::<N>)
    }
}

fn parse_raw(
    raw: &RawValue,
    depth: usize,
    nodes: &mut usize,
    max_depth: usize,
    max_nodes: usize,
    max_array: usize,
) -> Result<Json> {
    *nodes = nodes.checked_add(1).ok_or(Error::Limit)?;
    if depth > max_depth || *nodes > max_nodes {
        return Err(Error::Limit);
    }
    let s = raw.get();
    Ok(match s.as_bytes().first() {
        Some(b'{') => {
            let obj: UniqueObject<'_> = serde_json::from_str(s).map_err(|_| Error::Invalid)?;
            Json::Object(
                obj.0
                    .into_iter()
                    .map(|(k, v)| {
                        Ok((
                            k,
                            parse_raw(v, depth + 1, nodes, max_depth, max_nodes, max_array)?,
                        ))
                    })
                    .collect::<Result<_>>()?,
            )
        }
        Some(b'[') => {
            let values = if max_array == 32 {
                serde_json::from_str::<RawArray<'_, 32>>(s)
                    .map_err(|_| Error::Invalid)?
                    .0
            } else {
                serde_json::from_str::<RawArray<'_, 64>>(s)
                    .map_err(|_| Error::Invalid)?
                    .0
            };
            Json::Array(
                values
                    .into_iter()
                    .map(|v| parse_raw(v, depth + 1, nodes, max_depth, max_nodes, max_array))
                    .collect::<Result<_>>()?,
            )
        }
        Some(b'"') => Json::String(serde_json::from_str(s).map_err(|_| Error::Invalid)?),
        Some(b't') if s == "true" => Json::Bool(true),
        Some(b'f') if s == "false" => Json::Bool(false),
        Some(b'n') if s == "null" => Json::Null,
        Some(b'-' | b'0'..=b'9') => {
            let i: i64 = s.parse().map_err(|_| Error::Invalid)?;
            if i.to_string() != s || !(-MAX_INTEGER..=MAX_INTEGER).contains(&i) {
                return Err(Error::Invalid);
            }
            Json::Integer(i)
        }
        _ => return Err(Error::Invalid),
    })
}
fn parse(bytes: &[u8], projection: bool) -> Result<Json> {
    if bytes.is_empty() || bytes.len() > MAX_JSON {
        return Err(Error::Limit);
    }
    if bytes.starts_with(&[0xef, 0xbb, 0xbf]) || bytes.contains(&0) {
        return Err(Error::Invalid);
    }
    let raw: &RawValue = serde_json::from_slice(bytes).map_err(|_| Error::Invalid)?;
    // A schema node has JSON wrapper objects (properties, items, etc.).
    // Bound the syntax tree as well as the semantic schema below.
    let (depth, nodes, array) = if projection {
        (MAX_DEPTH * 3, 4096, 64)
    } else {
        (MAX_DEPTH, MAX_NODES, 32)
    };
    parse_raw(raw, 1, &mut 0, depth, nodes, array)
}

/// Validated raw object; preserves exact JSON bytes, including number lexemes.
/// No arbitrary JSON value, URL, or caller-supplied schema is authority.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoundedJsonObject {
    bytes: Vec<u8>,
    value: Json,
}
impl BoundedJsonObject {
    pub fn new(bytes: &[u8]) -> Result<Self> {
        let value = parse(bytes, false)?;
        if !matches!(value, Json::Object(_)) {
            return Err(Error::Invalid);
        }
        Ok(Self {
            bytes: bytes.to_vec(),
            value,
        })
    }
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArgsProjection {
    pub schema: QualifiedId,
    pub definition: Digest,
    pub bytes: Vec<u8>,
    pub digest: Digest,
}
impl ArgsProjection {
    fn compiled(&self) -> Result<Schema> {
        if self.bytes.len() > MAX_JSON {
            return Err(Error::Limit);
        }
        if hash(&self.bytes) != self.digest {
            return Err(Error::Correlation);
        }
        let schema = compile(parse(&self.bytes, true)?, 1, &mut 0)?;
        if !schema.object_only() {
            return Err(Error::Invalid);
        }
        Ok(schema)
    }
    pub fn validate(&self) -> Result<()> {
        self.compiled().map(|_| ())
    }
    pub fn validate_fields(&self, fields: &BoundedJsonObject) -> Result<()> {
        if self.compiled()?.accepts(&fields.value) {
            Ok(())
        } else {
            Err(Error::Invalid)
        }
    }
}
#[derive(Clone, Debug)]
struct Schema {
    kind: Kind,
    choices: Option<Vec<Json>>,
}
#[derive(Clone, Debug)]
enum Kind {
    Object {
        properties: BTreeMap<String, Schema>,
        required: BTreeSet<String>,
    },
    Array {
        items: Box<Schema>,
        max: usize,
    },
    String {
        max: usize,
    },
    Integer {
        min: i64,
        max: i64,
    },
    Boolean,
    Null,
    OneOf(Vec<Schema>),
}
impl Schema {
    fn object_only(&self) -> bool {
        match &self.kind {
            Kind::Object { .. } => true,
            Kind::OneOf(v) => v.iter().all(Self::object_only),
            _ => false,
        }
    }
    fn accepts(&self, value: &Json) -> bool {
        if self.choices.as_ref().is_some_and(|e| !e.contains(value)) {
            return false;
        }
        match (&self.kind, value) {
            (
                Kind::Object {
                    properties,
                    required,
                },
                Json::Object(v),
            ) => {
                required.iter().all(|k| v.contains_key(k))
                    && v.iter()
                        .all(|(k, x)| properties.get(k).is_some_and(|s| s.accepts(x)))
            }
            (Kind::Array { items, max }, Json::Array(v)) => {
                v.len() <= *max && v.iter().all(|x| items.accepts(x))
            }
            (Kind::String { max }, Json::String(s)) => s.chars().count() <= *max,
            (Kind::Integer { min, max }, Json::Integer(i)) => min <= i && i <= max,
            (Kind::Boolean, Json::Bool(_)) | (Kind::Null, Json::Null) => true,
            (Kind::OneOf(v), x) => v.iter().filter(|s| s.accepts(x)).count() == 1,
            _ => false,
        }
    }
    // For the closed subset, check satisfiability of the intersection.
    // Arrays share [] (there is no minItems). Objects share an instance
    // iff every required key is allowed in both and its schemas intersect.
    fn overlaps(&self, other: &Self) -> bool {
        if let Some(e) = &self.choices {
            return e.iter().any(|v| other.accepts(v));
        }
        if let Some(e) = &other.choices {
            return e.iter().any(|v| self.accepts(v));
        }
        match (&self.kind, &other.kind) {
            (Kind::OneOf(a), _) => a.iter().any(|s| s.overlaps(other)),
            (_, Kind::OneOf(b)) => b.iter().any(|s| self.overlaps(s)),
            (
                Kind::Object {
                    properties: a,
                    required: ar,
                },
                Kind::Object {
                    properties: b,
                    required: br,
                },
            ) => ar
                .union(br)
                .all(|k| a.get(k).zip(b.get(k)).is_some_and(|(x, y)| x.overlaps(y))),
            (Kind::Integer { min: a, max: b }, Kind::Integer { min: c, max: d }) => {
                a <= d && c <= b
            }
            (Kind::String { .. }, Kind::String { .. })
            | (Kind::Array { .. }, Kind::Array { .. })
            | (Kind::Boolean, Kind::Boolean)
            | (Kind::Null, Kind::Null) => true,
            _ => false,
        }
    }
}
fn object(v: Json) -> Result<BTreeMap<String, Json>> {
    match v {
        Json::Object(v) => Ok(v),
        _ => Err(Error::Invalid),
    }
}
fn array(v: Option<Json>) -> Result<Vec<Json>> {
    match v {
        Some(Json::Array(v)) => Ok(v),
        _ => Err(Error::Invalid),
    }
}
fn integer(v: Option<Json>) -> Result<i64> {
    match v {
        Some(Json::Integer(v)) => Ok(v),
        _ => Err(Error::Invalid),
    }
}
fn limit(v: Option<Json>, max: usize) -> Result<usize> {
    let v = usize::try_from(integer(v)?).map_err(|_| Error::Invalid)?;
    if v > max {
        Err(Error::Limit)
    } else {
        Ok(v)
    }
}
fn compile(v: Json, depth: usize, nodes: &mut usize) -> Result<Schema> {
    *nodes = nodes.checked_add(1).ok_or(Error::Limit)?;
    if depth > MAX_DEPTH || *nodes > MAX_NODES {
        return Err(Error::Limit);
    }
    let mut v = object(v)?;
    if let Some(description) = v.remove("description") {
        if !matches!(description,Json::String(s) if s.encode_utf16().count()<=512) {
            return Err(Error::Invalid);
        }
    }
    let choices = v.remove("enum").map(|x| array(Some(x))).transpose()?;
    let kind = if let Some(union) = v.remove("oneOf") {
        let branches = array(Some(union))?;
        if branches.len() < 2 || branches.len() > 16 {
            return Err(Error::Limit);
        }
        let branches = branches
            .into_iter()
            .map(|b| compile(b, depth + 1, nodes))
            .collect::<Result<Vec<_>>>()?;
        for (i, a) in branches.iter().enumerate() {
            if branches[..i].iter().any(|b| a.overlaps(b)) {
                return Err(Error::Invalid);
            }
        }
        Kind::OneOf(branches)
    } else {
        let Some(Json::String(kind)) = v.remove("type") else {
            return Err(Error::Invalid);
        };
        match kind.as_str() {
            "object" => {
                if v.remove("additionalProperties") != Some(Json::Bool(false)) {
                    return Err(Error::Invalid);
                }
                let properties = object(v.remove("properties").ok_or(Error::Invalid)?)?
                    .into_iter()
                    .map(|(k, x)| Ok((k, compile(x, depth + 1, nodes)?)))
                    .collect::<Result<BTreeMap<_, _>>>()?;
                let mut required = BTreeSet::new();
                for k in array(v.remove("required"))? {
                    let Json::String(k) = k else {
                        return Err(Error::Invalid);
                    };
                    if !properties.contains_key(&k) || !required.insert(k) {
                        return Err(Error::Invalid);
                    }
                }
                Kind::Object {
                    properties,
                    required,
                }
            }
            "array" => Kind::Array {
                items: Box::new(compile(
                    v.remove("items").ok_or(Error::Invalid)?,
                    depth + 1,
                    nodes,
                )?),
                max: limit(v.remove("maxItems"), 32)?,
            },
            "string" => Kind::String {
                max: limit(v.remove("maxLength"), 8192)?,
            },
            "integer" => {
                let min = integer(v.remove("minimum"))?;
                let max = integer(v.remove("maximum"))?;
                if min > max {
                    return Err(Error::Invalid);
                }
                Kind::Integer { min, max }
            }
            "boolean" => Kind::Boolean,
            "null" => Kind::Null,
            _ => return Err(Error::Unsupported),
        }
    };
    if !v.is_empty() {
        return Err(Error::Invalid);
    }
    let mut schema = Schema {
        kind,
        choices: None,
    };
    if let Some(choices) = choices {
        if matches!(
            schema.kind,
            Kind::Object { .. } | Kind::Array { .. } | Kind::OneOf(_)
        ) || choices.is_empty()
            || choices.len() > 64
        {
            return Err(Error::Invalid);
        }
        for (i, x) in choices.iter().enumerate() {
            if !schema.accepts(x) || choices[..i].contains(x) {
                return Err(Error::Invalid);
            }
        }
        schema.choices = Some(choices);
    }
    Ok(schema)
}
