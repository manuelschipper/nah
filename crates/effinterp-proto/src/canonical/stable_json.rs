//! The bytes `stable_hash` hashes: compact JSON whose object keys are sorted,
//! with the last of any duplicate keys kept. They equal
//! `serde_json::to_vec(&serde_json::to_value(value)?)` (serde_json's `Value`
//! map sorts its keys), but are written straight from `Serialize`: identity
//! hashing runs for every effect, occurrence and condition of every plan, and
//! building a `Value` tree first was most of its cost. Scalars, map keys and
//! serde_json's own private structs (a `RawValue`, which its value
//! serializer parses into the `Value` it holds) go through serde_json's value
//! serializer, so their text matches it.

use std::borrow::Cow;

use serde::Serialize;
use serde::ser;
use serde_json::{Error, Value};

/// Sorted-key compact JSON of `value`, the input of `stable_hash`.
pub(super) fn stable_json<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, Error> {
    let mut writer = StableJson::default();
    value.serialize(&mut writer)?;
    Ok(writer.out)
}

#[derive(Default)]
struct StableJson {
    out: Vec<u8>,
    /// The written entries of every open object, innermost object last.
    entries: Vec<Entry>,
    /// Holds an object's entries while they are rewritten in key order.
    scratch: Vec<u8>,
}

/// One `"key":value` of an open object, at `start..end` of `out`.
struct Entry {
    key: Cow<'static, str>,
    start: usize,
    end: usize,
}

impl StableJson {
    fn scalar(&mut self, value: Result<Value, Error>) -> Result<(), Error> {
        serde_json::to_writer(&mut self.out, &value?)
    }

    fn string(&mut self, value: &str) -> Result<(), Error> {
        if escapes_nothing(value) {
            self.out.push(b'"');
            self.out.extend_from_slice(value.as_bytes());
            self.out.push(b'"');
            Ok(())
        } else {
            serde_json::to_writer(&mut self.out, value)
        }
    }

    /// Opens `{"variant":` around an enum variant's content.
    fn open_variant(&mut self, variant: &'static str) -> Result<(), Error> {
        self.out.push(b'{');
        self.string(variant)?;
        self.out.push(b':');
        Ok(())
    }

    fn open_object(&mut self, close_variant: bool) -> ObjectWriter<'_> {
        let frame = self.entries.len();
        let open = self.out.len();
        self.out.push(b'{');
        ObjectWriter {
            writer: self,
            frame,
            open,
            key: None,
            close_variant,
        }
    }

    fn open_array(&mut self, close_variant: bool) -> ArrayWriter<'_> {
        self.out.push(b'[');
        ArrayWriter {
            writer: self,
            first: true,
            close_variant,
        }
    }
}

/// Whether serde_json writes `value` as is between its quotes: it escapes
/// only control characters, `"` and `\`. Most identity strings are digests
/// and names, and serde_json's escaper costs far more per byte than this scan.
fn escapes_nothing(value: &str) -> bool {
    let bytes = value.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte < 0x20 || byte == b'"' || byte == b'\\' {
            return false;
        }
        index += 1;
    }
    true
}

/// serde_json's text for a map key: its `Value` map holds keys as strings.
fn map_key_text<T: Serialize + ?Sized>(key: &T) -> Result<String, Error> {
    struct OneKey<'a, T: ?Sized>(&'a T);
    impl<T: Serialize + ?Sized> Serialize for OneKey<'_, T> {
        fn serialize<S: ser::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            use ser::SerializeMap as _;
            let mut map = serializer.serialize_map(Some(1))?;
            map.serialize_entry(self.0, &())?;
            map.end()
        }
    }
    let Value::Object(map) = serde_json::to_value(OneKey(key))? else {
        unreachable!("a one-entry map serializes as an object")
    };
    Ok(map.into_iter().next().expect("one entry").0)
}

struct ObjectWriter<'a> {
    writer: &'a mut StableJson,
    frame: usize,
    /// Where this object's `{` is in `out`.
    open: usize,
    key: Option<Cow<'static, str>>,
    close_variant: bool,
}

impl ObjectWriter<'_> {
    fn entry<T: Serialize + ?Sized>(
        &mut self,
        key: Cow<'static, str>,
        value: &T,
    ) -> Result<(), Error> {
        if self.writer.entries.len() > self.frame {
            self.writer.out.push(b',');
        }
        let start = self.writer.out.len();
        self.writer.string(&key)?;
        self.writer.out.push(b':');
        value.serialize(&mut *self.writer)?;
        let end = self.writer.out.len();
        self.writer.entries.push(Entry { key, start, end });
        Ok(())
    }

    /// Closes the object, rewriting its entries in key order when they were
    /// written out of order or repeat a key.
    fn close(self) -> Result<(), Error> {
        let StableJson {
            out,
            entries,
            scratch,
        } = self.writer;
        let written = &mut entries[self.frame..];
        if !written.windows(2).all(|pair| pair[0].key < pair[1].key) {
            // A stable sort leaves equal keys in written order; the last wins.
            written.sort_by(|a, b| a.key.cmp(&b.key));
            let base = self.open + 1;
            scratch.clear();
            scratch.extend_from_slice(&out[base..]);
            out.truncate(base);
            for (index, entry) in written.iter().enumerate() {
                if written
                    .get(index + 1)
                    .is_some_and(|next| next.key == entry.key)
                {
                    continue;
                }
                if out.len() > base {
                    out.push(b',');
                }
                out.extend_from_slice(&scratch[entry.start - base..entry.end - base]);
            }
        }
        entries.truncate(self.frame);
        out.push(b'}');
        if self.close_variant {
            out.push(b'}');
        }
        Ok(())
    }
}

impl ser::SerializeMap for ObjectWriter<'_> {
    type Ok = ();
    type Error = Error;

    fn serialize_key<T: Serialize + ?Sized>(&mut self, key: &T) -> Result<(), Error> {
        self.key = Some(Cow::Owned(map_key_text(key)?));
        Ok(())
    }

    fn serialize_value<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), Error> {
        let key = self
            .key
            .take()
            .expect("serialize_value follows serialize_key");
        self.entry(key, value)
    }

    fn end(self) -> Result<(), Error> {
        self.close()
    }
}

/// A struct's writer: an object, or serde_json's value serializer for the
/// structs serde_json gives meaning by name (`SERDE_JSON_PRIVATE_PREFIX`).
enum StructWriter<'a> {
    Object(ObjectWriter<'a>),
    SerdeJsonPrivate {
        writer: &'a mut StableJson,
        value: <serde_json::value::Serializer as ser::Serializer>::SerializeStruct,
    },
}

/// The name prefix of the structs serde_json's serializers treat specially,
/// such as `$serde_json::private::RawValue`.
const SERDE_JSON_PRIVATE_PREFIX: &str = "$serde_json::private::";

impl ser::SerializeStruct for StructWriter<'_> {
    type Ok = ();
    type Error = Error;

    fn serialize_field<T: Serialize + ?Sized>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), Error> {
        match self {
            Self::Object(object) => object.entry(Cow::Borrowed(key), value),
            Self::SerdeJsonPrivate { value: fields, .. } => fields.serialize_field(key, value),
        }
    }

    fn end(self) -> Result<(), Error> {
        match self {
            Self::Object(object) => object.close(),
            Self::SerdeJsonPrivate { writer, value } => writer.scalar(value.end()),
        }
    }
}

impl ser::SerializeStructVariant for ObjectWriter<'_> {
    type Ok = ();
    type Error = Error;

    fn serialize_field<T: Serialize + ?Sized>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), Error> {
        self.entry(Cow::Borrowed(key), value)
    }

    fn end(self) -> Result<(), Error> {
        self.close()
    }
}

struct ArrayWriter<'a> {
    writer: &'a mut StableJson,
    first: bool,
    close_variant: bool,
}

impl ArrayWriter<'_> {
    fn element<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), Error> {
        if !self.first {
            self.writer.out.push(b',');
        }
        self.first = false;
        value.serialize(&mut *self.writer)
    }

    fn close(self) -> Result<(), Error> {
        self.writer.out.push(b']');
        if self.close_variant {
            self.writer.out.push(b'}');
        }
        Ok(())
    }
}

impl ser::SerializeSeq for ArrayWriter<'_> {
    type Ok = ();
    type Error = Error;

    fn serialize_element<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), Error> {
        self.element(value)
    }

    fn end(self) -> Result<(), Error> {
        self.close()
    }
}

impl ser::SerializeTuple for ArrayWriter<'_> {
    type Ok = ();
    type Error = Error;

    fn serialize_element<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), Error> {
        self.element(value)
    }

    fn end(self) -> Result<(), Error> {
        self.close()
    }
}

impl ser::SerializeTupleStruct for ArrayWriter<'_> {
    type Ok = ();
    type Error = Error;

    fn serialize_field<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), Error> {
        self.element(value)
    }

    fn end(self) -> Result<(), Error> {
        self.close()
    }
}

impl ser::SerializeTupleVariant for ArrayWriter<'_> {
    type Ok = ();
    type Error = Error;

    fn serialize_field<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), Error> {
        self.element(value)
    }

    fn end(self) -> Result<(), Error> {
        self.close()
    }
}

impl<'a> ser::Serializer for &'a mut StableJson {
    type Ok = ();
    type Error = Error;
    type SerializeSeq = ArrayWriter<'a>;
    type SerializeTuple = ArrayWriter<'a>;
    type SerializeTupleStruct = ArrayWriter<'a>;
    type SerializeTupleVariant = ArrayWriter<'a>;
    type SerializeMap = ObjectWriter<'a>;
    type SerializeStruct = StructWriter<'a>;
    type SerializeStructVariant = ObjectWriter<'a>;

    fn serialize_bool(self, v: bool) -> Result<(), Error> {
        self.scalar(serde_json::value::Serializer.serialize_bool(v))
    }

    fn serialize_i8(self, v: i8) -> Result<(), Error> {
        self.scalar(serde_json::value::Serializer.serialize_i8(v))
    }

    fn serialize_i16(self, v: i16) -> Result<(), Error> {
        self.scalar(serde_json::value::Serializer.serialize_i16(v))
    }

    fn serialize_i32(self, v: i32) -> Result<(), Error> {
        self.scalar(serde_json::value::Serializer.serialize_i32(v))
    }

    fn serialize_i64(self, v: i64) -> Result<(), Error> {
        self.scalar(serde_json::value::Serializer.serialize_i64(v))
    }

    fn serialize_i128(self, v: i128) -> Result<(), Error> {
        self.scalar(serde_json::value::Serializer.serialize_i128(v))
    }

    fn serialize_u8(self, v: u8) -> Result<(), Error> {
        self.scalar(serde_json::value::Serializer.serialize_u8(v))
    }

    fn serialize_u16(self, v: u16) -> Result<(), Error> {
        self.scalar(serde_json::value::Serializer.serialize_u16(v))
    }

    fn serialize_u32(self, v: u32) -> Result<(), Error> {
        self.scalar(serde_json::value::Serializer.serialize_u32(v))
    }

    fn serialize_u64(self, v: u64) -> Result<(), Error> {
        self.scalar(serde_json::value::Serializer.serialize_u64(v))
    }

    fn serialize_u128(self, v: u128) -> Result<(), Error> {
        self.scalar(serde_json::value::Serializer.serialize_u128(v))
    }

    fn serialize_f32(self, v: f32) -> Result<(), Error> {
        self.scalar(serde_json::value::Serializer.serialize_f32(v))
    }

    fn serialize_f64(self, v: f64) -> Result<(), Error> {
        self.scalar(serde_json::value::Serializer.serialize_f64(v))
    }

    fn serialize_char(self, v: char) -> Result<(), Error> {
        self.scalar(serde_json::value::Serializer.serialize_char(v))
    }

    fn serialize_str(self, v: &str) -> Result<(), Error> {
        self.string(v)
    }

    fn serialize_bytes(self, v: &[u8]) -> Result<(), Error> {
        self.scalar(serde_json::value::Serializer.serialize_bytes(v))
    }

    fn serialize_none(self) -> Result<(), Error> {
        self.scalar(serde_json::value::Serializer.serialize_none())
    }

    fn serialize_some<T: Serialize + ?Sized>(self, value: &T) -> Result<(), Error> {
        value.serialize(self)
    }

    fn serialize_unit(self) -> Result<(), Error> {
        self.scalar(serde_json::value::Serializer.serialize_unit())
    }

    fn serialize_unit_struct(self, name: &'static str) -> Result<(), Error> {
        self.scalar(serde_json::value::Serializer.serialize_unit_struct(name))
    }

    fn serialize_unit_variant(
        self,
        _name: &'static str,
        _index: u32,
        variant: &'static str,
    ) -> Result<(), Error> {
        self.string(variant)
    }

    fn serialize_newtype_struct<T: Serialize + ?Sized>(
        self,
        _name: &'static str,
        value: &T,
    ) -> Result<(), Error> {
        value.serialize(self)
    }

    fn serialize_newtype_variant<T: Serialize + ?Sized>(
        self,
        _name: &'static str,
        _index: u32,
        variant: &'static str,
        value: &T,
    ) -> Result<(), Error> {
        self.open_variant(variant)?;
        value.serialize(&mut *self)?;
        self.out.push(b'}');
        Ok(())
    }

    fn serialize_seq(self, _len: Option<usize>) -> Result<ArrayWriter<'a>, Error> {
        Ok(self.open_array(false))
    }

    fn serialize_tuple(self, _len: usize) -> Result<ArrayWriter<'a>, Error> {
        Ok(self.open_array(false))
    }

    fn serialize_tuple_struct(
        self,
        _name: &'static str,
        _len: usize,
    ) -> Result<ArrayWriter<'a>, Error> {
        Ok(self.open_array(false))
    }

    fn serialize_tuple_variant(
        self,
        _name: &'static str,
        _index: u32,
        variant: &'static str,
        _len: usize,
    ) -> Result<ArrayWriter<'a>, Error> {
        self.open_variant(variant)?;
        Ok(self.open_array(true))
    }

    fn serialize_map(self, _len: Option<usize>) -> Result<ObjectWriter<'a>, Error> {
        Ok(self.open_object(false))
    }

    fn serialize_struct(self, name: &'static str, len: usize) -> Result<StructWriter<'a>, Error> {
        if name.starts_with(SERDE_JSON_PRIVATE_PREFIX) {
            return Ok(StructWriter::SerdeJsonPrivate {
                value: serde_json::value::Serializer.serialize_struct(name, len)?,
                writer: self,
            });
        }
        Ok(StructWriter::Object(self.open_object(false)))
    }

    fn serialize_struct_variant(
        self,
        _name: &'static str,
        _index: u32,
        variant: &'static str,
        _len: usize,
    ) -> Result<ObjectWriter<'a>, Error> {
        self.open_variant(variant)?;
        Ok(self.open_object(true))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use serde::Serialize;

    use super::stable_json;

    fn assert_matches_value_path<T: Serialize>(value: &T) {
        let expected = serde_json::to_vec(&serde_json::to_value(value).unwrap()).unwrap();
        assert_eq!(
            String::from_utf8(stable_json(value).unwrap()).unwrap(),
            String::from_utf8(expected).unwrap()
        );
    }

    #[derive(Serialize)]
    struct Inner {
        zeta: Option<u8>,
        alpha: f32,
        #[serde(flatten)]
        extra: BTreeMap<String, i64>,
        mid: Shape,
    }

    #[derive(Serialize)]
    #[serde(tag = "kind", rename_all = "snake_case")]
    enum Tagged {
        Plain { zed: bool, after: &'static str },
        Wrapped(Inner),
    }

    #[derive(Serialize)]
    enum Shape {
        Unit,
        New(i32),
        Pair(u64, &'static str),
        Fields { y: char, x: Vec<u8> },
    }

    /// Every serde shape a protocol type can take, and a whole plan, hash the
    /// bytes serde_json's `Value` path would: sorted keys, the last of
    /// duplicate keys, serde_json's number, key and escape text.
    #[test]
    fn stable_json_matches_the_value_path() {
        let extra = BTreeMap::from([("mid".to_string(), 7), ("b\"q\n".to_string(), -1)]);
        let shapes = vec![
            Shape::Unit,
            Shape::New(-3),
            Shape::Pair(u64::MAX, "t\u{1}ab"),
            Shape::Fields {
                y: 'é',
                x: vec![1, 2],
            },
        ];
        assert_matches_value_path(&shapes);
        assert_matches_value_path(&vec![
            Tagged::Plain {
                zed: true,
                after: "",
            },
            Tagged::Wrapped(Inner {
                zeta: None,
                alpha: 0.1,
                extra,
                mid: Shape::New(1),
            }),
        ]);
        assert_matches_value_path(&BTreeMap::from([(3u32, f64::NAN), (12, 1e300)]));
        assert_matches_value_path(&BTreeMap::from([('z', ()), ('a', ())]));
        assert_matches_value_path(&(vec![vec![255u8]], Some(Some(2.5f64)), ()));
        let raw: Box<serde_json::value::RawValue> =
            serde_json::from_str(r#"{"z": [1, {"b": 2, "a": "\u0041"}], "a": null}"#).unwrap();
        assert_matches_value_path(&BTreeMap::from([("raw", &raw)]));
        let plan: crate::Plan =
            serde_json::from_str(include_str!("../../fixtures/exec-rm-recursive.json")).unwrap();
        assert_matches_value_path(&plan);
    }
}
