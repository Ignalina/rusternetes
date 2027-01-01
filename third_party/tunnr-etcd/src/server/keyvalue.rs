//! etcd's `mvccpb.KeyValue` over the store's shared bytes.
//!
//! prost would generate it with owned `Vec<u8>` (or `Bytes`) fields, so every
//! key and value in a range answer, a put's `prev_kv` and a watch event would
//! be copied out of the store first. This one holds the store's `Arc<[u8]>`
//! handles, and its encoder writes them straight into the response buffer:
//! the only copy is the one onto the wire. Decoding (the client side) copies
//! into fresh handles, as any decoder must.

use std::sync::{Arc, LazyLock};

use prost::bytes::{Buf, BufMut};
use prost::encoding::{self, DecodeContext, WireType};
use prost::DecodeError;

/// The empty key or value, shared (`keys_only` answers, delete events).
static EMPTY: LazyLock<Arc<[u8]>> = LazyLock::new(|| Arc::from(&[][..]));

pub(crate) fn empty() -> Arc<[u8]> {
    EMPTY.clone()
}

#[derive(Clone, PartialEq, Eq)]
pub struct KeyValue {
    pub key: Arc<[u8]>,
    pub create_revision: i64,
    pub mod_revision: i64,
    pub version: i64,
    pub value: Arc<[u8]>,
    pub lease: i64,
}

impl Default for KeyValue {
    fn default() -> Self {
        KeyValue {
            key: empty(),
            create_revision: 0,
            mod_revision: 0,
            version: 0,
            value: empty(),
            lease: 0,
        }
    }
}

impl std::fmt::Debug for KeyValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyValue")
            .field("key", &String::from_utf8_lossy(&self.key))
            .field("create_revision", &self.create_revision)
            .field("mod_revision", &self.mod_revision)
            .field("version", &self.version)
            .field("value_len", &self.value.len())
            .field("lease", &self.lease)
            .finish()
    }
}

fn bytes_len(tag: u32, b: &[u8]) -> usize {
    if b.is_empty() {
        0
    } else {
        encoding::key_len(tag) + encoding::encoded_len_varint(b.len() as u64) + b.len()
    }
}

fn put_bytes(tag: u32, b: &[u8], buf: &mut impl BufMut) {
    if !b.is_empty() {
        encoding::encode_key(tag, WireType::LengthDelimited, buf);
        encoding::encode_varint(b.len() as u64, buf);
        buf.put_slice(b);
    }
}

fn int_len(tag: u32, v: i64) -> usize {
    if v == 0 {
        0
    } else {
        encoding::int64::encoded_len(tag, &v)
    }
}

fn put_int(tag: u32, v: i64, buf: &mut impl BufMut) {
    if v != 0 {
        encoding::int64::encode(tag, &v, buf);
    }
}

fn merge_bytes(
    wire_type: WireType,
    into: &mut Arc<[u8]>,
    buf: &mut impl Buf,
    ctx: DecodeContext,
) -> Result<(), DecodeError> {
    let mut v: Vec<u8> = Vec::new();
    encoding::bytes::merge(wire_type, &mut v, buf, ctx)?;
    *into = if v.is_empty() { empty() } else { v.into() };
    Ok(())
}

impl prost::Message for KeyValue {
    fn encode_raw(&self, buf: &mut impl BufMut) {
        put_bytes(1, &self.key, buf);
        put_int(2, self.create_revision, buf);
        put_int(3, self.mod_revision, buf);
        put_int(4, self.version, buf);
        put_bytes(5, &self.value, buf);
        put_int(6, self.lease, buf);
    }

    fn merge_field(
        &mut self,
        tag: u32,
        wire_type: WireType,
        buf: &mut impl Buf,
        ctx: DecodeContext,
    ) -> Result<(), DecodeError> {
        match tag {
            1 => merge_bytes(wire_type, &mut self.key, buf, ctx),
            2 => encoding::int64::merge(wire_type, &mut self.create_revision, buf, ctx),
            3 => encoding::int64::merge(wire_type, &mut self.mod_revision, buf, ctx),
            4 => encoding::int64::merge(wire_type, &mut self.version, buf, ctx),
            5 => merge_bytes(wire_type, &mut self.value, buf, ctx),
            6 => encoding::int64::merge(wire_type, &mut self.lease, buf, ctx),
            _ => encoding::skip_field(wire_type, tag, buf, ctx),
        }
    }

    fn encoded_len(&self) -> usize {
        bytes_len(1, &self.key)
            + int_len(2, self.create_revision)
            + int_len(3, self.mod_revision)
            + int_len(4, self.version)
            + bytes_len(5, &self.value)
            + int_len(6, self.lease)
    }

    fn clear(&mut self) {
        *self = KeyValue::default();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use prost::Message;

    /// The same bytes on the wire as prost's own generated message.
    #[derive(Clone, PartialEq, prost::Message)]
    struct Generated {
        #[prost(bytes = "vec", tag = "1")]
        key: Vec<u8>,
        #[prost(int64, tag = "2")]
        create_revision: i64,
        #[prost(int64, tag = "3")]
        mod_revision: i64,
        #[prost(int64, tag = "4")]
        version: i64,
        #[prost(bytes = "vec", tag = "5")]
        value: Vec<u8>,
        #[prost(int64, tag = "6")]
        lease: i64,
    }

    #[test]
    fn wire_format_matches_prost() {
        let cases = [
            (
                b"/registry/pods/a".to_vec(),
                3,
                7,
                2,
                b"\x00\xffv".to_vec(),
                9,
            ),
            (b"k".to_vec(), 0, 0, 0, Vec::new(), 0),
            (Vec::new(), -1, i64::MAX, 1, vec![7; 300], -5),
        ];
        for (k, c, m, v, val, l) in cases {
            let ours = KeyValue {
                key: k.clone().into(),
                create_revision: c,
                mod_revision: m,
                version: v,
                value: val.clone().into(),
                lease: l,
            };
            let theirs = Generated {
                key: k,
                create_revision: c,
                mod_revision: m,
                version: v,
                value: val,
                lease: l,
            };
            let wire = ours.encode_to_vec();
            assert_eq!(wire, theirs.encode_to_vec());
            assert_eq!(ours.encoded_len(), wire.len());
            assert_eq!(KeyValue::decode(wire.as_slice()).unwrap(), ours);
            assert_eq!(Generated::decode(wire.as_slice()).unwrap(), theirs);
        }
    }
}
