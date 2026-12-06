//! A readable export of journal entries as JSON Lines.
//!
//! The export is for people and for debugging. It is not normative: it is
//! never signed, never hashed and never read back in place of the signed
//! bytes, and its layout may change without notice.
//!
//! Each verified entry becomes one line, a JSON object with the header
//! fields, the name of the kind, and the body. Byte strings are written as
//! strings of the form `h'…'` in hexadecimal. Content defined by the state
//! model is written structurally: maps become objects whose integer keys
//! are written as decimal strings.

use std::io::{self, Write};

use pas_model::EffectClass;

use crate::cbor::{self, Decoder, Kind as Item};
use crate::entry::{Body, Kind, Sealed};

/// The name of a kind in the export.
pub const fn kind_name(kind: Kind) -> &'static str {
    match kind {
        Kind::Message => "message",
        Kind::ActionIntent => "action_intent",
        Kind::ActionResult => "action_result",
        Kind::MemoryFact => "memory_fact",
        Kind::Grant => "grant",
        Kind::LeaseTransfer => "lease_transfer",
        Kind::Checkpoint => "checkpoint",
        Kind::SchemaDeclaration => "schema_declaration",
    }
}

/// The name of an effect class in the export.
pub const fn class_name(class: EffectClass) -> &'static str {
    match class {
        EffectClass::PureRead => "pure_read",
        EffectClass::Idempotent => "idempotent",
        EffectClass::Compensable => "compensable",
        EffectClass::AtMostOnce => "at_most_once",
    }
}

/// Writes one verified entry as one line of JSON, ending in a newline.
pub fn write_entry<W: Write>(out: &mut W, sealed: &Sealed<'_>) -> io::Result<()> {
    let header = &sealed.entry.header;
    write!(out, "{{\"seq\":{},\"journal\":", header.seq)?;
    hex(out, &header.journal.0)?;
    out.write_all(b",\"prev\":")?;
    hex(out, &header.prev.0)?;
    write!(
        out,
        ",\"epoch\":{},\"at\":{},\"kind\":\"{}\",\"writer\":",
        header.epoch,
        header.at.0,
        kind_name(sealed.entry.kind())
    )?;
    hex(out, &sealed.writer)?;
    out.write_all(b",\"digest\":")?;
    hex(out, &sealed.digest.0)?;
    out.write_all(b",\"body\":{")?;

    match sealed.entry.body {
        Body::Message(content) | Body::MemoryFact(content) | Body::Grant(content) => {
            out.write_all(b"\"content\":")?;
            content_json(out, content)?;
        }
        Body::ActionIntent { key, class, call } => {
            out.write_all(b"\"key\":")?;
            hex(out, &key.0)?;
            write!(out, ",\"class\":\"{}\",\"call\":", class_name(class))?;
            content_json(out, call)?;
        }
        Body::ActionResult {
            key,
            intent,
            intent_digest,
            result,
        } => {
            out.write_all(b"\"key\":")?;
            hex(out, &key.0)?;
            write!(out, ",\"intent\":{intent},\"intent_digest\":")?;
            hex(out, &intent_digest.0)?;
            out.write_all(b",\"result\":")?;
            content_json(out, result)?;
        }
        Body::LeaseTransfer { to, epoch } => {
            out.write_all(b"\"to\":")?;
            hex(out, &to)?;
            write!(out, ",\"epoch\":{epoch}")?;
        }
        Body::CertifiedTransfer {
            to,
            epoch,
            certificate,
        } => {
            out.write_all(b"\"to\":")?;
            hex(out, &to)?;
            write!(out, ",\"epoch\":{epoch},\"certificate\":")?;
            hex(out, certificate)?;
        }
        Body::Checkpoint { state } => {
            out.write_all(b"\"state\":")?;
            hex(out, &state.0)?;
        }
        Body::SchemaDeclaration { model } => write!(out, "\"model\":{model}")?,
    }
    out.write_all(b"}}\n")
}

/// Writes one deterministically encoded data item as JSON.
fn content_json<W: Write>(out: &mut W, content: &[u8]) -> io::Result<()> {
    let mut decoder = Decoder::new(content);
    item(out, &mut decoder).and_then(|()| decoder.end().map_err(invalid))
}

fn invalid(error: cbor::Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

fn item<W: Write>(out: &mut W, d: &mut Decoder<'_>) -> io::Result<()> {
    match d.peek().map_err(invalid)? {
        Item::Unsigned => write!(out, "{}", d.u64().map_err(invalid)?),
        Item::Negative => write!(out, "{}", d.i64().map_err(invalid)?),
        Item::Bytes => hex(out, d.bytes().map_err(invalid)?),
        Item::Text => string(out, d.str().map_err(invalid)?),
        Item::Bool => write!(out, "{}", d.bool().map_err(invalid)?),
        Item::Null => {
            d.null().map_err(invalid)?;
            out.write_all(b"null")
        }
        Item::Array => {
            let count = d.array().map_err(invalid)?;
            out.write_all(b"[")?;
            for index in 0..count {
                if index > 0 {
                    out.write_all(b",")?;
                }
                item(out, d)?;
            }
            out.write_all(b"]")
        }
        Item::Map => {
            let count = d.map().map_err(invalid)?;
            out.write_all(b"{")?;
            for index in 0..count {
                if index > 0 {
                    out.write_all(b",")?;
                }
                match d.peek().map_err(invalid)? {
                    Item::Unsigned => write!(out, "\"{}\"", d.u64().map_err(invalid)?)?,
                    Item::Negative => write!(out, "\"{}\"", d.i64().map_err(invalid)?)?,
                    _ => string(out, d.str().map_err(invalid)?)?,
                }
                out.write_all(b":")?;
                item(out, d)?;
            }
            out.write_all(b"}")
        }
    }
}

/// Writes a byte string as the JSON string `"h'…'"`.
fn hex<W: Write>(out: &mut W, bytes: &[u8]) -> io::Result<()> {
    out.write_all(b"\"h'")?;
    for byte in bytes {
        write!(out, "{byte:02x}")?;
    }
    out.write_all(b"'\"")
}

/// Writes a JSON string.
fn string<W: Write>(out: &mut W, text: &str) -> io::Result<()> {
    out.write_all(b"\"")?;
    for character in text.chars() {
        match character {
            '"' => out.write_all(b"\\\"")?,
            '\\' => out.write_all(b"\\\\")?,
            '\n' => out.write_all(b"\\n")?,
            '\r' => out.write_all(b"\\r")?,
            '\t' => out.write_all(b"\\t")?,
            control if control < '\u{20}' => write!(out, "\\u{:04x}", control as u32)?,
            other => write!(out, "{other}")?,
        }
    }
    out.write_all(b"\"")
}
