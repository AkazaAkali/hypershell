//! Filter string values during JSON encoding. No second copy of the record.
use serde::Serialize;
use serde_json::ser::{CharEscape, CompactFormatter, Formatter};
use std::io::{self, Write};

/// Encode one JSONL record, limiting the serialized bytes including the LF.
/// Returns false on overflow. No partial record is exposed on failure.
pub fn encode_line(
    buf: &mut Vec<u8>,
    value: &impl Serialize,
    redact: bool,
    limit: usize,
) -> io::Result<bool> {
    struct Line<'a> {
        buf: &'a mut Vec<u8>,
        limit: usize,
    }
    impl Write for Line<'_> {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if bytes.len() >= self.limit.saturating_sub(self.buf.len()) {
                return Err(io::ErrorKind::InvalidData.into());
            }
            self.buf.extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    buf.clear();
    let out = Line { buf, limit };
    let result = if redact {
        value.serialize(&mut serde_json::Serializer::with_formatter(
            out,
            Redactor::default(),
        ))
    } else {
        serde_json::to_writer(out, value)
    };
    if let Err(e) = result {
        buf.clear();
        if e.io_error_kind() == Some(io::ErrorKind::InvalidData) {
            return Ok(false);
        }
        return Err(e.into());
    }
    buf.push(b'\n');
    Ok(true)
}

#[derive(Default)]
struct Redactor {
    key: bool,
    hide_tail: bool,
}

fn credential_start(text: &str) -> Option<usize> {
    text.match_indices(['=', ':']).find_map(|(i, _)| {
        let prefix = text[..i].trim_end();
        let name = prefix.rsplit(|c: char| !c.is_ascii_alphanumeric()).next()?;
        ["password", "passwd", "token", "cookie", "authorization"]
            .iter()
            .any(|key| name.eq_ignore_ascii_case(key))
            .then_some(i + 1)
    })
}

impl Formatter for Redactor {
    fn begin_object_key<W: ?Sized + Write>(
        &mut self,
        writer: &mut W,
        first: bool,
    ) -> io::Result<()> {
        self.key = true;
        CompactFormatter.begin_object_key(writer, first)
    }

    fn end_object_key<W: ?Sized + Write>(&mut self, _: &mut W) -> io::Result<()> {
        self.key = false;
        Ok(())
    }

    fn write_string_fragment<W: ?Sized + Write>(
        &mut self,
        writer: &mut W,
        text: &str,
    ) -> io::Result<()> {
        if self.hide_tail {
            return Ok(());
        }
        if !self.key {
            if let Some(end) = credential_start(text) {
                // A header or quoted value may span escaped JSON fragments.
                // Keep the prefix, suppress the rest of this field only.
                self.hide_tail = true;
                writer.write_all(&text.as_bytes()[..end])?;
                return writer.write_all(b"***");
            }
        }
        writer.write_all(text.as_bytes())
    }

    fn write_char_escape<W: ?Sized + Write>(
        &mut self,
        writer: &mut W,
        escape: CharEscape,
    ) -> io::Result<()> {
        if self.hide_tail {
            Ok(())
        } else {
            CompactFormatter.write_char_escape(writer, escape)
        }
    }

    fn end_string<W: ?Sized + Write>(&mut self, writer: &mut W) -> io::Result<()> {
        self.hide_tail = false;
        CompactFormatter.end_string(writer)
    }
}
