//! The shared [`Reader`] and [`Writer`], the [`wire!`](crate::wire!) macro
//! that declares a fixed-layout message, and the [`Layout`] tables that
//! document every message.
//!
//! A message declared with `wire!` is a struct whose fields are read and
//! written in order. The field kinds are:
//!
//! | Kind | Rust type | Bytes |
//! | --- | --- | --- |
//! | `u8` | `u8` | 1 |
//! | `u16` | `u16`, big-endian | 2 |
//! | `[u8; N]` | `[u8; N]` | N |
//! | `version` | [`Version`]: major, minor, patch | 3 |
//! | `list<u16, count u8>` | `Vec<u16>`: a 1-byte count, then each big-endian | 1 + 2n |
//! | `bytes<len u8>` | `Vec<u8>`: a 1-byte length, then the bytes | 1 + n |
//! | `rest` | `Vec<u8>`: every remaining byte; the last field only | the rest |
//!
//! ```
//! libhardline_proto::wire! {
//!     /// An example message.
//!     pub struct Example {
//!         /// Always 1.
//!         version: u8,
//!         /// A name.
//!         name: bytes<len u8>,
//!     }
//! }
//! let m = Example { version: 1, name: b"ab".to_vec() };
//! let bytes = m.to_bytes().unwrap();
//! assert_eq!(bytes, [1, 2, b'a', b'b']);
//! assert_eq!(Example::from_bytes(&bytes).unwrap(), m);
//! assert_eq!(Example::LAYOUT.fields[1].kind, "bytes<len u8>");
//! ```

use std::fmt;

/// Why bytes could not be read or written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum WireError {
    /// Reading: fewer bytes than the layout needs.
    Truncated,
    /// Reading: bytes left after the last field.
    Trailing,
    /// Writing: a `bytes` or `list` longer than its count or length byte
    /// can say.
    TooLong,
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            WireError::Truncated => "message truncated",
            WireError::Trailing => "trailing bytes after the message",
            WireError::TooLong => "a field is longer than its length byte allows",
        })
    }
}

impl std::error::Error for WireError {}

/// A three-byte version: major, minor, patch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Version {
    /// The first byte.
    pub major: u8,
    /// The second byte.
    pub minor: u8,
    /// The third byte.
    pub patch: u8,
}

/// Reads fields in order from a byte slice.
#[derive(Debug, Clone)]
pub struct Reader<'a> {
    bytes: &'a [u8],
}

impl<'a> Reader<'a> {
    /// A reader at the start of `bytes`.
    pub fn new(bytes: &'a [u8]) -> Self {
        Reader { bytes }
    }

    /// The bytes not yet read.
    pub fn remaining(&self) -> &'a [u8] {
        self.bytes
    }

    /// The next `n` bytes.
    pub fn take(&mut self, n: usize) -> Result<&'a [u8], WireError> {
        if self.bytes.len() < n {
            return Err(WireError::Truncated);
        }
        let (head, tail) = self.bytes.split_at(n);
        self.bytes = tail;
        Ok(head)
    }

    /// A `u8`.
    pub fn u8(&mut self) -> Result<u8, WireError> {
        Ok(self.take(1)?[0])
    }

    /// A big-endian `u16`.
    pub fn u16(&mut self) -> Result<u16, WireError> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    /// `[u8; N]`.
    pub fn array<const N: usize>(&mut self) -> Result<[u8; N], WireError> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    /// A [`Version`]: three bytes.
    pub fn version(&mut self) -> Result<Version, WireError> {
        let [major, minor, patch] = self.array()?;
        Ok(Version {
            major,
            minor,
            patch,
        })
    }

    /// `list<u16, count u8>`: a 1-byte count, then each `u16`.
    pub fn list_u16(&mut self) -> Result<Vec<u16>, WireError> {
        let count = self.u8()?;
        (0..count).map(|_| self.u16()).collect()
    }

    /// `bytes<len u8>`: a 1-byte length, then the bytes.
    pub fn bytes_u8(&mut self) -> Result<&'a [u8], WireError> {
        let len = self.u8()?;
        self.take(usize::from(len))
    }

    /// `rest`: every remaining byte.
    pub fn rest(&mut self) -> &'a [u8] {
        std::mem::take(&mut self.bytes)
    }

    /// Ends the read: [`WireError::Trailing`] if any byte is left.
    pub fn finish(self) -> Result<(), WireError> {
        if self.bytes.is_empty() {
            Ok(())
        } else {
            Err(WireError::Trailing)
        }
    }
}

/// Writes fields in order into a growing buffer.
#[derive(Debug, Clone, Default)]
pub struct Writer {
    out: Vec<u8>,
}

impl Writer {
    /// An empty writer.
    pub fn new() -> Self {
        Writer::default()
    }

    /// The bytes written so far.
    pub fn as_bytes(&self) -> &[u8] {
        &self.out
    }

    /// The bytes written.
    pub fn into_vec(self) -> Vec<u8> {
        self.out
    }

    /// A `u8`.
    pub fn u8(&mut self, v: u8) {
        self.out.push(v);
    }

    /// A big-endian `u16`.
    pub fn u16(&mut self, v: u16) {
        self.out.extend_from_slice(&v.to_be_bytes());
    }

    /// Bytes as they are: `[u8; N]`.
    pub fn array(&mut self, v: &[u8]) {
        self.out.extend_from_slice(v);
    }

    /// A [`Version`]: three bytes.
    pub fn version(&mut self, v: Version) {
        self.out.extend_from_slice(&[v.major, v.minor, v.patch]);
    }

    /// `list<u16, count u8>`; more than 255 items is [`WireError::TooLong`].
    pub fn list_u16(&mut self, v: &[u16]) -> Result<(), WireError> {
        let count = u8::try_from(v.len()).map_err(|_| WireError::TooLong)?;
        self.u8(count);
        for item in v {
            self.u16(*item);
        }
        Ok(())
    }

    /// `bytes<len u8>`; more than 255 bytes is [`WireError::TooLong`].
    pub fn bytes_u8(&mut self, v: &[u8]) -> Result<(), WireError> {
        let len = u8::try_from(v.len()).map_err(|_| WireError::TooLong)?;
        self.u8(len);
        self.array(v);
        Ok(())
    }

    /// `rest`: the bytes as they are, last.
    pub fn rest(&mut self, v: &[u8]) {
        self.array(v);
    }
}

/// One message's layout: what `docs/WIRE.md` and the message's rustdoc
/// show.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Layout {
    /// The message's name.
    pub name: &'static str,
    /// What the message is, from its doc comment.
    pub doc: &'static str,
    /// Its fields, in wire order.
    pub fields: &'static [Field],
}

/// One field of a [`Layout`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Field {
    /// The field's name.
    pub name: &'static str,
    /// Its kind, as the `wire!` macro spells it.
    pub kind: &'static str,
    /// How many bytes it takes.
    pub bytes: &'static str,
    /// What it means, from its doc comment.
    pub meaning: &'static str,
}

/// Collapses runs of whitespace, as doc comments joined line by line
/// leave them.
fn tidy(s: &str) -> String {
    s.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .replace('|', "\\|")
}

impl Layout {
    /// The layout as a Markdown section: a heading, its description, and a
    /// table of field, kind, bytes and meaning.
    pub fn markdown(&self) -> String {
        let mut out = format!("## {}\n\n", self.name);
        let doc = tidy(self.doc);
        if !doc.is_empty() {
            out.push_str(&doc);
            out.push_str("\n\n");
        }
        out.push_str("| Field | Kind | Bytes | Meaning |\n| --- | --- | --- | --- |\n");
        for f in self.fields {
            out.push_str(&format!(
                "| `{}` | `{}` | {} | {} |\n",
                f.name,
                f.kind,
                f.bytes,
                tidy(f.meaning)
            ));
        }
        out
    }
}

/// Every layout in `layouts` as one Markdown document, as `docs/WIRE.md`
/// holds it.
pub fn markdown(layouts: &[Layout]) -> String {
    let mut out = String::from(
        "# Wire format\n\n\
         Generated from each message's `LAYOUT` by `cargo test -p libhardline-proto`; \
         `UPDATE=1 cargo test -p libhardline-proto` rewrites it. Do not edit by hand.\n\n\
         Integers are big-endian. A message is refused if it is truncated or has bytes \
         after its last field.\n",
    );
    for layout in layouts {
        out.push('\n');
        out.push_str(&layout.markdown());
    }
    out
}

/// Declares a fixed-layout message: the struct, `encode`, `decode`,
/// `to_bytes`, `from_bytes` and a `LAYOUT` constant. See the [module
/// header](mod@crate::wire) for the field kinds.
///
/// The struct and each field take doc comments only; they become the
/// layout's description and meanings, and the struct's rustdoc carries its
/// table. Every field is `pub`. `rest` may only be the last field.
#[macro_export]
macro_rules! wire {
    // One field at a time, into `[{ [docs] name (tag) (kind) (bytes) } ...]`.
    (@munch $attrs:tt $vis:vis $name:ident [$($acc:tt)*]
        $(#[doc = $doc:literal])* $f:ident : u8 $(, $($rest:tt)*)?) => {
        $crate::wire!(@munch $attrs $vis $name
            [$($acc)* { [$($doc),*] $f (u8) ("u8") ("1") }] $($($rest)*)?);
    };
    (@munch $attrs:tt $vis:vis $name:ident [$($acc:tt)*]
        $(#[doc = $doc:literal])* $f:ident : u16 $(, $($rest:tt)*)?) => {
        $crate::wire!(@munch $attrs $vis $name
            [$($acc)* { [$($doc),*] $f (u16) ("u16") ("2") }] $($($rest)*)?);
    };
    (@munch $attrs:tt $vis:vis $name:ident [$($acc:tt)*]
        $(#[doc = $doc:literal])* $f:ident : [u8; $n:literal] $(, $($rest:tt)*)?) => {
        $crate::wire!(@munch $attrs $vis $name
            [$($acc)* { [$($doc),*] $f (array $n) ("[u8; ", stringify!($n), "]") (stringify!($n)) }]
            $($($rest)*)?);
    };
    (@munch $attrs:tt $vis:vis $name:ident [$($acc:tt)*]
        $(#[doc = $doc:literal])* $f:ident : version $(, $($rest:tt)*)?) => {
        $crate::wire!(@munch $attrs $vis $name
            [$($acc)* { [$($doc),*] $f (version) ("version") ("3") }] $($($rest)*)?);
    };
    (@munch $attrs:tt $vis:vis $name:ident [$($acc:tt)*]
        $(#[doc = $doc:literal])* $f:ident : list<u16, count u8> $(, $($rest:tt)*)?) => {
        $crate::wire!(@munch $attrs $vis $name
            [$($acc)* { [$($doc),*] $f (list) ("list<u16, count u8>") ("1 + 2n") }]
            $($($rest)*)?);
    };
    (@munch $attrs:tt $vis:vis $name:ident [$($acc:tt)*]
        $(#[doc = $doc:literal])* $f:ident : bytes<len u8> $(, $($rest:tt)*)?) => {
        $crate::wire!(@munch $attrs $vis $name
            [$($acc)* { [$($doc),*] $f (bytes) ("bytes<len u8>") ("1 + n") }] $($($rest)*)?);
    };
    (@munch $attrs:tt $vis:vis $name:ident [$($acc:tt)*]
        $(#[doc = $doc:literal])* $f:ident : rest $(,)?) => {
        $crate::wire!(@munch $attrs $vis $name
            [$($acc)* { [$($doc),*] $f (rest) ("rest") ("the rest") }]);
    };
    // Every field read: the struct and its functions.
    (@munch [$($sdoc:literal),*] $vis:vis $name:ident
        [$({ [$($doc:literal),*] $f:ident ($($tag:tt)*) ($($kind:tt)*) ($($bytes:tt)*) })*]) => {
        $(#[doc = $sdoc])*
        #[doc = ""]
        #[doc = "| Field | Kind | Bytes | Meaning |"]
        #[doc = "| --- | --- | --- | --- |"]
        $(#[doc = concat!("| `", stringify!($f), "` | `", $($kind)*, "` | ", $($bytes)*, " | ",
            $($doc, " ",)* "|")])*
        #[derive(Debug, Clone, PartialEq, Eq)]
        $vis struct $name {
            $($(#[doc = $doc])* pub $f: $crate::__wire_ty!($($tag)*),)*
        }

        impl $name {
            /// This message's layout, field by field.
            pub const LAYOUT: $crate::wire::Layout = $crate::wire::Layout {
                name: stringify!($name),
                doc: concat!($($sdoc, " ",)* ""),
                fields: &[$($crate::wire::Field {
                    name: stringify!($f),
                    kind: concat!($($kind)*),
                    bytes: concat!($($bytes)*),
                    meaning: concat!($($doc, " ",)* ""),
                },)*],
            };

            /// Writes the fields in order.
            pub fn encode(&self, w: &mut $crate::wire::Writer)
                -> ::core::result::Result<(), $crate::wire::WireError> {
                $($crate::__wire_put!(w, &self.$f, $($tag)*);)*
                Ok(())
            }

            /// Reads the fields in order; bytes after them are left in `r`.
            pub fn decode(r: &mut $crate::wire::Reader<'_>)
                -> ::core::result::Result<Self, $crate::wire::WireError> {
                Ok($name { $($f: $crate::__wire_get!(r, $($tag)*),)* })
            }

            /// The message's bytes.
            pub fn to_bytes(&self)
                -> ::core::result::Result<::std::vec::Vec<u8>, $crate::wire::WireError> {
                let mut w = $crate::wire::Writer::new();
                self.encode(&mut w)?;
                Ok(w.into_vec())
            }

            /// Reads a whole message; trailing bytes are
            /// [`WireError::Trailing`]($crate::wire::WireError::Trailing).
            pub fn from_bytes(bytes: &[u8])
                -> ::core::result::Result<Self, $crate::wire::WireError> {
                let mut r = $crate::wire::Reader::new(bytes);
                let m = Self::decode(&mut r)?;
                r.finish()?;
                Ok(m)
            }
        }
    };
    // The entry point.
    (
        $(#[doc = $sdoc:literal])*
        $vis:vis struct $name:ident { $($body:tt)* }
    ) => {
        $crate::wire!(@munch [$($sdoc),*] $vis $name [] $($body)*);
    };
}

/// The Rust type of a `wire!` field kind.
#[doc(hidden)]
#[macro_export]
macro_rules! __wire_ty {
    (u8) => { u8 };
    (u16) => { u16 };
    (array $n:literal) => { [u8; $n] };
    (version) => { $crate::wire::Version };
    (list) => { ::std::vec::Vec<u16> };
    (bytes) => { ::std::vec::Vec<u8> };
    (rest) => { ::std::vec::Vec<u8> };
}

/// Writes one `wire!` field.
#[doc(hidden)]
#[macro_export]
macro_rules! __wire_put {
    ($w:ident, $v:expr, u8) => {
        $w.u8(*$v)
    };
    ($w:ident, $v:expr, u16) => {
        $w.u16(*$v)
    };
    ($w:ident, $v:expr, array $n:literal) => {
        $w.array(&$v[..])
    };
    ($w:ident, $v:expr, version) => {
        $w.version(*$v)
    };
    ($w:ident, $v:expr, list) => {
        $w.list_u16($v)?
    };
    ($w:ident, $v:expr, bytes) => {
        $w.bytes_u8($v)?
    };
    ($w:ident, $v:expr, rest) => {
        $w.rest($v)
    };
}

/// Reads one `wire!` field.
#[doc(hidden)]
#[macro_export]
macro_rules! __wire_get {
    ($r:ident, u8) => {
        $r.u8()?
    };
    ($r:ident, u16) => {
        $r.u16()?
    };
    ($r:ident, array $n:literal) => {
        $r.array::<$n>()?
    };
    ($r:ident, version) => {
        $r.version()?
    };
    ($r:ident, list) => {
        $r.list_u16()?
    };
    ($r:ident, bytes) => {
        $r.bytes_u8()?.to_vec()
    };
    ($r:ident, rest) => {
        $r.rest().to_vec()
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    crate::wire! {
        /// Every field kind, for the tests.
        pub struct AllKinds {
            /// A byte.
            a: u8,
            /// Two bytes.
            b: u16,
            /// Four bytes.
            c: [u8; 4],
            /// A version.
            v: version,
            /// A list.
            l: list<u16, count u8>,
            /// Bytes.
            n: bytes<len u8>,
            /// The rest.
            r: rest,
        }
    }

    fn sample() -> AllKinds {
        AllKinds {
            a: 1,
            b: 0x0203,
            c: [4, 5, 6, 7],
            v: Version {
                major: 8,
                minor: 9,
                patch: 10,
            },
            l: vec![0x0B0C, 0x0D0E],
            n: b"xy".to_vec(),
            r: b"tail".to_vec(),
        }
    }

    #[test]
    fn every_kind_round_trips_in_order() {
        let m = sample();
        let bytes = m.to_bytes().unwrap();
        assert_eq!(
            bytes,
            [
                1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 2, 0x0B, 0x0C, 0x0D, 0x0E, 2, b'x', b'y', b't',
                b'a', b'i', b'l'
            ]
        );
        assert_eq!(AllKinds::from_bytes(&bytes).unwrap(), m);
        // `rest` takes anything, so only the earlier fields can be short.
        for cut in 0..18 {
            assert_eq!(
                AllKinds::from_bytes(&bytes[..cut]),
                Err(WireError::Truncated),
                "{cut}"
            );
        }
    }

    #[test]
    fn the_writer_refuses_counts_past_a_byte() {
        let mut m = sample();
        m.n = vec![0; 256];
        assert_eq!(m.to_bytes(), Err(WireError::TooLong));
        m.n = vec![0; 255];
        assert!(m.to_bytes().is_ok());
        m.l = vec![0; 256];
        assert_eq!(m.to_bytes(), Err(WireError::TooLong));
    }

    #[test]
    fn the_reader_refuses_trailing_bytes() {
        crate::wire! {
            /// Two bytes.
            struct Two {
                /// One.
                a: u8,
                /// Two.
                b: u8,
            }
        }
        assert_eq!(Two::from_bytes(&[1, 2]), Ok(Two { a: 1, b: 2 }));
        assert_eq!(Two::from_bytes(&[1, 2, 3]), Err(WireError::Trailing));
        let mut r = Reader::new(&[1, 2, 3]);
        assert_eq!(Two::decode(&mut r), Ok(Two { a: 1, b: 2 }));
        assert_eq!(r.remaining(), [3]);
        assert_eq!(Two { a: 1, b: 2 }.to_bytes(), Ok(vec![1, 2]));
        assert_eq!(Two::LAYOUT.fields.len(), 2);
    }

    #[test]
    fn the_layout_names_each_field() {
        let l = AllKinds::LAYOUT;
        assert_eq!(l.name, "AllKinds");
        let kinds: Vec<_> = l.fields.iter().map(|f| (f.name, f.kind, f.bytes)).collect();
        assert_eq!(
            kinds,
            [
                ("a", "u8", "1"),
                ("b", "u16", "2"),
                ("c", "[u8; 4]", "4"),
                ("v", "version", "3"),
                ("l", "list<u16, count u8>", "1 + 2n"),
                ("n", "bytes<len u8>", "1 + n"),
                ("r", "rest", "the rest"),
            ]
        );
        let md = l.markdown();
        assert!(md.starts_with("## AllKinds\n\nEvery field kind, for the tests.\n\n"));
        assert!(md.contains("| `l` | `list<u16, count u8>` | 1 + 2n | A list. |\n"));
    }
}
