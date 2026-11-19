//! [`Profile`]: every name an app puts on the wire.

use std::borrow::Cow;
use std::fmt;

/// The longest URL scheme, in bytes.
pub const SCHEME_MAX: usize = 16;
/// The longest text prefix (pairing string, device code), in bytes.
const PREFIX_MAX: usize = 32;
/// The longest byte name (prologue, marker, words context), in bytes.
const BYTES_MAX: usize = 64;
/// The scheme no app may use, nor any scheme starting with it.
const RESERVED_SCHEME: &str = "hardline";

/// The names an app puts on the wire: its pairing URL's scheme, the text
/// prefixes of its pairing strings and device codes, and the byte strings
/// its handshakes and pairing words hash.
///
/// Two apps with different profiles cannot pair with or reach each other.
/// There is no default: build one with [`Profile::builder`], which needs
/// the URL scheme and derives the rest from it. flankr, the first user,
/// uses `Profile::builder().url_scheme("flankr").build()`, which gives
/// `flankr1`, `flankrkey1`, `flankr.link/1`, `flankr.link/static-key` and
/// `flankr.pair.words/1`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Profile {
    /// The pairing URL's scheme, `<s>`.
    pub url_scheme: Cow<'static, str>,
    /// The pairing string's prefix; `<s>1` unless set.
    pub pairing_prefix: Cow<'static, str>,
    /// The device code's prefix; `<s>key1` unless set.
    pub device_code_prefix: Cow<'static, str>,
    /// The handshake prologue, before the mode byte; `<s>.link/1` unless
    /// set.
    pub prologue: Cow<'static, [u8]>,
    /// What marks a static key held outside the handshake library;
    /// `<s>.link/static-key` unless set.
    pub static_marker: Cow<'static, [u8]>,
    /// What the pairing words' hash starts with; `<s>.pair.words/1`
    /// unless set.
    pub words_context: Cow<'static, [u8]>,
}

impl Profile {
    /// A builder with nothing set. [`ProfileBuilder::url_scheme`] is
    /// required.
    pub fn builder() -> ProfileBuilder {
        ProfileBuilder::default()
    }

    /// The handshake prologue for a connection opened with `mode`:
    /// [`prologue`](Self::prologue), then the mode byte.
    pub fn prologue_for(&self, mode: u8) -> Vec<u8> {
        let mut out = self.prologue.to_vec();
        out.push(mode);
        out
    }
}

/// Builds a [`Profile`]; see [`Profile::builder`].
#[derive(Clone, Debug, Default)]
pub struct ProfileBuilder {
    url_scheme: Option<String>,
    pairing_prefix: Option<String>,
    device_code_prefix: Option<String>,
    prologue: Option<Vec<u8>>,
    static_marker: Option<Vec<u8>>,
    words_context: Option<Vec<u8>>,
}

/// Why [`ProfileBuilder::build`] refused.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProfileError {
    /// No URL scheme was set.
    MissingScheme,
    /// The scheme is not 1 to 16 ASCII lowercase letters or digits
    /// starting with a letter.
    BadScheme(String),
    /// The scheme is `hardline` or starts with it, which no app may
    /// register.
    ReservedScheme(String),
    /// A prefix is not 1 to 32 ASCII letters or digits.
    BadPrefix(String),
    /// The pairing prefix and the device-code prefix are equal, or one
    /// starts with the other, so a string could not be told apart.
    PrefixesOverlap,
    /// A byte name (`prologue`, `static_marker`, `words_context`) is empty
    /// or longer than 64 bytes; the field's name.
    BadBytes(&'static str),
}

impl fmt::Display for ProfileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProfileError::MissingScheme => f.write_str("a profile needs a URL scheme"),
            ProfileError::BadScheme(s) => write!(
                f,
                "URL scheme {s:?} is not 1 to {SCHEME_MAX} lowercase ASCII letters or digits \
                 starting with a letter"
            ),
            ProfileError::ReservedScheme(s) => {
                write!(
                    f,
                    "URL scheme {s:?} is reserved: it starts with \"hardline\""
                )
            }
            ProfileError::BadPrefix(s) => {
                write!(
                    f,
                    "prefix {s:?} is not 1 to {PREFIX_MAX} ASCII letters or digits"
                )
            }
            ProfileError::PrefixesOverlap => {
                f.write_str("the pairing and device-code prefixes overlap")
            }
            ProfileError::BadBytes(field) => {
                write!(f, "{field} must be 1 to {BYTES_MAX} bytes")
            }
        }
    }
}

impl std::error::Error for ProfileError {}

impl ProfileBuilder {
    /// The pairing URL's scheme, without `://`. Required.
    pub fn url_scheme(mut self, s: &str) -> Self {
        self.url_scheme = Some(s.to_string());
        self
    }

    /// The pairing string's prefix, in place of `<scheme>1`.
    pub fn pairing_prefix(mut self, s: &str) -> Self {
        self.pairing_prefix = Some(s.to_string());
        self
    }

    /// The device code's prefix, in place of `<scheme>key1`.
    pub fn device_code_prefix(mut self, s: &str) -> Self {
        self.device_code_prefix = Some(s.to_string());
        self
    }

    /// The handshake prologue, in place of `<scheme>.link/1`.
    pub fn prologue(mut self, b: &[u8]) -> Self {
        self.prologue = Some(b.to_vec());
        self
    }

    /// The static-key marker, in place of `<scheme>.link/static-key`.
    pub fn static_marker(mut self, b: &[u8]) -> Self {
        self.static_marker = Some(b.to_vec());
        self
    }

    /// The pairing words' context, in place of `<scheme>.pair.words/1`.
    pub fn words_context(mut self, b: &[u8]) -> Self {
        self.words_context = Some(b.to_vec());
        self
    }

    /// The profile, once every name is valid.
    pub fn build(self) -> Result<Profile, ProfileError> {
        let s = self.url_scheme.ok_or(ProfileError::MissingScheme)?;
        if !valid_scheme(&s) {
            return Err(ProfileError::BadScheme(s));
        }
        if s.starts_with(RESERVED_SCHEME) {
            return Err(ProfileError::ReservedScheme(s));
        }
        let pairing_prefix = self.pairing_prefix.unwrap_or_else(|| format!("{s}1"));
        let device_code_prefix = self
            .device_code_prefix
            .unwrap_or_else(|| format!("{s}key1"));
        for p in [&pairing_prefix, &device_code_prefix] {
            if !valid_prefix(p) {
                return Err(ProfileError::BadPrefix(p.clone()));
            }
        }
        if pairing_prefix.starts_with(device_code_prefix.as_str())
            || device_code_prefix.starts_with(pairing_prefix.as_str())
        {
            return Err(ProfileError::PrefixesOverlap);
        }
        let bytes = |v: Option<Vec<u8>>, suffix: &str, field| {
            let v = v.unwrap_or_else(|| format!("{s}{suffix}").into_bytes());
            if (1..=BYTES_MAX).contains(&v.len()) {
                Ok(Cow::Owned(v))
            } else {
                Err(ProfileError::BadBytes(field))
            }
        };
        Ok(Profile {
            prologue: bytes(self.prologue, ".link/1", "prologue")?,
            static_marker: bytes(self.static_marker, ".link/static-key", "static_marker")?,
            words_context: bytes(self.words_context, ".pair.words/1", "words_context")?,
            pairing_prefix: Cow::Owned(pairing_prefix),
            device_code_prefix: Cow::Owned(device_code_prefix),
            url_scheme: Cow::Owned(s),
        })
    }
}

/// 1 to [`SCHEME_MAX`] ASCII lowercase letters or digits, starting with a
/// letter.
fn valid_scheme(s: &str) -> bool {
    (1..=SCHEME_MAX).contains(&s.len())
        && s.as_bytes()[0].is_ascii_lowercase()
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

/// 1 to 32 ASCII letters or digits: it must survive base58 text around it
/// and a URL fragment.
fn valid_prefix(s: &str) -> bool {
    (1..=PREFIX_MAX).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_flankr_profile_has_today_s_names() {
        let p = Profile::builder().url_scheme("flankr").build().unwrap();
        assert_eq!(p.url_scheme, "flankr");
        assert_eq!(p.pairing_prefix, "flankr1");
        assert_eq!(p.device_code_prefix, "flankrkey1");
        assert_eq!(&*p.prologue, b"flankr.link/1");
        assert_eq!(&*p.static_marker, b"flankr.link/static-key");
        assert_eq!(&*p.words_context, b"flankr.pair.words/1");
        assert_eq!(p.prologue_for(0x02), b"flankr.link/1\x02");
    }

    #[test]
    fn names_derive_from_the_scheme_unless_set() {
        let p = Profile::builder().url_scheme("hltest").build().unwrap();
        assert_eq!(p.pairing_prefix, "hltest1");
        assert_eq!(p.device_code_prefix, "hltestkey1");
        assert_eq!(&*p.words_context, b"hltest.pair.words/1");
        let p = Profile::builder()
            .url_scheme("hltest")
            .pairing_prefix("hlp1")
            .device_code_prefix("hld1")
            .prologue(b"p")
            .static_marker(b"m")
            .words_context(b"w")
            .build()
            .unwrap();
        assert_eq!(
            (
                &*p.pairing_prefix,
                &*p.device_code_prefix,
                &*p.prologue,
                &*p.static_marker,
                &*p.words_context
            ),
            ("hlp1", "hld1", &b"p"[..], &b"m"[..], &b"w"[..])
        );
    }

    #[test]
    fn the_builder_refuses_bad_schemes() {
        assert_eq!(Profile::builder().build(), Err(ProfileError::MissingScheme));
        for reserved in ["hardline", "hardlinex", "hardline2"] {
            assert_eq!(
                Profile::builder().url_scheme(reserved).build(),
                Err(ProfileError::ReservedScheme(reserved.into())),
            );
        }
        let long = "a".repeat(SCHEME_MAX + 1);
        for bad in [
            "", "Hltest", "hl-test", "hl.test", "1hl", "hl test", "hé", &long,
        ] {
            assert_eq!(
                Profile::builder().url_scheme(bad).build(),
                Err(ProfileError::BadScheme(bad.into())),
                "{bad}"
            );
        }
        assert!(
            Profile::builder()
                .url_scheme(&"a".repeat(SCHEME_MAX))
                .build()
                .is_ok()
        );
        // "hard" alone is not reserved.
        assert!(Profile::builder().url_scheme("hard").build().is_ok());
    }

    #[test]
    fn the_builder_refuses_bad_names() {
        let b = || Profile::builder().url_scheme("hltest");
        assert_eq!(
            b().pairing_prefix("a b").build(),
            Err(ProfileError::BadPrefix("a b".into()))
        );
        assert_eq!(
            b().device_code_prefix("").build(),
            Err(ProfileError::BadPrefix("".into()))
        );
        assert_eq!(
            b().pairing_prefix("hl1")
                .device_code_prefix("hl1key")
                .build(),
            Err(ProfileError::PrefixesOverlap)
        );
        assert_eq!(
            b().prologue(b"").build(),
            Err(ProfileError::BadBytes("prologue"))
        );
        assert_eq!(
            b().words_context(&[0; 65]).build(),
            Err(ProfileError::BadBytes("words_context"))
        );
    }
}
