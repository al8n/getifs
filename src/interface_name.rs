use std::{
  borrow::{Borrow, Cow},
  cmp::Ordering,
  ffi::{OsStr, OsString},
  fmt,
  hash::{Hash, Hasher},
};

#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
#[cfg(windows)]
use std::os::windows::ffi::{EncodeWide, OsStrExt, OsStringExt};

use smol_str::SmolStr;

/// A captured operating-system network interface name.
///
/// Valid UTF-8 names are stored inline without heap allocation when short
/// (up to 23 bytes, covering POSIX `IFNAMSIZ`). Non-UTF-8 byte sequences on
/// Unix and ill-formed UTF-16 aliases on Windows retain their exact native
/// encoding so interface enumeration never drops valid interfaces and name
/// lookups round-trip losslessly.
///
/// [`fmt::Display`] formats non-UTF-8 names lossily with the Unicode
/// replacement character for logging and diagnostics. Always pass
/// `&InterfaceName` or `&OsStr` directly to [`crate::interface_by_name`] and
/// [`crate::ifname_to_index`] instead of converting through `Display` or
/// `to_string()`.
#[derive(Clone)]
pub struct InterfaceName {
  inner: NameRepr,
}

#[derive(Clone)]
enum NameRepr {
  /// Valid UTF-8 name, stored inline up to 23 bytes via [`SmolStr`].
  Utf8(SmolStr),
  /// Native non-UTF-8 operating-system name.
  ///
  /// Invariant: never valid UTF-8, so [`NameRepr::Utf8`] and [`NameRepr::Os`]
  /// never represent the same value.
  Os(Box<OsStr>),
}

impl InterfaceName {
  /// Creates an interface name from any operating-system string.
  #[inline]
  pub fn new(name: impl AsRef<OsStr>) -> Self {
    Self::from_os_str(name.as_ref())
  }

  /// Creates an empty interface name without allocating.
  #[inline]
  pub const fn empty() -> Self {
    Self {
      inner: NameRepr::Utf8(SmolStr::new_static("")),
    }
  }

  /// Creates an interface name from a static UTF-8 string without allocating.
  #[inline]
  pub const fn from_static(name: &'static str) -> Self {
    Self {
      inner: NameRepr::Utf8(SmolStr::new_static(name)),
    }
  }

  /// Creates an interface name from raw Unix byte sequence.
  ///
  /// Valid UTF-8 sequences are stored in the inline UTF-8 representation;
  /// invalid UTF-8 sequences preserve their exact raw bytes.
  #[cfg(unix)]
  #[inline]
  pub fn from_bytes(bytes: &[u8]) -> Self {
    match core::str::from_utf8(bytes) {
      Ok(s) => Self {
        inner: NameRepr::Utf8(SmolStr::new(s)),
      },
      Err(_) => Self {
        inner: NameRepr::Os(Box::from(OsStr::from_bytes(bytes))),
      },
    }
  }

  /// Creates an interface name from raw Windows UTF-16 code units.
  ///
  /// Valid UTF-16 sequences are decoded to the inline UTF-8 representation;
  /// sequences with unpaired surrogates preserve their exact UTF-16 code units.
  #[cfg(windows)]
  #[inline]
  pub fn from_wide(units: &[u16]) -> Self {
    match String::from_utf16(units) {
      Ok(s) => Self {
        inner: NameRepr::Utf8(SmolStr::from(s)),
      },
      Err(_) => Self {
        inner: NameRepr::Os(OsString::from_wide(units).into_boxed_os_str()),
      },
    }
  }

  #[inline]
  fn from_os_str(name: &OsStr) -> Self {
    match name.to_str() {
      Some(s) => Self {
        inner: NameRepr::Utf8(SmolStr::new(s)),
      },
      None => Self {
        inner: NameRepr::Os(Box::from(name)),
      },
    }
  }

  /// Returns the interface name as a UTF-8 `&str`, or `None` if it is not
  /// valid UTF-8.
  #[inline]
  pub fn as_str(&self) -> Option<&str> {
    match &self.inner {
      NameRepr::Utf8(s) => Some(s.as_str()),
      NameRepr::Os(_) => None,
    }
  }

  /// Returns the lossless native operating-system string representation.
  #[inline]
  pub fn as_os_str(&self) -> &OsStr {
    match &self.inner {
      NameRepr::Utf8(s) => OsStr::new(s.as_str()),
      NameRepr::Os(os) => os.as_ref(),
    }
  }

  /// Returns the raw byte slice of this Unix interface name.
  #[cfg(unix)]
  #[inline]
  pub fn as_bytes(&self) -> &[u8] {
    self.as_os_str().as_bytes()
  }

  /// Returns an iterator over the raw UTF-16 code units of this Windows
  /// interface name, preserving any unpaired surrogates.
  #[cfg(windows)]
  #[inline]
  pub fn encode_wide(&self) -> EncodeWide<'_> {
    self.as_os_str().encode_wide()
  }

  /// Returns the underlying platform-encoded bytes via
  /// [`OsStr::as_encoded_bytes`].
  #[inline]
  pub fn as_encoded_bytes(&self) -> &[u8] {
    self.as_os_str().as_encoded_bytes()
  }

  /// Converts the name to a UTF-8 string, replacing invalid sequences with
  /// `U+FFFD REPLACEMENT CHARACTER` only when needed.
  #[inline]
  pub fn to_string_lossy(&self) -> Cow<'_, str> {
    match &self.inner {
      NameRepr::Utf8(s) => Cow::Borrowed(s.as_str()),
      NameRepr::Os(os) => os.to_string_lossy(),
    }
  }

  /// Returns `true` if the interface name is empty.
  #[inline]
  pub fn is_empty(&self) -> bool {
    self.as_os_str().is_empty()
  }

  /// Converts this name into an owned [`OsString`].
  #[inline]
  pub fn into_os_string(self) -> OsString {
    match self.inner {
      NameRepr::Utf8(s) => OsString::from(s.as_str()),
      NameRepr::Os(os) => os.into_os_string(),
    }
  }

  /// Converts this name into an owned [`String`] if it is valid UTF-8,
  /// returning `Err(self)` otherwise.
  #[inline]
  pub fn into_string(self) -> Result<String, Self> {
    match self.inner {
      NameRepr::Utf8(s) => Ok(s.into()),
      NameRepr::Os(os) => Err(Self {
        inner: NameRepr::Os(os),
      }),
    }
  }

  /// Converts this name into an owned [`SmolStr`] if it is valid UTF-8,
  /// returning `Err(self)` otherwise.
  #[inline]
  pub fn into_smol_str(self) -> Result<SmolStr, Self> {
    match self.inner {
      NameRepr::Utf8(s) => Ok(s),
      NameRepr::Os(os) => Err(Self {
        inner: NameRepr::Os(os),
      }),
    }
  }
}

impl Default for InterfaceName {
  #[inline]
  fn default() -> Self {
    Self::empty()
  }
}

impl fmt::Debug for InterfaceName {
  #[inline]
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    fmt::Debug::fmt(self.as_os_str(), f)
  }
}

impl fmt::Display for InterfaceName {
  #[inline]
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(&self.to_string_lossy())
  }
}

impl AsRef<OsStr> for InterfaceName {
  #[inline]
  fn as_ref(&self) -> &OsStr {
    self.as_os_str()
  }
}

impl Borrow<OsStr> for InterfaceName {
  #[inline]
  fn borrow(&self) -> &OsStr {
    self.as_os_str()
  }
}

impl PartialEq for InterfaceName {
  #[inline]
  fn eq(&self, other: &Self) -> bool {
    self.as_os_str() == other.as_os_str()
  }
}

impl Eq for InterfaceName {}

impl PartialOrd for InterfaceName {
  #[inline]
  fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
    Some(self.cmp(other))
  }
}

impl Ord for InterfaceName {
  #[inline]
  fn cmp(&self, other: &Self) -> Ordering {
    self.as_os_str().cmp(other.as_os_str())
  }
}

impl Hash for InterfaceName {
  #[inline]
  fn hash<H: Hasher>(&self, state: &mut H) {
    self.as_os_str().hash(state);
  }
}

impl PartialEq<str> for InterfaceName {
  #[inline]
  fn eq(&self, other: &str) -> bool {
    self.as_str() == Some(other)
  }
}

impl PartialEq<InterfaceName> for str {
  #[inline]
  fn eq(&self, other: &InterfaceName) -> bool {
    other.as_str() == Some(self)
  }
}

impl PartialEq<&str> for InterfaceName {
  #[inline]
  fn eq(&self, other: &&str) -> bool {
    self.as_str() == Some(*other)
  }
}

impl PartialEq<InterfaceName> for &str {
  #[inline]
  fn eq(&self, other: &InterfaceName) -> bool {
    other.as_str() == Some(*self)
  }
}

impl PartialEq<String> for InterfaceName {
  #[inline]
  fn eq(&self, other: &String) -> bool {
    self.as_str() == Some(other.as_str())
  }
}

impl PartialEq<InterfaceName> for String {
  #[inline]
  fn eq(&self, other: &InterfaceName) -> bool {
    other.as_str() == Some(self.as_str())
  }
}

impl PartialEq<SmolStr> for InterfaceName {
  #[inline]
  fn eq(&self, other: &SmolStr) -> bool {
    self.as_str() == Some(other.as_str())
  }
}

impl PartialEq<InterfaceName> for SmolStr {
  #[inline]
  fn eq(&self, other: &InterfaceName) -> bool {
    other.as_str() == Some(self.as_str())
  }
}

impl PartialEq<OsStr> for InterfaceName {
  #[inline]
  fn eq(&self, other: &OsStr) -> bool {
    self.as_os_str() == other
  }
}

impl PartialEq<InterfaceName> for OsStr {
  #[inline]
  fn eq(&self, other: &InterfaceName) -> bool {
    self == other.as_os_str()
  }
}

impl PartialEq<&OsStr> for InterfaceName {
  #[inline]
  fn eq(&self, other: &&OsStr) -> bool {
    self.as_os_str() == *other
  }
}

impl PartialEq<InterfaceName> for &OsStr {
  #[inline]
  fn eq(&self, other: &InterfaceName) -> bool {
    *self == other.as_os_str()
  }
}

impl PartialEq<OsString> for InterfaceName {
  #[inline]
  fn eq(&self, other: &OsString) -> bool {
    self.as_os_str() == other.as_os_str()
  }
}

impl PartialEq<InterfaceName> for OsString {
  #[inline]
  fn eq(&self, other: &InterfaceName) -> bool {
    self.as_os_str() == other.as_os_str()
  }
}

impl From<&str> for InterfaceName {
  #[inline]
  fn from(value: &str) -> Self {
    Self {
      inner: NameRepr::Utf8(SmolStr::new(value)),
    }
  }
}

impl From<String> for InterfaceName {
  #[inline]
  fn from(value: String) -> Self {
    Self {
      inner: NameRepr::Utf8(SmolStr::from(value)),
    }
  }
}

impl From<SmolStr> for InterfaceName {
  #[inline]
  fn from(value: SmolStr) -> Self {
    Self {
      inner: NameRepr::Utf8(value),
    }
  }
}

impl From<Cow<'_, str>> for InterfaceName {
  #[inline]
  fn from(value: Cow<'_, str>) -> Self {
    match value {
      Cow::Borrowed(s) => Self::from(s),
      Cow::Owned(s) => Self::from(s),
    }
  }
}

impl From<&OsStr> for InterfaceName {
  #[inline]
  fn from(value: &OsStr) -> Self {
    Self::from_os_str(value)
  }
}

impl From<OsString> for InterfaceName {
  #[inline]
  fn from(value: OsString) -> Self {
    match value.into_string() {
      Ok(s) => Self::from(s),
      Err(os) => Self {
        inner: NameRepr::Os(os.into_boxed_os_str()),
      },
    }
  }
}

impl From<Box<OsStr>> for InterfaceName {
  #[inline]
  fn from(value: Box<OsStr>) -> Self {
    match value.to_str() {
      Some(s) => Self::from(s),
      None => Self {
        inner: NameRepr::Os(value),
      },
    }
  }
}

impl From<Cow<'_, OsStr>> for InterfaceName {
  #[inline]
  fn from(value: Cow<'_, OsStr>) -> Self {
    match value {
      Cow::Borrowed(os) => Self::from(os),
      Cow::Owned(os) => Self::from(os),
    }
  }
}

impl From<InterfaceName> for OsString {
  #[inline]
  fn from(value: InterfaceName) -> Self {
    value.into_os_string()
  }
}

impl TryFrom<InterfaceName> for String {
  type Error = InterfaceName;

  #[inline]
  fn try_from(value: InterfaceName) -> Result<Self, Self::Error> {
    value.into_string()
  }
}

impl TryFrom<InterfaceName> for SmolStr {
  type Error = InterfaceName;

  #[inline]
  fn try_from(value: InterfaceName) -> Result<Self, Self::Error> {
    value.into_smol_str()
  }
}

#[cfg(test)]
mod tests {
  use std::{
    borrow::Cow,
    collections::{hash_map::DefaultHasher, HashMap},
    ffi::{OsStr, OsString},
    hash::{Hash, Hasher},
  };

  use super::InterfaceName;

  fn hash_of<T: Hash + ?Sized>(value: &T) -> u64 {
    let mut hasher = DefaultHasher::new();
    value.hash(&mut hasher);
    hasher.finish()
  }

  #[test]
  fn utf8_round_trips_and_matches_os_str_semantics() {
    let name = InterfaceName::from("eth0");
    assert!(!name.is_empty());
    assert_eq!(name.as_str(), Some("eth0"));
    assert_eq!(name.as_os_str(), OsStr::new("eth0"));
    assert_eq!(name.to_string_lossy(), Cow::Borrowed("eth0"));
    assert_eq!(name.to_string(), "eth0");
    assert_eq!(name, "eth0");
    assert_eq!("eth0", name);
    assert_eq!(&name, "eth0");
    assert_eq!(name, String::from("eth0"));
    assert_eq!(String::from("eth0"), name);
    assert_eq!(name, OsStr::new("eth0"));
    assert_eq!(OsStr::new("eth0"), name);
    assert_eq!(hash_of(&name), hash_of(OsStr::new("eth0")));

    let mut map = HashMap::new();
    map.insert(name.clone(), 42u32);
    assert_eq!(map.get(OsStr::new("eth0")), Some(&42));

    assert_eq!(name.clone().into_string().unwrap(), "eth0");
    assert_eq!(name.clone().into_smol_str().unwrap(), "eth0");
    assert_eq!(OsString::from(name), OsString::from("eth0"));
  }

  #[test]
  fn empty_and_default_match() {
    let empty = InterfaceName::empty();
    assert_eq!(empty, InterfaceName::default());
    assert!(empty.is_empty());
    assert_eq!(empty.as_str(), Some(""));
  }

  #[cfg(unix)]
  #[test]
  fn unix_non_utf8_bytes_are_preserved_losslessly() {
    use std::os::unix::ffi::OsStrExt;

    let raw = b"eth\xff\xfe";
    let name = InterfaceName::from_bytes(raw);
    assert!(!name.is_empty());
    assert_eq!(name.as_str(), None);
    assert_eq!(name.as_bytes(), raw);
    assert_eq!(name.as_os_str(), OsStr::from_bytes(raw));
    assert_eq!(name.to_string_lossy(), "eth\u{FFFD}\u{FFFD}");
    assert_eq!(name.to_string(), "eth\u{FFFD}\u{FFFD}");
    assert_ne!(name, "eth\u{FFFD}\u{FFFD}");
    assert_eq!(name, OsStr::from_bytes(raw));
    assert_eq!(hash_of(&name), hash_of(OsStr::from_bytes(raw)));

    let err = name.clone().into_string().unwrap_err();
    assert_eq!(err, name);
    let err = name.clone().into_smol_str().unwrap_err();
    assert_eq!(err, name);
    assert_eq!(OsString::from(name).as_bytes(), raw);
  }

  #[cfg(windows)]
  #[test]
  fn windows_unpaired_surrogates_are_preserved_losslessly() {
    use std::os::windows::ffi::OsStringExt;

    let raw = [b'e' as u16, b't' as u16, b'h' as u16, 0xD800];
    let name = InterfaceName::from_wide(&raw);
    assert!(!name.is_empty());
    assert_eq!(name.as_str(), None);
    assert_eq!(name.encode_wide().collect::<Vec<u16>>(), raw);
    let expected_os = OsString::from_wide(&raw);
    assert_eq!(name.as_os_str(), expected_os.as_os_str());
    assert_eq!(name.to_string_lossy(), "eth\u{FFFD}");
    assert_ne!(name, "eth\u{FFFD}");
    assert_eq!(hash_of(&name), hash_of(expected_os.as_os_str()));

    let err = name.clone().into_string().unwrap_err();
    assert_eq!(err, name);
    assert_eq!(OsString::from(name), expected_os);
  }
}
