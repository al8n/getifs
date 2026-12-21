use std::{
  borrow::{Borrow, Cow},
  cmp::Ordering,
  ffi::{OsStr, OsString},
  fmt,
  hash::{Hash, Hasher},
};

#[cfg(unix)]
use std::os::unix::ffi::{OsStrExt, OsStringExt};
#[cfg(windows)]
use std::os::windows::ffi::{EncodeWide, OsStrExt, OsStringExt};

#[cfg(unix)]
use packvec::Bytes;
use packvec::Utf8Bytes;

/// A captured operating-system network interface name.
///
/// Valid UTF-8 names are stored inline without heap allocation via
/// [`Utf8Bytes`] (up to 31 bytes on 64-bit targets and 15 bytes on 32-bit
/// targets, covering POSIX `IFNAMSIZ`). Non-UTF-8 byte sequences on Unix are
/// likewise stored inline via [`packvec::Bytes`], while ill-formed UTF-16
/// aliases on Windows retain their exact native `OsStr` encoding so interface
/// enumeration never drops valid interfaces and name lookups round-trip
/// losslessly.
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
  /// Valid UTF-8 name, stored inline when short via [`Utf8Bytes`].
  Utf8(Utf8Bytes),
  /// Non-UTF-8 Unix interface name, stored inline when short via
  /// [`packvec::Bytes`].
  ///
  /// Invariant: never valid UTF-8, so [`NameRepr::Utf8`] and
  /// [`NameRepr::Bytes`] never represent the same value.
  #[cfg(unix)]
  Bytes(Bytes),
  /// Ill-formed Windows UTF-16 interface alias (contains unpaired surrogates).
  ///
  /// Invariant: never valid UTF-8, so [`NameRepr::Utf8`] and [`NameRepr::Os`]
  /// never represent the same value.
  #[cfg(windows)]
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
      inner: NameRepr::Utf8(Utf8Bytes::new()),
    }
  }

  /// Creates an interface name from a static UTF-8 string without copying or
  /// allocating.
  #[inline]
  pub const fn from_static(name: &'static str) -> Self {
    Self {
      inner: NameRepr::Utf8(Utf8Bytes::from_static(name)),
    }
  }

  /// Creates an interface name from raw Unix bytes.
  ///
  /// Valid UTF-8 sequences use [`Utf8Bytes`]; invalid UTF-8 sequences preserve
  /// their exact raw bytes inline via [`packvec::Bytes`].
  #[cfg(unix)]
  #[inline]
  pub fn from_bytes(bytes: &[u8]) -> Self {
    match core::str::from_utf8(bytes) {
      Ok(s) => Self {
        inner: NameRepr::Utf8(Utf8Bytes::copy_from_str(s)),
      },
      Err(_) => Self {
        inner: NameRepr::Bytes(Bytes::copy_from_slice(bytes)),
      },
    }
  }

  /// Creates an interface name from raw Windows UTF-16 code units.
  ///
  /// Valid UTF-16 sequences are decoded to [`Utf8Bytes`]; sequences with
  /// unpaired surrogates preserve their exact UTF-16 code units.
  #[cfg(windows)]
  #[inline]
  pub fn from_wide(units: &[u16]) -> Self {
    match String::from_utf16(units) {
      Ok(s) => Self {
        inner: NameRepr::Utf8(Utf8Bytes::from(s)),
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
        inner: NameRepr::Utf8(Utf8Bytes::copy_from_str(s)),
      },
      None => {
        #[cfg(unix)]
        {
          Self {
            inner: NameRepr::Bytes(Bytes::copy_from_slice(name.as_bytes())),
          }
        }
        #[cfg(windows)]
        {
          Self {
            inner: NameRepr::Os(Box::from(name)),
          }
        }
      }
    }
  }

  /// Returns the interface name as a UTF-8 `&str`, or `None` if it is not
  /// valid UTF-8.
  #[inline]
  pub fn as_str(&self) -> Option<&str> {
    match &self.inner {
      NameRepr::Utf8(s) => Some(s.as_str()),
      #[cfg(unix)]
      NameRepr::Bytes(_) => None,
      #[cfg(windows)]
      NameRepr::Os(_) => None,
    }
  }

  /// Returns the lossless native operating-system string representation.
  #[inline]
  pub fn as_os_str(&self) -> &OsStr {
    match &self.inner {
      NameRepr::Utf8(s) => OsStr::new(s.as_str()),
      #[cfg(unix)]
      NameRepr::Bytes(bytes) => OsStr::from_bytes(bytes.as_slice()),
      #[cfg(windows)]
      NameRepr::Os(os) => os.as_ref(),
    }
  }

  /// Returns the raw byte slice of this Unix interface name.
  #[cfg(unix)]
  #[inline]
  pub fn as_bytes(&self) -> &[u8] {
    match &self.inner {
      NameRepr::Utf8(s) => s.as_str().as_bytes(),
      NameRepr::Bytes(bytes) => bytes.as_slice(),
    }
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
      #[cfg(unix)]
      NameRepr::Bytes(bytes) => String::from_utf8_lossy(bytes.as_slice()),
      #[cfg(windows)]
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
      NameRepr::Utf8(s) => OsString::from(String::from(s)),
      #[cfg(unix)]
      NameRepr::Bytes(bytes) => OsString::from_vec(Vec::from(bytes)),
      #[cfg(windows)]
      NameRepr::Os(os) => os.into_os_string(),
    }
  }

  /// Converts this name into an owned [`String`] if it is valid UTF-8,
  /// returning `Err(self)` otherwise.
  #[inline]
  pub fn into_string(self) -> Result<String, Self> {
    match self.inner {
      NameRepr::Utf8(s) => Ok(String::from(s)),
      other => Err(Self { inner: other }),
    }
  }

  /// Converts this name into a [`Utf8Bytes`] handle if it is valid UTF-8,
  /// returning `Err(self)` otherwise.
  #[inline]
  pub fn into_utf8_bytes(self) -> Result<Utf8Bytes, Self> {
    match self.inner {
      NameRepr::Utf8(s) => Ok(s),
      other => Err(Self { inner: other }),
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

impl PartialEq<Utf8Bytes> for InterfaceName {
  #[inline]
  fn eq(&self, other: &Utf8Bytes) -> bool {
    self.as_str() == Some(other.as_str())
  }
}

impl PartialEq<InterfaceName> for Utf8Bytes {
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
      inner: NameRepr::Utf8(Utf8Bytes::copy_from_str(value)),
    }
  }
}

impl From<String> for InterfaceName {
  #[inline]
  fn from(value: String) -> Self {
    Self {
      inner: NameRepr::Utf8(Utf8Bytes::from(value)),
    }
  }
}

impl From<Utf8Bytes> for InterfaceName {
  #[inline]
  fn from(value: Utf8Bytes) -> Self {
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
      Err(os) => {
        #[cfg(unix)]
        {
          let raw = os.into_vec();
          let bytes = Bytes::try_from_slice(&raw).unwrap_or_else(|| Bytes::from(raw));
          Self {
            inner: NameRepr::Bytes(bytes),
          }
        }
        #[cfg(windows)]
        {
          Self {
            inner: NameRepr::Os(os.into_boxed_os_str()),
          }
        }
      }
    }
  }
}

impl From<Box<OsStr>> for InterfaceName {
  #[inline]
  fn from(value: Box<OsStr>) -> Self {
    match value.to_str() {
      Some(s) => Self::from(s),
      None => {
        #[cfg(unix)]
        {
          Self {
            inner: NameRepr::Bytes(Bytes::copy_from_slice(value.as_bytes())),
          }
        }
        #[cfg(windows)]
        {
          Self {
            inner: NameRepr::Os(value),
          }
        }
      }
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

impl TryFrom<InterfaceName> for Utf8Bytes {
  type Error = InterfaceName;

  #[inline]
  fn try_from(value: InterfaceName) -> Result<Self, Self::Error> {
    value.into_utf8_bytes()
  }
}

#[cfg(test)]
mod tests {
  use std::{
    borrow::{Borrow, Cow},
    cmp::Ordering,
    collections::{hash_map::DefaultHasher, HashMap},
    ffi::{OsStr, OsString},
    hash::{Hash, Hasher},
  };

  use super::InterfaceName;
  use packvec::Utf8Bytes;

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
    assert_eq!(name.as_ref(), OsStr::new("eth0"));
    assert_eq!(Borrow::<OsStr>::borrow(&name), OsStr::new("eth0"));
    assert_eq!(
      name.as_encoded_bytes(),
      OsStr::new("eth0").as_encoded_bytes()
    );
    assert_eq!(name.to_string_lossy(), Cow::Borrowed("eth0"));
    assert_eq!(name.to_string(), "eth0");
    assert_eq!(format!("{name:?}"), format!("{:?}", OsStr::new("eth0")));

    // Symmetric PartialEq across all supported text and OS string types.
    assert_eq!(name, *"eth0");
    assert_eq!(*"eth0", name);
    assert_eq!(name, "eth0");
    assert_eq!("eth0", name);
    assert_eq!(&name, "eth0");
    assert_eq!(name, String::from("eth0"));
    assert_eq!(String::from("eth0"), name);
    let os_ref: &OsStr = OsStr::new("eth0");
    assert_eq!(name, *os_ref);
    assert_eq!(*os_ref, name);
    assert_eq!(name, os_ref);
    assert_eq!(os_ref, name);
    assert_eq!(name, OsString::from("eth0"));
    assert_eq!(OsString::from("eth0"), name);
    let utf8 = Utf8Bytes::from_static("eth0");
    assert_eq!(name, utf8);
    assert_eq!(utf8, name);
    assert_eq!(hash_of(&name), hash_of(OsStr::new("eth0")));

    // Constructors and conversions.
    assert_eq!(InterfaceName::new("eth0"), name);
    assert_eq!(InterfaceName::from_static("eth0"), name);
    assert_eq!(InterfaceName::from(String::from("eth0")), name);
    assert_eq!(InterfaceName::from(utf8.clone()), name);
    assert_eq!(InterfaceName::from(Cow::Borrowed("eth0")), name);
    assert_eq!(
      InterfaceName::from(Cow::<str>::Owned(String::from("eth0"))),
      name
    );
    assert_eq!(InterfaceName::from(OsStr::new("eth0")), name);
    assert_eq!(InterfaceName::from(OsString::from("eth0")), name);
    assert_eq!(InterfaceName::from(Box::<OsStr>::from(os_ref)), name);
    assert_eq!(InterfaceName::from(Cow::Borrowed(os_ref)), name);
    assert_eq!(
      InterfaceName::from(Cow::<OsStr>::Owned(OsString::from("eth0"))),
      name
    );

    // Ordering matches OsStr.
    let other = InterfaceName::from_static("eth1");
    assert_eq!(name.partial_cmp(&other), Some(Ordering::Less));
    assert_eq!(name.cmp(&other), Ordering::Less);
    assert!(name < other);

    let mut map = HashMap::new();
    map.insert(name.clone(), 42u32);
    assert_eq!(map.get(OsStr::new("eth0")), Some(&42));

    assert_eq!(String::try_from(name.clone()).unwrap(), "eth0");
    assert_eq!(Utf8Bytes::try_from(name.clone()).unwrap(), "eth0");
    assert_eq!(name.clone().into_string().unwrap(), "eth0");
    assert_eq!(name.clone().into_utf8_bytes().unwrap(), "eth0");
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
    use std::os::unix::ffi::{OsStrExt, OsStringExt};

    // Valid UTF-8 via from_bytes uses the inline UTF-8 path.
    let valid = InterfaceName::from_bytes(b"lo0");
    assert_eq!(valid.as_str(), Some("lo0"));
    assert_eq!(valid.as_bytes(), b"lo0");

    let raw = b"eth\xff\xfe";
    let os_raw = OsStr::from_bytes(raw);
    let name = InterfaceName::from_bytes(raw);
    assert!(!name.is_empty());
    assert_eq!(name.as_str(), None);
    assert_eq!(name.as_bytes(), raw);
    assert_eq!(name.as_os_str(), os_raw);
    assert_eq!(name.as_encoded_bytes(), os_raw.as_encoded_bytes());
    assert_eq!(name.to_string_lossy(), "eth\u{FFFD}\u{FFFD}");
    assert_eq!(name.to_string(), "eth\u{FFFD}\u{FFFD}");
    assert_eq!(format!("{name:?}"), format!("{os_raw:?}"));
    assert_ne!(name, "eth\u{FFFD}\u{FFFD}");
    assert_eq!(name, os_raw);
    assert_eq!(name, OsString::from_vec(raw.to_vec()));
    assert_eq!(hash_of(&name), hash_of(os_raw));

    // All OsStr / OsString / Box<OsStr> / Cow<OsStr> constructors preserve non-UTF-8.
    assert_eq!(InterfaceName::new(os_raw), name);
    assert_eq!(InterfaceName::from(os_raw), name);
    assert_eq!(InterfaceName::from(OsString::from_vec(raw.to_vec())), name);
    assert_eq!(InterfaceName::from(Box::<OsStr>::from(os_raw)), name);
    assert_eq!(InterfaceName::from(Cow::Borrowed(os_raw)), name);
    assert_eq!(
      InterfaceName::from(Cow::<OsStr>::Owned(OsString::from_vec(raw.to_vec()))),
      name
    );

    // Long (> 32 B) non-UTF-8 OsString exercises heap adoption cleanly.
    let mut long_raw = vec![b'x'; 40];
    long_raw.push(0xff);
    let long_name = InterfaceName::from(OsString::from_vec(long_raw.clone()));
    assert_eq!(long_name.as_str(), None);
    assert_eq!(long_name.as_bytes(), long_raw.as_slice());

    // Lexicographical byte order: b"eth\xff\xfe" ('e' = 0x65) < b"lo0" ('l' = 0x6c).
    assert!(name < valid);
    assert_eq!(String::try_from(name.clone()).unwrap_err(), name);
    assert_eq!(Utf8Bytes::try_from(name.clone()).unwrap_err(), name);
    assert_eq!(name.clone().into_string().unwrap_err(), name);
    assert_eq!(name.clone().into_utf8_bytes().unwrap_err(), name);
    assert_eq!(OsString::from(name).as_bytes(), raw);
  }

  #[cfg(windows)]
  #[test]
  fn windows_unpaired_surrogates_are_preserved_losslessly() {
    use std::os::windows::ffi::OsStringExt;

    let valid = InterfaceName::from_wide(&[b'L' as u16, b'A' as u16, b'N' as u16]);
    assert_eq!(valid.as_str(), Some("LAN"));

    let raw = [b'e' as u16, b't' as u16, b'h' as u16, 0xD800];
    let name = InterfaceName::from_wide(&raw);
    assert!(!name.is_empty());
    assert_eq!(name.as_str(), None);
    assert_eq!(name.encode_wide().collect::<Vec<u16>>(), raw);
    let expected_os = OsString::from_wide(&raw);
    let os_ref = expected_os.as_os_str();
    assert_eq!(name.as_os_str(), os_ref);
    assert_eq!(name.as_encoded_bytes(), os_ref.as_encoded_bytes());
    assert_eq!(name.to_string_lossy(), "eth\u{FFFD}");
    assert_eq!(format!("{name:?}"), format!("{os_ref:?}"));
    assert_ne!(name, "eth\u{FFFD}");
    assert_eq!(name, expected_os);
    assert_eq!(hash_of(&name), hash_of(os_ref));

    assert_eq!(InterfaceName::new(os_ref), name);
    assert_eq!(InterfaceName::from(os_ref), name);
    assert_eq!(InterfaceName::from(expected_os.clone()), name);
    assert_eq!(InterfaceName::from(Box::<OsStr>::from(os_ref)), name);
    assert_eq!(InterfaceName::from(Cow::Borrowed(os_ref)), name);
    assert_eq!(
      InterfaceName::from(Cow::<OsStr>::Owned(expected_os.clone())),
      name
    );

    assert_eq!(String::try_from(name.clone()).unwrap_err(), name);
    assert_eq!(Utf8Bytes::try_from(name.clone()).unwrap_err(), name);
    assert_eq!(name.clone().into_string().unwrap_err(), name);
    assert_eq!(name.clone().into_utf8_bytes().unwrap_err(), name);
    assert_eq!(OsString::from(name), expected_os);
  }
}
