#[cfg(windows)]
pub(crate) fn friendly_name(name: &[u16]) -> Option<crate::InterfaceName> {
  let nul = name.iter().position(|&unit| unit == 0)?;
  if nul == 0 {
    return None;
  }
  Some(crate::InterfaceName::from_wide(&name[..nul]))
}

#[cfg(all(test, windows))]
mod tests {
  use super::friendly_name;

  #[test]
  fn friendly_name_requires_a_bounded_terminator_and_preserves_unpaired_surrogates() {
    assert_eq!(
      friendly_name(&[b'L' as u16, b'A' as u16, b'N' as u16]),
      None
    );
    assert_eq!(friendly_name(&[0, b'x' as u16]), None);

    let surrogate = friendly_name(&[0xD800, 0]).expect("unpaired surrogate alias is preserved");
    assert_eq!(surrogate.as_str(), None);
    assert_eq!(surrogate.encode_wide().collect::<Vec<u16>>(), [0xD800]);

    let lan = friendly_name(&[b'L' as u16, b'A' as u16, b'N' as u16, 0]).unwrap();
    assert_eq!(lan.as_str(), Some("LAN"));
  }
}
