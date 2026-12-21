use getifs::{interfaces, InterfaceName};

pub fn interface_disappeared(index: u32, name: &InterfaceName) -> bool {
  !interfaces()
    .expect("refresh interface snapshot after lookup race")
    .iter()
    .any(|interface| interface.index() == index && interface.name() == name)
}
