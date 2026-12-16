//! Private keys and the certificates rcgen makes with them, on the crypto
//! backend this build has.

#[cfg(rustcrypto)]
pub mod rustcrypto;
#[cfg(rustcrypto)]
pub use rustcrypto::{identify, KeyPair};

#[cfg(not(rustcrypto))]
pub use rcgen::KeyPair;

/// rcgen fills in the serial number and the key identifier itself.
#[cfg(not(rustcrypto))]
pub fn identify(_: &mut rcgen::CertificateParams, _: &KeyPair) {}
