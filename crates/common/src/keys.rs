//! Private keys and the certificates rcgen makes with them, on the crypto
//! backend this build has.

#[cfg(feature = "rustcrypto")]
pub mod rustcrypto;

#[cfg(feature = "aws-lc")]
mod backend {
    pub use rcgen::KeyPair;

    /// rcgen fills in the serial number and the key identifier itself.
    pub fn identify(_: &mut rcgen::CertificateParams, _: &KeyPair) {}
}

#[cfg(all(feature = "rustcrypto", not(feature = "aws-lc")))]
use rustcrypto as backend;

#[cfg(any(feature = "aws-lc", feature = "rustcrypto"))]
pub use backend::{identify, KeyPair};

/// Call before the first token. With both backends built in, jsonwebtoken
/// picks none and panics; here too `aws-lc` wins.
pub fn install_jwt_provider() {
    #[cfg(all(feature = "aws-lc", feature = "rustcrypto"))]
    let _ = jsonwebtoken::crypto::aws_lc::DEFAULT_PROVIDER.install_default();
}

#[cfg(not(any(feature = "aws-lc", feature = "rustcrypto")))]
compile_error!("enable one crypto backend: feature `aws-lc` (the default) or `rustcrypto`");
