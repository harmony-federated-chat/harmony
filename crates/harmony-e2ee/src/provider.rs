// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The openmls provider: `RustCrypto` for crypto and randomness, plus the
//! engine's storage.

use harmony_core::keys::SigningKey;
use openmls::prelude::{OpenMlsProvider, SignatureScheme};
use openmls_rust_crypto::RustCrypto;
use openmls_traits::signatures::{Signer, SignerError};

use crate::storage::Storage;

pub(crate) struct Provider<'a, S: Storage> {
    pub crypto: &'a RustCrypto,
    pub storage: &'a S,
}

impl<S: Storage> OpenMlsProvider for Provider<'_, S> {
    type CryptoProvider = RustCrypto;
    type RandProvider = RustCrypto;
    type StorageProvider = S::Mls;

    fn storage(&self) -> &Self::StorageProvider {
        self.storage.mls()
    }

    fn crypto(&self) -> &Self::CryptoProvider {
        self.crypto
    }

    fn rand(&self) -> &Self::RandProvider {
        self.crypto
    }
}

/// The device's MLS signature key (§4.2.4), separate from its identity key.
pub(crate) struct MlsSigner(pub SigningKey);

impl Signer for MlsSigner {
    fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, SignerError> {
        Ok(self.0.sign(payload).to_bytes())
    }

    fn signature_scheme(&self) -> SignatureScheme {
        SignatureScheme::ED25519
    }
}
