// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The openmls provider: libcrux for crypto and randomness, plus the
//! engine's storage.

use harmony_core::keys::SigningKey;
use openmls::prelude::{OpenMlsProvider, SignatureScheme};
use openmls_libcrux_crypto::CryptoProvider;
use openmls_traits::signatures::{Signer, SignerError};

use crate::storage::Storage;

pub(crate) struct Provider<'a, S: Storage> {
    pub crypto: &'a CryptoProvider,
    pub storage: &'a S,
}

impl<S: Storage> OpenMlsProvider for Provider<'_, S> {
    type CryptoProvider = CryptoProvider;
    type RandProvider = CryptoProvider;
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
