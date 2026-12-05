// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Wire types and codes of the automated actor key (core §6.9) and the device authorization
//! flow (§6.10).

use harmony_core::device_auth::{
    BOT_KEY_PREFIX, DeviceError, USER_CODE_ALPHABET, generate_bot_key, generate_user_code,
    is_bot_key, normalize_user_code,
};
use rand_chacha::{ChaCha20Rng, rand_core::SeedableRng};

fn rng() -> ChaCha20Rng {
    ChaCha20Rng::seed_from_u64(7)
}

#[test]
fn a_user_code_is_eight_unambiguous_characters_in_two_groups() {
    let mut rng = rng();
    for _ in 0..200 {
        let code = generate_user_code(&mut rng);
        assert_eq!(code.len(), 9, "{code}");
        assert_eq!(code.as_bytes()[4], b'-');
        assert!(
            code.chars()
                .filter(|c| *c != '-')
                .all(|c| USER_CODE_ALPHABET.contains(c)),
            "{code}"
        );
    }
    let alphabet: Vec<char> = USER_CODE_ALPHABET.chars().collect();
    for confusable in ['0', 'O', '1', 'I', 'L', 'U', 'A', 'E'] {
        assert!(!alphabet.contains(&confusable), "{confusable}");
    }
}

#[test]
fn user_codes_are_random() {
    let mut rng = rng();
    let a = generate_user_code(&mut rng);
    let b = generate_user_code(&mut rng);
    assert_ne!(a, b);
}

#[test]
fn typed_codes_are_normalised() {
    assert_eq!(
        normalize_user_code("bcdf-ghjk").as_deref(),
        Some("BCDF-GHJK")
    );
    assert_eq!(
        normalize_user_code(" bcdf ghjk ").as_deref(),
        Some("BCDF-GHJK")
    );
    assert_eq!(
        normalize_user_code("BCDFGHJK").as_deref(),
        Some("BCDF-GHJK")
    );
    assert_eq!(normalize_user_code("BCDF-GHJ"), None);
    assert_eq!(normalize_user_code("BCDF-GHJKM"), None);
    assert_eq!(normalize_user_code("BCDF-GHJ0"), None);
    assert_eq!(normalize_user_code(""), None);
}

#[test]
fn the_errors_use_the_names_of_the_spec() {
    for (error, name) in [
        (DeviceError::AuthorizationPending, "authorization_pending"),
        (DeviceError::SlowDown, "slow_down"),
        (DeviceError::ExpiredToken, "expired_token"),
        (DeviceError::AccessDenied, "access_denied"),
    ] {
        assert_eq!(error.as_str(), name);
        assert_eq!(DeviceError::parse(name), Some(error));
    }
    assert_eq!(DeviceError::parse("nonsense"), None);
}

#[test]
fn bot_keys_have_a_prefix_and_enough_entropy() {
    let mut rng = rng();
    let key = generate_bot_key(&mut rng);
    assert!(key.starts_with(BOT_KEY_PREFIX));
    assert!(key.len() >= BOT_KEY_PREFIX.len() + 43, "{key}");
    assert!(is_bot_key(&key));
    assert!(!is_bot_key("hsat_abc"));
    assert_ne!(key, generate_bot_key(&mut rng));
}
