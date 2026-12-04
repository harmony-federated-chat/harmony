// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

use super::*;

#[test]
fn service_names_are_lowercase_extension_names() {
    assert!("harmony-chat".parse::<ServiceName>().is_ok());
    assert!("a_1-b".parse::<ServiceName>().is_ok());
    assert_eq!("".parse::<ServiceName>(), Err(ServiceError::Empty));
    assert_eq!(
        "Chat".parse::<ServiceName>(),
        Err(ServiceError::InvalidChar('C'))
    );
    assert_eq!(
        "a b".parse::<ServiceName>(),
        Err(ServiceError::InvalidChar(' '))
    );
    assert_eq!(
        "x".repeat(65).parse::<ServiceName>(),
        Err(ServiceError::TooLong)
    );
}

#[test]
fn service_urls_are_normalized_base_urls() {
    let url: ServiceUrl = "HTTPS://Chat.Example.org:8443/base/".parse().unwrap();
    assert_eq!(url.as_str(), "https://chat.example.org:8443/base");
    assert_eq!(
        "http://a.test/".parse::<ServiceUrl>().unwrap().as_str(),
        "http://a.test"
    );
    for bad in [
        "ftp://a.test",
        "a.test",
        "https://",
        "https://:80",
        "https://a.test/?q=1",
        "https://a.test/#f",
        "https://u:p@a.test",
        "https://a .test",
    ] {
        assert!(bad.parse::<ServiceUrl>().is_err(), "{bad} was accepted");
    }
    assert_eq!(
        format!("https://a.test/{}", "x".repeat(600)).parse::<ServiceUrl>(),
        Err(ServiceUrlError::TooLong)
    );
}

#[test]
fn a_service_entry_round_trips_as_json() {
    let json = r#"{"service":"harmony-chat","url":"https://a.test/","primary":true}"#;
    let service: Service = serde_json::from_str(json).unwrap();
    assert_eq!(service.url.as_str(), "https://a.test");
    assert_eq!(
        serde_json::to_string(&service).unwrap(),
        r#"{"service":"harmony-chat","url":"https://a.test","primary":true}"#
    );
    assert!(
        serde_json::from_str::<Service>(
            r#"{"service":"X","url":"https://a.test","primary":false}"#
        )
        .is_err()
    );
}

fn backup() -> KeyBackup {
    KeyBackup {
        key_data: "AAAA".into(),
        serial_number: "18446744073709551615".into(),
        encryption_algorithms: vec!["XChaCha20-Poly1305".into()],
    }
}

#[test]
fn key_backups_use_camel_case_and_a_string_serial() {
    let json = serde_json::to_value(backup()).unwrap();
    assert_eq!(json["keyData"], "AAAA");
    assert_eq!(json["serialNumber"], "18446744073709551615");
    assert_eq!(backup().serial(), Ok(u64::MAX));
    backup().validate().unwrap();
}

#[test]
fn key_backups_reject_bad_shapes() {
    let bad = |f: &dyn Fn(&mut KeyBackup)| {
        let mut b = backup();
        f(&mut b);
        b.validate().unwrap_err()
    };
    assert_eq!(bad(&|b| b.key_data.clear()), KeyBackupError::EmptyData);
    assert_eq!(
        bad(&|b| b.key_data = "x".repeat(MAX_KEY_DATA_LEN + 1)),
        KeyBackupError::DataTooLong
    );
    assert_eq!(
        bad(&|b| b.encryption_algorithms.clear()),
        KeyBackupError::BadAlgorithms
    );
    assert_eq!(
        bad(&|b| b.serial_number = "-1".into()),
        KeyBackupError::BadSerial
    );
    assert_eq!(
        bad(&|b| b.serial_number = "18446744073709551616".into()),
        KeyBackupError::BadSerial
    );
}
