// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Text encodings for signatures and serial numbers in JSON (core §4.6, §9.7.1).

use crate::certs::Serial;

/// Lowercase hexadecimal encoding.
pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// Decodes hexadecimal text of either case; `None` if it is not valid hex of
/// even length.
pub(crate) fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.is_ascii() {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

/// The decimal text of a serial number, as it appears in the cache validity
/// signature string (core §9.7.1, example `41`).
pub(crate) fn serial_to_decimal(serial: &Serial) -> String {
    // Repeated division of the big-endian byte string by 10.
    let mut n = serial.as_be_bytes().to_vec();
    let mut digits = Vec::new();
    while n.iter().any(|&b| b != 0) {
        let mut rem = 0u32;
        for b in &mut n {
            let cur = (rem << 8) | u32::from(*b);
            *b = u8::try_from(cur / 10).expect("quotient below 256");
            rem = cur % 10;
        }
        digits.push(b'0' + u8::try_from(rem).expect("remainder below 10"));
    }
    digits.reverse();
    String::from_utf8(digits).expect("ASCII digits")
}

/// Parses decimal text (no sign, no leading zeros) into a serial number.
pub(crate) fn serial_from_decimal(s: &str) -> Option<Serial> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0'))
    {
        return None;
    }
    let mut n: Vec<u8> = vec![0];
    for d in s.bytes() {
        let mut carry = u32::from(d - b'0');
        for b in n.iter_mut().rev() {
            let cur = u32::from(*b) * 10 + carry;
            *b = (cur & 0xff) as u8;
            carry = cur >> 8;
        }
        while carry > 0 {
            n.insert(0, (carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    Serial::from_be_bytes(&n).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_round_trip_and_rejects() {
        assert_eq!(hex_encode(&[0, 1, 0xab]), "0001ab");
        assert_eq!(hex_decode("0001AB"), Some(vec![0, 1, 0xab]));
        assert_eq!(hex_decode("abc"), None);
        assert_eq!(hex_decode("zz"), None);
        assert_eq!(hex_decode("é"), None);
    }

    #[test]
    fn serial_decimal_round_trip() {
        for n in [1u64, 9, 10, 41, 255, 256, 65_535, u64::MAX] {
            let s = Serial::try_from(n).unwrap();
            assert_eq!(serial_to_decimal(&s), n.to_string());
            assert_eq!(serial_from_decimal(&n.to_string()), Some(s));
        }
        let big = "1461501637330902918203684832716283019655932542975"; // 2^160 - 1
        assert_eq!(serial_from_decimal(big), None); // 21 octets of DER
        let ok = "340282366920938463463374607431768211455"; // 2^128 - 1
        assert_eq!(serial_to_decimal(&serial_from_decimal(ok).unwrap()), ok);
    }

    #[test]
    fn serial_decimal_rejects_malformed() {
        for bad in ["", "0", "01", "-1", "1 ", "x", "+1"] {
            assert_eq!(serial_from_decimal(bad), None, "{bad:?}");
        }
    }
}
