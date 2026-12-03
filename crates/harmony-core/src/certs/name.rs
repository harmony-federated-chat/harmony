// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Mapping between [`Pdn`] and the X.509 `Name` (core §3.3).
//!
//! In DER the RDNs run from most to least significant, the reverse of the
//! RFC 4514 string form: `dc=com`, `dc=example`, other attributes,
//! `uniqueIdentifier`, `UID`, `cn`. Every RDN has one attribute. Attribute
//! types and value encodings:
//!
//! | attribute          | OID                           | value type  |
//! |--------------------|-------------------------------|-------------|
//! | `dc`               | 0.9.2342.19200300.100.1.25    | `IA5String`  |
//! | `UID`              | 0.9.2342.19200300.100.1.1     | `UTF8String` |
//! | `uniqueIdentifier` | 0.9.2342.19200300.100.1.44    | `IA5String`  |
//! | `cn`               | 2.5.4.3                       | `UTF8String` |
//!
//! On input `UTF8String` and `PrintableString` are also accepted for `UID`
//! and `cn`, but `dc` and `uniqueIdentifier` must be `IA5String` (§3.2).

use der::asn1::{Ia5StringRef, ObjectIdentifier, SetOfVec, Utf8StringRef};
use der::{Any, Tag, Tagged};
use x509_cert::attr::AttributeTypeAndValue;
use x509_cert::name::{Name, RdnSequence, RelativeDistinguishedName};

use super::CertError;
use crate::dn::{DnError, Pdn};
use crate::fid::Fid;
use crate::session_id::SessionId;

const CN: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.3");
const DC: ObjectIdentifier = ObjectIdentifier::new_unwrap("0.9.2342.19200300.100.1.25");
const UID: ObjectIdentifier = ObjectIdentifier::new_unwrap("0.9.2342.19200300.100.1.1");
const UNIQUE_ID: ObjectIdentifier = ObjectIdentifier::new_unwrap("0.9.2342.19200300.100.1.44");

/// Short names of common additional attributes.
const KNOWN: [(&str, ObjectIdentifier); 5] = [
    ("c", ObjectIdentifier::new_unwrap("2.5.4.6")),
    ("l", ObjectIdentifier::new_unwrap("2.5.4.7")),
    ("st", ObjectIdentifier::new_unwrap("2.5.4.8")),
    ("o", ObjectIdentifier::new_unwrap("2.5.4.10")),
    ("ou", ObjectIdentifier::new_unwrap("2.5.4.11")),
];

fn rdn(oid: ObjectIdentifier, value: Any) -> Result<RelativeDistinguishedName, CertError> {
    let mut set = SetOfVec::new();
    set.insert(AttributeTypeAndValue { oid, value })?;
    Ok(RelativeDistinguishedName::from(set))
}

fn utf8(s: &str) -> Result<Any, CertError> {
    Ok(Any::encode_from(&Utf8StringRef::new(s)?)?)
}

fn ia5(s: &str) -> Result<Any, CertError> {
    Ok(Any::encode_from(&Ia5StringRef::new(s)?)?)
}

/// Encodes a pDN as an X.509 `Name`.
pub(super) fn encode(pdn: &Pdn) -> Result<Name, CertError> {
    let mut rdns = Vec::new();
    for dc in pdn.domain_components().iter().rev() {
        rdns.push(rdn(DC, ia5(dc)?)?);
    }
    for a in pdn.other_attributes().iter().rev() {
        let lower = a.name().to_ascii_lowercase();
        let oid = KNOWN
            .iter()
            .find(|(n, _)| *n == lower)
            .map(|(_, o)| *o)
            .or_else(|| a.name().parse().ok())
            .ok_or(CertError::UnsupportedName("unknown attribute name"))?;
        rdns.push(rdn(oid, utf8(a.value())?)?);
    }
    if let (Some(sid), Some(fid), Some(cn)) = (pdn.session_id(), pdn.uid(), pdn.common_name()) {
        rdns.push(rdn(UNIQUE_ID, ia5(sid.as_str())?)?);
        rdns.push(rdn(UID, utf8(&fid.to_string())?)?);
        rdns.push(rdn(CN, utf8(cn)?)?);
    }
    Ok(RdnSequence(rdns))
}

fn string_value(v: &Any, allowed: &[Tag]) -> Result<String, CertError> {
    if !allowed.contains(&v.tag()) {
        return Err(CertError::UnsupportedName(
            "attribute value has the wrong string type",
        ));
    }
    String::from_utf8(v.value().to_vec())
        .map_err(|_| CertError::UnsupportedName("attribute value is not UTF-8"))
}

/// Decodes an X.509 `Name` as a pDN.
///
/// # Errors
///
/// An unsupported-encoding error, or a [`DnError`] converted with `wrap`
/// (subject or issuer).
pub(super) fn decode(name: &Name, wrap: fn(DnError) -> CertError) -> Result<Pdn, CertError> {
    let mut dcs = Vec::new(); // DER order: least specific first
    let mut cn = None;
    let mut uid = None;
    let mut sid = None;
    let mut other = Vec::new();
    for r in &name.0 {
        let mut it = r.0.iter();
        let (Some(atv), None) = (it.next(), it.next()) else {
            return Err(CertError::UnsupportedName("multi-valued RDN"));
        };
        let strings = [Tag::Utf8String, Tag::PrintableString, Tag::Ia5String];
        let once = |slot: &mut Option<String>, v: String| -> Result<(), CertError> {
            if slot.replace(v).is_some() {
                return Err(CertError::UnsupportedName("repeated attribute"));
            }
            Ok(())
        };
        if atv.oid == DC {
            dcs.push(string_value(&atv.value, &[Tag::Ia5String])?);
        } else if atv.oid == CN {
            once(&mut cn, string_value(&atv.value, &strings[..2])?)?;
        } else if atv.oid == UID {
            once(&mut uid, string_value(&atv.value, &strings[..2])?)?;
        } else if atv.oid == UNIQUE_ID {
            once(&mut sid, string_value(&atv.value, &[Tag::Ia5String])?)?;
        } else {
            let name = KNOWN
                .iter()
                .find(|(_, o)| *o == atv.oid)
                .map_or_else(|| atv.oid.to_string(), |(n, _)| (*n).to_owned());
            other.push((name, string_value(&atv.value, &strings)?));
        }
    }
    build(dcs, cn, uid, sid, other).map_err(wrap)
}

fn build(
    mut dcs: Vec<String>,
    cn: Option<String>,
    uid: Option<String>,
    sid: Option<String>,
    other: Vec<(String, String)>,
) -> Result<Pdn, DnError> {
    dcs.reverse(); // pDN order: most specific first
    let any_actor = cn.is_some() || uid.is_some() || sid.is_some();
    let mut pdn = if any_actor {
        let cn = cn.ok_or(DnError::MissingCommonName)?;
        let fid: Fid = uid
            .ok_or(DnError::MissingUid)?
            .parse()
            .map_err(DnError::InvalidUid)?;
        let sid: SessionId = sid
            .ok_or(DnError::MissingUniqueIdentifier)?
            .parse()
            .map_err(DnError::InvalidSessionId)?;
        if cn != fid.local_name() {
            return Err(DnError::CommonNameMismatch);
        }
        if dcs.is_empty() {
            return Err(DnError::MissingDomainComponent);
        }
        let pdn = Pdn::actor(&fid, sid);
        if pdn.domain_components() != dcs.as_slice() {
            return Err(DnError::DomainMismatch);
        }
        pdn
    } else {
        if dcs.is_empty() {
            return Err(DnError::MissingDomainComponent);
        }
        Pdn::home_server(&dcs.join("."))?
    };
    for (n, v) in other.into_iter().rev() {
        pdn = pdn.with_attribute(&n, &v)?;
    }
    Ok(pdn)
}
