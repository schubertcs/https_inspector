#![cfg(test)]

use openssl::asn1::{Asn1Integer, Asn1Time};
use openssl::bn::BigNum;
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::x509::extension::{BasicConstraints, KeyUsage, SubjectAlternativeName};
use openssl::x509::{X509, X509Builder, X509NameBuilder};
use std::time::{SystemTime, UNIX_EPOCH};

pub fn make_self_signed_cert_with_cn(cn: &str) -> X509 {
    let now = Asn1Time::days_from_now(0).unwrap();
    let far_future = Asn1Time::days_from_now(365 * 10).unwrap();
    make_cert(cn, &now, &far_future)
}

pub fn make_cert_with_validity(not_before: &Asn1Time, not_after: &Asn1Time) -> X509 {
    make_cert("test.com", not_before, not_after)
}

fn make_cert(cn: &str, not_before: &Asn1Time, not_after: &Asn1Time) -> X509 {
    let key = new_key();
    let name = name_with_cn(cn);

    let mut builder = X509Builder::new().unwrap();
    builder.set_version(2).unwrap();
    builder.set_subject_name(&name).unwrap();
    builder.set_issuer_name(&name).unwrap();
    builder.set_pubkey(&key).unwrap();
    builder.set_not_before(not_before).unwrap();
    builder.set_not_after(not_after).unwrap();
    builder.sign(&key, MessageDigest::sha256()).unwrap();
    builder.build()
}

/// A certificate together with its private key.
pub struct TestCert {
    pub cert: X509,
    pub key: PKey<Private>,
}

/// Validity window relative to now, in days (may be negative).
#[derive(Clone, Copy)]
pub struct Validity {
    pub from_days: i64,
    pub to_days: i64,
}

impl Validity {
    pub const CURRENT: Validity = Validity {
        from_days: -1,
        to_days: 365,
    };
}

/// Creates a self-signed CA certificate.
pub fn make_ca(cn: &str) -> TestCert {
    make_ca_with_validity(cn, Validity::CURRENT)
}

pub fn make_ca_with_validity(cn: &str, validity: Validity) -> TestCert {
    let key = new_key();
    let name = name_with_cn(cn);
    let mut builder = base_builder(&name, &name, &key, validity);
    builder
        .append_extension(BasicConstraints::new().critical().ca().build().unwrap())
        .unwrap();
    builder
        .append_extension(
            KeyUsage::new()
                .critical()
                .key_cert_sign()
                .crl_sign()
                .build()
                .unwrap(),
        )
        .unwrap();
    builder.sign(&key, MessageDigest::sha256()).unwrap();
    TestCert {
        cert: builder.build(),
        key,
    }
}

/// Creates a leaf certificate signed by `issuer` with the given CN and SANs.
/// SAN entries that parse as IP addresses become IP SANs, the rest DNS SANs.
pub fn make_leaf(issuer: &TestCert, cn: &str, sans: &[&str], validity: Validity) -> TestCert {
    let key = new_key();
    let name = name_with_cn(cn);
    let mut builder = base_builder(&name, issuer.cert.subject_name(), &key, validity);
    if !sans.is_empty() {
        let mut san = SubjectAlternativeName::new();
        for entry in sans {
            if entry.parse::<std::net::IpAddr>().is_ok() {
                san.ip(entry);
            } else {
                san.dns(entry);
            }
        }
        let ext = san
            .build(&builder.x509v3_context(Some(&issuer.cert), None))
            .unwrap();
        builder.append_extension(ext).unwrap();
    }
    builder.sign(&issuer.key, MessageDigest::sha256()).unwrap();
    TestCert {
        cert: builder.build(),
        key,
    }
}

fn base_builder(
    subject: &openssl::x509::X509NameRef,
    issuer: &openssl::x509::X509NameRef,
    key: &PKey<Private>,
    validity: Validity,
) -> X509Builder {
    let mut builder = X509Builder::new().unwrap();
    builder.set_version(2).unwrap();
    let mut serial = BigNum::new().unwrap();
    serial
        .rand(64, openssl::bn::MsbOption::MAYBE_ZERO, false)
        .unwrap();
    builder
        .set_serial_number(&Asn1Integer::from_bn(&serial).unwrap())
        .unwrap();
    builder.set_subject_name(subject).unwrap();
    builder.set_issuer_name(issuer).unwrap();
    builder.set_pubkey(key).unwrap();
    builder
        .set_not_before(&time_from_now_days(validity.from_days))
        .unwrap();
    builder
        .set_not_after(&time_from_now_days(validity.to_days))
        .unwrap();
    builder
}

fn time_from_now_days(days: i64) -> Asn1Time {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let now = i64::try_from(now).unwrap();
    Asn1Time::from_unix(now + days * 86_400).unwrap()
}

fn new_key() -> PKey<Private> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap()
}

fn name_with_cn(cn: &str) -> openssl::x509::X509Name {
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", cn).unwrap();
    name.build()
}

/// Creates an intermediate CA certificate signed by `issuer`.
pub fn make_intermediate(issuer: &TestCert, cn: &str) -> TestCert {
    let key = new_key();
    let name = name_with_cn(cn);
    let mut builder = base_builder(&name, issuer.cert.subject_name(), &key, Validity::CURRENT);
    builder
        .append_extension(BasicConstraints::new().critical().ca().build().unwrap())
        .unwrap();
    builder
        .append_extension(
            KeyUsage::new()
                .critical()
                .key_cert_sign()
                .crl_sign()
                .build()
                .unwrap(),
        )
        .unwrap();
    builder.sign(&issuer.key, MessageDigest::sha256()).unwrap();
    TestCert {
        cert: builder.build(),
        key,
    }
}
