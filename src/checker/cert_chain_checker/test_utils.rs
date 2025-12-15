#![cfg(test)]

use openssl::asn1::Asn1Time;
use openssl::x509::X509;

pub fn make_self_signed_cert_with_cn(cn: &str) -> X509 {
    let now = Asn1Time::days_from_now(0).unwrap();
    let far_future = Asn1Time::days_from_now(365 * 10).unwrap();
    make_cert(cn, &now, &far_future)
}

#[cfg(test)]
pub fn make_cert_with_validity(not_before: &Asn1Time, not_after: &Asn1Time) -> X509 {
    make_cert("test.com", not_before, not_after)
}

fn make_cert(cn: &str, not_before: &Asn1Time, not_after: &Asn1Time) -> X509 {
    use openssl::{
        hash::MessageDigest,
        pkey::PKey,
        rsa::Rsa,
        x509::{X509Builder, X509NameBuilder},
    };

    let rsa = Rsa::generate(2048).unwrap();
    let pkey = PKey::from_rsa(rsa).unwrap();

    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", cn).unwrap();
    let name = name.build();

    let mut builder = X509Builder::new().unwrap();
    builder.set_version(2).unwrap();
    builder.set_subject_name(&name).unwrap();
    builder.set_issuer_name(&name).unwrap();
    builder.set_pubkey(&pkey).unwrap();

    builder.set_not_before(not_before).unwrap();
    builder.set_not_after(not_after).unwrap();

    builder.sign(&pkey, MessageDigest::sha256()).unwrap();

    builder.build()
}
