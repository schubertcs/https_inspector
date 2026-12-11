use crate::types::check_result::CheckResult;
use openssl::asn1::Asn1Time;
use openssl::x509::X509;

/// Days before expiry at which a warning is emitted.
const EXPIRY_WARNING_DAYS: u32 = 30;

/// Reports certificates that are expired or not yet valid as errors.
/// `certs` pairs each certificate with its index in the served chain.
pub fn check_cert_dates_now(certs: &[(usize, &X509)], out: &mut CheckResult) {
    let now = match Asn1Time::days_from_now(0) {
        Ok(t) => t,
        Err(e) => return out.add_error(format!("Failed to compute current ASN.1 time: {e}")),
    };

    let mut valid = true;
    for &(i, cert) in certs {
        if cert.not_before() > now {
            valid = false;
            out.add_error(format!(
                "[{i}] Certificate is not yet valid (not_before = {})",
                cert.not_before()
            ));
        }
        if cert.not_after() < now {
            valid = false;
            out.add_error(format!(
                "[{i}] Certificate expired (not_after = {})",
                cert.not_after()
            ));
        }
    }

    if valid {
        out.add_note("Certificate chain is valid now");
    }
}

/// Warns about currently valid certificates that expire within
/// [`EXPIRY_WARNING_DAYS`]. Already expired certificates are left to
/// [`check_cert_dates_now`].
pub fn check_cert_dates_in_one_month(certs: &[(usize, &X509)], out: &mut CheckResult) {
    let (now, threshold) = match (
        Asn1Time::days_from_now(0),
        Asn1Time::days_from_now(EXPIRY_WARNING_DAYS),
    ) {
        (Ok(now), Ok(threshold)) => (now, threshold),
        (Err(e), _) | (_, Err(e)) => {
            return out.add_error(format!("Failed to compute ASN.1 time: {e}"));
        }
    };

    for &(i, cert) in certs {
        if cert.not_after() >= now && cert.not_after() < threshold {
            out.add_warning(format!(
                "[{i}] Certificate expires within {EXPIRY_WARNING_DAYS} days (not_after = {})",
                cert.not_after()
            ));
        }
    }

    if certs.iter().all(|(_, cert)| cert.not_after() >= threshold) {
        out.add_note(format!(
            "No certificate in the chain expires within the next {EXPIRY_WARNING_DAYS} days"
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn indexed(certs: &[X509]) -> Vec<(usize, &X509)> {
        certs.iter().enumerate().collect()
    }
    use crate::checker::cert_chain_checker::test_utils::{
        make_cert_with_validity, make_self_signed_cert_with_cn,
    };

    #[test]
    fn test_cert_valid_for_longer_than_one_month_no_warning() {
        use openssl::asn1::Asn1Time;

        let now = Asn1Time::days_from_now(0).unwrap();

        // Valid for 90 days
        let long_future = Asn1Time::days_from_now(90).unwrap();

        let cert = make_cert_with_validity(&now, &long_future);

        let mut result = CheckResult::new("future-test");
        check_cert_dates_in_one_month(&indexed(&[cert]), &mut result);

        assert!(
            result.warnings().is_empty(),
            "Should not warn for cert valid beyond one month"
        );
    }

    #[test]
    fn test_cert_date_check_valid() {
        let cert = make_self_signed_cert_with_cn("example.com");
        let mut result = CheckResult::new("test");

        check_cert_dates_now(&indexed(&[cert]), &mut result);

        assert!(result.errors().is_empty());
    }

    #[test]
    fn test_cert_expires_within_one_month_warns() {
        use openssl::asn1::Asn1Time;

        // now = 0 days
        let now = Asn1Time::days_from_now(0).unwrap();

        // expires in 10 days (inside the 30-day window)
        let expires_soon = Asn1Time::days_from_now(10).unwrap();

        let cert = make_cert_with_validity(&now, &expires_soon);

        let mut result = CheckResult::new("future-test");
        check_cert_dates_in_one_month(&indexed(&[cert]), &mut result);

        assert!(
            !result.warnings().is_empty(),
            "Expected warning for cert expiring before one month"
        );
    }

    #[test]
    fn test_expiring_soon_warning_wording() {
        let now = Asn1Time::days_from_now(0).unwrap();
        let in_ten_days = Asn1Time::days_from_now(10).unwrap();
        let cert = make_cert_with_validity(&now, &in_ten_days);
        let mut result = CheckResult::new("test");

        check_cert_dates_in_one_month(&indexed(&[cert]), &mut result);

        assert_eq!(result.warnings().len(), 1);
        assert!(
            result.warnings()[0].starts_with("[0] Certificate expires within 30 days"),
            "got: {}",
            result.warnings()[0]
        );
    }

    #[test]
    fn test_expired_cert_is_reported_once_as_error() {
        let before = Asn1Time::from_unix(1_600_000_000).unwrap();
        let after = Asn1Time::from_unix(1_600_086_400).unwrap();
        let cert = make_cert_with_validity(&before, &after);
        let mut result = CheckResult::new("test");

        check_cert_dates_now(&indexed(std::slice::from_ref(&cert)), &mut result);
        check_cert_dates_in_one_month(&indexed(&[cert]), &mut result);

        assert_eq!(result.errors().len(), 1, "errors: {:?}", result.errors());
        assert!(result.errors()[0].starts_with("[0] Certificate expired"));
        assert!(
            result.warnings().is_empty(),
            "warnings: {:?}",
            result.warnings()
        );
    }

    #[test]
    fn test_not_yet_valid_cert_wording() {
        let from = Asn1Time::days_from_now(5).unwrap();
        let to = Asn1Time::days_from_now(100).unwrap();
        let cert = make_cert_with_validity(&from, &to);
        let mut result = CheckResult::new("test");

        check_cert_dates_now(&indexed(&[cert]), &mut result);

        assert_eq!(result.errors().len(), 1);
        assert!(
            result.errors()[0].starts_with("[0] Certificate is not yet valid"),
            "got: {}",
            result.errors()[0]
        );
    }
}
