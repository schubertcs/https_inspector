use crate::types::check_result::CheckResult;
use openssl::asn1::Asn1Time;
use openssl::x509::X509;

#[derive(Clone, Copy)]
enum Severity {
    Error,
    Warning,
}

pub fn check_cert_dates_now(certs: &[X509], out: &mut CheckResult) {
    check_cert_dates_with_offset(certs, 0, "now", Severity::Error, out);
}

pub fn check_cert_dates_in_one_month(certs: &[X509], out: &mut CheckResult) {
    check_cert_dates_with_offset(certs, 30, "in one month", Severity::Warning, out);
}

fn check_cert_dates_with_offset(
    certs: &[X509],
    offset_days: u32,
    label: &str,
    severity: Severity,
    out: &mut CheckResult,
) {
    let ref_time = match Asn1Time::days_from_now(offset_days) {
        Ok(t) => t,
        Err(e) => {
            out.add_error(format!("Failed to compute ASN.1 time for {label}: {e:?}"));
            return;
        }
    };

    let add = |msg: String, out: &mut CheckResult| match severity {
        Severity::Error => out.add_error(msg),
        Severity::Warning => out.add_warning(msg),
    };

    let mut success = true;
    for (i, cert) in certs.iter().enumerate() {
        if cert.not_before() > ref_time {
            success = false;
            add(
                format!(
                    "[{}] Certificate not valid {} (not_before = {})",
                    i,
                    label,
                    cert.not_before()
                ),
                out,
            );
        }

        if cert.not_after() < ref_time {
            success = false;
            add(
                format!(
                    "[{}] Certificate expired {} (not_after = {})",
                    i,
                    label,
                    cert.not_after()
                ),
                out,
            );
        }
    }

    if success {
        out.add_note(format!("Certificate chain is valid {label}"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
        check_cert_dates_in_one_month(&[cert], &mut result);

        assert!(
            result.warnings.is_empty(),
            "Should not warn for cert valid beyond one month"
        );
    }

    #[test]
    fn test_cert_date_check_valid() {
        let cert = make_self_signed_cert_with_cn("example.com");
        let mut result = CheckResult::new("test");

        check_cert_dates_now(&[cert], &mut result);

        assert!(result.errors.is_empty());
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
        check_cert_dates_in_one_month(&[cert], &mut result);

        assert!(
            !result.warnings.is_empty(),
            "Expected warning for cert expiring before one month"
        );
    }
}
