use crate::types::check_result::CheckResult;
use openssl::x509::X509;

mod dates;
mod hostname;
mod trust;

pub fn run_all(certs: &[X509], host: &str, out: &mut CheckResult) {
    if certs.is_empty() {
        out.add_error("No peer certificate provided");
        return;
    }

    hostname::check_leaf_matches_hostname(certs[0].as_ref(), host, out);
    dates::check_cert_dates_now(certs, out);
    dates::check_cert_dates_in_one_month(certs, out);
    trust::verify_chain(certs, out);
}
