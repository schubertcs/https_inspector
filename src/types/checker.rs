use crate::types::check_result::CheckResult;
use url::Url;

pub struct CheckContext<'a> {
    pub url: &'a Url,
}

pub trait Checker {
    fn check(&self, ctx: &CheckContext) -> CheckResult;
}
