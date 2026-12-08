//! The environment, with HTE Remote's names (`HTE_REMOTE_<X>`). Until 2.5.0 the names of the image HTE Remote grew out of were read as a
//! fallback; since 2.5.0 they are not (nothing at HTE sets them), and the image's entrypoint warns when one is still in the environment.
//! Every setting is still read through here, so the next rename is one place again.

use std::env::VarError;

pub const NEW: &str = "HTE_REMOTE_";

/// `std::env::var`.
pub fn var(key: &str) -> Result<String, VarError> {
    std::env::var(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_pass_straight_through() {
        // names only this test uses, so parallel tests do not race on them
        std::env::remove_var("HTE_REMOTE_ZZ_ENVTEST");
        assert!(var("HTE_REMOTE_ZZ_ENVTEST").is_err());
        std::env::set_var("CORTENDESK_ZZ_ENVTEST", "old");
        assert!(var("HTE_REMOTE_ZZ_ENVTEST").is_err(), "the old name is not read any more");
        std::env::remove_var("CORTENDESK_ZZ_ENVTEST");
        std::env::set_var("HTE_REMOTE_ZZ_ENVTEST", "new");
        assert_eq!(var("HTE_REMOTE_ZZ_ENVTEST").unwrap(), "new");
        std::env::remove_var("HTE_REMOTE_ZZ_ENVTEST");
        std::env::set_var("HTE_CONSOLE_ZZ_ENVTEST", "x");
        assert_eq!(var("HTE_CONSOLE_ZZ_ENVTEST").unwrap(), "x");
        std::env::remove_var("HTE_CONSOLE_ZZ_ENVTEST");
    }
}
