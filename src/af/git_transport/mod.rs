//! In-process network transports for libgit2.
//!
//! libgit2 is built without its own SSH (libssh2) and HTTPS (OpenSSL) backends, so the
//! binary links no OpenSSL and needs nothing installed beyond the OS. These pure-Rust
//! transports take their place:
//!
//! - SSH through russh, following `~/.ssh/config` (agents set with `IdentityAgent`, such as
//!   1Password's, included) and verifying host keys against `~/.ssh/known_hosts`.
//! - HTTP(S) through ureq and rustls, with the OS certificate verifier.
//!
//! Call [`register`] before any git2 network operation.

mod http;
mod known_hosts;
mod ssh;

use git2::transport::{self, Transport};
use std::sync::OnceLock;

/// URL schemes routed to the SSH transport. libgit2 also sends scp-like
/// `user@host:path` remotes to the transport registered for `ssh`.
const SSH_SCHEMES: [&str; 3] = ["ssh", "ssh+git", "git+ssh"];
const HTTP_SCHEMES: [&str; 2] = ["http", "https"];

/// Registers the SSH and HTTP(S) transports with libgit2. Only the first call does
/// anything; later calls return its result.
pub fn register() -> Result<(), git2::Error> {
    static REGISTERED: OnceLock<Result<(), String>> = OnceLock::new();

    REGISTERED
        .get_or_init(|| register_all().map_err(|err| err.message().to_string()))
        .clone()
        .map_err(|message| git2::Error::from_str(&message))
}

fn register_all() -> Result<(), git2::Error> {
    for scheme in SSH_SCHEMES {
        // SAFETY: `register` runs this once, before af starts any network operation, and
        // `OnceLock` makes concurrent callers wait until it is done.
        unsafe {
            transport::register(scheme, |remote| {
                Transport::smart(remote, false, ssh::SshSubtransport)
            })?;
        }
    }

    for scheme in HTTP_SCHEMES {
        // SAFETY: as above.
        unsafe {
            transport::register(scheme, |remote| {
                Transport::smart(remote, true, http::HttpSubtransport::new())
            })?;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registering_twice_is_harmless() {
        register().unwrap();
        register().unwrap();
    }
}
