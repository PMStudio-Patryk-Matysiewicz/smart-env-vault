//! GitHub Actions as a [`SyncTarget`]: secret names, encrypted writes and
//! deletes through the REST API ([[Plany/sync github - Plan wdrożenia]],
//! F12 7). Values are sealed with the destination's public key before they
//! leave the process; nothing here ever reads a value back.

use std::ffi::OsStr;

use secrecy::SecretString;
use smart_env_vault::{SecretValue, SyncDestination, VarName};

use crate::{Environ, SyncError, SyncTarget};

/// The public GitHub API.
pub const GITHUB_API: &str = "https://api.github.com";

/// The GitHub REST API client. The token is looked up only when a request
/// is made, and is never stored by smart-env.
pub struct GitHub {
    api: String,
    token: Box<dyn Fn() -> Option<SecretString>>,
}

impl GitHub {
    /// `api`: base URL without a trailing slash ([`GITHUB_API`]); `token`:
    /// where the user's token comes from ([`github_token`]).
    pub fn new(api: impl Into<String>, token: impl Fn() -> Option<SecretString> + 'static) -> Self {
        Self {
            api: api.into(),
            token: Box::new(token),
        }
    }
}

impl SyncTarget for GitHub {
    fn names(&self, destination: &SyncDestination) -> Result<Vec<String>, SyncError> {
        let _ = (&self.api, &self.token, destination);
        todo!("GitHub::names")
    }

    fn put(
        &self,
        destination: &SyncDestination,
        name: &VarName,
        value: &SecretValue,
    ) -> Result<(), SyncError> {
        let _ = (destination, name, value);
        todo!("GitHub::put")
    }

    fn delete(&self, destination: &SyncDestination, name: &str) -> Result<(), SyncError> {
        let _ = (destination, name);
        todo!("GitHub::delete")
    }
}

/// The user's GitHub token: `GH_TOKEN`, else `GITHUB_TOKEN` (as the GitHub
/// CLI does), else what `gh auth token` prints. `gh`: the GitHub CLI
/// program. `None` when there is none.
pub fn github_token(environ: &dyn Environ, gh: &OsStr) -> Option<SecretString> {
    let _ = (environ, gh);
    todo!("github_token")
}
