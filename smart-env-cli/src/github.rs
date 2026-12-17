//! GitHub Actions as a [`SyncTarget`]: secret names, encrypted writes and
//! deletes through the REST API ([[Plany/sync github - Plan wdrożenia]],
//! F12 7). Values are sealed with the destination's public key before they
//! leave the process; nothing here ever reads a value back.

use std::cell::{OnceCell, RefCell};
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fmt::Write as _;
use std::process::{Command, Stdio};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use crypto_box::PublicKey;
use crypto_box::aead::OsRng;
use secrecy::{ExposeSecret, SecretString};
use serde_json::{Value, json};
use smart_env_vault::{SecretValue, SyncDestination, VarName};
use ureq::http::{Response, StatusCode};
use ureq::{Agent, Body, RequestBuilder};
use zeroize::Zeroizing;

use crate::{Environ, SyncError, SyncTarget};

/// The public GitHub API.
pub const GITHUB_API: &str = "https://api.github.com";

/// How long one request may take.
const TIMEOUT: Duration = Duration::from_secs(30);

/// The GitHub REST API client. The token is looked up only when a request
/// is made, and is never stored by smart-env.
pub struct GitHub {
    api: String,
    token: Box<dyn Fn() -> Option<SecretString>>,
    /// Created by the first request: every prompt of the shell hook builds a
    /// `GitHub` and must not pay for TLS.
    session: OnceCell<(Agent, SecretString)>,
    public_keys: RefCell<BTreeMap<SyncDestination, DestinationKey>>,
}

/// The key GitHub publishes for one repository or environment.
#[derive(Clone)]
struct DestinationKey {
    id: String,
    key: PublicKey,
}

impl GitHub {
    /// `api`: base URL without a trailing slash ([`GITHUB_API`]); `token`:
    /// where the user's token comes from ([`github_token`]).
    pub fn new(api: impl Into<String>, token: impl Fn() -> Option<SecretString> + 'static) -> Self {
        Self {
            api: api.into(),
            token: Box::new(token),
            session: OnceCell::new(),
            public_keys: RefCell::default(),
        }
    }

    fn session(&self) -> Result<&(Agent, SecretString), SyncError> {
        if let Some(session) = self.session.get() {
            return Ok(session);
        }
        let token = (self.token)().ok_or(SyncError::NoToken)?;
        let agent = Agent::config_builder()
            .http_status_as_error(false)
            // A renamed repository must not silently receive the secrets, and
            // the token goes only to the API it was meant for.
            .max_redirects(0)
            .timeout_global(Some(TIMEOUT))
            .user_agent(concat!("smart-env/", env!("CARGO_PKG_VERSION")))
            .build()
            .into();
        Ok(self.session.get_or_init(|| (agent, token)))
    }

    /// `<api>/repos/<owner>/<name>[/environments/<environment>]` and the
    /// path of its secrets.
    fn secrets_url(&self, destination: &SyncDestination) -> String {
        let repository = format!("{}/repos/{}", self.api, destination.repository);
        match &destination.environment {
            Some(environment) => {
                format!(
                    "{repository}/environments/{}/secrets",
                    path_segment(environment)
                )
            }
            None => format!("{repository}/actions/secrets"),
        }
    }

    fn get(&self, url: &str) -> Result<Value, SyncError> {
        let (agent, token) = self.session()?;
        let response = with_headers(agent.get(url), token).call();
        let mut response = accepted(response)?;
        let text = response
            .body_mut()
            .read_to_string()
            .map_err(|_| SyncError::InvalidResponse)?;
        serde_json::from_str(&text).map_err(|_| SyncError::InvalidResponse)
    }

    fn public_key(&self, destination: &SyncDestination) -> Result<DestinationKey, SyncError> {
        if let Some(key) = self.public_keys.borrow().get(destination) {
            return Ok(key.clone());
        }
        let published = self.get(&format!("{}/public-key", self.secrets_url(destination)))?;
        let text = |name: &str| published[name].as_str().ok_or(SyncError::InvalidResponse);
        let bytes: [u8; 32] = STANDARD
            .decode(text("key")?)
            .ok()
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or(SyncError::InvalidResponse)?;
        let key = DestinationKey {
            id: text("key_id")?.to_owned(),
            key: PublicKey::from(bytes),
        };
        self.public_keys
            .borrow_mut()
            .insert(destination.clone(), key.clone());
        Ok(key)
    }
}

impl SyncTarget for GitHub {
    fn names(&self, destination: &SyncDestination) -> Result<Vec<String>, SyncError> {
        // A repository and an environment hold at most 100 secrets each:
        // one full page.
        let page = self.get(&format!("{}?per_page=100", self.secrets_url(destination)))?;
        page["secrets"]
            .as_array()
            .ok_or(SyncError::InvalidResponse)?
            .iter()
            .map(|secret| {
                secret["name"]
                    .as_str()
                    .map(str::to_owned)
                    .ok_or(SyncError::InvalidResponse)
            })
            .collect()
    }

    fn put(
        &self,
        destination: &SyncDestination,
        name: &VarName,
        value: &SecretValue,
    ) -> Result<(), SyncError> {
        let recipient = self.public_key(destination)?;
        let sealed = recipient
            .key
            .seal(&mut OsRng, value.expose().as_bytes())
            .map_err(|_| SyncError::InvalidResponse)?;
        let body = json!({
            "encrypted_value": STANDARD.encode(sealed),
            "key_id": recipient.id,
        });

        let (agent, token) = self.session()?;
        let url = format!("{}/{name}", self.secrets_url(destination));
        let response = with_headers(agent.put(&url), token)
            .header("Content-Type", "application/json")
            .send(body.to_string());
        accepted(response).map(drop)
    }

    fn delete(&self, destination: &SyncDestination, name: &str) -> Result<(), SyncError> {
        let (agent, token) = self.session()?;
        let url = format!("{}/{}", self.secrets_url(destination), path_segment(name));
        accepted(with_headers(agent.delete(&url), token).call()).map(drop)
    }
}

/// The headers every request of the API needs.
fn with_headers<B>(request: RequestBuilder<B>, token: &SecretString) -> RequestBuilder<B> {
    let bearer = Zeroizing::new(format!("Bearer {}", token.expose_secret()));
    request
        .header("Authorization", bearer.as_str())
        .header("Accept", "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28")
}

/// The response if it is a success; the body of an error is never used.
fn accepted(response: Result<Response<Body>, ureq::Error>) -> Result<Response<Body>, SyncError> {
    let response = response.map_err(|_| SyncError::Network)?;
    let status = response.status();
    match status {
        _ if status.is_success() => Ok(response),
        _ if status.is_redirection() => Err(SyncError::Moved),
        StatusCode::UNAUTHORIZED => Err(SyncError::Unauthorized),
        StatusCode::FORBIDDEN => Err(SyncError::Forbidden),
        StatusCode::NOT_FOUND => Err(SyncError::NotFound),
        _ => Err(SyncError::Status(status.as_u16())),
    }
}

/// Percent-encodes everything but unreserved characters, so a name with `/`
/// or `?` stays one segment of the path.
fn path_segment(text: &str) -> String {
    let mut encoded = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            encoded.push(char::from(byte));
        } else {
            let _ = write!(encoded, "%{byte:02X}");
        }
    }
    encoded
}

/// The user's GitHub token: `GH_TOKEN`, else `GITHUB_TOKEN` (as the GitHub
/// CLI does), else what `gh auth token` prints for github.com. `gh`: the
/// GitHub CLI program. `None` when there is none.
pub fn github_token(environ: &dyn Environ, gh: &OsStr) -> Option<SecretString> {
    ["GH_TOKEN", "GITHUB_TOKEN"]
        .into_iter()
        .find_map(|name| {
            environ
                .var(name)
                .filter(|token| !token.expose_secret().trim().is_empty())
        })
        .or_else(|| {
            // Without the host gh may print the token of a GitHub Enterprise
            // server.
            let output = Command::new(gh)
                .args(["auth", "token", "--hostname", "github.com"])
                .stdin(Stdio::null())
                .stderr(Stdio::null())
                .output()
                .ok()?;
            let stdout = Zeroizing::new(output.stdout);
            let token = std::str::from_utf8(&stdout).ok()?.trim();
            (output.status.success() && !token.is_empty()).then(|| SecretString::from(token))
        })
}
