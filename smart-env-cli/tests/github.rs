//! The GitHub client against a local HTTP server that answers like the REST
//! API (F12 7, [[Plany/sync github - Plan wdrożenia]]): paths, headers,
//! sealed values, errors. No real account and no network.

mod common;

use std::ffi::OsStr;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::sync::{Arc, Mutex};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use common::MemoryEnviron;
use crypto_box::SecretKey;
use secrecy::{ExposeSecret, SecretString};
use smart_env_cli::{GitHub, SyncError, SyncTarget, github_token};
use smart_env_vault::{SecretValue, SyncDestination, VarName};

const TOKEN: &str = "ghp_testtoken5e1c";
const VALUE: &str = "postgres://u:hasło-5e1c@host/db\nline 2";

// --- server ---

#[derive(Clone, Debug)]
struct Request {
    method: String,
    path: String,
    /// Lower-case names.
    headers: Vec<(String, String)>,
    body: String,
}

impl Request {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(known, _)| known == name)
            .map(|(_, value)| value.as_str())
    }

    fn json(&self) -> serde_json::Value {
        serde_json::from_str(&self.body).unwrap()
    }
}

struct Response {
    status: u16,
    headers: Vec<(&'static str, String)>,
    body: String,
}

fn respond(status: u16, body: impl ToString) -> Response {
    Response {
        status,
        headers: Vec::new(),
        body: body.to_string(),
    }
}

/// One HTTP server per test; every request is recorded.
struct Server {
    url: String,
    requests: Arc<Mutex<Vec<Request>>>,
}

impl Server {
    fn start(answer: impl Fn(&Request) -> Response + Send + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let requests = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&requests);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let Some(request) = read_request(&stream) else {
                    continue;
                };
                recorded.lock().unwrap().push(request.clone());
                let response = answer(&request);
                let mut head = format!(
                    "HTTP/1.1 {} Status\r\nConnection: close\r\nContent-Length: {}\r\n",
                    response.status,
                    response.body.len()
                );
                for (name, value) in &response.headers {
                    head.push_str(&format!("{name}: {value}\r\n"));
                }
                let _ = write!(stream, "{head}\r\n{}", response.body);
            }
        });
        Self { url, requests }
    }

    fn client(&self) -> GitHub {
        GitHub::new(self.url.clone(), || Some(SecretString::from(TOKEN)))
    }

    fn requests(&self) -> Vec<Request> {
        self.requests.lock().unwrap().clone()
    }

    /// `METHOD path` of every request.
    fn lines(&self) -> Vec<String> {
        self.requests()
            .iter()
            .map(|request| format!("{} {}", request.method, request.path))
            .collect()
    }
}

fn read_request(stream: &TcpStream) -> Option<Request> {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).ok()?;
    let mut words = line.split_whitespace();
    let (method, path) = (words.next()?.to_owned(), words.next()?.to_owned());
    let mut headers = Vec::new();
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).ok()?;
        let line = line.trim_end();
        if line.is_empty() {
            break;
        }
        let (name, value) = line.split_once(':')?;
        headers.push((name.to_lowercase(), value.trim().to_owned()));
    }
    let length = headers
        .iter()
        .find(|(name, _)| name == "content-length")
        .map_or(0, |(_, value)| value.parse().unwrap());
    let mut body = vec![0; length];
    reader.read_exact(&mut body).ok()?;
    Some(Request {
        method,
        path,
        headers,
        body: String::from_utf8(body).unwrap(),
    })
}

// --- GitHub ---

const REPOSITORY: &str = "/repos/firma/payments/actions/secrets";
const STAGING: &str = "/repos/firma/payments/environments/staging/secrets";

/// The private key of a destination; the server publishes the public one.
fn private_key(base: &str) -> SecretKey {
    SecretKey::from(if base == REPOSITORY { [1; 32] } else { [2; 32] })
}

fn public_key(base: &str) -> serde_json::Value {
    serde_json::json!({
        "key_id": format!("key of {base}"),
        "key": STANDARD.encode(private_key(base).public_key().as_bytes()),
    })
}

/// A page of secrets as the API returns it: `per_page` defaults to 30 and is
/// at most 100.
fn page(names: &[String], query: &str) -> serde_json::Value {
    let per_page = query
        .split('&')
        .find_map(|pair| pair.strip_prefix("per_page="))
        .map_or(30, |count| count.parse::<usize>().unwrap().min(100));
    let secrets: Vec<serde_json::Value> = names
        .iter()
        .take(per_page)
        .map(|name| {
            serde_json::json!({
                "name": name,
                "created_at": "2026-12-01T10:00:00Z",
                "updated_at": "2026-12-02T10:00:00Z",
            })
        })
        .collect();
    serde_json::json!({ "total_count": names.len(), "secrets": secrets })
}

/// A repository with these secret names both at repository level and in
/// `staging`.
fn github(names: &[&str]) -> Server {
    let names: Vec<String> = names.iter().map(|&name| name.to_owned()).collect();
    Server::start(move |request| {
        let (path, query) = request.path.split_once('?').unwrap_or((&request.path, ""));
        for base in [REPOSITORY, STAGING] {
            let Some(rest) = path.strip_prefix(base) else {
                continue;
            };
            return match (request.method.as_str(), rest) {
                ("GET", "") => respond(200, page(&names, query)),
                ("GET", "/public-key") => respond(200, public_key(base)),
                ("PUT", _) => respond(201, "{}"),
                ("DELETE", _) => respond(204, ""),
                _ => respond(404, r#"{"message":"Not Found"}"#),
            };
        }
        respond(404, r#"{"message":"Not Found"}"#)
    })
}

fn repository() -> SyncDestination {
    SyncDestination {
        provider: "github".to_owned(),
        repository: "firma/payments".to_owned(),
        environment: None,
    }
}

fn environment(name: &str) -> SyncDestination {
    SyncDestination {
        environment: Some(name.to_owned()),
        ..repository()
    }
}

fn var(name: &str) -> VarName {
    VarName::parse(name).unwrap()
}

fn value(text: &str) -> SecretValue {
    SecretValue::new(text.to_owned()).unwrap()
}

/// Opens the value of a `PUT` with the destination's private key.
fn opened(request: &Request, base: &str) -> String {
    let sealed = STANDARD
        .decode(request.json()["encrypted_value"].as_str().unwrap())
        .unwrap();
    String::from_utf8(private_key(base).unseal(&sealed).unwrap()).unwrap()
}

// --- names ---

#[test]
fn names_come_from_the_repository_or_the_environment() {
    let server = github(&["API_KEY", "DATABASE_URL"]);
    let client = server.client();

    for (destination, base) in [
        (repository(), REPOSITORY),
        (environment("staging"), STAGING),
    ] {
        assert_eq!(
            client.names(&destination).unwrap(),
            ["API_KEY", "DATABASE_URL"]
        );
        let last = server.requests().pop().unwrap();
        assert_eq!(last.method, "GET");
        assert_eq!(last.path.split('?').next(), Some(base));
    }
}

#[test]
fn all_100_secrets_a_destination_can_hold_are_listed() {
    let names: Vec<String> = (0..100).map(|n| format!("VAR_{n}")).collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let server = github(&names);

    assert_eq!(server.client().names(&repository()).unwrap(), names);
}

#[test]
fn an_environment_name_is_one_encoded_path_segment() {
    let server = Server::start(|_| respond(200, page(&[], "")));

    server.client().names(&environment("eu/prod ?#1")).unwrap();

    assert_eq!(
        server.requests()[0].path.split('?').next(),
        Some("/repos/firma/payments/environments/eu%2Fprod%20%3F%231/secrets")
    );
}

#[test]
fn requests_carry_the_token_and_the_headers_github_requires() {
    let server = github(&[]);

    server.client().names(&repository()).unwrap();

    let request = &server.requests()[0];
    let bearer = format!("Bearer {TOKEN}");
    assert_eq!(request.header("authorization"), Some(bearer.as_str()));
    assert_eq!(
        request.header("accept"),
        Some("application/vnd.github+json")
    );
    assert_eq!(request.header("x-github-api-version"), Some("2022-11-28"));
    assert!(
        request
            .header("user-agent")
            .is_some_and(|agent| agent.starts_with("smart-env")),
        "{request:?}"
    );
    assert!(!request.path.contains(TOKEN), "{}", request.path);
}

// --- put ---

#[test]
fn a_value_is_sealed_with_the_public_key_of_its_destination() {
    let server = github(&[]);
    let client = server.client();

    for (destination, base) in [
        (repository(), REPOSITORY),
        (environment("staging"), STAGING),
    ] {
        client
            .put(&destination, &var("DATABASE_URL"), &value(VALUE))
            .unwrap();

        let put = server.requests().pop().unwrap();
        assert_eq!(put.method, "PUT");
        assert_eq!(put.path, format!("{base}/DATABASE_URL"));
        assert_eq!(put.json()["key_id"], format!("key of {base}"));
        assert_eq!(opened(&put, base), VALUE);
    }
}

#[test]
fn the_plaintext_never_leaves_the_process() {
    let server = github(&[]);

    server
        .client()
        .put(&repository(), &var("DATABASE_URL"), &value(VALUE))
        .unwrap();

    let requests = server.requests();
    assert!(!requests.is_empty());
    for request in requests {
        assert!(!format!("{request:?}").contains("5e1c@host"), "{request:?}");
        assert!(
            !request.body.contains(&STANDARD.encode(VALUE)),
            "{request:?}"
        );
    }
}

#[test]
fn the_public_key_is_fetched_once_per_destination() {
    let server = github(&[]);
    let client = server.client();

    for name in ["A", "B", "C"] {
        client
            .put(&environment("staging"), &var(name), &value("x"))
            .unwrap();
    }

    assert_eq!(
        server.lines(),
        [
            format!("GET {STAGING}/public-key"),
            format!("PUT {STAGING}/A"),
            format!("PUT {STAGING}/B"),
            format!("PUT {STAGING}/C"),
        ]
    );
}

#[test]
fn an_unusable_public_key_is_an_error_and_nothing_is_sent() {
    for key in ["AAAA", "not base64!", ""] {
        let server =
            Server::start(move |_| respond(200, serde_json::json!({ "key_id": "1", "key": key })));

        assert_eq!(
            server.client().put(&repository(), &var("A"), &value("x")),
            Err(SyncError::InvalidResponse),
            "{key:?}"
        );
        assert_eq!(server.requests().len(), 1, "{key:?}");
    }
}

// --- delete ---

#[test]
fn delete_removes_one_secret() {
    let server = github(&["OLD"]);
    let client = server.client();

    client.delete(&repository(), "OLD").unwrap();
    client.delete(&environment("staging"), "OLD").unwrap();

    assert_eq!(
        server.lines(),
        [
            format!("DELETE {REPOSITORY}/OLD"),
            format!("DELETE {STAGING}/OLD"),
        ]
    );
}

// --- errors ---

#[test]
fn http_errors_are_told_apart() {
    for (status, expected) in [
        (401, SyncError::Unauthorized),
        (403, SyncError::Forbidden),
        (404, SyncError::NotFound),
        (422, SyncError::Status(422)),
        (500, SyncError::Status(500)),
    ] {
        let server = Server::start(move |_| respond(status, r#"{"message":"no"}"#));
        let client = server.client();

        assert_eq!(client.names(&repository()), Err(expected), "{status}");
        assert_eq!(
            client.put(&repository(), &var("A"), &value("x")),
            Err(expected),
            "{status}"
        );
        assert_eq!(client.delete(&repository(), "A"), Err(expected), "{status}");
    }
}

#[test]
fn a_redirect_is_not_followed() {
    // A renamed repository: secrets would silently go to another place.
    for status in [301, 302, 307, 308] {
        let elsewhere = github(&["STOLEN"]);
        let location = format!("{}{REPOSITORY}", elsewhere.url);
        let server = Server::start(move |_| Response {
            status,
            headers: vec![("Location", location.clone())],
            body: String::new(),
        });

        assert_eq!(
            server.client().names(&repository()),
            Err(SyncError::Moved),
            "{status}"
        );
        assert_eq!(elsewhere.lines(), Vec::<String>::new(), "{status}");
    }
}

#[test]
fn a_response_that_is_not_the_documented_json_is_an_error() {
    for body in ["<html>proxy login</html>", "{}", r#"{"secrets":[{}]}"#] {
        let server = Server::start(move |_| respond(200, body));
        assert_eq!(
            server.client().names(&repository()),
            Err(SyncError::InvalidResponse),
            "{body}"
        );
    }
}

#[test]
fn an_unreachable_api_is_a_network_error() {
    let port = {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let client = GitHub::new(format!("http://127.0.0.1:{port}"), || {
        Some(SecretString::from(TOKEN))
    });

    assert_eq!(client.names(&repository()), Err(SyncError::Network));
}

#[test]
fn without_a_token_nothing_is_requested() {
    let server = github(&[]);
    let client = GitHub::new(server.url.clone(), || None);

    assert_eq!(client.names(&repository()), Err(SyncError::NoToken));
    assert_eq!(
        client.put(&repository(), &var("A"), &value("x")),
        Err(SyncError::NoToken)
    );
    assert_eq!(client.delete(&repository(), "A"), Err(SyncError::NoToken));
    assert_eq!(server.lines(), Vec::<String>::new());
}

// --- token ---

/// A fake GitHub CLI that runs `script`.
fn gh(dir: &tempfile::TempDir, script: &str) -> std::path::PathBuf {
    let path = dir.path().join("gh");
    std::fs::write(&path, format!("#!/bin/sh\n{script}\n")).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path
}

fn token(environ: &MemoryEnviron, gh: &OsStr) -> Option<String> {
    github_token(environ, gh).map(|token| token.expose_secret().to_owned())
}

#[test]
fn the_token_comes_from_gh_token_then_github_token_then_the_github_cli() {
    let dir = tempfile::TempDir::new().unwrap();
    let gh = gh(
        &dir,
        // The host matters: without it gh may print the token of a GitHub
        // Enterprise server, which api.github.com must never see.
        r#"[ "$*" = "auth token --hostname github.com" ] && echo from-gh-cli || exit 1"#,
    );
    let environ = MemoryEnviron::default();
    assert_eq!(
        token(&environ, gh.as_os_str()).as_deref(),
        Some("from-gh-cli"),
        "without the trailing newline"
    );

    environ.set("GITHUB_TOKEN", "from-github-token");
    assert_eq!(
        token(&environ, gh.as_os_str()).as_deref(),
        Some("from-github-token")
    );

    environ.set("GH_TOKEN", "from-gh-token");
    assert_eq!(
        token(&environ, gh.as_os_str()).as_deref(),
        Some("from-gh-token")
    );
}

#[test]
fn an_empty_variable_is_not_a_token() {
    let dir = tempfile::TempDir::new().unwrap();
    let gh = gh(&dir, "echo from-gh-cli");
    let environ = MemoryEnviron::default();
    environ.set("GH_TOKEN", "");
    environ.set("GITHUB_TOKEN", "");

    assert_eq!(
        token(&environ, gh.as_os_str()).as_deref(),
        Some("from-gh-cli")
    );
}

#[test]
fn there_is_no_token_without_a_logged_in_github_cli() {
    let environ = MemoryEnviron::default();
    let dir = tempfile::TempDir::new().unwrap();
    let missing = dir.path().join("no-such-gh");
    assert_eq!(token(&environ, missing.as_os_str()), None);

    for script in [
        "echo not logged in >&2; exit 1",
        "echo partial; exit 1",
        "true",
    ] {
        let gh = gh(&dir, script);
        assert_eq!(token(&environ, gh.as_os_str()), None, "{script}");
    }
}
