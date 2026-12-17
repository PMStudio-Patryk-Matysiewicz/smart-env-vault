//! Shared harness for in-process CLI tests: a temporary data directory,
//! in-memory key stores and a scripted terminal.
#![allow(dead_code)] // each test crate uses a different part

pub mod session;

use secrecy::{ExposeSecret, SecretString};
use smart_env_cli::{
    ChildCommand, Clipboard, Context, Environ, Exit, Runner, Shell, ShellEnv, SyncError,
    SyncTarget, Terminal, execute,
};
use smart_env_vault::{
    DataPaths, DeviceKey, KeyError, KeyStore, MemoryStore, SecretValue, SyncDestination, VarName,
    Vault,
};
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::rc::Rc;
use std::time::Duration;
use tempfile::TempDir;

// --- terminal ---

type Answer = Box<dyn FnMut(&str, &str) -> String>;

/// Records everything shown and every question; answers with a function of
/// (transcript so far, question). Secret answers are never added to the
/// transcript (no echo).
pub struct ScriptedTerminal {
    pub transcript: String,
    pub questions: usize,
    pub secret_questions: usize,
    answer: Answer,
}

impl ScriptedTerminal {
    pub fn new(answer: impl FnMut(&str, &str) -> String + 'static) -> Self {
        Self {
            transcript: String::new(),
            questions: 0,
            secret_questions: 0,
            answer: Box::new(answer),
        }
    }

    /// Confirms the recovery key; secret questions get an empty answer.
    pub fn confirming() -> Self {
        Self::with_passphrase("")
    }

    /// Confirms the recovery key and answers every passphrase question
    /// with `passphrase`.
    pub fn with_passphrase(passphrase: &str) -> Self {
        let passphrase = passphrase.to_owned();
        Self::new(move |transcript, question| {
            if is_passphrase_question(question) {
                passphrase.clone()
            } else {
                last4(&shown_key(transcript))
            }
        })
    }
}

pub fn is_passphrase_question(question: &str) -> bool {
    question.to_lowercase().contains("passphrase")
}

impl Terminal for ScriptedTerminal {
    fn show(&mut self, text: &str) {
        self.transcript.push_str(text);
    }

    fn ask(&mut self, question: &str) -> io::Result<String> {
        self.transcript.push_str(question);
        self.questions += 1;
        Ok((self.answer)(&self.transcript, question))
    }

    fn ask_secret(&mut self, question: &str) -> io::Result<SecretString> {
        self.transcript.push_str(question);
        self.transcript.push('\n');
        self.secret_questions += 1;
        Ok(SecretString::from((self.answer)(
            &self.transcript,
            question,
        )))
    }
}

/// The recovery key as shown on the terminal (pre-SE-RECOVERY format).
pub fn shown_key(transcript: &str) -> String {
    transcript
        .split_whitespace()
        .find(|word| word.starts_with("AGE-SECRET-KEY-PQ-1"))
        .expect("recovery key shown on the terminal")
        .to_owned()
}

pub fn last4(key: &str) -> String {
    key[key.len() - 4..].to_owned()
}

// --- key stores ---

/// Keychain (or kernel keyring) that cannot be reached.
pub struct UnavailableStore(pub KeyError);

impl KeyStore for UnavailableStore {
    fn load(&self) -> Result<Option<DeviceKey>, KeyError> {
        Err(self.0)
    }
    fn save(&self, _: &DeviceKey) -> Result<(), KeyError> {
        Err(self.0)
    }
    fn delete(&self) -> Result<(), KeyError> {
        Err(self.0)
    }
}

/// Empty store that fails to save.
pub struct FailingSaveStore;

impl KeyStore for FailingSaveStore {
    fn load(&self) -> Result<Option<DeviceKey>, KeyError> {
        Ok(None)
    }
    fn save(&self, _: &DeviceKey) -> Result<(), KeyError> {
        Err(KeyError::Storage)
    }
    fn delete(&self) -> Result<(), KeyError> {
        Ok(())
    }
}

// --- clipboard ---

/// A clipboard in memory: what is on it, and every request to clear it
/// later. `unavailable` makes every call fail like a desktop without a
/// clipboard tool.
#[derive(Default)]
pub struct MemoryClipboard {
    pub content: RefCell<Option<String>>,
    pub clear_requests: RefCell<Vec<([u8; 32], Duration)>>,
    pub unavailable: Cell<bool>,
}

impl MemoryClipboard {
    fn check(&self) -> io::Result<()> {
        if self.unavailable.get() {
            Err(io::ErrorKind::NotFound.into())
        } else {
            Ok(())
        }
    }
}

impl Clipboard for MemoryClipboard {
    fn copy(&self, text: &SecretString) -> io::Result<()> {
        self.check()?;
        *self.content.borrow_mut() = Some(text.expose_secret().to_owned());
        Ok(())
    }

    fn paste(&self) -> io::Result<Option<SecretString>> {
        self.check()?;
        Ok(self.content.borrow().clone().map(SecretString::from))
    }

    fn clear(&self) -> io::Result<()> {
        self.check()?;
        *self.content.borrow_mut() = None;
        Ok(())
    }

    fn clear_later(&self, hash: [u8; 32], delay: Duration) -> io::Result<()> {
        self.check()?;
        self.clear_requests.borrow_mut().push((hash, delay));
        Ok(())
    }
}

// --- inherited environment ---

/// The variables of the shell `smart-env` was started in (empty by
/// default).
#[derive(Default)]
pub struct MemoryEnviron {
    pub vars: RefCell<BTreeMap<String, String>>,
}

impl MemoryEnviron {
    pub fn set(&self, name: &str, value: &str) {
        self.vars
            .borrow_mut()
            .insert(name.to_owned(), value.to_owned());
    }
}

impl Environ for MemoryEnviron {
    fn var(&self, name: &str) -> Option<SecretString> {
        self.vars
            .borrow()
            .get(name)
            .cloned()
            .map(SecretString::from)
    }
}

// --- GitHub ---

/// GitHub Actions secrets in memory. Like the real one it keeps names in
/// upper case and refuses names starting with `GITHUB_`.
#[derive(Default)]
pub struct MemoryGitHub {
    /// Name to value, by place: `firma/payments` (the whole repository) or
    /// `firma/payments:staging` (an environment).
    pub secrets: RefCell<BTreeMap<String, BTreeMap<String, String>>>,
    /// Every request, in order: `list PLACE`, `put PLACE NAME`,
    /// `delete PLACE NAME`. Refused ones too.
    pub requests: RefCell<Vec<String>>,
    /// Requests that fail, as written to `requests`.
    pub failures: RefCell<BTreeMap<String, SyncError>>,
}

impl MemoryGitHub {
    /// The secrets at `place`, as name and value pairs.
    pub fn at(&self, place: &str) -> Vec<(String, String)> {
        self.secrets
            .borrow()
            .get(place)
            .map(|secrets| secrets.clone().into_iter().collect())
            .unwrap_or_default()
    }

    /// Creates a secret the way someone does on the GitHub website.
    pub fn set_by_hand(&self, place: &str, name: &str, value: &str) {
        self.secrets
            .borrow_mut()
            .entry(place.to_owned())
            .or_default()
            .insert(name.to_owned(), value.to_owned());
    }

    /// Deletes a secret the way someone does on the GitHub website.
    pub fn delete_by_hand(&self, place: &str, name: &str) {
        let removed = self
            .secrets
            .borrow_mut()
            .get_mut(place)
            .and_then(|secrets| secrets.remove(name));
        assert!(removed.is_some(), "{name} is not at {place}");
    }

    /// Requests that change something, since the last call.
    pub fn take_writes(&self) -> Vec<String> {
        let mut requests = std::mem::take(&mut *self.requests.borrow_mut());
        requests.retain(|request| !request.starts_with("list "));
        requests
    }

    fn place(destination: &SyncDestination) -> String {
        assert_eq!(destination.provider, "github");
        match &destination.environment {
            Some(environment) => format!("{}:{environment}", destination.repository),
            None => destination.repository.clone(),
        }
    }

    fn request(&self, request: String) -> Result<(), SyncError> {
        let failure = self.failures.borrow().get(&request).copied();
        self.requests.borrow_mut().push(request);
        failure.map_or(Ok(()), Err)
    }
}

impl SyncTarget for MemoryGitHub {
    fn names(&self, destination: &SyncDestination) -> Result<Vec<String>, SyncError> {
        let place = Self::place(destination);
        self.request(format!("list {place}"))?;
        Ok(self.at(&place).into_iter().map(|(name, _)| name).collect())
    }

    fn put(
        &self,
        destination: &SyncDestination,
        name: &VarName,
        value: &SecretValue,
    ) -> Result<(), SyncError> {
        let place = Self::place(destination);
        let name = name.as_str().to_ascii_uppercase();
        self.request(format!("put {place} {name}"))?;
        if name.starts_with("GITHUB_") {
            return Err(SyncError::Status(422));
        }
        self.set_by_hand(&place, &name, value.expose());
        Ok(())
    }

    fn delete(&self, destination: &SyncDestination, name: &str) -> Result<(), SyncError> {
        let place = Self::place(destination);
        let name = name.to_ascii_uppercase();
        self.request(format!("delete {place} {name}"))?;
        self.secrets
            .borrow_mut()
            .get_mut(&place)
            .and_then(|secrets| secrets.remove(&name))
            .map(drop)
            .ok_or(SyncError::NotFound)
    }
}

// --- runner ---

/// What `run` started: program, arguments and the added variables.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Launched {
    pub program: String,
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
}

/// How the fake command ends.
#[derive(Clone, Copy, Debug)]
pub enum ChildResult {
    Exit(u8),
    NotFound,
    PermissionDenied,
}

/// Records every command instead of starting it.
pub struct RecordingRunner {
    launched: Rc<RefCell<Vec<Launched>>>,
    result: ChildResult,
}

impl Runner for RecordingRunner {
    fn run(&mut self, command: ChildCommand) -> io::Result<u8> {
        let text = |s: &std::ffi::OsString| s.to_str().unwrap().to_owned();
        self.launched.borrow_mut().push(Launched {
            program: text(&command.program),
            args: command.args.iter().map(text).collect(),
            env: command
                .env
                .iter()
                .map(|(name, value)| (name.clone(), value.expose_secret().to_owned()))
                .collect(),
        });
        match self.result {
            ChildResult::Exit(code) => Ok(code),
            ChildResult::NotFound => Err(io::ErrorKind::NotFound.into()),
            ChildResult::PermissionDenied => Err(io::ErrorKind::PermissionDenied.into()),
        }
    }
}

// --- machine ---

/// One machine: data directory, keychain (`keys`) and kernel keyring
/// (`session`).
pub struct Machine {
    _dir: TempDir,
    pub data: PathBuf,
    /// Working directory of commands: an empty project directory `payments`.
    pub project: PathBuf,
    pub keys: Box<dyn KeyStore>,
    pub session: Box<dyn KeyStore>,
    pub account_label: String,
    pub device_label: String,
    /// Commands started by `run`, in order.
    pub launched: Rc<RefCell<Vec<Launched>>>,
    /// How the next commands started by `run` end (default: exit 0).
    pub child: Cell<ChildResult>,
    /// Whether stdout is a terminal (default: no, as in a pipe).
    pub stdout_terminal: bool,
    /// `SMART_ENV_HOOK_STATE` of the calling shell; `None`: the hook is not
    /// loaded there.
    pub hook_state: Option<String>,
    /// `$VISUAL` / `$EDITOR` for `edit`.
    pub editor: Option<String>,
    /// Private temporary directory for `edit` (default: an empty `0700`
    /// directory `runtime` next to the data directory).
    pub private_temp_dir: Option<PathBuf>,
    /// The clipboard for `copy`.
    pub clipboard: MemoryClipboard,
    /// Variables of the calling shell, for `dump`.
    pub environ: MemoryEnviron,
    /// GitHub Actions secrets, for `sync github`.
    pub github: MemoryGitHub,
    /// `$HOME`: an empty directory next to the data directory.
    pub home: PathBuf,
    /// `$SHELL`; `None` by default, so `setup` installs no hook unless a
    /// test asks for it.
    pub shell: Option<String>,
    /// `$ZDOTDIR`.
    pub zdotdir: Option<PathBuf>,
    /// `$XDG_CONFIG_HOME`.
    pub xdg_config_home: Option<PathBuf>,
    /// Whether the machine is a Mac (bash reads login files there).
    pub macos: bool,
    /// `$PATH`: by default only the directory of [`Machine::executable`].
    pub path: Option<OsString>,
    /// The `smart-env` binary the hook script calls: a fake in a directory
    /// with a space and a quote in its name. It appends its arguments to
    /// `calls` and `SMART_ENV_HOOK_STATE` to `states` next to it, prints the
    /// file `output` and exits with the code in `exit` (default 0).
    pub executable: PathBuf,
}

/// Fake `smart-env` for hook scripts: logs its arguments, prints `output`.
const FAKE_SMART_ENV: &str = r#"#!/bin/sh
dir=$(dirname "$0")
printf '%s\n' "$*" >> "$dir/calls"
printf '%s\n' "${SMART_ENV_HOOK_STATE-}" >> "$dir/states"
if [ -f "$dir/output" ]; then cat "$dir/output"; fi
if [ -f "$dir/exit" ]; then exit "$(cat "$dir/exit")"; fi
"#;

pub struct Run {
    pub exit: Exit,
    pub stdout: String,
    pub stderr: String,
}

impl Machine {
    /// Working keychain and kernel keyring, both empty.
    pub fn new() -> Self {
        Self::with_stores(MemoryStore::default(), MemoryStore::default())
    }

    /// Working kernel keyring, this keychain.
    pub fn with_keys(keys: impl KeyStore + 'static) -> Self {
        Self::with_stores(keys, MemoryStore::default())
    }

    /// No system keychain: passphrase mode with a working kernel keyring.
    pub fn without_keychain() -> Self {
        Self::with_keys(UnavailableStore(KeyError::KeychainUnavailable))
    }

    pub fn with_stores(keys: impl KeyStore + 'static, session: impl KeyStore + 'static) -> Self {
        let dir = TempDir::new().unwrap();
        let data = dir.path().join("smart-env");
        let project = dir.path().join("payments");
        std::fs::create_dir(&project).unwrap();
        let home = dir.path().join("home");
        std::fs::create_dir(&home).unwrap();
        let runtime = dir.path().join("runtime");
        std::fs::create_dir(&runtime).unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let bin = dir.path().join("bin dir's");
        std::fs::create_dir(&bin).unwrap();
        let executable = bin.join("smart-env");
        std::fs::write(&executable, FAKE_SMART_ENV).unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        Self {
            _dir: dir,
            data,
            project,
            keys: Box::new(keys),
            session: Box::new(session),
            account_label: "trawers".to_owned(),
            device_label: "laptop".to_owned(),
            launched: Rc::default(),
            child: Cell::new(ChildResult::Exit(0)),
            stdout_terminal: false,
            hook_state: None,
            editor: None,
            private_temp_dir: Some(runtime),
            clipboard: MemoryClipboard::default(),
            environ: MemoryEnviron::default(),
            github: MemoryGitHub::default(),
            home,
            shell: None,
            zdotdir: None,
            xdg_config_home: None,
            macos: false,
            path: Some(bin.into_os_string()),
            executable,
        }
    }

    pub fn context<'a>(&'a self, terminal: Option<&'a mut dyn Terminal>) -> Context<'a> {
        Context {
            data: Some(DataPaths::from_root(&self.data)),
            keys: self.keys.as_ref(),
            session: self.session.as_ref(),
            account_label: self.account_label.clone(),
            device_label: self.device_label.clone(),
            current_dir: Some(self.project.clone()),
            terminal,
            stdout_is_terminal: self.stdout_terminal,
            editor: self.editor.clone().map(OsString::from),
            private_temp_dir: self.private_temp_dir.clone(),
            clipboard: &self.clipboard,
            environ: &self.environ,
            github: &self.github,
            stdin: Box::new(io::empty()),
            runner: Box::new(RecordingRunner {
                launched: Rc::clone(&self.launched),
                result: self.child.get(),
            }),
            shell: ShellEnv {
                shell: self.shell.clone().map(OsString::from),
                home: Some(self.home.clone()),
                zdotdir: self.zdotdir.clone(),
                xdg_config_home: self.xdg_config_home.clone(),
                path: self.path.clone(),
                macos: self.macos,
            },
            executable: Some(self.executable.clone()),
            hook_state: self.hook_state.clone(),
        }
    }

    pub fn run(&self, args: &[&str], terminal: Option<&mut ScriptedTerminal>) -> Run {
        self.run_with_stdin(args, terminal, b"")
    }

    /// Like [`Machine::run`], with `stdin` as standard input.
    pub fn run_with_stdin(
        &self,
        args: &[&str],
        terminal: Option<&mut ScriptedTerminal>,
        stdin: &[u8],
    ) -> Run {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let mut ctx = self.context(terminal.map(|t| t as &mut dyn Terminal));
        ctx.stdin = Box::new(stdin);
        let argv = std::iter::once("smart-env").chain(args.iter().copied());
        let exit = execute(argv, &mut ctx, &mut out, &mut err);
        Run {
            exit,
            stdout: String::from_utf8(out).unwrap(),
            stderr: String::from_utf8(err).unwrap(),
        }
    }

    /// `setup` on a terminal that confirms correctly; returns the run and
    /// the shown recovery key.
    pub fn setup(&self) -> (Run, String) {
        self.setup_with_passphrase("")
    }

    /// `setup` answering passphrase questions with `passphrase`.
    pub fn setup_with_passphrase(&self, passphrase: &str) -> (Run, String) {
        let mut terminal = ScriptedTerminal::with_passphrase(passphrase);
        let run = self.run(&["setup"], Some(&mut terminal));
        let key = shown_key(&terminal.transcript);
        (run, key)
    }

    /// Switches the working directory to a new empty directory `name`
    /// next to the data directory.
    pub fn use_project_dir(&mut self, name: &str) {
        self.project = self.data.parent().unwrap().join(name);
        std::fs::create_dir_all(&self.project).unwrap();
    }

    /// Writes a file in the project directory, creating its parent
    /// directories (`config/.env`).
    pub fn write(&self, name: &str, content: &str) {
        let path = self.project.join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }

    /// Reads a file of the project directory; `None` if it does not exist.
    pub fn read(&self, name: &str) -> Option<String> {
        std::fs::read_to_string(self.project.join(name)).ok()
    }

    pub fn exists(&self, name: &str) -> bool {
        self.project.join(name).exists()
    }

    /// Runs git in the project directory with a fixed identity; panics on
    /// failure.
    pub fn git(&self, args: &[&str]) -> String {
        git(&self.project, args)
    }

    pub fn vault_db(&self) -> PathBuf {
        self.data.join("vault.db")
    }

    pub fn state_db(&self) -> PathBuf {
        self.data.join("state.db")
    }

    pub fn key_file(&self) -> PathBuf {
        self.data.join("device.key")
    }

    pub fn vault(&self) -> Vault {
        Vault::open(&self.vault_db()).unwrap()
    }

    pub fn stored_key(&self) -> Option<DeviceKey> {
        self.keys.load().unwrap()
    }

    pub fn unlocked_key(&self) -> Option<DeviceKey> {
        self.session.load().unwrap()
    }

    pub fn assert_nothing_written(&self) {
        assert!(!self.vault_db().exists(), "vault.db left behind");
        assert!(!self.state_db().exists(), "state.db left behind");
        assert!(!self.key_file().exists(), "device.key left behind");
        assert!(
            self.keys.load().map_or(true, |key| key.is_none()),
            "device key left in the keychain"
        );
        assert!(
            self.session.load().map_or(true, |key| key.is_none()),
            "device key left in the kernel keyring"
        );
    }
}

/// Everything a run printed, for "never printed" checks.
pub fn printed(run: &Run) -> String {
    format!("{}{}", run.stdout, run.stderr)
}

pub fn json(stdout: &str) -> serde_json::Value {
    serde_json::from_str(stdout.trim()).unwrap()
}

/// Error code from `--json` output.
pub fn error_code(run: &Run) -> String {
    json(&run.stdout)["error"]["code"]
        .as_str()
        .unwrap()
        .to_owned()
}

/// Variables a test shell inherits from `cargo test`: enough to find
/// programs and handle Unicode. Nothing else, so variables exported by the
/// developer's own shell (for example by the smart-env hook in this
/// repository) cannot leak into what the tests check.
const INHERITED: &[&str] = &[
    "PATH", "HOME", "USER", "TMPDIR", "LANG", "LC_ALL", "LC_CTYPE",
];

/// Clears the environment of `command` except [`INHERITED`].
pub fn clean_env(command: &mut Command) -> &mut Command {
    command.env_clear();
    for name in INHERITED {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    command
}

/// The program for `shell`: `SMART_ENV_TEST_<SHELL>` if set (e.g.
/// `SMART_ENV_TEST_BASH=/bin/bash` for bash 3.2 on macOS), else from `PATH`.
pub fn program(shell: Shell) -> String {
    std::env::var(format!("SMART_ENV_TEST_{}", shell.name().to_uppercase()))
        .ok()
        .filter(|program| !program.is_empty())
        .unwrap_or_else(|| shell.name().to_owned())
}

/// Runs git in `dir` with a fixed identity and no user/system config;
/// panics on failure.
pub fn git(dir: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .current_dir(dir)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .args(["-c", "user.name=Test", "-c", "user.email=test@example.com"])
        .args([
            "-c",
            "init.defaultBranch=main",
            "-c",
            "commit.gpgsign=false",
        ])
        .args(args)
        .output()
        .expect("git is installed");
    assert!(
        output.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}
