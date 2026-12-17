//! What a command may touch outside its arguments: the data directory, the
//! key store, names for the account and device, and the terminal. `main`
//! builds it from the system ([`System`]); tests build it from temporary
//! directories and fakes.

use std::ffi::OsString;
use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use secrecy::{ExposeSecret, SecretString};
use smart_env_vault::{DataPaths, KernelKeyringStore, KeyStore, KeychainStore};

use crate::{GITHUB_API, GitHub, ShellEnv, SyncTarget, github_token};

/// How long `unlock` keeps the device key in the kernel keyring (ADR-002).
pub const UNLOCK_TTL: Duration = Duration::from_secs(8 * 60 * 60);

/// The user's terminal: shows text and asks questions.
///
/// Exists only when both stdin and stderr are terminals, so what goes
/// through it (e.g. the recovery key) never lands in a pipe, a log file or
/// CI output.
pub trait Terminal {
    /// Shows text to the user (no trailing newline added).
    fn show(&mut self, text: &str);
    /// Shows `question` and returns the answer without the line ending.
    ///
    /// # Errors
    /// Reading from the terminal failed or it was closed.
    fn ask(&mut self, question: &str) -> io::Result<String>;
    /// Like [`Terminal::ask`], but the answer is not echoed (passphrases).
    ///
    /// # Errors
    /// Reading from the terminal failed or it was closed.
    fn ask_secret(&mut self, question: &str) -> io::Result<SecretString>;
}

/// A command for `run` to start: program, arguments and the variables to add
/// to the inherited environment (they override inherited ones).
pub struct ChildCommand {
    /// Program, looked up in `PATH` like a shell does.
    pub program: OsString,
    /// Arguments, passed verbatim.
    pub args: Vec<OsString>,
    /// Variables from the vault; values never become arguments.
    pub env: Vec<(String, SecretString)>,
}

impl ChildCommand {
    /// The [`std::process::Command`] that starts it, inheriting stdio and the
    /// rest of the environment.
    pub fn to_command(&self) -> std::process::Command {
        let mut command = std::process::Command::new(&self.program);
        // The hook's state is for smart-env, not for the command.
        command.env_remove("SMART_ENV_HOOK_STATE");
        command.args(&self.args).envs(
            self.env
                .iter()
                .map(|(name, value)| (name, value.expose_secret())),
        );
        command
    }
}

/// Starts the command of `run`.
pub trait Runner {
    /// Runs `command` and returns its exit code. The real runner replaces
    /// the current process on Unix (`exec`), so it returns only on failure.
    ///
    /// # Errors
    /// The command could not be started (`NotFound`, `PermissionDenied`, …).
    fn run(&mut self, command: ChildCommand) -> io::Result<u8>;
}

/// Replaces the `smart-env` process with the command (Unix `exec`): its
/// exit code and signals are the command's own, and decrypted values do not
/// stay in a waiting `smart-env` process. Elsewhere: spawn and wait.
pub struct ProcessRunner;

impl Runner for ProcessRunner {
    #[cfg(unix)]
    fn run(&mut self, command: ChildCommand) -> io::Result<u8> {
        use std::os::unix::process::CommandExt;
        let _ = io::stdout().flush();
        let _ = io::stderr().flush();
        // Returns only if the command could not be started.
        Err(command.to_command().exec())
    }

    #[cfg(not(unix))]
    fn run(&mut self, command: ChildCommand) -> io::Result<u8> {
        let status = command.to_command().status()?;
        Ok(status
            .code()
            .and_then(|code| u8::try_from(code).ok())
            .unwrap_or(1))
    }
}

/// The system clipboard, for `copy`.
pub trait Clipboard {
    /// Puts `text` on the clipboard.
    ///
    /// # Errors
    /// `NotFound` when no clipboard tool is available; other I/O errors.
    fn copy(&self, text: &SecretString) -> io::Result<()>;
    /// What the clipboard holds now; `None` when it is empty.
    ///
    /// # Errors
    /// As [`Clipboard::copy`].
    fn paste(&self) -> io::Result<Option<SecretString>>;
    /// Empties the clipboard.
    ///
    /// # Errors
    /// As [`Clipboard::copy`].
    fn clear(&self) -> io::Result<()>;
    /// Empties the clipboard after `delay`, in the background, if it still
    /// holds the text whose SHA-256 is `hash`.
    ///
    /// # Errors
    /// The background task could not be started.
    fn clear_later(&self, hash: [u8; 32], delay: Duration) -> io::Result<()>;
}

/// The clipboard of the desktop: `wl-copy` / `wl-paste` (Wayland), `xclip`
/// or `xsel` (X11), `pbcopy` / `pbpaste` (macOS). Clearing later runs
/// `smart-env clipboard-clear` in the background.
pub struct SystemClipboard {
    executable: Option<PathBuf>,
}

impl SystemClipboard {
    /// `executable`: this `smart-env` binary, started in the background to
    /// clear the clipboard later.
    pub fn new(executable: Option<PathBuf>) -> Self {
        Self { executable }
    }
}

impl Clipboard for SystemClipboard {
    fn copy(&self, text: &SecretString) -> io::Result<()> {
        first_tool(
            |tool| tool.copy,
            |command| pipe_in(command, text.expose_secret().as_bytes()),
        )
    }

    fn paste(&self) -> io::Result<Option<SecretString>> {
        first_tool(
            |tool| tool.paste,
            |command| {
                let output = command
                    .stdin(Stdio::null())
                    .stderr(Stdio::null())
                    .output()?;
                // wl-paste fails when nothing is copied.
                if !output.status.success() || output.stdout.is_empty() {
                    return Ok(None);
                }
                let text = String::from_utf8(output.stdout)
                    .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
                Ok(Some(SecretString::from(text)))
            },
        )
    }

    fn clear(&self) -> io::Result<()> {
        first_tool(|tool| tool.clear, |command| pipe_in(command, b""))
    }

    fn clear_later(&self, hash: [u8; 32], delay: Duration) -> io::Result<()> {
        let executable = self
            .executable
            .as_ref()
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
        let mut command = std::process::Command::new(executable);
        command
            .arg("clipboard-clear")
            .arg("--after")
            .arg(delay.as_secs().to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            // Its own process group: Ctrl-C in the terminal does not stop it.
            command.process_group(0);
        }
        let mut child = command.spawn()?;
        let digest: String = hash.iter().map(|byte| format!("{byte:02x}")).collect();
        let mut stdin = child.stdin.take().ok_or(io::ErrorKind::BrokenPipe)?;
        stdin.write_all(digest.as_bytes())?;
        // Not waited for: it outlives smart-env by design.
        Ok(())
    }
}

/// One clipboard tool: how to copy, paste and clear with it.
struct ClipboardTool {
    copy: &'static [&'static str],
    paste: &'static [&'static str],
    clear: &'static [&'static str],
}

/// The tools for this desktop, in order of preference.
fn clipboard_tools() -> Vec<ClipboardTool> {
    if cfg!(target_os = "macos") {
        return vec![ClipboardTool {
            copy: &["pbcopy"],
            paste: &["pbpaste"],
            clear: &["pbcopy"],
        }];
    }
    let mut tools = Vec::new();
    if std::env::var_os("WAYLAND_DISPLAY").is_some() {
        tools.push(ClipboardTool {
            copy: &["wl-copy"],
            paste: &["wl-paste", "--no-newline"],
            clear: &["wl-copy", "--clear"],
        });
    }
    if std::env::var_os("DISPLAY").is_some() {
        tools.push(ClipboardTool {
            copy: &["xclip", "-selection", "clipboard", "-in"],
            paste: &["xclip", "-selection", "clipboard", "-out"],
            clear: &["xclip", "-selection", "clipboard", "-in"],
        });
        tools.push(ClipboardTool {
            copy: &["xsel", "--clipboard", "--input"],
            paste: &["xsel", "--clipboard", "--output"],
            clear: &["xsel", "--clipboard", "--clear"],
        });
    }
    tools
}

/// Runs `action` with the first tool that is installed; `NotFound` when
/// none is.
fn first_tool<T>(
    argv: impl Fn(&ClipboardTool) -> &'static [&'static str],
    action: impl Fn(&mut std::process::Command) -> io::Result<T>,
) -> io::Result<T> {
    for tool in clipboard_tools() {
        let argv = argv(&tool);
        let mut command = std::process::Command::new(argv[0]);
        command.args(&argv[1..]);
        match action(&mut command) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            result => return result,
        }
    }
    Err(io::ErrorKind::NotFound.into())
}

/// Starts `command` with `input` on its stdin and waits for it. Its output
/// is discarded (wl-copy and xclip stay in the background to serve the
/// clipboard and must not hold our pipes).
fn pipe_in(command: &mut std::process::Command, input: &[u8]) -> io::Result<()> {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let mut stdin = child.stdin.take().ok_or(io::ErrorKind::BrokenPipe)?;
    stdin.write_all(input)?;
    drop(stdin);
    let status = child.wait()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "{} failed",
            command.get_program().to_string_lossy()
        )))
    }
}

/// The variables of the `smart-env` process, inherited from the shell it
/// was started in: what a program started there directly would see.
pub trait Environ {
    /// The value of `name`; `None` when it is not set or not UTF-8.
    fn var(&self, name: &str) -> Option<SecretString>;
}

/// The real process environment.
pub struct SystemEnviron;

impl Environ for SystemEnviron {
    fn var(&self, name: &str) -> Option<SecretString> {
        std::env::var(name).ok().map(SecretString::from)
    }
}

/// Everything a command may use besides its arguments.
pub struct Context<'a> {
    /// Data directory (`vault.db`, `state.db`); `None` if the system did not
    /// provide one.
    pub data: Option<DataPaths>,
    /// Where the device key is kept in keychain mode.
    pub keys: &'a dyn KeyStore,
    /// Where the unlocked key is kept in passphrase mode (kernel keyring,
    /// expires after [`UNLOCK_TTL`]).
    pub session: &'a dyn KeyStore,
    /// Label of the owner account created by `setup` (system user name).
    pub account_label: String,
    /// Label of this device (host name).
    pub device_label: String,
    /// Working directory of the command (project commands start here);
    /// `None` if the system cannot tell.
    pub current_dir: Option<PathBuf>,
    /// The user's terminal; `None` without one (pipe, CI, installer).
    pub terminal: Option<&'a mut dyn Terminal>,
    /// Whether stdout is a terminal: `export` refuses to print values there
    /// without `--reveal`.
    pub stdout_is_terminal: bool,
    /// The editor for `edit` (`$VISUAL`, else `$EDITOR`); `None`: `vi`.
    pub editor: Option<OsString>,
    /// A directory only this user can read, in memory if possible
    /// (`$XDG_RUNTIME_DIR`; `$TMPDIR` on macOS), for the file of `edit`;
    /// `None` when there is none.
    pub private_temp_dir: Option<PathBuf>,
    /// The clipboard for `copy`.
    pub clipboard: &'a dyn Clipboard,
    /// The variables this process inherited from the shell, for `dump`.
    pub environ: &'a dyn Environ,
    /// GitHub Actions secrets, for `sync github`.
    pub github: &'a dyn SyncTarget,
    /// Standard input, read only on request (`set --stdin`).
    pub stdin: Box<dyn Read + 'a>,
    /// Starts the command of `run`.
    pub runner: Box<dyn Runner + 'a>,
    /// The user's shell and where its startup files are (hook installation).
    pub shell: ShellEnv,
    /// This `smart-env` binary, called by the hook script by its absolute
    /// path; `None` if the system cannot tell.
    pub executable: Option<PathBuf>,
    /// The shell hook's state from the previous prompt
    /// (`SMART_ENV_HOOK_STATE`, set by the hook and the `smart-env` shell
    /// function); `None` when neither is loaded, empty when nothing is
    /// active.
    pub hook_state: Option<String>,
}

/// Owns the real system resources a [`Context`] borrows.
pub struct System {
    data: Option<DataPaths>,
    keys: KeychainStore,
    session: KernelKeyringStore,
    account_label: String,
    device_label: String,
    current_dir: Option<PathBuf>,
    terminal: Option<StdTerminal>,
    stdout_is_terminal: bool,
    editor: Option<OsString>,
    private_temp_dir: Option<PathBuf>,
    clipboard: SystemClipboard,
    environ: SystemEnviron,
    github: GitHub,
    shell: ShellEnv,
    executable: Option<PathBuf>,
    hook_state: Option<String>,
}

impl System {
    /// Data directory, system keychain, user and host names, and the
    /// terminal when stdin and stderr are both terminals.
    pub fn detect() -> Self {
        let user = whoami::username().unwrap_or_default();
        Self {
            data: DataPaths::discover().ok(),
            keys: KeychainStore::new(if user.is_empty() {
                "default".to_owned()
            } else {
                user.clone()
            }),
            session: KernelKeyringStore::new(UNLOCK_TTL),
            account_label: user,
            device_label: whoami::hostname().unwrap_or_default(),
            current_dir: std::env::current_dir().ok(),
            terminal: (io::stdin().is_terminal() && io::stderr().is_terminal())
                .then_some(StdTerminal),
            stdout_is_terminal: io::stdout().is_terminal(),
            editor: ["VISUAL", "EDITOR"]
                .into_iter()
                .find_map(|name| std::env::var_os(name).filter(|value| !value.is_empty())),
            private_temp_dir: private_temp_dir(),
            clipboard: SystemClipboard::new(std::env::current_exe().ok()),
            environ: SystemEnviron,
            github: GitHub::new(GITHUB_API, || github_token(&SystemEnviron, "gh".as_ref())),
            shell: ShellEnv::detect(),
            executable: std::env::current_exe().ok(),
            // Empty: the hook is loaded and nothing is active.
            hook_state: std::env::var("SMART_ENV_HOOK_STATE").ok(),
        }
    }

    /// Borrows the resources for one [`crate::execute`] call.
    pub fn context(&mut self) -> Context<'_> {
        Context {
            data: self.data.clone(),
            keys: &self.keys,
            session: &self.session,
            account_label: self.account_label.clone(),
            device_label: self.device_label.clone(),
            current_dir: self.current_dir.clone(),
            terminal: self
                .terminal
                .as_mut()
                .map(|terminal| terminal as &mut dyn Terminal),
            stdout_is_terminal: self.stdout_is_terminal,
            editor: self.editor.clone(),
            private_temp_dir: self.private_temp_dir.clone(),
            clipboard: &self.clipboard,
            environ: &self.environ,
            github: &self.github,
            stdin: Box::new(io::stdin()),
            runner: Box::new(ProcessRunner),
            shell: self.shell.clone(),
            executable: self.executable.clone(),
            hook_state: self.hook_state.clone(),
        }
    }
}

/// `$XDG_RUNTIME_DIR` (tmpfs, owner only); on macOS `$TMPDIR`, a
/// per-user directory.
fn private_temp_dir() -> Option<PathBuf> {
    let var = |name: &str| {
        std::env::var_os(name)
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
    };
    var("XDG_RUNTIME_DIR").or_else(|| {
        if cfg!(target_os = "macos") {
            var("TMPDIR")
        } else {
            None
        }
    })
}

/// stderr for showing, stdin for answers.
struct StdTerminal;

impl Terminal for StdTerminal {
    fn show(&mut self, text: &str) {
        let _ = io::stderr().lock().write_all(text.as_bytes());
    }

    fn ask(&mut self, question: &str) -> io::Result<String> {
        let mut stderr = io::stderr().lock();
        stderr.write_all(question.as_bytes())?;
        stderr.flush()?;
        let mut line = String::new();
        if io::stdin().lock().read_line(&mut line)? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        Ok(line.trim_end_matches(['\n', '\r']).to_owned())
    }

    fn ask_secret(&mut self, question: &str) -> io::Result<SecretString> {
        rpassword::prompt_password(question).map(SecretString::from)
    }
}
