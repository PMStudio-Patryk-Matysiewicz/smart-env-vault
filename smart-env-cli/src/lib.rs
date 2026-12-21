//! `smart-env` command line: parser, global flags, exit codes and error
//! reporting shared by every command ([[05 - Kontrakt DX]], F06 11).
//!
//! Entry point: [`execute`]. `main` only wires real stdio to it, so the whole
//! CLI is testable in-process.
#![forbid(unsafe_code)]

mod audit;
mod backup;
mod check;
mod cli;
mod completions;
mod context;
mod copy;
mod diff;
mod doctor;
mod dotenv;
mod dump;
mod edit;
mod env_ref;
mod error;
mod exit;
mod export;
mod github;
mod hook;
mod import;
mod init;
mod interaction;
mod keys;
mod lock;
mod project_file;
mod projects;
mod reserved;
mod rotate;
mod run;
mod scan;
mod setup;
mod shell;
mod status;
mod sync;
mod target;
mod trust;
mod use_env;
mod variables;

pub use cli::{
    BackupAction, Cli, Command, EnvironmentAction, FormatArg, GlobalArgs, InjectArg, KindArg,
    OnOff, ProjectAction, ProviderArg, execute,
};
pub use context::{
    ChildCommand, Clipboard, Context, Environ, ProcessRunner, Runner, System, SystemClipboard,
    SystemEnviron, Terminal, UNLOCK_TTL,
};
pub use dotenv::{Dotenv, DotenvEntry, DotenvError, DotenvWarning};
pub use env_ref::{EnvRef, EnvRefError};
pub use error::CliError;
pub use exit::Exit;
pub use github::{GITHUB_API, GitHub, github_token};
pub use interaction::Interaction;
pub use keys::device_key;
pub use project_file::{FILE_NAME, ProjectFile, ProjectFileError, ResolvedProject};
pub use shell::{Shell, ShellEnv};
pub use sync::{GitHubSync, SyncConfigError, SyncError, SyncTarget};
pub use trust::{Trust, TrustStatus, check_trust};
