//! `smart-env` command line: parser, global flags, exit codes and error
//! reporting shared by every command ([[05 - Kontrakt DX]], F06 11).
//!
//! Entry point: [`execute`]. `main` only wires real stdio to it, so the whole
//! CLI is testable in-process.
#![forbid(unsafe_code)]

mod backup;
mod cli;
mod context;
mod diff;
mod dotenv;
mod env_ref;
mod error;
mod exit;
mod export;
mod hook;
mod import;
mod init;
mod interaction;
mod keys;
mod lock;
mod project_file;
mod projects;
mod reserved;
mod run;
mod setup;
mod shell;
mod status;
mod target;
mod trust;
mod use_env;
mod variables;

pub use cli::{
    BackupAction, Cli, Command, EnvironmentAction, FormatArg, GlobalArgs, InjectArg, KindArg,
    OnOff, ProjectAction, execute,
};
pub use context::{ChildCommand, Context, ProcessRunner, Runner, System, Terminal, UNLOCK_TTL};
pub use dotenv::{Dotenv, DotenvEntry, DotenvError, DotenvWarning};
pub use env_ref::{EnvRef, EnvRefError};
pub use error::CliError;
pub use exit::Exit;
pub use interaction::Interaction;
pub use keys::device_key;
pub use project_file::{FILE_NAME, ProjectFile, ProjectFileError, ResolvedProject};
pub use shell::{Shell, ShellEnv};
pub use trust::{Trust, TrustStatus, check_trust};
