use std::ffi::OsString;
use std::io::Write;

use clap::error::{ContextKind, ContextValue, ErrorKind};
use clap::{Args, Parser, Subcommand, ValueEnum};

use crate::{
    CliError, Context, EnvRef, Exit, Interaction, Shell, audit, backup, check, completions, copy,
    diff, doctor, dump, edit, export, hook, import, init, lock, projects, reserved, rotate, run,
    scan, setup, status, sync, trust, use_env, variables,
};

/// `smart-env` command line.
#[derive(Debug, Parser)]
#[command(
    name = "smart-env",
    version,
    about = "Project secrets without .env files"
)]
pub struct Cli {
    /// Flags accepted by every command.
    #[command(flatten)]
    pub global: GlobalArgs,
    /// Command to run.
    #[command(subcommand)]
    pub command: Command,
}

/// Flags accepted before or after any command.
#[derive(Debug, Args)]
pub struct GlobalArgs {
    /// `<environment>` or `<project>/<environment>`.
    #[arg(long, global = true, value_name = "[PROJECT/]ENVIRONMENT")]
    pub env: Option<EnvRef>,
    /// Machine-readable output, errors included.
    #[arg(long, global = true)]
    pub json: bool,
    /// Answer "yes" to every confirmation (non-interactive mode).
    #[arg(long, short = 'y', global = true)]
    pub yes: bool,
}

/// `--inject` value of `set`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum InjectArg {
    /// Shell hook and `run`.
    Shell,
    /// Only `smart-env run`.
    Run,
}

/// `on` / `off` switch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum OnOff {
    /// Enabled.
    On,
    /// Disabled.
    Off,
}

/// `--format` of `export`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum FormatArg {
    /// `NAME=value` lines, quoted only when needed (docker --env-file reads
    /// plain values as they are).
    Dotenv,
    /// One JSON object `{"NAME": "value"}`.
    Json,
    /// `export NAME='value'` lines for sh, bash and zsh.
    Shell,
}

/// Provider of `sync`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum ProviderArg {
    /// GitHub Actions secrets.
    Github,
}

/// `--kind` of `environment create`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum KindArg {
    /// Local development.
    Dev,
    /// Pre-production.
    Staging,
    /// Production (protected by default).
    Prod,
    /// Anything else.
    Custom,
}

/// `smart-env project ...`.
#[derive(Debug, Subcommand)]
pub enum ProjectAction {
    /// Projects in the vault.
    #[command(after_help = "Examples:
  smart-env project ls
  smart-env project ls --json")]
    Ls,
    /// Create an empty project (smart-env init links a directory to it).
    #[command(after_help = "Examples:
  smart-env project create payments
  # then, in the project directory:
  smart-env init")]
    Create {
        /// Project name.
        name: String,
    },
    /// Rename a project; smart-env.toml files keep working through project_id.
    #[command(after_help = "Examples:
  smart-env project rename payments billing")]
    Rename {
        /// Current name.
        from: String,
        /// New name.
        to: String,
    },
    /// Delete a project with all its environments and their history (cannot
    /// be undone).
    #[command(after_help = "Examples:
  smart-env project rm old-prototype
  smart-env project rm old-prototype --yes   # no confirmation")]
    Rm {
        /// Project name.
        name: String,
    },
}

/// `smart-env environment ...`.
#[derive(Debug, Subcommand)]
pub enum EnvironmentAction {
    /// Environments of a project (default: the project of smart-env.toml).
    #[command(after_help = "Examples:
  smart-env environment ls            # project of ./smart-env.toml
  smart-env environment ls payments")]
    Ls {
        /// Project name.
        project: Option<String>,
    },
    /// Create an environment.
    #[command(after_help = "Examples:
  smart-env environment create staging
  smart-env environment create payments/qa --kind staging
  smart-env environment create live --kind prod --protected")]
    Create {
        /// `<environment>` or `<project>/<environment>`.
        #[arg(value_name = "[PROJECT/]ENVIRONMENT")]
        environment: EnvRef,
        /// Classification (default: from the name, e.g. prod for prod).
        #[arg(long, value_enum)]
        kind: Option<KindArg>,
        /// Never load it in the shell; other commands ask first.
        #[arg(long)]
        protected: bool,
    },
    /// Rename an environment (variables, history and ids stay).
    #[command(after_help = "Examples:
  smart-env environment rename qa staging
  smart-env environment rename payments/qa staging")]
    Rename {
        /// `<environment>` or `<project>/<environment>`.
        #[arg(value_name = "[PROJECT/]ENVIRONMENT")]
        from: EnvRef,
        /// New name.
        to: String,
    },
    /// Delete an environment with its variables and their history (cannot be
    /// undone).
    #[command(after_help = "Examples:
  smart-env environment rm qa
  smart-env environment rm payments/qa --yes")]
    Rm {
        /// `<environment>` or `<project>/<environment>`.
        #[arg(value_name = "[PROJECT/]ENVIRONMENT")]
        environment: EnvRef,
    },
    /// Protect an environment: never loaded in the shell, other commands ask.
    #[command(after_help = "Examples:
  smart-env environment protect prod
  smart-env environment protect payments/prod")]
    Protect {
        /// `<environment>` or `<project>/<environment>`.
        #[arg(value_name = "[PROJECT/]ENVIRONMENT")]
        environment: EnvRef,
    },
    /// Stop protecting an environment.
    #[command(after_help = "Examples:
  smart-env environment unprotect staging")]
    Unprotect {
        /// `<environment>` or `<project>/<environment>`.
        #[arg(value_name = "[PROJECT/]ENVIRONMENT")]
        environment: EnvRef,
    },
}

/// `smart-env backup ...`.
#[derive(Debug, Subcommand)]
pub enum BackupAction {
    /// Write an encrypted copy of the vault to a new file (no values in
    /// plaintext, no device settings).
    #[command(after_help = "Examples:
  smart-env backup create ~/backups/smart-env.backup
  smart-env backup create ~/backups/smart-env.backup --json")]
    Create {
        /// The backup file to create; an existing file is never overwritten.
        file: std::path::PathBuf,
    },
    /// Check that a backup is intact and that this device can open it.
    #[command(after_help = "Examples:
  smart-env backup verify ~/backups/smart-env.backup")]
    Verify {
        /// The backup file.
        file: std::path::PathBuf,
    },
}

/// Commands of step 2 (Stage 1). Behaviour comes with each checklist item.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Once per machine: device key, vault, recovery key.
    #[command(after_help = "Examples:
  smart-env setup")]
    Setup,
    /// Import `.env` files of the current project.
    #[command(after_help = "Examples:
  cd ~/code/payments
  smart-env init
  smart-env init --yes   # no questions, e.g. in scripts")]
    Init,
    /// Import one `.env` file into an existing environment (environment from
    /// the file name unless `--env`).
    #[command(after_help = "Examples:
  smart-env import config/.env.staging   # into environment staging
  smart-env import secrets.env --env prod")]
    Import {
        /// The `.env` file.
        file: std::path::PathBuf,
    },
    /// Store a variable; the value comes from a prompt or `--stdin`, never an argument.
    #[command(after_help = "Examples:
  smart-env set STRIPE_KEY                     # value from a hidden prompt
  printf '%s' \"$TOKEN\" | smart-env set GITHUB_TOKEN --stdin
  smart-env set ANALYTICS_TOKEN --inject run   # only for smart-env run
  smart-env set API_KEY --env prod")]
    Set {
        /// Variable name.
        name: String,
        /// Read the value from stdin.
        #[arg(long)]
        stdin: bool,
        /// Where the variable is injected.
        #[arg(long, value_enum)]
        inject: Option<InjectArg>,
    },
    /// List variables (names only).
    #[command(after_help = "Examples:
  smart-env ls
  smart-env ls --env payments/prod
  smart-env ls --json")]
    Ls,
    /// Remove a variable (undoable).
    #[command(after_help = "Examples:
  smart-env rm OLD_API_KEY
  smart-env undo OLD_API_KEY   # bring it back")]
    Rm {
        /// Variable name.
        name: String,
    },
    /// Rename a variable.
    #[command(after_help = "Examples:
  smart-env rename DB_URL DATABASE_URL")]
    Rename {
        /// Current name.
        from: String,
        /// New name.
        to: String,
    },
    /// Versions of a variable, without values.
    #[command(after_help = "Examples:
  smart-env history STRIPE_KEY
  smart-env history STRIPE_KEY --env prod --json")]
    History {
        /// Variable name.
        name: String,
    },
    /// Undo the last change of a variable (value, rename, removal or restore).
    #[command(after_help = "Examples:
  smart-env undo STRIPE_KEY           # previous version
  smart-env undo STRIPE_KEY --to 3    # version 3 from smart-env history")]
    Undo {
        /// Variable name.
        name: String,
        /// Restore this version from `smart-env history` instead of the
        /// previous one.
        #[arg(long, value_name = "VERSION", value_parser = clap::value_parser!(u32).range(1..))]
        to: Option<u32>,
    },
    /// Run a command with the environment's variables.
    #[command(after_help = "Examples:
  smart-env run -- npm start
  smart-env run --env prod -- ./deploy.sh
  smart-env run --only DATABASE_URL -- psql \"$DATABASE_URL\"
  smart-env run --except STRIPE_KEY,GITHUB_TOKEN -- make test")]
    Run {
        /// Only these variables.
        #[arg(long, value_delimiter = ',', conflicts_with = "except")]
        only: Vec<String>,
        /// All variables except these.
        #[arg(long, value_delimiter = ',')]
        except: Vec<String>,
        /// Command and its arguments, after `--`.
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Unlock the key file until the session expires (machines without a keychain).
    #[command(after_help = "Examples:
  smart-env unlock   # asks for the passphrase once per session")]
    Unlock,
    /// Forget the unlocked key.
    #[command(after_help = "Examples:
  smart-env lock")]
    Lock,
    /// Let the shell hook load this project here (until smart-env.toml changes),
    /// or pass a variable with a reserved name (--var).
    #[command(after_help = "Examples:
  smart-env allow                 # this directory
  smart-env allow ~/code/payments
  smart-env allow --var NODE_OPTIONS")]
    Allow {
        /// Project directory (default: the current one).
        dir: Option<std::path::PathBuf>,
        /// Reserved name to pass (shows its value and asks).
        #[arg(long, value_name = "NAME", conflicts_with = "dir")]
        var: Option<String>,
    },
    /// Never let the shell hook load this project here, or stop passing a
    /// reserved name (--var).
    #[command(after_help = "Examples:
  smart-env deny
  smart-env deny ~/code/untrusted-repo
  smart-env deny --var NODE_OPTIONS")]
    Deny {
        /// Project directory (default: the current one).
        dir: Option<std::path::PathBuf>,
        /// Reserved name to stop passing.
        #[arg(long, value_name = "NAME", conflicts_with = "dir")]
        var: Option<String>,
    },
    /// Shell integration script; `setup` adds it to the shell's startup file.
    #[command(after_help = "Examples:
  eval \"$(smart-env hook bash)\"   # bash, in ~/.bashrc
  eval \"$(smart-env hook zsh)\"    # zsh, in ~/.zshrc
  smart-env hook fish | source    # fish, in config.fish")]
    Hook {
        /// Shell to print the script for.
        #[arg(value_enum)]
        shell: Shell,
    },
    /// Called by the shell hook at every prompt, and by the shell function
    /// for `activate` / `deactivate`.
    #[command(name = "hook-env", hide = true)]
    HookEnv {
        /// Shell the output is for.
        #[arg(value_enum)]
        shell: Shell,
        /// Activate the environment explicitly (`smart-env activate`).
        #[arg(long, conflicts_with = "deactivate")]
        activate: bool,
        /// Deactivate (`smart-env deactivate`).
        #[arg(long)]
        deactivate: bool,
    },
    /// Load the environment's variables into this shell until deactivate.
    #[command(after_help = "Examples:
  smart-env activate
  smart-env activate --env staging")]
    Activate,
    /// Put back the variables from before the activation.
    #[command(after_help = "Examples:
  smart-env deactivate")]
    Deactivate,
    /// Turn loading on cd on or off on this device.
    #[command(name = "auto-activate")]
    #[command(after_help = "Examples:
  smart-env auto-activate off   # then: smart-env activate / deactivate
  smart-env auto-activate on")]
    AutoActivate {
        /// on or off.
        #[arg(value_enum)]
        mode: OnOff,
    },
    /// What is active in this shell and why something is not.
    #[command(after_help = "Examples:
  smart-env status
  smart-env status --json")]
    Status,
    /// Manage projects.
    Project {
        /// What to do.
        #[command(subcommand)]
        action: ProjectAction,
    },
    /// Manage environments of a project.
    Environment {
        /// What to do.
        #[command(subcommand)]
        action: EnvironmentAction,
    },
    /// Choose the environment of this project directory on this device
    /// (smart-env.toml stays as it is); without an argument: show it.
    #[command(after_help = "Examples:
  smart-env use staging   # this directory, this device
  smart-env use           # show the current choice
  smart-env use --reset   # back to smart-env.toml")]
    Use {
        /// Environment of this project.
        environment: Option<String>,
        /// Go back to the environment of smart-env.toml.
        #[arg(long, conflicts_with = "environment")]
        reset: bool,
    },
    /// Print the environment's variables with their values to stdout, for
    /// tools that read files (refuses a terminal without --reveal).
    #[command(after_help = "Examples:
  docker run --env-file <(smart-env export) payments-api
  smart-env export --format json | jq -r 'keys[]'
  eval \"$(smart-env export --format shell)\"
  smart-env export --env prod --reveal > .env.backup")]
    Export {
        /// Output format (default: dotenv; json with --json).
        #[arg(long, value_enum)]
        format: Option<FormatArg>,
        /// Allow printing values on a terminal.
        #[arg(long)]
        reveal: bool,
        /// Also export reserved names not allowed with smart-env allow --var.
        #[arg(long)]
        include_reserved: bool,
    },
    /// Send the environment's variables to the secret store of a CI provider,
    /// one way: values are never read back. Shows what changes (names only)
    /// and asks first; the destination is [sync.github] in smart-env.toml.
    #[command(after_help = "Examples:
  smart-env sync github --env staging --dry-run   # only show what changes
  smart-env sync github --env staging
  smart-env sync github --env staging --prune     # also delete removed variables
  smart-env sync github --env prod --yes          # no confirmation

  # The destination in smart-env.toml; after changing it run: smart-env allow
  #   [sync.github]
  #   repository = \"acme/payments\"
  #   environments = { staging = \"staging\", prod = \"production\" }
  # Without GitHub environments, one environment for the whole repository:
  #   repository_secrets = \"prod\"")]
    Sync {
        /// Where to send the variables.
        #[arg(value_enum)]
        provider: ProviderArg,
        /// Only show what would change.
        #[arg(long)]
        dry_run: bool,
        /// Delete variables that smart-env sent earlier and the environment
        /// no longer has; others are never deleted.
        #[arg(long)]
        prune: bool,
    },
    /// Give an environment a new encryption key: every value, removed ones
    /// and history included, is re-encrypted, and revoked keys lose access.
    /// Values, versions and history stay the same.
    #[command(after_help = "Examples:
  smart-env rotate --env payments/dev --dry-run   # only show what changes
  smart-env rotate --env payments/dev
  smart-env rotate --env prod --yes               # protected: no confirmation")]
    Rotate {
        /// Only show what would change (needs no key).
        #[arg(long)]
        dry_run: bool,
    },
    /// What was done on this device: changes, revealed values, sends,
    /// consents and refusals, newest first (names only, never values).
    #[command(after_help = "Examples:
  smart-env audit
  smart-env audit --env payments/prod --since 7d
  smart-env audit --since 24h --limit 200 --json")]
    Audit {
        /// Only entries from this period: 30m, 24h, 7d.
        #[arg(long, value_name = "DURATION", value_parser = audit::parse_since)]
        since: Option<u64>,
        /// At most this many entries, the newest (default: 50).
        #[arg(long, value_name = "N", value_parser = clap::value_parser!(u32).range(1..))]
        limit: Option<u32>,
    },
    /// Find secrets in the repository: .env files, known key formats and
    /// exact values from the vault (reports file, line and name, never the
    /// value). Exits with 1 when something is found.
    #[command(after_help = "Examples:
  smart-env scan                  # files of the work tree
  smart-env scan --staged         # what the next commit adds (pre-commit hook)
  smart-env scan --history        # every commit on every branch
  smart-env scan --env prod --json")]
    Scan {
        /// Only the content staged for the next commit.
        #[arg(long)]
        staged: bool,
        /// Every commit of the repository instead of the work tree.
        #[arg(long, conflicts_with = "staged")]
        history: bool,
    },
    /// Find what does not work on this device and how to fix it (data,
    /// keys, shell hook, project, plaintext left behind).
    #[command(after_help = "Examples:
  smart-env doctor
  smart-env doctor --json")]
    Doctor,
    /// Edit a variable's value in your editor ($VISUAL / $EDITOR); the file
    /// stays in memory-backed storage and is removed afterwards.
    #[command(after_help = "Examples:
  smart-env edit DATABASE_URL
  EDITOR=nano smart-env edit TLS_CERT --env prod")]
    Edit {
        /// Variable name.
        name: String,
    },
    /// Copy a variable's value to the clipboard; cleared after 30 seconds.
    #[command(after_help = "Examples:
  smart-env copy STRIPE_KEY
  smart-env copy DATABASE_URL --env staging")]
    Copy {
        /// Variable name.
        name: String,
    },
    /// Clears the clipboard later if it still holds the copied value (run
    /// by `copy` in the background; the value's SHA-256 comes on stdin).
    #[command(name = "clipboard-clear", hide = true)]
    ClipboardClear {
        /// Seconds to wait first.
        #[arg(long, default_value_t = 30)]
        after: u64,
    },
    /// Shell completion script for smart-env commands and flags.
    #[command(after_help = "Examples:
  smart-env completions bash > ~/.local/share/bash-completion/completions/smart-env
  smart-env completions zsh > \"${fpath[1]}/_smart-env\"
  smart-env completions fish > ~/.config/fish/completions/smart-env.fish")]
    Completions {
        /// Shell to print the script for.
        #[arg(value_enum)]
        shell: Shell,
    },
    /// Check the syntax of a .env file without importing it (no values shown).
    #[command(after_help = "Examples:
  smart-env check
  smart-env check config/.env.staging")]
    Check {
        /// The .env file (default: .env in this directory).
        file: Option<std::path::PathBuf>,
    },
    /// Show what a process started here gets: each variable with a masked
    /// value, whether smart-env run passes it and whether this shell has it.
    #[command(after_help = "Examples:
  smart-env dump
  smart-env dump --env staging --json
Full values: smart-env export --reveal")]
    Dump,
    /// Back up the vault, or check a backup.
    Backup {
        /// What to do.
        #[command(subcommand)]
        action: BackupAction,
    },
    /// Replace the vault on this device with a backup (shows what changes
    /// and asks first).
    #[command(after_help = "Examples:
  smart-env restore ~/backups/smart-env.backup --dry-run   # only show what changes
  smart-env restore ~/backups/smart-env.backup
  smart-env restore ~/backups/smart-env.backup --yes")]
    Restore {
        /// The backup file.
        file: std::path::PathBuf,
        /// Only show what would change.
        #[arg(long)]
        dry_run: bool,
    },
    /// On a new machine: bring back the vault from a backup with your
    /// recovery key.
    #[command(after_help = "Examples:
  smart-env recover ~/backups/smart-env.backup   # asks for the recovery key")]
    Recover {
        /// The backup file.
        file: std::path::PathBuf,
    },
    /// Compare two environments by name and value, without printing values.
    #[command(after_help = "Examples:
  smart-env diff dev prod
  smart-env diff payments/staging payments/prod --json")]
    Diff {
        /// `<environment>` or `<project>/<environment>`.
        #[arg(value_name = "[PROJECT/]ENVIRONMENT")]
        left: EnvRef,
        /// `<environment>` or `<project>/<environment>`.
        #[arg(value_name = "[PROJECT/]ENVIRONMENT")]
        right: EnvRef,
    },
}

impl Command {
    /// Name as typed on the command line.
    pub fn name(&self) -> &'static str {
        match self {
            Self::Setup => "setup",
            Self::Init => "init",
            Self::Import { .. } => "import",
            Self::Set { .. } => "set",
            Self::Ls => "ls",
            Self::Rm { .. } => "rm",
            Self::Rename { .. } => "rename",
            Self::History { .. } => "history",
            Self::Undo { .. } => "undo",
            Self::Run { .. } => "run",
            Self::Unlock => "unlock",
            Self::Lock => "lock",
            Self::Allow { .. } => "allow",
            Self::Deny { .. } => "deny",
            Self::Hook { .. } => "hook",
            Self::HookEnv { .. } => "hook-env",
            Self::Activate => "activate",
            Self::Deactivate => "deactivate",
            Self::AutoActivate { .. } => "auto-activate",
            Self::Status => "status",
            Self::Project { .. } => "project",
            Self::Environment { .. } => "environment",
            Self::Use { .. } => "use",
            Self::Diff { .. } => "diff",
            Self::Export { .. } => "export",
            Self::Sync { .. } => "sync",
            Self::Rotate { .. } => "rotate",
            Self::Audit { .. } => "audit",
            Self::Scan { .. } => "scan",
            Self::Doctor => "doctor",
            Self::Edit { .. } => "edit",
            Self::Copy { .. } => "copy",
            Self::ClipboardClear { .. } => "clipboard-clear",
            Self::Completions { .. } => "completions",
            Self::Check { .. } => "check",
            Self::Dump => "dump",
            Self::Backup { .. } => "backup",
            Self::Restore { .. } => "restore",
            Self::Recover { .. } => "recover",
        }
    }
}

/// Runs the CLI with `args` (program name first) and returns the exit code.
///
/// Normal output goes to `out`. Errors go to `err` as `✗ …`, or to `out` as
/// JSON with `--json`, also when the arguments themselves are wrong.
/// Whether there is a terminal in `ctx` decides interactive mode together
/// with `--yes`.
pub fn execute<I, T>(
    args: I,
    ctx: &mut Context<'_>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Exit
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let args: Vec<OsString> = args.into_iter().map(Into::into).collect();
    let parsed = Cli::try_parse_from(&args);
    // The shell evaluates what hook-env prints: errors always go to stderr.
    let json = json_requested(&args)
        && !matches!(&parsed, Ok(cli) if matches!(cli.command, Command::HookEnv { .. }));
    let result = match parsed {
        Ok(cli) => {
            let interaction = Interaction::detect(cli.global.yes, ctx.terminal.is_some());
            let mut trail = audit::Trail::default();
            let result = dispatch(&cli, ctx, interaction, json, &mut trail, out, err);
            trail.finish(&result, ctx.data.as_ref(), err);
            result
        }
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
            ) =>
        {
            // Output errors (closed pipe) cannot be reported anywhere better.
            let _ = write!(out, "{}", error.render());
            Ok(Exit::Success)
        }
        Err(error) => Err(usage_error(&error)),
    };
    match result {
        Ok(exit) => exit,
        Err(error) => {
            let _ = if json {
                writeln!(out, "{}", error.render_json())
            } else {
                write!(err, "{}", error.render_human())
            };
            error.exit()
        }
    }
}

/// `--json` anywhere before `--`, so it also applies when parsing fails.
fn json_requested(args: &[OsString]) -> bool {
    args.iter()
        .skip(1)
        .take_while(|arg| *arg != "--")
        .any(|arg| arg == "--json")
}

/// Runs the parsed command.
fn dispatch(
    cli: &Cli,
    ctx: &mut Context<'_>,
    interaction: Interaction,
    json: bool,
    trail: &mut audit::Trail,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<Exit, CliError> {
    let env = cli.global.env.as_ref();
    match &cli.command {
        Command::Setup => setup::run(ctx, interaction, json, trail, out),
        Command::Init => init::run(ctx, interaction, json, env, trail, out),
        Command::Import { file } => import::run(ctx, interaction, json, env, file, trail, out),
        Command::Set {
            name,
            stdin,
            inject,
        } => variables::set(
            ctx,
            interaction,
            json,
            env,
            name,
            *stdin,
            *inject,
            trail,
            out,
        ),
        Command::Ls => variables::ls(ctx, json, env, out),
        Command::Rm { name } => variables::rm(ctx, interaction, json, env, name, trail, out),
        Command::Rename { from, to } => {
            variables::rename(ctx, interaction, json, env, from, to, trail, out)
        }
        Command::History { name } => variables::history(ctx, json, env, name, out),
        Command::Undo { name, to } => {
            variables::undo(ctx, interaction, json, env, name, *to, trail, out)
        }
        Command::Run {
            only,
            except,
            command,
        } => run::run(ctx, interaction, env, only, except, command, err),
        Command::Unlock => lock::unlock(ctx, json, out),
        Command::Lock => lock::lock(ctx, json, out),
        Command::Allow {
            var: Some(name), ..
        } => reserved::allow_var(ctx, json, env, name, trail, out),
        Command::Allow { dir, var: None } => trust::allow(ctx, json, dir.as_deref(), trail, out),
        Command::Deny {
            var: Some(name), ..
        } => reserved::deny_var(ctx, json, env, name, trail, out),
        Command::Deny { dir, var: None } => trust::deny(ctx, json, dir.as_deref(), trail, out),
        Command::Hook { shell } => hook::hook(ctx, *shell, out),
        Command::HookEnv {
            shell,
            activate: true,
            ..
        } => hook::activate(ctx, *shell, env, out, err),
        Command::HookEnv {
            shell,
            deactivate: true,
            ..
        } => hook::deactivate(ctx, *shell, out, err),
        Command::HookEnv { shell, .. } => Ok(hook::hook_env(ctx, *shell, out, err)),
        Command::Activate | Command::Deactivate => {
            Err(hook::shell_function_required(cli.command.name()))
        }
        Command::AutoActivate { mode } => hook::auto_activate(ctx, json, *mode == OnOff::On, out),
        Command::Status => status::status(ctx, json, out),
        Command::Project { action } => {
            projects::project(ctx, interaction, json, action, trail, out)
        }
        Command::Environment { action } => {
            projects::environment(ctx, interaction, json, action, trail, out)
        }
        Command::Use { environment, reset } => {
            use_env::use_env(ctx, json, environment.as_deref(), *reset, out)
        }
        Command::Diff { left, right } => diff::diff(ctx, json, left, right, out),
        Command::Export {
            format,
            reveal,
            include_reserved,
        } => export::export(
            ctx,
            interaction,
            json,
            env,
            export::Options {
                format: *format,
                reveal: *reveal,
                include_reserved: *include_reserved,
            },
            trail,
            out,
            err,
        ),
        Command::Sync {
            provider,
            dry_run,
            prune,
        } => sync::sync(
            ctx,
            interaction,
            json,
            env,
            sync::Options {
                provider: *provider,
                dry_run: *dry_run,
                prune: *prune,
            },
            trail,
            out,
        ),
        Command::Rotate { dry_run } => {
            rotate::rotate(ctx, interaction, json, env, *dry_run, trail, out)
        }
        Command::Audit { since, limit } => audit::audit(ctx, json, env, *since, *limit, out),
        Command::Scan { staged, history } => scan::scan(ctx, json, env, *staged, *history, out),
        Command::Doctor => doctor::doctor(ctx, json, out),
        Command::Edit { name } => edit::edit(ctx, interaction, json, env, name, trail, out),
        Command::Copy { name } => copy::copy(ctx, interaction, json, env, name, trail, out),
        Command::ClipboardClear { after } => copy::clipboard_clear(ctx, *after),
        Command::Completions { shell } => completions::completions(*shell, out),
        Command::Check { file } => check::check(ctx, json, file.as_deref(), out),
        Command::Dump => dump::dump(ctx, json, env, out),
        Command::Backup {
            action: BackupAction::Create { file },
        } => backup::create(ctx, json, file, out),
        Command::Backup {
            action: BackupAction::Verify { file },
        } => backup::verify(ctx, json, file, out),
        Command::Restore { file, dry_run } => {
            backup::restore(ctx, interaction, json, file, *dry_run, trail, out)
        }
        Command::Recover { file } => backup::recover(ctx, json, file, trail, out),
    }
}

/// Describes a parse error without repeating what the user typed: an
/// unexpected argument may be a pasted secret. Only names of our own
/// arguments are quoted.
fn usage_error(error: &clap::Error) -> CliError {
    let own_arg = || match error.get(ContextKind::InvalidArg) {
        Some(ContextValue::String(arg)) => format!(": {arg}"),
        Some(ContextValue::Strings(args)) => format!(": {}", args.join(", ")),
        _ => String::new(),
    };
    let message = match error.kind() {
        ErrorKind::InvalidSubcommand => "Unknown command.".to_owned(),
        ErrorKind::UnknownArgument => "Unexpected argument.".to_owned(),
        ErrorKind::MissingSubcommand | ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand => {
            "Missing command.".to_owned()
        }
        ErrorKind::MissingRequiredArgument => format!("Missing required argument{}", own_arg()),
        ErrorKind::InvalidValue | ErrorKind::ValueValidation => {
            format!("Invalid value{}", own_arg())
        }
        ErrorKind::ArgumentConflict => format!("Conflicting arguments{}", own_arg()),
        ErrorKind::TooManyValues | ErrorKind::WrongNumberOfValues => {
            format!("Wrong number of values{}", own_arg())
        }
        _ => "Invalid usage.".to_owned(),
    };
    CliError::usage(message)
}
