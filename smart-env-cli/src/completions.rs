//! `smart-env completions bash|zsh|fish`: shell completion for commands and
//! flags ([[Plany/edit+copy+completions+check+dump - Plan wdrożenia]]).
//!
//! Generated from the parser by `clap_complete`, so it never lags behind
//! the commands; hidden commands (`hook-env`, `clipboard-clear`) are left
//! out by the generator.

use std::io::Write;

use clap::CommandFactory;
use clap_complete::Shell as Target;

use crate::{Cli, CliError, Exit, Shell};

/// Prints the completion script for `shell`.
pub(crate) fn completions(shell: Shell, out: &mut dyn Write) -> Result<Exit, CliError> {
    let target = match shell {
        Shell::Bash => Target::Bash,
        Shell::Zsh => Target::Zsh,
        Shell::Fish => Target::Fish,
    };
    let mut command = without_hidden(&Cli::command());
    let mut script = Vec::new();
    clap_complete::generate(target, &mut command, "smart-env", &mut script);
    let mut script = String::from_utf8_lossy(&script).into_owned();
    if shell == Shell::Bash {
        // clap_complete 4.6 names the bash states of a hyphenated binary
        // two ways (`smart__env__subcmd__x` when walking the words,
        // `smart__subcmd__env__subcmd__x` in the `case` that completes),
        // so no subcommand would ever get its flags or values.
        script = script.replace("smart__subcmd__env__subcmd__", "smart__env__subcmd__");
    }
    let _ = out.write_all(script.as_bytes());
    Ok(Exit::Success)
}

/// `command` rebuilt without its hidden subcommands (`hook-env`,
/// `clipboard-clear`): the generators list them anyway, and they are for
/// the hook and `copy`, not for people. Only top-level commands are hidden.
fn without_hidden(command: &clap::Command) -> clap::Command {
    let visible: Vec<clap::Command> = command
        .get_subcommands()
        .filter(|subcommand| !subcommand.is_hide_set())
        .cloned()
        .collect();
    clap::Command::new("smart-env")
        .version(env!("CARGO_PKG_VERSION"))
        .about(command.get_about().cloned().unwrap_or_default())
        .args(command.get_arguments().cloned())
        .subcommands(visible)
        .subcommand_required(true)
}
