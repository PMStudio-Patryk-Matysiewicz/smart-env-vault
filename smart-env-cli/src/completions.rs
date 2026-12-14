//! `smart-env completions bash|zsh|fish`: shell completion for commands and
//! flags ([[Plany/edit+copy+completions+check+dump - Plan wdrożenia]]).

use std::io::Write;

use crate::{CliError, Exit, Shell};

/// Prints the completion script for `shell`.
pub(crate) fn completions(shell: Shell, out: &mut dyn Write) -> Result<Exit, CliError> {
    let _ = (shell, out);
    todo!("completions")
}
