//! User documentation generated from the command definitions in `cli.rs`.
//!
//! `docs/CLI.md` is the reference for every command, with examples. It is
//! never edited by hand: the doc comments and `after_help` examples in
//! `cli.rs` are its source. After changing a command, regenerate it with
//! `UPDATE_DOCS=1 cargo test -p smart-env-cli --test docs`.
use std::fmt::Write as _;
use std::path::PathBuf;

use clap::{Arg, Command, CommandFactory};
use smart_env_cli::Cli;

/// Header of the examples section in every command's `after_help`.
const EXAMPLES: &str = "Examples:";

fn reference_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../docs/CLI.md")
}

fn cli() -> Command {
    let mut cmd = Cli::command();
    cmd.build();
    cmd
}

/// Commands a user types (hidden ones and clap's `help` excluded), with their
/// full name, in definition order. Groups such as `project` are not listed,
/// their actions are.
fn leaf_commands(cmd: &Command, path: &str, found: &mut Vec<(String, Command)>) {
    let typed = |sub: &&Command| !sub.is_hide_set() && sub.get_name() != "help";
    for sub in cmd.get_subcommands().filter(typed) {
        let name = format!("{path} {}", sub.get_name());
        if sub.has_subcommands() {
            leaf_commands(sub, &name, found);
        } else {
            found.push((name, sub.clone()));
        }
    }
}

fn commands() -> Vec<(String, Command)> {
    let mut found = Vec::new();
    leaf_commands(&cli(), "smart-env", &mut found);
    found
}

fn is_shown(arg: &Arg) -> bool {
    !arg.is_hide_set() && !matches!(arg.get_id().as_str(), "help" | "version")
}

/// `--env <[PROJECT/]ENVIRONMENT>`, `-y, --yes`, `<NAME>`, `[DIR]`.
fn arg_name(arg: &Arg) -> String {
    let value = arg
        .get_value_names()
        .and_then(|names| names.first())
        .map_or_else(|| arg.get_id().as_str().to_uppercase(), ToString::to_string);
    if arg.is_positional() {
        let value = if arg.get_num_args().is_some_and(|n| n.max_values() > 1) {
            format!("{value}...")
        } else {
            value
        };
        return if arg.is_required_set() {
            format!("<{value}>")
        } else {
            format!("[{value}]")
        };
    }
    let mut name = String::new();
    if let Some(short) = arg.get_short() {
        let _ = write!(name, "-{short}, ");
    }
    let _ = write!(name, "--{}", arg.get_long().unwrap_or_default());
    if arg.get_action().takes_values() {
        let _ = write!(name, " <{value}>");
    }
    name
}

fn arg_help(arg: &Arg) -> String {
    let mut help = arg
        .get_long_help()
        .or(arg.get_help())
        .map(ToString::to_string)
        .unwrap_or_default()
        .replace('\n', " ");
    let values: Vec<String> = arg
        .get_possible_values()
        .iter()
        .filter(|value| !value.is_hide_set())
        .map(|value| format!("`{}`", value.get_name()))
        .collect();
    if !values.is_empty() {
        let _ = write!(help, " Values: {}.", values.join(", "));
    }
    help.trim().to_owned()
}

fn args_table(out: &mut String, args: &[&Arg]) {
    out.push_str("| Argument | Description |\n|---|---|\n");
    for arg in args {
        let _ = writeln!(
            out,
            "| `{}` | {} |",
            arg_name(arg),
            arg_help(arg).replace('|', "\\|")
        );
    }
    out.push('\n');
}

fn about(cmd: &Command) -> String {
    cmd.get_long_about()
        .or(cmd.get_about())
        .map(ToString::to_string)
        .unwrap_or_default()
}

/// GitHub heading anchor of `## \`smart-env project create\``.
fn anchor(name: &str) -> String {
    name.replace(' ', "-")
}

/// The whole of `docs/CLI.md`.
fn reference() -> String {
    let cli = cli();
    let commands = commands();
    let mut out = String::new();

    let _ = writeln!(
        out,
        "# smart-env {} command reference\n",
        cli.get_version().unwrap_or_default()
    );
    out.push_str(
        "<!-- Generated from smart-env-cli/src/cli.rs by smart-env-cli/tests/docs.rs. \
         Do not edit: run `UPDATE_DOCS=1 cargo test -p smart-env-cli --test docs`. -->\n\n",
    );
    let _ = writeln!(out, "{}\n", about(&cli));

    out.push_str("## Commands\n\n| Command | What it does |\n|---|---|\n");
    for (name, cmd) in &commands {
        let summary = cmd.get_about().map(ToString::to_string).unwrap_or_default();
        let _ = writeln!(
            out,
            "| [`{name}`](#{}) | {} |",
            anchor(name),
            summary.replace('\n', " ").replace('|', "\\|")
        );
    }
    out.push('\n');

    out.push_str("## Global options\n\nAccepted before or after any command.\n\n");
    let globals: Vec<&Arg> = cli
        .get_arguments()
        .filter(|arg| is_shown(arg) && arg.is_global_set())
        .collect();
    args_table(&mut out, &globals);

    for (name, cmd) in &commands {
        let _ = writeln!(out, "## `{name}`\n");
        let _ = writeln!(out, "{}\n", about(cmd));
        let usage = cmd.clone().render_usage().to_string();
        let usage = usage.trim_start_matches("Usage: ").trim();
        let _ = writeln!(out, "```\n{usage}\n```\n");

        let args: Vec<&Arg> = cmd
            .get_arguments()
            .filter(|arg| is_shown(arg) && !arg.is_global_set())
            .collect();
        if !args.is_empty() {
            args_table(&mut out, &args);
        }

        if let Some(examples) = cmd.get_after_help().map(ToString::to_string) {
            let body = examples.trim_start_matches(EXAMPLES).trim_matches('\n');
            let lines: Vec<&str> = body
                .lines()
                .map(|line| line.strip_prefix("  ").unwrap_or(line))
                .collect();
            let _ = writeln!(out, "**Examples**\n\n```sh\n{}\n```\n", lines.join("\n"));
        }
    }
    out.trim_end().to_owned() + "\n"
}

#[test]
fn every_command_should_have_examples_in_its_help() {
    let missing: Vec<String> = commands()
        .into_iter()
        .filter(|(_, cmd)| {
            !cmd.get_after_help()
                .is_some_and(|help| help.to_string().starts_with(EXAMPLES))
        })
        .map(|(name, _)| name)
        .collect();
    assert!(
        missing.is_empty(),
        "add `after_help = \"{EXAMPLES}\\n  ...\"` to: {}",
        missing.join(", ")
    );
}

#[test]
fn examples_should_only_use_smart_env_commands_that_exist() {
    let names: Vec<String> = commands().into_iter().map(|(name, _)| name).collect();
    for (name, cmd) in commands() {
        let Some(help) = cmd.get_after_help().map(ToString::to_string) else {
            continue;
        };
        for line in help.lines().skip(1).map(str::trim) {
            let Some(rest) = line.split("smart-env ").nth(1) else {
                continue;
            };
            // `<(smart-env export)` and `"$(smart-env export)"` end the
            // command with shell punctuation, not with part of its name.
            let words: Vec<&str> = rest
                .split_whitespace()
                .map(|word| word.trim_end_matches([')', '"', '\'', '`']))
                .collect();
            let known = names.iter().any(|known| {
                let known: Vec<&str> = known.split(' ').skip(1).collect();
                let typed: Vec<&str> = words
                    .iter()
                    .copied()
                    .filter(|word| !word.starts_with('-'))
                    .take(known.len())
                    .collect();
                typed == known
            });
            assert!(known, "example of `{name}` uses an unknown command: {line}");
        }
    }
}

#[test]
fn cli_reference_should_match_the_command_definitions() {
    let expected = reference();
    let path = reference_path();
    if std::env::var_os("UPDATE_DOCS").is_some() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, &expected).unwrap();
    }
    let actual = std::fs::read_to_string(&path).unwrap_or_default();
    assert!(
        actual == expected,
        "docs/CLI.md is out of date: run UPDATE_DOCS=1 cargo test -p smart-env-cli --test docs"
    );
}
