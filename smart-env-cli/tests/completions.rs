//! `smart-env completions bash|zsh|fish`
//! ([[Plany/edit+copy+completions+check+dump - Plan wdrożenia]]): scripts
//! that the shells load and that complete commands, never hidden ones.

mod common;

use common::{Machine, Run, clean_env, printed};
use smart_env_cli::Exit;
use std::process::Command;

fn completions(shell: &str) -> Run {
    let m = Machine::new();
    let run = m.run(&["completions", shell], None);
    assert_eq!(run.exit, Exit::Success, "{}", printed(&run));
    run
}

/// Loads the bash script in a real bash, completes `words` (the last one
/// being completed) and returns the candidates.
fn bash_complete(script: &str, words: &[&str]) -> Vec<String> {
    let program = format!(
        r#"source /dev/stdin
spec=$(complete -p smart-env) || exit 3
function=$(printf '%s\n' "$spec" | sed -n 's/.*-F \([^ ]*\).*/\1/p')
COMP_WORDS=({words})
COMP_CWORD={cword}
COMP_LINE="${{COMP_WORDS[*]}}"
COMP_POINT=${{#COMP_LINE}}
"$function" smart-env "${{COMP_WORDS[$COMP_CWORD]}}" "${{COMP_WORDS[$COMP_CWORD-1]}}"
printf '%s\n' "${{COMPREPLY[@]}}""#,
        // Quoted, so an empty word being completed stays a word.
        words = words
            .iter()
            .map(|word| format!("'{word}'"))
            .collect::<Vec<_>>()
            .join(" "),
        cword = words.len() - 1,
    );
    let output = clean_env(&mut Command::new("bash"))
        .arg("-c")
        .arg(program)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            use std::io::Write;
            child.stdin.take().unwrap().write_all(script.as_bytes())?;
            child.wait_with_output()
        })
        .expect("bash is installed");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout)
        .unwrap()
        .split_whitespace()
        .map(str::to_owned)
        .collect()
}

#[test]
fn bash_completes_command_names() {
    let script = completions("bash").stdout;

    let candidates = bash_complete(&script, &["smart-env", "ex"]);

    assert_eq!(candidates, ["export"]);
}

#[test]
fn bash_completes_subcommands_and_format_values() {
    let script = completions("bash").stdout;

    let actions = bash_complete(&script, &["smart-env", "backup", ""]);
    assert!(actions.contains(&"create".to_owned()), "{actions:?}");
    assert!(actions.contains(&"verify".to_owned()), "{actions:?}");

    let formats = bash_complete(&script, &["smart-env", "export", "--format", ""]);
    assert_eq!(formats, ["dotenv", "json", "shell"]);
}

#[test]
fn bash_never_offers_hidden_commands() {
    let script = completions("bash").stdout;

    let candidates = bash_complete(&script, &["smart-env", ""]);

    assert!(candidates.contains(&"doctor".to_owned()), "{candidates:?}");
    assert!(
        !candidates.contains(&"hook-env".to_owned()),
        "{candidates:?}"
    );
    assert!(
        !candidates.contains(&"clipboard-clear".to_owned()),
        "{candidates:?}"
    );
}

#[test]
fn zsh_script_is_a_compdef_for_smart_env() {
    let script = completions("zsh").stdout;

    assert!(script.starts_with("#compdef smart-env"), "{script}");
    assert!(script.contains("export"), "{script}");
    assert!(!script.contains("clipboard-clear"), "{script}");
}

#[test]
fn fish_script_completes_smart_env() {
    let script = completions("fish").stdout;

    assert!(script.contains("complete -c smart-env"), "{script}");
    assert!(script.contains("doctor"), "{script}");
    assert!(!script.contains("hook-env"), "{script}");
}
