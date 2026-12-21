<h1 align="center">smart-env</h1>

<p align="center">
  <strong>Project secrets without <code>.env</code> files.</strong><br>
  Encrypted on your machine, loaded into your shell when you <code>cd</code> into the project, gone when you leave.
</p>

<p align="center">
  <a href="https://github.com/PMStudio-Patryk-Matysiewicz/smart-env-vault/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/PMStudio-Patryk-Matysiewicz/smart-env-vault/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/PMStudio-Patryk-Matysiewicz/smart-env-vault/releases/latest"><img alt="Latest release" src="https://img.shields.io/github/v/release/PMStudio-Patryk-Matysiewicz/smart-env-vault"></a>
  <a href="LICENSE"><img alt="License: FSL-1.1-ALv2" src="https://img.shields.io/badge/license-FSL--1.1--ALv2-blue"></a>
  <img alt="Platforms: Linux, macOS" src="https://img.shields.io/badge/platforms-Linux%20%7C%20macOS-lightgrey">
</p>

---

`.env` files are convenient and dangerous at the same time: plaintext on disk, one `git add .` away from a leak, copied between laptops over chat. `smart-env` keeps the convenience and removes the file. It imports your existing `.env` files into a local encrypted vault, then puts the variables back into your environment exactly when a project needs them.

```console
$ cd ~/code/shop
$ smart-env init
Found files:
  .env              → shop/dev (14 variables)
  .env.production   → shop/prod (12 variables)
  .env.example      → skipped (template)
? Import? [Y/n] y
✓ Imported and verified 26 variables
✓ Created smart-env.toml (no secrets, safe to commit)
✓ Allowed this directory for the shell hook
✓ Added .env, .env.production to .gitignore
! .env was in git history (3 commits), so values may be known. Consider rotating: smart-env scan --history
? Delete plaintext files .env, .env.production? [Y/n] y
✓ Deleted 2 files
smart-env: active shop/dev (14 variables)

$ npm run dev          # or python manage.py runserver, cargo run, docker compose up ...
```

No code changes in your application, in any language: it still reads plain environment variables.

## Highlights

- **No plaintext at rest.** Every value is encrypted with AES-256-GCM. The key never leaves your machine and lives in the system keychain.
- **Works like `.env`, minus the file.** A shell hook (bash, zsh, fish) loads variables on `cd` and restores your previous environment when you leave. Or use `smart-env run -- <cmd>` to give secrets to a single process only.
- **Safe migration.** `init` imports every `.env` variant (`.env.production`, `.env.local` overrides and so on), reads the values back to verify them, and only then offers to delete the plaintext. It also adds the files to `.gitignore` and warns if they were ever committed.
- **Every change is undoable.** Each value has a version history (`history`) and `undo` reverts the last change, a rename or a removal.
- **Secrets stay off your screen and out of your shell history unless you ask for them.** Values are never command-line arguments. `set` reads from a hidden prompt or stdin. `ls`, `history`, `status` and `dump` show names or masked values only. The commands that do show a value (`export --reveal`, `edit`, `copy`, `allow --var`) need an explicit command or flag, so nothing leaks into a screen share, a recording or a pasted log by accident.
- **Guards for dangerous names.** The hook never exports `PATH`, `LD_PRELOAD`, `GIT_*` and similar names unless you explicitly allow that variable. Variables marked `--inject run` never reach the shell at all.
- **Local first.** No server, no account, no daemon, no network listener. One binary.
- **Scriptable.** Every command supports `--json` (errors included), stable exit codes and `--yes` for non-interactive use.

## Install

Prebuilt binaries for Linux and macOS (x86_64 and arm64):

```sh
curl --proto '=https' --tlsv1.2 -LsSf https://github.com/PMStudio-Patryk-Matysiewicz/smart-env-vault/releases/latest/download/smart-env-cli-installer.sh | sh
```

The installer puts `smart-env` in `~/.cargo/bin` and installs `smart-env-cli-update` for later upgrades. Archives and checksums for every platform are on the [releases page](https://github.com/PMStudio-Patryk-Matysiewicz/smart-env-vault/releases).

From source (recent stable Rust, edition 2024):

```sh
cargo install --locked --git https://github.com/PMStudio-Patryk-Matysiewicz/smart-env-vault smart-env-cli
```

Windows is not supported yet.

## Quick start

**1. Once per machine:**

```console
$ smart-env setup
! Recovery key (shown only once). Save it in your password manager.
  Without it, losing this device means losing your secrets.
  ...
? Type the last 4 characters of the key to confirm you saved it: ****
✓ Recovery key confirmed
✓ Device key saved in the system keychain
✓ Vault created (~/.local/share/smart-env)
✓ Shell hook added to ~/.zshrc. Open a new terminal or run: source ~/.zshrc
Next, in your project directory: smart-env init
```

`setup` creates your device key, a recovery key (shown once and confirmed before anything is written) and the vault, and adds the shell hook to your shell's startup file after asking.

**2. Once per project:** `smart-env init` in the project directory (see above). Commit the generated `smart-env.toml`: it contains only the project name and a stable ID, no secrets.

**3. Day to day:**

```console
$ smart-env set STRIPE_KEY                     # value from a hidden prompt (or --stdin)
✓ STRIPE_KEY saved in shop/dev (version 1)
smart-env: updated shop/dev (+STRIPE_KEY)

$ smart-env set ANALYTICS_TOKEN --inject run   # only for `smart-env run`, never exported to the shell
$ smart-env ls                                 # names only, never values
$ smart-env history STRIPE_KEY                 # versions, without values
$ smart-env undo STRIPE_KEY                    # back to the previous value
$ smart-env run --env prod -- ./deploy.sh      # another environment, for one process only

$ cd ~
smart-env: restored environment from before shop/dev
```

Prefer explicit control, like a Python virtualenv? `smart-env auto-activate off`, then `smart-env activate` / `smart-env deactivate`.

## Monorepos and multi-file projects

Real projects rarely have a single `.env`. `init` searches the whole directory tree and asks about each subdirectory instead of guessing:

```console
$ smart-env init
Found files:
  .env              → shop/dev (3 variables)
  config/.env       → shop/dev (2 variables)
  apps/web/.env     → shop/dev (5 variables)
? Import? [Y/n] y
? Import config/.env into shop? [Y/n] y
? Import apps/web/.env into shop? [y/N] n
! apps/web was not imported. It looks like a separate project: run smart-env init in apps/web
! Keeping one value drops the others from the import; their files are still offered for deletion
? DATABASE_URL differs in .env and config/.env. Keep [1] .env, [2] config/.env, [b] both: b
! config/.env: DATABASE_URL saved as CONFIG_DATABASE_URL (same name, other value in .env)
```

- A subdirectory with a project marker (`package.json`, `pyproject.toml`, `go.mod`, `Cargo.toml`, `manage.py`, `composer.json`, `Gemfile`, `setup.py`) defaults to "no": it is probably a separate app.
- A subdirectory with its own `.git` or `smart-env.toml` is never entered. `node_modules`, `.venv`, `vendor`, `target`, `dist`, `build` and similar directories are never searched.
- Conflicting values are never dropped silently. With `--yes`, the nearest value keeps its name and the others get a directory prefix, and every rename is printed.
- Found a file later? `smart-env import config/.env.staging` adds it to an existing environment (here `staging`, taken from the file name).

> Directory-tree `init` and `import` are on `main` and will ship in the next release.

## Commands

| Command | What it does |
|---|---|
| `setup` | Once per machine: device key, vault, recovery key, shell hook |
| `init` | Import a project's `.env` files (whole directory tree), create `smart-env.toml` |
| `import FILE` | Import one `.env` file into an existing environment |
| `set NAME` | Store a value from a hidden prompt or `--stdin`; `--inject run` keeps it out of the shell |
| `ls` | List variable names |
| `rm` / `rename` | Remove (undoable) or rename a variable |
| `history NAME` / `undo NAME` | Version history without values; undo the last change or go back to a version with `--to` |
| `run -- CMD` | Run a command with the environment's variables (`--only`, `--except`) |
| `export` | Print the values for tools that read files (dotenv, JSON or shell; `--reveal` to print on a terminal) |
| `sync github` | Send an environment's variables to GitHub Actions secrets (`--dry-run` to preview, `--prune` to delete removed ones) |
| `edit NAME` / `copy NAME` | Change a value in your editor (owner-only temporary file in memory, always removed); copy a value to the clipboard, cleared after 30 s |
| `dump` | What a process started here gets: masked values, whether `run` passes each one, whether your shell has the same value |
| `check [FILE]` | Check the syntax of a `.env` file without importing it |
| `activate` / `deactivate` | Load or unload variables in the current shell explicitly |
| `auto-activate on\|off` | Turn loading on `cd` on or off on this device |
| `allow` / `deny` | Trust or block a project directory for the hook; `--var NAME` for reserved names |
| `status` | What is active in this shell, and why something is not |
| `hook bash\|zsh\|fish` | Print the shell integration script |
| `unlock` / `lock` | Machines without a keychain: unlock the key for a session (8 h) |
| `rotate` | Give an environment a new encryption key: values and history re-encrypted, revoked keys lose access (`--dry-run` to preview) |
| `scan` | Find `.env` files, key formats and exact vault values in the repository (`--staged` for a pre-commit hook, `--history` for every commit) |
| `audit` | What was done on this device: changes, revealed values, sends, consents and refusals, names only |
| `backup create\|verify` / `restore` | Back up the vault to a file, check a backup, restore one |
| `recover FILE` | New machine: restore access from a backup with your recovery key |
| `doctor` | Check this machine (permissions, keys, recovery key, hook, project, plaintext) and print the command that fixes each problem |
| `completions bash\|zsh\|fish` | Print a shell completion script |

Global flags: `--env [PROJECT/]ENVIRONMENT`, `--json`, `--yes`. Run `smart-env <command> --help` for details.

**Full reference with examples for every command (including `project`, `environment`, `use` and `diff`): [docs/CLI.md](docs/CLI.md).** It is generated from the command definitions, so it always matches the released version.

### GitHub Actions

`sync github` makes the vault the source of your CI secrets. Say once where each environment goes, in `smart-env.toml`:

```toml
[sync.github]
repository = "acme/payments"
environments = { staging = "staging", prod = "production" }   # vault = GitHub environment
# Without GitHub environments, one environment for the whole repository:
# repository_secrets = "prod"
```

```
$ smart-env allow
$ smart-env sync github --env staging --dry-run
payments/staging to GitHub Actions: acme/payments (staging)
  + STRIPE_WEBHOOK_SECRET
  ~ DATABASE_URL (version 3 → 4)
  = 11 unchanged
$ smart-env sync github --env staging
```

- One way only: values are encrypted for GitHub on your machine and never read back. After a sync GitHub holds them too, and so can every workflow allowed to use them.
- It uses your GitHub CLI login (`gh auth login`) or `GH_TOKEN` / `GITHUB_TOKEN`. The token is not stored.
- Any change to `smart-env.toml` needs `smart-env allow` again before the next sync, so a pull request cannot redirect your secrets to another repository.
- A workflow still names the secrets it uses, for example `DATABASE_URL: ${{ secrets.DATABASE_URL }}`.

## How it works

- **Keys.** A random device key (32-byte seed) is stored in the system keychain: macOS Keychain or the Secret Service on Linux (GNOME Keyring, KWallet). On machines without a keychain (headless Linux, SSH) the key file is encrypted with a passphrase, and `smart-env unlock` keeps it in the kernel keyring for a limited time. The hook never asks for a password.
- **Encryption.** Each environment has its own data key (DEK). The DEK is wrapped (age, X25519) for every recipient: your device key and your recovery key. Each value is encrypted with AES-256-GCM, and the authenticated data binds it to its vault, environment, variable and version, so ciphertexts cannot be swapped between variables or replayed from an older version.
- **Storage.** Two SQLite databases in your user data directory (`~/.local/share/smart-env` on Linux, `~/Library/Application Support/smart-env` on macOS), in a `0700` directory: `vault.db` for the encrypted data, `state.db` for per-device state such as trusted directories.
- **Trust.** The hook loads a project only in directories you have allowed (`init` and `activate` count as consent). Allowing is tied to the directory, the project ID and the contents of `smart-env.toml`: if the file changes, the hook stops loading the project until you run `smart-env allow` again.
- **Recovery.** Every environment is also encrypted for your recovery key, so the recovery key alone can decrypt the vault. On a new machine, `smart-env recover FILE` restores a backup and adds the new device with it.

**What it does not protect against.** Hiding values on screen guards against accidents, not against you: anyone who can use an environment can read its values (`printenv` after the hook, `smart-env run -- printenv`, `export --reveal`). Once a variable is in your shell, every process you start from that shell can read it, just like with `.env`. Use `--inject run` and `smart-env run` for values that only one process should see. Malware running as your user can ask the keychain for the key. `smart-env` removes plaintext files and the mistakes around them. It does not sandbox your processes.

## Status

`smart-env` is **early software** (0.x), built and used daily by its author. The core flows (setup, init, set, run, the shell hook) are complete and covered by more than 1000 tests. Two caveats:

- **The on-disk format is not frozen yet.** Until 1.0 an upgrade may change the vault format. Keep your recovery key and, for now, do not make `smart-env` the only copy of secrets you cannot regenerate.
- **No team sharing yet.** Everything is local to one machine and one person.

### Roadmap

| Stage | Scope |
|---|---|
| **1. Local** (in progress) | Everything above, plus `scan` for leaked values in the repository and its history, a local audit log, then hardening and a frozen format |
| **2. Team, self-hosted** | A small server (single binary) that stores only ciphertext: invitations, per-environment access, machine identities for CI, key rotation when someone leaves. Same data format, no migration of your secrets |
| **3. Cloud** | The same model as a hosted service, for teams that do not want to run a server |

## Development

This repository is a Cargo workspace:

```
smart-env-vault/   library: keys, encryption, data model, SQLite storage
smart-env-cli/     the `smart-env` binary
```

```sh
cargo test --workspace
cargo clippy --all-targets -- -D warnings
cargo fmt --all -- --check
```

The CLI tests run the whole program in-process with an in-memory keychain and a scripted terminal, so they never touch your real vault or keychain. Development is test-first: every feature starts as failing tests that describe its behaviour, including what must never be printed. `unsafe` code is forbidden in both crates.

Issues and ideas are welcome. For larger changes, please open an issue first so we can agree on the behaviour before the code.

## License

[Functional Source License 1.1, Apache 2.0 future license](LICENSE) (FSL-1.1-ALv2). You can use, modify and redistribute `smart-env` for any purpose except offering a competing commercial product or service. Each version becomes available under the Apache License 2.0 two years after its release.
