# Changelog

All notable changes to `smart-env` are listed here, newest first. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versions are those of `smart-env-cli`.

## [Unreleased]

### Added

- `sync github`: send an environment's variables to GitHub Actions secrets (of a GitHub environment or of the whole repository), one way. Shows what changes by name and version and asks first; `--dry-run` only shows it, `--prune` deletes variables that were sent earlier and removed from the vault. The destination is `[sync.github]` in `smart-env.toml`, used only while the file is allowed (`smart-env allow`).
- `status` shows environments with changes not sent since the last `sync`.
- `rotate`: give an environment a new encryption key. Every value, removed ones and history included, is re-encrypted in one step; values, versions and history stay the same, and revoked keys lose access. `--dry-run` shows what changes without the device key.
- `audit`: the local audit log of this device. Changes, revealed values (`export`, `copy`, `edit`, `allow --var`), sends (`sync`), consents and refusals are recorded with time, command, environment and variable names, never values. `--env`, `--since 7d` and `--limit` narrow it down.
- `scan`: find secrets in the repository: plaintext `.env` files, common key formats (AWS, GitHub, Stripe, Slack, Google, private keys) and exact values from the vault. Reports file, line and variable name, never the value, and exits with 1 when something is found. `--staged` checks what the next commit adds (for a pre-commit hook), `--history` checks every commit on every branch.

### Changed

- The device state database (`state.db`) moves to schema 7 for the audit log. Older versions of `smart-env` refuse it after the upgrade.

## [0.1.2] - 2026-12-16

### Added

- Multiple environments per project: `project ls/create/rename/rm` and `environment ls/create/rename/rm`.
- Protected environments (`environment protect/unprotect`): never loaded into the shell, and `set`, `rm`, `rename`, `undo`, `import`, `run`, `export`, `edit` and `copy` ask for confirmation first. New `prod` environments start protected; ones created before 0.1.2 stay unprotected until you run `environment protect`.
- `use`: choose the environment of a project directory on this device, without changing `smart-env.toml`.
- `diff`: compare two environments without printing values.
- `backup create`, `backup verify` and `restore`: encrypted backups of the vault.
- `recover`: restore access on a new machine from a backup and your recovery key.
- `export`: print variables with their values as dotenv, JSON or shell. Refuses to print to a terminal without `--reveal`.
- `edit`: change a value in your editor.
- `copy`: copy a value to the clipboard, cleared after 30 seconds.
- `dump`: show what a process started here gets, with masked values.
- `check`: check the syntax of a `.env` file without importing it.
- `doctor`: find problems on this machine and print the command that fixes each one.
- `completions`: completion scripts for bash, zsh and fish.
- Full command reference in `docs/CLI.md`.

### Changed

- `status` shows when the active environment was chosen with `use` instead of `smart-env.toml`.

## [0.1.1] - 2026-12-01

### Added

- `init` searches the whole directory tree for `.env` files, asks about each subdirectory and never drops conflicting values silently.
- `import`: import one `.env` file into an existing environment.

## [0.1.0] - 2026-11-28

First release, for Linux and macOS (x86_64 and arm64).

### Added

- Local encrypted vault with the device key in the system keychain, and a recovery key created by `setup`.
- `unlock` and `lock` for machines without a keychain.
- `init`: import the `.env` files of a project.
- `set`, `ls`, `rm` and `rename` for variables; `history` and `undo` for their versions.
- `run`: run a command with the variables of an environment.
- Shell hook for bash, zsh and fish that loads variables on `cd` and restores the previous environment on leave.
- `activate`, `deactivate`, `auto-activate` and `status` to control and inspect loading.
- `allow` and `deny`: trust for project directories and for variables with reserved names.

[Unreleased]: https://github.com/PMStudio-Patryk-Matysiewicz/smart-env-vault/compare/v0.1.2...HEAD
[0.1.2]: https://github.com/PMStudio-Patryk-Matysiewicz/smart-env-vault/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/PMStudio-Patryk-Matysiewicz/smart-env-vault/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/PMStudio-Patryk-Matysiewicz/smart-env-vault/releases/tag/v0.1.0
