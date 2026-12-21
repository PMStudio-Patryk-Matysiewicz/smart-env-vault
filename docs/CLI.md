# smart-env 0.1.2 command reference

<!-- Generated from smart-env-cli/src/cli.rs by smart-env-cli/tests/docs.rs. Do not edit: run `UPDATE_DOCS=1 cargo test -p smart-env-cli --test docs`. -->

Project secrets without .env files

## Commands

| Command | What it does |
|---|---|
| [`smart-env setup`](#smart-env-setup) | Once per machine: device key, vault, recovery key |
| [`smart-env init`](#smart-env-init) | Import `.env` files of the current project |
| [`smart-env import`](#smart-env-import) | Import one `.env` file into an existing environment (environment from the file name unless `--env`) |
| [`smart-env set`](#smart-env-set) | Store a variable; the value comes from a prompt or `--stdin`, never an argument |
| [`smart-env ls`](#smart-env-ls) | List variables (names only) |
| [`smart-env rm`](#smart-env-rm) | Remove a variable (undoable) |
| [`smart-env rename`](#smart-env-rename) | Rename a variable |
| [`smart-env history`](#smart-env-history) | Versions of a variable, without values |
| [`smart-env undo`](#smart-env-undo) | Undo the last change of a variable (value, rename, removal or restore) |
| [`smart-env run`](#smart-env-run) | Run a command with the environment's variables |
| [`smart-env unlock`](#smart-env-unlock) | Unlock the key file until the session expires (machines without a keychain) |
| [`smart-env lock`](#smart-env-lock) | Forget the unlocked key |
| [`smart-env allow`](#smart-env-allow) | Let the shell hook load this project here (until smart-env.toml changes), or pass a variable with a reserved name (--var) |
| [`smart-env deny`](#smart-env-deny) | Never let the shell hook load this project here, or stop passing a reserved name (--var) |
| [`smart-env hook`](#smart-env-hook) | Shell integration script; `setup` adds it to the shell's startup file |
| [`smart-env activate`](#smart-env-activate) | Load the environment's variables into this shell until deactivate |
| [`smart-env deactivate`](#smart-env-deactivate) | Put back the variables from before the activation |
| [`smart-env auto-activate`](#smart-env-auto-activate) | Turn loading on cd on or off on this device |
| [`smart-env status`](#smart-env-status) | What is active in this shell and why something is not |
| [`smart-env project ls`](#smart-env-project-ls) | Projects in the vault |
| [`smart-env project create`](#smart-env-project-create) | Create an empty project (smart-env init links a directory to it) |
| [`smart-env project rename`](#smart-env-project-rename) | Rename a project; smart-env.toml files keep working through project_id |
| [`smart-env project rm`](#smart-env-project-rm) | Delete a project with all its environments and their history (cannot be undone) |
| [`smart-env environment ls`](#smart-env-environment-ls) | Environments of a project (default: the project of smart-env.toml) |
| [`smart-env environment create`](#smart-env-environment-create) | Create an environment |
| [`smart-env environment rename`](#smart-env-environment-rename) | Rename an environment (variables, history and ids stay) |
| [`smart-env environment rm`](#smart-env-environment-rm) | Delete an environment with its variables and their history (cannot be undone) |
| [`smart-env environment protect`](#smart-env-environment-protect) | Protect an environment: never loaded in the shell, other commands ask |
| [`smart-env environment unprotect`](#smart-env-environment-unprotect) | Stop protecting an environment |
| [`smart-env use`](#smart-env-use) | Choose the environment of this project directory on this device (smart-env.toml stays as it is); without an argument: show it |
| [`smart-env export`](#smart-env-export) | Print the environment's variables with their values to stdout, for tools that read files (refuses a terminal without --reveal) |
| [`smart-env sync`](#smart-env-sync) | Send the environment's variables to the secret store of a CI provider, one way: values are never read back. Shows what changes (names only) and asks first; the destination is [sync.github] in smart-env.toml |
| [`smart-env rotate`](#smart-env-rotate) | Give an environment a new encryption key: every value, removed ones and history included, is re-encrypted, and revoked keys lose access. Values, versions and history stay the same |
| [`smart-env audit`](#smart-env-audit) | What was done on this device: changes, revealed values, sends, consents and refusals, newest first (names only, never values) |
| [`smart-env scan`](#smart-env-scan) | Find secrets in the repository: .env files, known key formats and exact values from the vault (reports file, line and name, never the value). Exits with 1 when something is found |
| [`smart-env doctor`](#smart-env-doctor) | Find what does not work on this device and how to fix it (data, keys, shell hook, project, plaintext left behind) |
| [`smart-env edit`](#smart-env-edit) | Edit a variable's value in your editor ($VISUAL / $EDITOR); the file stays in memory-backed storage and is removed afterwards |
| [`smart-env copy`](#smart-env-copy) | Copy a variable's value to the clipboard; cleared after 30 seconds |
| [`smart-env completions`](#smart-env-completions) | Shell completion script for smart-env commands and flags |
| [`smart-env check`](#smart-env-check) | Check the syntax of a .env file without importing it (no values shown) |
| [`smart-env dump`](#smart-env-dump) | Show what a process started here gets: each variable with a masked value, whether smart-env run passes it and whether this shell has it |
| [`smart-env backup create`](#smart-env-backup-create) | Write an encrypted copy of the vault to a new file (no values in plaintext, no device settings) |
| [`smart-env backup verify`](#smart-env-backup-verify) | Check that a backup is intact and that this device can open it |
| [`smart-env restore`](#smart-env-restore) | Replace the vault on this device with a backup (shows what changes and asks first) |
| [`smart-env recover`](#smart-env-recover) | On a new machine: bring back the vault from a backup with your recovery key |
| [`smart-env diff`](#smart-env-diff) | Compare two environments by name and value, without printing values |

## Global options

Accepted before or after any command.

| Argument | Description |
|---|---|
| `--env <[PROJECT/]ENVIRONMENT>` | `<environment>` or `<project>/<environment>` |
| `--json` | Machine-readable output, errors included |
| `-y, --yes` | Answer "yes" to every confirmation (non-interactive mode) |

## `smart-env setup`

Once per machine: device key, vault, recovery key

```
smart-env setup [OPTIONS]
```

**Examples**

```sh
smart-env setup
```

## `smart-env init`

Import `.env` files of the current project

```
smart-env init [OPTIONS]
```

**Examples**

```sh
cd ~/code/payments
smart-env init
smart-env init --yes   # no questions, e.g. in scripts
```

## `smart-env import`

Import one `.env` file into an existing environment (environment from the file name unless `--env`)

```
smart-env import [OPTIONS] <FILE>
```

| Argument | Description |
|---|---|
| `<FILE>` | The `.env` file |

**Examples**

```sh
smart-env import config/.env.staging   # into environment staging
smart-env import secrets.env --env prod
```

## `smart-env set`

Store a variable; the value comes from a prompt or `--stdin`, never an argument

```
smart-env set [OPTIONS] <NAME>
```

| Argument | Description |
|---|---|
| `<NAME>` | Variable name |
| `--stdin` | Read the value from stdin |
| `--inject <INJECT>` | Where the variable is injected Values: `shell`, `run`. |

**Examples**

```sh
smart-env set STRIPE_KEY                     # value from a hidden prompt
printf '%s' "$TOKEN" | smart-env set GITHUB_TOKEN --stdin
smart-env set ANALYTICS_TOKEN --inject run   # only for smart-env run
smart-env set API_KEY --env prod
```

## `smart-env ls`

List variables (names only)

```
smart-env ls [OPTIONS]
```

**Examples**

```sh
smart-env ls
smart-env ls --env payments/prod
smart-env ls --json
```

## `smart-env rm`

Remove a variable (undoable)

```
smart-env rm [OPTIONS] <NAME>
```

| Argument | Description |
|---|---|
| `<NAME>` | Variable name |

**Examples**

```sh
smart-env rm OLD_API_KEY
smart-env undo OLD_API_KEY   # bring it back
```

## `smart-env rename`

Rename a variable

```
smart-env rename [OPTIONS] <FROM> <TO>
```

| Argument | Description |
|---|---|
| `<FROM>` | Current name |
| `<TO>` | New name |

**Examples**

```sh
smart-env rename DB_URL DATABASE_URL
```

## `smart-env history`

Versions of a variable, without values

```
smart-env history [OPTIONS] <NAME>
```

| Argument | Description |
|---|---|
| `<NAME>` | Variable name |

**Examples**

```sh
smart-env history STRIPE_KEY
smart-env history STRIPE_KEY --env prod --json
```

## `smart-env undo`

Undo the last change of a variable (value, rename, removal or restore)

```
smart-env undo [OPTIONS] <NAME>
```

| Argument | Description |
|---|---|
| `<NAME>` | Variable name |
| `--to <VERSION>` | Restore this version from `smart-env history` instead of the previous one |

**Examples**

```sh
smart-env undo STRIPE_KEY           # previous version
smart-env undo STRIPE_KEY --to 3    # version 3 from smart-env history
```

## `smart-env run`

Run a command with the environment's variables

```
smart-env run [OPTIONS] -- <COMMAND>...
```

| Argument | Description |
|---|---|
| `--only <ONLY>` | Only these variables |
| `--except <EXCEPT>` | All variables except these |
| `<COMMAND...>` | Command and its arguments, after `--` |

**Examples**

```sh
smart-env run -- npm start
smart-env run --env prod -- ./deploy.sh
smart-env run --only DATABASE_URL -- psql "$DATABASE_URL"
smart-env run --except STRIPE_KEY,GITHUB_TOKEN -- make test
```

## `smart-env unlock`

Unlock the key file until the session expires (machines without a keychain)

```
smart-env unlock [OPTIONS]
```

**Examples**

```sh
smart-env unlock   # asks for the passphrase once per session
```

## `smart-env lock`

Forget the unlocked key

```
smart-env lock [OPTIONS]
```

**Examples**

```sh
smart-env lock
```

## `smart-env allow`

Let the shell hook load this project here (until smart-env.toml changes), or pass a variable with a reserved name (--var)

```
smart-env allow [OPTIONS] [DIR]
```

| Argument | Description |
|---|---|
| `[DIR]` | Project directory (default: the current one) |
| `--var <NAME>` | Reserved name to pass (shows its value and asks) |

**Examples**

```sh
smart-env allow                 # this directory
smart-env allow ~/code/payments
smart-env allow --var NODE_OPTIONS
```

## `smart-env deny`

Never let the shell hook load this project here, or stop passing a reserved name (--var)

```
smart-env deny [OPTIONS] [DIR]
```

| Argument | Description |
|---|---|
| `[DIR]` | Project directory (default: the current one) |
| `--var <NAME>` | Reserved name to stop passing |

**Examples**

```sh
smart-env deny
smart-env deny ~/code/untrusted-repo
smart-env deny --var NODE_OPTIONS
```

## `smart-env hook`

Shell integration script; `setup` adds it to the shell's startup file

```
smart-env hook [OPTIONS] <SHELL>
```

| Argument | Description |
|---|---|
| `<SHELL>` | Shell to print the script for Values: `bash`, `zsh`, `fish`. |

**Examples**

```sh
eval "$(smart-env hook bash)"   # bash, in ~/.bashrc
eval "$(smart-env hook zsh)"    # zsh, in ~/.zshrc
smart-env hook fish | source    # fish, in config.fish
```

## `smart-env activate`

Load the environment's variables into this shell until deactivate

```
smart-env activate [OPTIONS]
```

**Examples**

```sh
smart-env activate
smart-env activate --env staging
```

## `smart-env deactivate`

Put back the variables from before the activation

```
smart-env deactivate [OPTIONS]
```

**Examples**

```sh
smart-env deactivate
```

## `smart-env auto-activate`

Turn loading on cd on or off on this device

```
smart-env auto-activate [OPTIONS] <MODE>
```

| Argument | Description |
|---|---|
| `<MODE>` | on or off Values: `on`, `off`. |

**Examples**

```sh
smart-env auto-activate off   # then: smart-env activate / deactivate
smart-env auto-activate on
```

## `smart-env status`

What is active in this shell and why something is not

```
smart-env status [OPTIONS]
```

**Examples**

```sh
smart-env status
smart-env status --json
```

## `smart-env project ls`

Projects in the vault

```
smart-env project ls [OPTIONS]
```

**Examples**

```sh
smart-env project ls
smart-env project ls --json
```

## `smart-env project create`

Create an empty project (smart-env init links a directory to it)

```
smart-env project create [OPTIONS] <NAME>
```

| Argument | Description |
|---|---|
| `<NAME>` | Project name |

**Examples**

```sh
smart-env project create payments
# then, in the project directory:
smart-env init
```

## `smart-env project rename`

Rename a project; smart-env.toml files keep working through project_id

```
smart-env project rename [OPTIONS] <FROM> <TO>
```

| Argument | Description |
|---|---|
| `<FROM>` | Current name |
| `<TO>` | New name |

**Examples**

```sh
smart-env project rename payments billing
```

## `smart-env project rm`

Delete a project with all its environments and their history (cannot be undone)

```
smart-env project rm [OPTIONS] <NAME>
```

| Argument | Description |
|---|---|
| `<NAME>` | Project name |

**Examples**

```sh
smart-env project rm old-prototype
smart-env project rm old-prototype --yes   # no confirmation
```

## `smart-env environment ls`

Environments of a project (default: the project of smart-env.toml)

```
smart-env environment ls [OPTIONS] [PROJECT]
```

| Argument | Description |
|---|---|
| `[PROJECT]` | Project name |

**Examples**

```sh
smart-env environment ls            # project of ./smart-env.toml
smart-env environment ls payments
```

## `smart-env environment create`

Create an environment

```
smart-env environment create [OPTIONS] <[PROJECT/]ENVIRONMENT>
```

| Argument | Description |
|---|---|
| `<[PROJECT/]ENVIRONMENT>` | `<environment>` or `<project>/<environment>` |
| `--kind <KIND>` | Classification (default: from the name, e.g. prod for prod) Values: `dev`, `staging`, `prod`, `custom`. |
| `--protected` | Never load it in the shell; other commands ask first |

**Examples**

```sh
smart-env environment create staging
smart-env environment create payments/qa --kind staging
smart-env environment create live --kind prod --protected
```

## `smart-env environment rename`

Rename an environment (variables, history and ids stay)

```
smart-env environment rename [OPTIONS] <[PROJECT/]ENVIRONMENT> <TO>
```

| Argument | Description |
|---|---|
| `<[PROJECT/]ENVIRONMENT>` | `<environment>` or `<project>/<environment>` |
| `<TO>` | New name |

**Examples**

```sh
smart-env environment rename qa staging
smart-env environment rename payments/qa staging
```

## `smart-env environment rm`

Delete an environment with its variables and their history (cannot be undone)

```
smart-env environment rm [OPTIONS] <[PROJECT/]ENVIRONMENT>
```

| Argument | Description |
|---|---|
| `<[PROJECT/]ENVIRONMENT>` | `<environment>` or `<project>/<environment>` |

**Examples**

```sh
smart-env environment rm qa
smart-env environment rm payments/qa --yes
```

## `smart-env environment protect`

Protect an environment: never loaded in the shell, other commands ask

```
smart-env environment protect [OPTIONS] <[PROJECT/]ENVIRONMENT>
```

| Argument | Description |
|---|---|
| `<[PROJECT/]ENVIRONMENT>` | `<environment>` or `<project>/<environment>` |

**Examples**

```sh
smart-env environment protect prod
smart-env environment protect payments/prod
```

## `smart-env environment unprotect`

Stop protecting an environment

```
smart-env environment unprotect [OPTIONS] <[PROJECT/]ENVIRONMENT>
```

| Argument | Description |
|---|---|
| `<[PROJECT/]ENVIRONMENT>` | `<environment>` or `<project>/<environment>` |

**Examples**

```sh
smart-env environment unprotect staging
```

## `smart-env use`

Choose the environment of this project directory on this device (smart-env.toml stays as it is); without an argument: show it

```
smart-env use [OPTIONS] [ENVIRONMENT]
```

| Argument | Description |
|---|---|
| `[ENVIRONMENT]` | Environment of this project |
| `--reset` | Go back to the environment of smart-env.toml |

**Examples**

```sh
smart-env use staging   # this directory, this device
smart-env use           # show the current choice
smart-env use --reset   # back to smart-env.toml
```

## `smart-env export`

Print the environment's variables with their values to stdout, for tools that read files (refuses a terminal without --reveal)

```
smart-env export [OPTIONS]
```

| Argument | Description |
|---|---|
| `--format <FORMAT>` | Output format (default: dotenv; json with --json) Values: `dotenv`, `json`, `shell`. |
| `--reveal` | Allow printing values on a terminal |
| `--include-reserved` | Also export reserved names not allowed with smart-env allow --var |

**Examples**

```sh
docker run --env-file <(smart-env export) payments-api
smart-env export --format json | jq -r 'keys[]'
eval "$(smart-env export --format shell)"
smart-env export --env prod --reveal > .env.backup
```

## `smart-env sync`

Send the environment's variables to the secret store of a CI provider, one way: values are never read back. Shows what changes (names only) and asks first; the destination is [sync.github] in smart-env.toml

```
smart-env sync [OPTIONS] <PROVIDER>
```

| Argument | Description |
|---|---|
| `<PROVIDER>` | Where to send the variables Values: `github`. |
| `--dry-run` | Only show what would change |
| `--prune` | Delete variables that smart-env sent earlier and the environment no longer has; others are never deleted |

**Examples**

```sh
smart-env sync github --env staging --dry-run   # only show what changes
smart-env sync github --env staging
smart-env sync github --env staging --prune     # also delete removed variables
smart-env sync github --env prod --yes          # no confirmation

# The destination in smart-env.toml; after changing it run: smart-env allow
#   [sync.github]
#   repository = "acme/payments"
#   environments = { staging = "staging", prod = "production" }
# Without GitHub environments, one environment for the whole repository:
#   repository_secrets = "prod"
```

## `smart-env rotate`

Give an environment a new encryption key: every value, removed ones and history included, is re-encrypted, and revoked keys lose access. Values, versions and history stay the same

```
smart-env rotate [OPTIONS]
```

| Argument | Description |
|---|---|
| `--dry-run` | Only show what would change (needs no key) |

**Examples**

```sh
smart-env rotate --env payments/dev --dry-run   # only show what changes
smart-env rotate --env payments/dev
smart-env rotate --env prod --yes               # protected: no confirmation
```

## `smart-env audit`

What was done on this device: changes, revealed values, sends, consents and refusals, newest first (names only, never values)

```
smart-env audit [OPTIONS]
```

| Argument | Description |
|---|---|
| `--since <DURATION>` | Only entries from this period: 30m, 24h, 7d |
| `--limit <N>` | At most this many entries, the newest (default: 50) |

**Examples**

```sh
smart-env audit
smart-env audit --env payments/prod --since 7d
smart-env audit --since 24h --limit 200 --json
```

## `smart-env scan`

Find secrets in the repository: .env files, known key formats and exact values from the vault (reports file, line and name, never the value). Exits with 1 when something is found

```
smart-env scan [OPTIONS]
```

| Argument | Description |
|---|---|
| `--staged` | Only the content staged for the next commit |
| `--history` | Every commit of the repository instead of the work tree |

**Examples**

```sh
smart-env scan                  # files of the work tree
smart-env scan --staged         # what the next commit adds (pre-commit hook)
smart-env scan --history        # every commit on every branch
smart-env scan --env prod --json
```

## `smart-env doctor`

Find what does not work on this device and how to fix it (data, keys, shell hook, project, plaintext left behind)

```
smart-env doctor [OPTIONS]
```

**Examples**

```sh
smart-env doctor
smart-env doctor --json
```

## `smart-env edit`

Edit a variable's value in your editor ($VISUAL / $EDITOR); the file stays in memory-backed storage and is removed afterwards

```
smart-env edit [OPTIONS] <NAME>
```

| Argument | Description |
|---|---|
| `<NAME>` | Variable name |

**Examples**

```sh
smart-env edit DATABASE_URL
EDITOR=nano smart-env edit TLS_CERT --env prod
```

## `smart-env copy`

Copy a variable's value to the clipboard; cleared after 30 seconds

```
smart-env copy [OPTIONS] <NAME>
```

| Argument | Description |
|---|---|
| `<NAME>` | Variable name |

**Examples**

```sh
smart-env copy STRIPE_KEY
smart-env copy DATABASE_URL --env staging
```

## `smart-env completions`

Shell completion script for smart-env commands and flags

```
smart-env completions [OPTIONS] <SHELL>
```

| Argument | Description |
|---|---|
| `<SHELL>` | Shell to print the script for Values: `bash`, `zsh`, `fish`. |

**Examples**

```sh
smart-env completions bash > ~/.local/share/bash-completion/completions/smart-env
smart-env completions zsh > "${fpath[1]}/_smart-env"
smart-env completions fish > ~/.config/fish/completions/smart-env.fish
```

## `smart-env check`

Check the syntax of a .env file without importing it (no values shown)

```
smart-env check [OPTIONS] [FILE]
```

| Argument | Description |
|---|---|
| `[FILE]` | The .env file (default: .env in this directory) |

**Examples**

```sh
smart-env check
smart-env check config/.env.staging
```

## `smart-env dump`

Show what a process started here gets: each variable with a masked value, whether smart-env run passes it and whether this shell has it

```
smart-env dump [OPTIONS]
```

**Examples**

```sh
smart-env dump
smart-env dump --env staging --json
Full values: smart-env export --reveal
```

## `smart-env backup create`

Write an encrypted copy of the vault to a new file (no values in plaintext, no device settings)

```
smart-env backup create [OPTIONS] <FILE>
```

| Argument | Description |
|---|---|
| `<FILE>` | The backup file to create; an existing file is never overwritten |

**Examples**

```sh
smart-env backup create ~/backups/smart-env.backup
smart-env backup create ~/backups/smart-env.backup --json
```

## `smart-env backup verify`

Check that a backup is intact and that this device can open it

```
smart-env backup verify [OPTIONS] <FILE>
```

| Argument | Description |
|---|---|
| `<FILE>` | The backup file |

**Examples**

```sh
smart-env backup verify ~/backups/smart-env.backup
```

## `smart-env restore`

Replace the vault on this device with a backup (shows what changes and asks first)

```
smart-env restore [OPTIONS] <FILE>
```

| Argument | Description |
|---|---|
| `<FILE>` | The backup file |
| `--dry-run` | Only show what would change |

**Examples**

```sh
smart-env restore ~/backups/smart-env.backup --dry-run   # only show what changes
smart-env restore ~/backups/smart-env.backup
smart-env restore ~/backups/smart-env.backup --yes
```

## `smart-env recover`

On a new machine: bring back the vault from a backup with your recovery key

```
smart-env recover [OPTIONS] <FILE>
```

| Argument | Description |
|---|---|
| `<FILE>` | The backup file |

**Examples**

```sh
smart-env recover ~/backups/smart-env.backup   # asks for the recovery key
```

## `smart-env diff`

Compare two environments by name and value, without printing values

```
smart-env diff [OPTIONS] <[PROJECT/]ENVIRONMENT> <[PROJECT/]ENVIRONMENT>
```

| Argument | Description |
|---|---|
| `<[PROJECT/]ENVIRONMENT>` | `<environment>` or `<project>/<environment>` |
| `<[PROJECT/]ENVIRONMENT>` | `<environment>` or `<project>/<environment>` |

**Examples**

```sh
smart-env diff dev prod
smart-env diff payments/staging payments/prod --json
```
