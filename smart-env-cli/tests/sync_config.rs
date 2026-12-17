//! `[sync.github]` of `smart-env.toml` (F12, [[Plany/sync github - Plan
//! wdrożenia]]): what is accepted, and that errors never quote the file.

use smart_env_cli::{GitHubSync, SyncConfigError};
use smart_env_vault::SyncDestination;

/// `smart-env.toml` with `section` below the required keys.
fn file(section: &str) -> String {
    format!(
        "project = \"payments\"\nproject_id = \"0b9e6d3c-5f1a-4c8e-9d2b-7a6e1f3c8b40\"\nenvironment = \"dev\"\n\n{section}"
    )
}

fn parse(section: &str) -> Result<Option<GitHubSync>, SyncConfigError> {
    GitHubSync::parse(&file(section))
}

fn destination(repository: &str, environment: Option<&str>) -> SyncDestination {
    SyncDestination {
        provider: "github".to_owned(),
        repository: repository.to_owned(),
        environment: environment.map(str::to_owned),
    }
}

#[test]
fn each_environment_goes_where_the_file_says() {
    let sync = parse(
        "[sync.github]\nrepository = \"firma/payments.api\"\n\
         environments = { staging = \"staging\", prod = \"production\" }\n\
         repository_secrets = \"dev\"\n",
    )
    .unwrap()
    .unwrap();

    let repository = "firma/payments.api";
    assert_eq!(
        sync.destination("staging"),
        Some(destination(repository, Some("staging")))
    );
    assert_eq!(
        sync.destination("prod"),
        Some(destination(repository, Some("production")))
    );
    assert_eq!(sync.destination("dev"), Some(destination(repository, None)));
    assert_eq!(sync.destination("production"), None, "a GitHub name");
    assert_eq!(sync.destination("qa"), None);
}

#[test]
fn environments_may_be_a_table_of_their_own() {
    let sync = parse(
        "[sync.github]\nrepository = \"firma/payments\"\n\n\
         [sync.github.environments]\nstaging = \"EU / staging\"\n",
    )
    .unwrap()
    .unwrap();

    assert_eq!(
        sync.destination("staging"),
        Some(destination("firma/payments", Some("EU / staging")))
    );
}

#[test]
fn a_file_without_the_section_has_no_github_sync() {
    assert_eq!(parse(""), Ok(None));
    assert_eq!(parse("[sync.vercel]\nproject = \"web\"\n"), Ok(None));
}

#[test]
fn the_repository_is_required() {
    assert_eq!(
        parse("[sync.github]\nenvironments = { staging = \"staging\" }\n"),
        Err(SyncConfigError::MissingRepository)
    );
}

#[test]
fn the_repository_is_exactly_owner_and_name() {
    for repository in [
        "\"\"",
        "\"payments\"",
        "\"/payments\"",
        "\"firma/\"",
        "\"firma/payments/extra\"",
        "\"firma/..\"",
        "\"firma/.\"",
        "\"../payments\"",
        "\"firma/pay ments\"",
        "\"firma/payments?x=1\"",
        "\"firma/payments#x\"",
        "\"firma/pay%2Fments\"",
        "\"https://github.com/firma/payments\"",
        "42",
        "[\"firma/payments\"]",
    ] {
        assert_eq!(
            parse(&format!("[sync.github]\nrepository = {repository}\n")),
            Err(SyncConfigError::InvalidValue("repository")),
            "{repository}"
        );
    }
}

#[test]
fn environments_are_names_to_names() {
    for environments in [
        "\"staging\"",
        "{ staging = 1 }",
        "{ staging = \"\" }",
        "{ staging = \"a\\nb\" }",
        "{ \"a/b\" = \"staging\" }",
    ] {
        assert_eq!(
            parse(&format!(
                "[sync.github]\nrepository = \"firma/payments\"\nenvironments = {environments}\n"
            )),
            Err(SyncConfigError::InvalidValue("environments")),
            "{environments}"
        );
    }
}

#[test]
fn repository_secrets_is_one_environment() {
    for value in ["true", "[\"dev\", \"prod\"]", "\"\"", "\"payments/dev\""] {
        assert_eq!(
            parse(&format!(
                "[sync.github]\nrepository = \"firma/payments\"\nrepository_secrets = {value}\n"
            )),
            Err(SyncConfigError::InvalidValue("repository_secrets")),
            "{value}"
        );
    }
}

#[test]
fn two_environments_never_share_a_destination() {
    // GitHub compares environment names without case.
    for environments in [
        "{ staging = \"live\", prod = \"live\" }",
        "{ staging = \"Live\", prod = \"live\" }",
    ] {
        assert_eq!(
            parse(&format!(
                "[sync.github]\nrepository = \"firma/payments\"\nenvironments = {environments}\n"
            )),
            Err(SyncConfigError::Ambiguous),
            "{environments}"
        );
    }
}

#[test]
fn one_environment_never_has_two_destinations() {
    assert_eq!(
        parse(
            "[sync.github]\nrepository = \"firma/payments\"\n\
             environments = { prod = \"production\" }\nrepository_secrets = \"prod\"\n"
        ),
        Err(SyncConfigError::Ambiguous)
    );
}

#[test]
fn an_unknown_key_is_named() {
    assert_eq!(
        parse("[sync.github]\nrepository = \"firma/payments\"\ntoken = \"ghp_5e1c\"\n"),
        Err(SyncConfigError::UnknownKey("token".to_owned()))
    );
}
