//! `smart-env diff A B`: names missing on either side and names with
//! different values; values are compared locally and never printed
//! ([[Plany/F03 - Plan wdrożenia]]).

use std::collections::BTreeMap;
use std::io::Write;

use serde_json::json;
use smart_env_vault::SecretValue;

use crate::keys::device_key;
use crate::variables::print_json;
use crate::{CliError, Context, EnvRef, Exit, target};

/// `smart-env diff LEFT RIGHT`. Exits with 0 also when they differ.
///
/// # Errors
/// As for any environment: `project_*`, `environment_not_found`, key
/// errors.
pub(crate) fn diff(
    ctx: &mut Context<'_>,
    json: bool,
    left: &EnvRef,
    right: &EnvRef,
    out: &mut dyn Write,
) -> Result<Exit, CliError> {
    let (vault, left) = target::resolve(ctx, Some(left))?;
    let (_, right) = target::resolve(ctx, Some(right))?;
    let key = device_key(ctx)?;
    let values = |env| -> Result<BTreeMap<String, SecretValue>, CliError> {
        Ok(vault
            .read_all(env, &key)?
            .into_iter()
            .map(|(meta, value)| (meta.name.as_str().to_owned(), value))
            .collect())
    };
    let a = values(left.environment.id)?;
    let b = values(right.environment.id)?;

    let missing_in_right: Vec<&str> = a
        .keys()
        .filter(|name| !b.contains_key(*name))
        .map(String::as_str)
        .collect();
    let missing_in_left: Vec<&str> = b
        .keys()
        .filter(|name| !a.contains_key(*name))
        .map(String::as_str)
        .collect();
    let mut same = Vec::new();
    let mut different = Vec::new();
    for (name, value) in &a {
        match b.get(name) {
            Some(other) if other.expose() == value.expose() => same.push(name.as_str()),
            Some(_) => different.push(name.as_str()),
            None => {}
        }
    }

    let (left_label, right_label) = (left.label(), right.label());
    if json {
        print_json(
            out,
            json!({
                "left": left_label,
                "right": right_label,
                "missing_in_right": missing_in_right,
                "missing_in_left": missing_in_left,
                "different": different,
                "same": same,
            }),
        );
        return Ok(Exit::Success);
    }

    // Within one project the environment name is enough.
    let short = |target: &target::Target| {
        if left.project_id == right.project_id {
            target.environment.name.clone()
        } else {
            target.label()
        }
    };
    let width = missing_in_right
        .iter()
        .chain(&missing_in_left)
        .chain(&different)
        .map(|name| name.len())
        .max()
        .unwrap_or(0);
    let _ = writeln!(out, "{left_label} → {right_label}");
    for name in &missing_in_right {
        let _ = writeln!(out, "  - {name:<width$}  missing in {}", short(&right));
    }
    for name in &missing_in_left {
        let _ = writeln!(out, "  + {name:<width$}  missing in {}", short(&left));
    }
    for name in &different {
        let _ = writeln!(out, "  ~ {name:<width$}  different values");
    }
    let _ = writeln!(out, "  = {} same", same.len());
    Ok(Exit::Success)
}
