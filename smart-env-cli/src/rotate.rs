//! `smart-env rotate [--dry-run]` (F08 4, [[Plany/rotate - Plan wdrożenia]]):
//! a new DEK for one environment, every value re-encrypted, revoked keys
//! cut off. Never prints values.

use std::io::Write;

use serde_json::json;
use smart_env_vault::{Recipient, Rotation};

use crate::audit::Trail;
use crate::keys::device_key;
use crate::target::{self, Target};
use crate::variables::{count, print_json, print_warnings, warnings};
use crate::{CliError, Context, EnvRef, Exit, Interaction};

/// `smart-env rotate [--env [PROJECT/]ENV] [--dry-run]`.
///
/// Order: environment, `--dry-run` ends here (no key), protected
/// environment asks, device key, rotation.
pub(crate) fn rotate(
    ctx: &mut Context<'_>,
    interaction: Interaction,
    json: bool,
    env: Option<&EnvRef>,
    dry_run: bool,
    trail: &mut Trail,
    out: &mut dyn Write,
) -> Result<Exit, CliError> {
    let (mut vault, target) = target::resolve(ctx, env)?;
    let env_id = target.environment.id;

    if dry_run {
        let plan = vault.rotation_plan(env_id)?;
        report(out, json, &target, &plan, true);
        return Ok(Exit::Success);
    }

    trail.begin("rotate", Some(&target), Vec::new());
    target::confirm_protected(ctx, interaction, &target)?;
    let key = device_key(ctx)?;
    let done = vault.rotate(env_id, &key)?;
    trail.detail(format!("key version {}", done.to));
    report(out, json, &target, &done, false);
    Ok(Exit::Success)
}

/// What the rotation does (`dry_run`) or did, names and labels only.
fn report(out: &mut dyn Write, json: bool, target: &Target, rotation: &Rotation, dry_run: bool) {
    if json {
        print_json(
            out,
            json!({
                "status": if dry_run { "dry_run" } else { "rotated" },
                "environment": target.label(),
                "from": rotation.from,
                "to": rotation.to,
                "values": rotation.values,
                "recipients": labels(&rotation.recipients),
                "cut_off": labels(&rotation.cut_off),
            }),
        );
        return;
    }

    print_warnings(out, &warnings(target, None));
    let values = count(rotation.values, "value");
    let _ = if dry_run {
        writeln!(
            out,
            "{}: key version {} → {}, {values} to re-encrypt (nothing changed)",
            target.label(),
            rotation.from,
            rotation.to,
        )
    } else {
        writeln!(
            out,
            "✓ {}: new key (version {}), {values} re-encrypted",
            target.label(),
            rotation.to,
        )
    };
    let _ = writeln!(
        out,
        "  Can read: {}",
        labels(&rotation.recipients).join(", ")
    );
    if !rotation.cut_off.is_empty() {
        let lost = if dry_run {
            "Will lose access"
        } else {
            "Lost access"
        };
        let _ = writeln!(
            out,
            "  {lost}: {} (revoked)",
            labels(&rotation.cut_off).join(", ")
        );
    }
}

fn labels(recipients: &[Recipient]) -> Vec<&str> {
    recipients.iter().map(|r| r.label.as_str()).collect()
}
