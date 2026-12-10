//! `diskspace autoclean` — preview or run the two cleanups the watch may do
//! on its own: idle agent scratch worktrees and old agent tmp files.

use anyhow::{Context as _, Result};
use console::Style;

use crate::core::autoclean::{self, ClassOutcome, Env, SafeClass, Trigger};
use crate::output::{format_bytes, Context};
use crate::profile;

pub fn run(classes: Vec<SafeClass>, from_notification: bool, ctx: &Context) -> Result<()> {
    let classes = if classes.is_empty() {
        SafeClass::ALL.to_vec()
    } else {
        classes
    };
    let profile = profile::load()?;
    let home = std::path::PathBuf::from(std::env::var_os("HOME").context("HOME not set")?)
        .canonicalize()
        .context("resolving HOME")?;
    let ledger = profile::data_dir();
    let env = Env {
        profile: &profile,
        home: &home,
        ledger: &ledger,
        now: chrono::Utc::now().timestamp(),
    };
    let trigger = if from_notification {
        Trigger::Notification
    } else {
        Trigger::Cli
    };
    let outcomes = autoclean::run(&classes, ctx.yes, trigger, &env);
    if ctx.json {
        println!("{}", serde_json::to_string_pretty(&outcomes)?);
    } else {
        print_outcomes(&outcomes, ctx);
    }
    if outcomes.iter().any(|outcome| outcome.error.is_some()) {
        anyhow::bail!("some cleanup classes could not run (see above)");
    }
    Ok(())
}

fn print_outcomes(outcomes: &[ClassOutcome], ctx: &Context) {
    let bold = Style::new().bold();
    let dim = Style::new().dim();
    let red = Style::new().red();
    println!();
    for outcome in outcomes {
        let class = outcome.class.label();
        if let Some(error) = &outcome.error {
            println!("  {}  {class}: {error}", ctx.style("✗", &red));
            continue;
        }
        if outcome.applied {
            println!(
                "  {}  removed {} ({} item(s)) of {}",
                ctx.style(class, &bold),
                format_bytes(outcome.removed_bytes()),
                outcome.removed.len(),
                format_bytes(outcome.found_bytes()),
            );
        } else {
            println!(
                "  {}  {} in {} item(s)",
                ctx.style(class, &bold),
                format_bytes(outcome.found_bytes()),
                outcome.found.len(),
            );
        }
        let shown = if outcome.applied {
            &outcome.removed
        } else {
            &outcome.found
        };
        let limit = if ctx.verbose { usize::MAX } else { 10 };
        for item in shown.iter().take(limit) {
            println!(
                "     {:>9}  {}",
                format_bytes(item.bytes),
                ctx.style(
                    &item.path.to_string_lossy().escape_default().to_string(),
                    &dim
                )
            );
        }
        if shown.len() > limit {
            println!("     … {} more (use -v)", shown.len() - limit);
        }
        for kept in &outcome.kept {
            println!(
                "     kept {} ({})",
                kept.path.escape_default(),
                kept.reason.escape_default()
            );
        }
    }
    if outcomes.iter().any(|outcome| !outcome.applied) {
        println!();
        println!(
            "  Nothing was removed. Run `diskspace autoclean --yes` to recheck each item and remove it."
        );
    }
    println!();
}
