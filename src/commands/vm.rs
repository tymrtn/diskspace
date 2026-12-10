//! `diskspace vm` — container and VM disks and what to do about them.

use anyhow::{Context as _, Result};
use console::Style;

use crate::core::finding::{Finding, Safety};
use crate::core::history::{self, ActionKind, Entry};
use crate::core::vm::{self, Detection, Engine, EngineKind, Options};
use crate::output::{format_bytes, Context};
use crate::profile;

fn home() -> Result<std::path::PathBuf> {
    std::path::PathBuf::from(std::env::var_os("HOME").context("HOME not set")?)
        .canonicalize()
        .context("resolving HOME")
}

pub fn cache_path() -> std::path::PathBuf {
    profile::data_dir().join("vm-cache.json")
}

/// Detect engines interactively (app containers included) and build findings.
pub fn survey(profile: &profile::Profile) -> Result<(Detection, Vec<Finding>)> {
    let home = home()?;
    let cache = cache_path();
    let opts = Options {
        home: &home,
        now: chrono::Utc::now(),
        include_app_containers: true,
        cache: &cache,
    };
    let processes = crate::core::process::running_commands();
    let mut detection = vm::detect(&opts, processes.as_deref().ok());
    if let Err(error) = processes {
        detection.notes.push(format!("{error:#}"));
    }
    let findings = vm::findings(
        &detection.engines,
        profile.preferences.vm_idle_days,
        &vm::cli_has,
    );
    Ok((detection, findings))
}

pub fn show(ctx: &Context) -> Result<()> {
    let profile = profile::load()?;
    let (detection, findings) = survey(&profile)?;
    if ctx.json {
        let out = serde_json::json!({
            "engines": detection.engines,
            "findings": findings,
            "notes": detection.notes,
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(());
    }
    println!();
    if detection.engines.is_empty() {
        println!("  No container or VM disks found.");
    }
    let bold = Style::new().bold();
    let dim = Style::new().dim();
    for (engine, finding) in detection.engines.iter().zip(&findings) {
        println!(
            "  {}  {}  {}",
            ctx.style(engine.kind.label(), &bold),
            format_bytes(engine.bytes),
            state(engine),
        );
        println!(
            "     {}",
            ctx.style(&engine.path.display().to_string(), &dim)
        );
        print_finding_body(finding, ctx);
        println!();
    }
    for note in &detection.notes {
        println!("  note: {note}");
    }
    Ok(())
}

fn state(engine: &Engine) -> String {
    let used = engine
        .idle_days
        .map_or("last use unknown".to_owned(), |days| {
            format!("last written {}", vm::ago(days))
        });
    let running = if engine.running { "running" } else { "stopped" };
    format!("{running}, {used}")
}

/// The why line and numbered actions, shared with `advise`.
pub fn print_finding_body(finding: &Finding, ctx: &Context) {
    let dim = Style::new().dim();
    let red = Style::new().red().bold();
    println!("     {}", finding.why);
    for action in &finding.actions {
        let tag = match action.safety {
            Safety::Destructive => ctx.style("[destructive]", &red),
            other => ctx.style(&format!("[{}]", other.label()), &dim),
        };
        println!(
            "     → {}  {}  {tag}",
            action.label,
            ctx.style(&format!("`{}`", action.command), &Style::new().cyan())
        );
    }
}

pub fn delete(kind: EngineKind, ctx: &Context) -> Result<()> {
    anyhow::ensure!(
        !ctx.json,
        "deleting a VM disk needs a typed confirmation in a terminal, so --json cannot run it"
    );
    let profile = profile::load()?;
    let home = home()?;
    let cache = cache_path();
    let opts = Options {
        home: &home,
        now: chrono::Utc::now(),
        include_app_containers: true,
        cache: &cache,
    };
    let before = history::free_bytes(&home);
    let red = Style::new().red().bold();
    let mut confirm = |engine: &Engine| {
        println!();
        println!(
            "  {} {} ({}, {})",
            ctx.style("Delete", &red),
            engine.path.display(),
            format_bytes(engine.bytes),
            state(engine)
        );
        println!(
            "  This erases every container, image and volume in {}. It cannot be undone.",
            engine.kind.label()
        );
        if engine
            .idle_days
            .is_none_or(|days| days < profile.preferences.vm_idle_days)
        {
            println!(
                "  It was used within the last {} days.",
                profile.preferences.vm_idle_days
            );
        }
        ctx.confirm_typed_id(engine.kind.slug())
    };
    let engine = vm::delete(
        kind,
        &opts,
        &crate::core::process::running_commands,
        &mut confirm,
    )?;
    let after = history::free_bytes(&home);
    let mut context = serde_json::Map::new();
    context.insert("engine".into(), kind.slug().into());
    history::append(&Entry {
        ts: chrono::Utc::now(),
        command: ActionKind::Purge,
        candidate_id: None,
        rule_id: Some(format!("vm:{}", kind.slug())),
        path: engine.path.clone(),
        size_bytes: engine.bytes,
        df_before: before,
        df_after: after,
        actually_freed: before.zip(after).map(|(b, a)| a.saturating_sub(b)),
        reversible: false,
        undo_cmd: None,
        rule_confidence: None,
        context,
    });
    println!();
    println!(
        "  Deleted {} ({}).",
        engine.path.display(),
        format_bytes(engine.bytes)
    );
    println!();
    Ok(())
}
