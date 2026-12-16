//! `diskspace advise` — one ranked list of what is taking space, how safe
//! each fix is, and the exact command for it. Read-only.

use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result};
use console::Style;

use crate::core::advise::{self, Report};
use crate::core::autoclean::{self, ClassOutcome, Env, SafeClass, Trigger};
use crate::core::finding::{Action, Finding, Item, Safety};
use crate::core::{metrics, models, vm};
use crate::output::{format_bytes, Context};
use crate::profile;

/// Where findings come from. The watch passes the outcome of its own
/// cleanup and stays out of app containers and slow full walks.
pub struct Sources<'a> {
    pub env: &'a Env<'a>,
    /// This tick's cleanup (run or preview); `None` previews it here.
    pub cleaned: Option<&'a [ClassOutcome]>,
    /// A person is waiting: read app containers, `/private/tmp`, the saved
    /// git plan and the last survey too.
    pub interactive: bool,
}

/// A source slower than this says so, on stderr as it finishes and in the
/// report's notes, so a slow advise names its cause.
const SLOW_SOURCE: std::time::Duration = std::time::Duration::from_secs(5);

fn timed<T>(name: &str, notes: &mut Vec<String>, source: impl FnOnce() -> T) -> T {
    let started = std::time::Instant::now();
    let out = source();
    let took = started.elapsed();
    if took >= SLOW_SOURCE {
        let note = format!("{name} took {:.0}s", took.as_secs_f64());
        eprintln!("diskspace advise: {note}");
        notes.push(note);
    }
    out
}

pub fn gather(sources: &Sources) -> Report {
    let env = sources.env;
    let mut findings = Vec::new();
    let mut notes = Vec::new();
    let now = chrono::DateTime::from_timestamp(env.now, 0).unwrap_or_else(chrono::Utc::now);

    let previewed;
    let cleaned = match sources.cleaned {
        Some(outcomes) => outcomes,
        None => {
            previewed = timed("agent cleanup preview", &mut notes, || {
                autoclean::run(&SafeClass::ALL, false, Trigger::Cli, env)
            });
            &previewed
        }
    };
    for outcome in cleaned {
        match &outcome.error {
            Some(error) => notes.push(format!("{}: {error}", outcome.class.label())),
            None => findings.extend(advise::safe_class_finding(outcome)),
        }
    }

    let cache = env.ledger.join("vm-cache.json");
    let opts = vm::Options {
        home: env.home,
        now,
        include_app_containers: sources.interactive,
        cache: &cache,
    };
    let processes = crate::core::process::running_commands();
    if let Err(error) = &processes {
        notes.push(format!("{error:#}"));
    }
    let detection = timed("VM disks", &mut notes, || {
        vm::detect(&opts, processes.as_deref().ok())
    });
    notes.extend(detection.notes);
    findings.extend(timed("VM tools", &mut notes, || {
        vm::findings(
            &detection.engines,
            env.profile.preferences.vm_idle_days,
            &vm::cli_has,
        )
    }));

    findings.extend(timed("model weights", &mut notes, || {
        models::findings(
            &models::find(env.home),
            now,
            env.profile.preferences.model_idle_days,
            &vm::cli_has,
        )
    }));

    #[cfg(target_os = "macos")]
    match crate::core::health::fseventsd() {
        Ok(Some(stat)) => {
            let swap = crate::core::health::swap_used()
                .map_err(|error| notes.push(format!("swap: {error:#}")))
                .ok();
            findings.extend(crate::core::health::fseventsd_finding(&stat, swap));
        }
        Ok(None) => notes.push("fseventsd is not running".into()),
        Err(error) => notes.push(format!("fseventsd: {error:#}")),
    }

    let growth = timed("growth history", &mut notes, || {
        metrics::burn_trend(7.0).and_then(|trend| Ok((trend, metrics::top_growers(7.0, 3)?)))
    });
    match growth {
        Ok((trend, growers)) => findings.extend(advise::growth_finding(&trend, &growers)),
        Err(error) => notes.push(format!("growth history: {error:#}")),
    }

    if sources.interactive {
        match timed("git plan", &mut notes, || git_plan_finding(now)) {
            Ok(finding) => findings.extend(finding),
            Err(error) => notes.push(format!("git plan: {error:#}")),
        }
        match timed("survey cache", &mut notes, || survey_finding(env, now)) {
            Ok(finding) => findings.extend(finding),
            Err(error) => notes.push(format!("survey: {error:#}")),
        }
        // The watch has its own once-a-day drive check, so only a person
        // waiting gets a live read here.
        #[cfg(target_os = "macos")]
        match timed("drive health", &mut notes, || {
            crate::core::drive::read(false)
        }) {
            Ok(report) => {
                notes.extend(report.notes);
                findings.extend(report.drives.iter().filter_map(crate::core::drive::finding));
            }
            Err(error) => notes.push(format!("drive health: {error:#}")),
        }
        #[cfg(target_os = "macos")]
        {
            let scratch: Vec<&Path> = cleaned
                .iter()
                .filter(|outcome| outcome.class == SafeClass::AgentScratch)
                .flat_map(|outcome| &outcome.found)
                .map(|item| item.path.as_path())
                .collect();
            match timed("/private/tmp sweep", &mut notes, || {
                tmp_finding(env.now, &scratch)
            }) {
                Ok(finding) => findings.extend(finding),
                Err(error) => notes.push(format!("/private/tmp: {error:#}")),
            }
        }
    }

    advise::rank(&mut findings);
    Report {
        generated_at: now,
        free_bytes: crate::core::history::free_bytes(env.home),
        findings,
        notes,
    }
}

fn git_plan_finding(now: chrono::DateTime<chrono::Utc>) -> Result<Option<Finding>> {
    let Some(plan) = crate::commands::git_prune::saved_plan()? else {
        return Ok(None);
    };
    if plan.worktrees.is_empty() && plan.branches == 0 {
        return Ok(None);
    }
    let age = chrono::DateTime::<chrono::Utc>::from(plan.saved);
    let days = (now - age).num_days().max(0) as u64;
    let bytes: u64 = plan.worktrees.iter().filter_map(|(_, bytes)| *bytes).sum();
    let mut actions = vec![Action::new(
        "Review the saved plan (add --yes to apply it)",
        "diskspace git prune",
        Safety::Review,
    )];
    if days >= 7 {
        actions.push(Action::new(
            "Refresh the plan",
            "diskspace git plan",
            Safety::Info,
        ));
    }
    Ok(Some(Finding {
        id: "git".into(),
        title: format!(
            "{} stale worktree(s) and {} merged branch(es)",
            plan.worktrees.len(),
            plan.branches
        ),
        bytes,
        safety: Safety::Review,
        why: format!(
            "From the Git plan saved {}. Removal rechecks each worktree for uncommitted work first.",
            vm::ago(days)
        ),
        actions,
        items: plan
            .worktrees
            .into_iter()
            .map(|(path, bytes)| Item {
                path,
                bytes: bytes.unwrap_or_default(),
                note: None,
            })
            .collect(),
        // Worktree sizes are often unmeasured; keep the finding listed.
        score: bytes as f64 * 0.7 + 1.0,
    }))
}

/// Regenerable caches from the last survey with confidence ≥ 0.85.
fn survey_finding(env: &Env, now: chrono::DateTime<chrono::Utc>) -> Result<Option<Finding>> {
    let path = crate::commands::scan::scan_cache_path();
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).with_context(|| format!("reading {}", path.display())),
    };
    let scan: crate::core::scanner::ScanResult =
        serde_json::from_str(&text).context("parsing the survey cache")?;
    let rules = crate::core::rules::load_builtin()?;
    let mut caches: Vec<_> = crate::commands::detect::build_candidates_pub(
        &scan,
        &rules,
        env.profile,
        &env.home.to_string_lossy(),
    )
    .into_iter()
    .filter(|candidate| {
        candidate.confidence >= 0.85
            && matches!(
                crate::commands::detect::candidate_recovery_class(candidate),
                "auto" | "redownload" | "rebuild"
            )
            && candidate.path.exists()
    })
    .collect();
    caches.sort_by_key(|candidate| std::cmp::Reverse(candidate.size_bytes));
    let bytes: u64 = caches.iter().map(|candidate| candidate.size_bytes).sum();
    if bytes == 0 {
        return Ok(None);
    }
    let days = (now - scan.scanned_at).num_days().max(0) as u64;
    Ok(Some(Finding {
        id: "caches".into(),
        title: format!("{} of regenerable caches", format_bytes(bytes)),
        bytes,
        safety: Safety::Review,
        why: format!(
            "{} cache folder(s) that rebuild or re-download on their own, sized by the survey {}.",
            caches.len(),
            vm::ago(days)
        ),
        actions: vec![
            Action::new("List them", "diskspace detect", Safety::Info),
            Action::new(
                "Delete the top ones (asks first)",
                "diskspace reclaim",
                Safety::Review,
            ),
        ],
        items: caches
            .iter()
            .take(20)
            .map(|candidate| Item {
                path: candidate.path.clone(),
                bytes: candidate.size_bytes,
                note: Some(candidate.rule_id.clone()),
            })
            .collect(),
        score: 0.0,
    }))
}

/// Old, unopened entries in `/private/tmp`, outside agent scratch.
#[cfg(target_os = "macos")]
fn tmp_finding(now: i64, scratch: &[&Path]) -> Result<Option<Finding>> {
    let sweep =
        crate::commands::tmp_cleanup::sweep_roots(&[PathBuf::from("/private/tmp")], now, false, 0)?;
    let mut found: Vec<_> = sweep
        .found
        .into_iter()
        .filter(|item| !scratch.iter().any(|root| item.path.starts_with(root)))
        .collect();
    found.sort_by_key(|item| std::cmp::Reverse(item.bytes));
    let bytes: u64 = found.iter().map(|item| item.bytes).sum();
    if bytes == 0 {
        return Ok(None);
    }
    Ok(Some(Finding {
        id: "tmp".into(),
        title: format!("{} of old files in /private/tmp", format_bytes(bytes)),
        bytes,
        safety: Safety::Review,
        why: format!(
            "{} temporary file(s) older than three days that no process holds open.",
            found.len()
        ),
        actions: vec![Action::new(
            "Preview and save the list (rerun with --yes to remove)",
            "diskspace tmp dump",
            Safety::Review,
        )],
        items: found
            .iter()
            .take(20)
            .map(|item| Item {
                path: item.path.clone(),
                bytes: item.bytes,
                note: None,
            })
            .collect(),
        score: 0.0,
    }))
}

pub fn run(top: usize, ctx: &Context) -> Result<()> {
    let profile = profile::load()?;
    let home = PathBuf::from(std::env::var_os("HOME").context("HOME not set")?)
        .canonicalize()
        .context("resolving HOME")?;
    let ledger = profile::data_dir();
    let env = Env {
        profile: &profile,
        home: &home,
        ledger: &ledger,
        now: chrono::Utc::now().timestamp(),
    };
    let mut report = gather(&Sources {
        env: &env,
        cleaned: None,
        interactive: true,
    });
    if ctx.json {
        report.findings.truncate(top.max(1));
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }
    print_report(&report, top, ctx);
    Ok(())
}

pub fn print_report(report: &Report, top: usize, ctx: &Context) {
    let bold = Style::new().bold();
    let dim = Style::new().dim();
    println!();
    if let Some(free) = report.free_bytes {
        println!("  {} free", ctx.style(&format_bytes(free), &bold));
        println!();
    }
    if report.findings.is_empty() {
        println!("  Nothing to suggest.");
    }
    for (rank, finding) in report.findings.iter().take(top).enumerate() {
        println!(
            "  {}. {}  {}",
            rank + 1,
            ctx.style(&finding.title, &bold),
            ctx.style(&format!("[{}]", finding.safety.label()), &dim)
        );
        crate::commands::vm::print_finding_body(finding, ctx);
        println!();
    }
    if report.findings.len() > top {
        println!(
            "  … {} more (use --top or --json)",
            report.findings.len() - top
        );
        println!();
    }
    for note in &report.notes {
        println!("  {}", ctx.style(&format!("note: {note}"), &dim));
    }
}
