//! `diskspace watch` — installable launchd monitor.
//!
//! Subcommands:
//!   * install   — write `~/Library/LaunchAgents/com.tymrtn.diskspace.watch.plist` and load it
//!   * uninstall — unload and remove the plist
//!   * status    — show whether the agent is installed, running, last result
//!   * run       — one check tick; called by launchd every 5 minutes
//!   * record    — only the measurement part of a tick, timed; no notifications
//!
//! Behavior on a `run` tick:
//!   * Read free / total bytes for $HOME's filesystem.
//!   * If pct_free <  5%  → urgent  notification, recommend `diskspace doctor`.
//!   * If pct_free < 10% → soft    notification, recommend `diskspace detect`.
//!   * Otherwise → ok. Even at ok, a trailing-window burn-rate fit projects
//!     days-to-full; a projection under 30 days sends a once-a-day forecast
//!     alert (the slow-slide early warning), recommending `diskspace trend`.
//!
//! Once a day the tick also reads the internal drives' health (see
//! [`crate::core::drive`]) and notifies only on a real problem: SMART failed,
//! a critical warning, spare below threshold, a growing media-error count, or
//! 80% of rated endurance used.
//!
//! Below the soft threshold the tick first clears the safe classes switched on
//! in the profile (idle agent scratch and old agent tmp by default), at most
//! once per [`AUTOCLEAN_MIN_INTERVAL_SECS`], with a receipt for each. Its
//! notification then says what it cleared and offers buttons for what is left
//! (see [`crate::core::notify`]).
//!
//! Notification dedup: state file at `~/.diskspace/watch_state.json` tracks
//! the last-notified level and drives the re-nag cadence; the notification
//! store adds snooze and a minimum gap between notices.

use anyhow::{Context as _, Result};
use console::Style;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::commands::advise;
use crate::core::advise::Report;
use crate::core::autoclean::{self, ClassOutcome, SafeClass, Trigger};
use crate::core::bundle;
#[cfg(target_os = "macos")]
use crate::core::drive;
use crate::core::metrics::{self, DfSample};
use crate::core::notify::{self, Notice, Poster};
use crate::core::rules;
use crate::core::scanner;
use crate::core::series;
use crate::core::velocity;
use crate::output::{format_bytes, Context};
use crate::profile;

const PLIST_LABEL: &str = "com.tymrtn.diskspace.watch";
const CHECK_INTERVAL_SECONDS: u32 = 300; // 5 min

/// Soft target: nudge below this. User said "10%, target not hard."
const SOFT_PCT_FREE: f32 = 10.0;

/// Urgent threshold: doctor-worthy.
const URGENT_PCT_FREE: f32 = 5.0;

/// Re-notify cadence while the level is UNCHANGED. The original monitor only
/// pinged on a level *transition*, so a disk that slid from 5% → 0.1% over days
/// while staying "urgent" sent exactly ONE notification at the crossing and then
/// went silent — the whole point of an urgent alert defeated. We now re-nag on a
/// timer (and, for urgent, immediately on any meaningful further drop) so a
/// sustained slide keeps escalating instead of falling quiet.
const URGENT_RENOTIFY_SECS: i64 = 900; // 15 min
const SOFT_RENOTIFY_SECS: i64 = 3600; // 1 h

/// While already urgent, re-notify immediately (ignoring the timer) if free space
/// has fallen this many percentage points since the last notification. Catches a
/// fast slide between timer ticks.
const RENOTIFY_PCT_DROP: f32 = 0.5;

/// Minimum gap between autonomous reclaims so an urgent disk that stays urgent
/// doesn't thrash the reclaim path every 5-minute tick.
const AUTORECLAIM_MIN_INTERVAL_SECS: i64 = 1800; // 30 min

/// Confidence floor for autonomous reclaim — matches the manual `reclaim`
/// command's floor. Below this, nothing is auto-deleted.
const AUTORECLAIM_MIN_CONFIDENCE: f32 = 0.85;

/// Recovery classes safe for autonomous reclaim. These come back on their own
/// (`auto`) or on next use with no project-breaking step (`redownload`,
/// `rebuild`). We deliberately EXCLUDE `recreate` (venvs / node_modules — a
/// project won't run until manually reinstalled), plus `manual` and
/// `irreversible`. The data-safety floor still independently blocks databases and
/// secret stores regardless of this list.
const AUTORECLAIM_SAFE_RECOVERY: &[&str] = &["auto", "redownload", "rebuild"];

/// Trend early-warning: alert when the trailing-window burn rate projects the
/// volume FULL within this many days, even while free space is still above the
/// Ok threshold. This is the fix for the slow slide the threshold alerts can't
/// see — the 2026-07 incident declined for ~40 days of ticks before crossing
/// 5%, when a rate projection would have flagged it with ~40% still free.
const TREND_ALERT_DAYS_TO_FULL: u32 = 30;

/// Window the burn-rate fit to the trailing week so an old crisis + recovery in
/// the df history can't pollute today's slope.
const TREND_WINDOW_DAYS: f64 = 7.0;

/// One shared deadline covers every advisory/actuation scan in a watch run.
/// Raised from 5s/5k: at the old cap the auto-reclaim scan of a 1.8 TB home
/// never finished, so it freed 0 bytes on every tick while the disk filled.
const WATCH_SCAN_BUDGET_SECS: u64 = 120;
/// Includes walk callbacks and post-processing checkpoints, so the number of
/// retained paths is strictly lower than this cap.
const WATCH_SCAN_MAX_WORK: u64 = 500_000;

/// Trend alerts are a forecast, so they re-nag slowly: once a day while the
/// projection stays under the threshold. (Threshold alerts own the fast cadence.)
const TREND_RENOTIFY_SECS: i64 = 86_400; // 24 h

/// Fewest seconds between two passes of the safe-class auto-clean. Each pass
/// runs `git status` in every idle scratch worktree, so it is not free.
const AUTOCLEAN_MIN_INTERVAL_SECS: i64 = 1800; // 30 min

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Level {
    Ok,
    Soft,
    Urgent,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct WatchState {
    last_level: Option<Level>,
    last_ts: Option<chrono::DateTime<chrono::Utc>>,
    last_pct_free: Option<f32>,
    last_free_bytes: Option<u64>,
    last_total_bytes: Option<u64>,
    /// When we last actually delivered a notification, and the pct_free at that
    /// moment. Drives the re-notify cadence (timer + drop threshold) so a
    /// sustained slide keeps alerting instead of going silent after the first
    /// crossing. serde-default so legacy state files still parse.
    #[serde(default)]
    last_notified_ts: Option<chrono::DateTime<chrono::Utc>>,
    #[serde(default)]
    last_notified_pct: Option<f32>,
    /// When we last ran an autonomous reclaim, for rate-limiting. serde-default.
    #[serde(default)]
    last_autoreclaim_ts: Option<chrono::DateTime<chrono::Utc>>,
    /// When we last delivered a TREND (days-to-full forecast) alert, for the
    /// once-a-day cadence. Independent of the threshold-alert bookkeeping so a
    /// forecast ping never resets the urgent re-nag timer. serde-default.
    #[serde(default)]
    last_trend_notified_ts: Option<chrono::DateTime<chrono::Utc>>,
    /// When the safe-class auto-clean last ran, for its rate limit. serde-default.
    #[serde(default)]
    last_autoclean_ts: Option<chrono::DateTime<chrono::Utc>>,
}

/// Pure notify decision: should this tick deliver a notification?
///
/// Fixes the "silent slide" bug. Rules, given the current `level`, the `prior`
/// state, the current `pct_free`, and `now`:
///   * `Ok`     — notify once, only as a recovery ping when the prior level was
///     worse (Soft/Urgent). Never re-nag while healthy.
///   * `Soft`   — notify on entry, then re-nag every `SOFT_RENOTIFY_SECS`.
///   * `Urgent` — notify on entry, then re-nag every `URGENT_RENOTIFY_SECS` OR
///     immediately if free space dropped ≥ `RENOTIFY_PCT_DROP` points since the
///     last notification.
///
/// Kept as a free function of `(&WatchState, Level, f32, now)` so it is unit
/// testable without touching disk or the clock.
fn decide_notify(
    prior: &WatchState,
    level: Level,
    pct_free: f32,
    now: chrono::DateTime<chrono::Utc>,
) -> bool {
    let entered = prior.last_level != Some(level);
    let secs_since_notify = prior
        .last_notified_ts
        .map(|t| (now - t).num_seconds())
        .unwrap_or(i64::MAX);
    match level {
        Level::Ok => {
            // Recovery ping: only when we were previously in a worse state.
            prior.last_level.is_some() && prior.last_level != Some(Level::Ok)
        }
        Level::Soft => entered || secs_since_notify >= SOFT_RENOTIFY_SECS,
        Level::Urgent => {
            if entered || secs_since_notify >= URGENT_RENOTIFY_SECS {
                return true;
            }
            // Fast further slide between timer ticks.
            match prior.last_notified_pct {
                Some(prev) => (prev - pct_free) >= RENOTIFY_PCT_DROP,
                None => true,
            }
        }
    }
}

/// Pure trend-alert decision: should this tick deliver a days-to-full forecast
/// notification?
///
/// Fires only while the level is `Ok` — below the Ok thresholds the threshold
/// alerts already own the channel and a forecast would be noise on top of them.
/// Requires a real projection (`Some(days)`) at or under
/// [`TREND_ALERT_DAYS_TO_FULL`], then re-nags at most once per
/// [`TREND_RENOTIFY_SECS`]. Advisory only — the forecast never feeds actuation
/// (auto-reclaim keys off `level`, never off a projection).
fn decide_trend_notify(
    level: Level,
    days_to_full: Option<u32>,
    last_trend_notified_ts: Option<chrono::DateTime<chrono::Utc>>,
    now: chrono::DateTime<chrono::Utc>,
) -> bool {
    if level != Level::Ok {
        return false;
    }
    let projected_soon = matches!(days_to_full, Some(d) if d <= TREND_ALERT_DAYS_TO_FULL);
    if !projected_soon {
        return false;
    }
    match last_trend_notified_ts {
        Some(t) => (now - t).num_seconds() >= TREND_RENOTIFY_SECS,
        None => true,
    }
}

/// Pure gate for autonomous reclaim. Returns true only when the standing opt-in
/// is on, the disk is urgent, and enough time has elapsed since the last
/// autonomous reclaim (rate-limit). All authority to delete flows from the
/// `enabled` flag — the user's durable `preferences.watch_autoreclaim` consent.
fn should_autoreclaim(
    enabled: bool,
    level: Level,
    last_autoreclaim_ts: Option<chrono::DateTime<chrono::Utc>>,
    now: chrono::DateTime<chrono::Utc>,
) -> bool {
    if !enabled || level != Level::Urgent {
        return false;
    }
    match last_autoreclaim_ts {
        Some(t) => (now - t).num_seconds() >= AUTORECLAIM_MIN_INTERVAL_SECS,
        None => true,
    }
}

/// Pure safe-subset filter for autonomous reclaim. A candidate is eligible only
/// if it clears the confidence floor AND its recovery class is in
/// [`AUTORECLAIM_SAFE_RECOVERY`]. A candidate with no consequence metadata is
/// NOT eligible (fail-closed — we never auto-delete something whose recovery
/// semantics we can't read). The data-safety floor and the per-item pressure
/// test are enforced separately and independently downstream.
fn is_autoreclaim_safe(confidence: f32, recovery: Option<&str>) -> bool {
    confidence >= AUTORECLAIM_MIN_CONFIDENCE
        && matches!(recovery, Some(r) if AUTORECLAIM_SAFE_RECOVERY.contains(&r))
}

/// Pure gate for the safe-class auto-clean: below the soft threshold, with at
/// least one class switched on, at most once per interval.
fn should_autoclean(
    classes: &[SafeClass],
    level: Level,
    last_autoclean_ts: Option<chrono::DateTime<chrono::Utc>>,
    now: chrono::DateTime<chrono::Utc>,
) -> bool {
    if classes.is_empty() || level == Level::Ok {
        return false;
    }
    match last_autoclean_ts {
        Some(t) => (now - t).num_seconds() >= AUTOCLEAN_MIN_INTERVAL_SECS,
        None => true,
    }
}

/// What a tick does beyond its own state files. Tests swap them all so a
/// tick never deletes, posts or reads a drive for real.
struct Effects<'a> {
    clean: &'a dyn Fn(&[SafeClass], &autoclean::Env) -> Vec<ClassOutcome>,
    advise: &'a dyn Fn(Option<&[ClassOutcome]>, &autoclean::Env) -> Report,
    poster: &'a dyn Poster,
    #[cfg(target_os = "macos")]
    drives: &'a dyn Fn() -> Result<drive::Report>,
}

/// What became of a notice this tick.
#[derive(Debug, Serialize)]
#[serde(rename_all = "kebab-case")]
enum Posted {
    Held(notify::Gate),
    Sent(notify::Delivered),
}

/// Check snooze and the minimum gap first, so a held notice costs nothing,
/// then build the notice, save its record (a click is checked against it) and
/// post it.
fn post(
    dir: &Path,
    now: i64,
    critical: bool,
    poster: &dyn Poster,
    build: impl FnOnce() -> (Notice, Option<Report>),
) -> Result<Posted> {
    let mut store = notify::Store::load(dir)?;
    let gate = notify::gate(&store, now, critical);
    if gate != notify::Gate::Post {
        return Ok(Posted::Held(gate));
    }
    let (notice, report) = build();
    match &report {
        Some(report) => store.remember(&notice, report, now)?,
        None => anyhow::ensure!(
            notice.actions.is_empty(),
            "a notice with buttons needs its report"
        ),
    }
    store.last_posted = Some(now);
    store.save(dir)?;
    Ok(Posted::Sent(notify::deliver(&notice, poster)?))
}

/// The threshold notice: what the tick cleared on its own, how full the disk
/// is, and, below the soft threshold, buttons for what is left.
fn level_notice(
    id: String,
    level: Level,
    pct_free: f32,
    free_bytes: u64,
    cleaned: &[ClassOutcome],
    report: Option<&Report>,
) -> Notice {
    let freed: u64 = cleaned.iter().map(ClassOutcome::removed_bytes).sum();
    let free = format_bytes(free_bytes);
    let title = match level {
        Level::Urgent if pct_free < notify::CRITICAL_PCT_FREE => {
            "diskspace — disk critically full".to_owned()
        }
        Level::Urgent => "diskspace — disk is full".to_owned(),
        Level::Soft => "diskspace — disk getting low".to_owned(),
        Level::Ok if freed > 0 => format!("diskspace — cleared {}", format_bytes(freed)),
        Level::Ok => "diskspace — disk recovered".to_owned(),
    };
    let mut lead = String::new();
    if freed > 0 {
        let classes: Vec<&str> = cleaned
            .iter()
            .filter(|outcome| outcome.removed_bytes() > 0)
            .map(|outcome| outcome.class.label())
            .collect();
        lead.push_str(&format!(
            "Cleared {} of {}. ",
            format_bytes(freed),
            classes.join(" and ")
        ));
    }
    lead.push_str(&match level {
        Level::Ok if freed == 0 => {
            format!("Back above the 10% target ({pct_free:.1}% free, {free}).")
        }
        Level::Ok => format!("{pct_free:.1}% free ({free})."),
        Level::Soft | Level::Urgent => format!("Only {pct_free:.1}% free ({free})."),
    });
    match report {
        Some(report) => notify::compose(id, title, &lead, report),
        None => Notice {
            id,
            title,
            body: lead,
            actions: Vec::new(),
        },
    }
}

/// The forecast notice. The report's growth finding names the top grower.
fn trend_notice(
    id: String,
    trend: &metrics::BurnTrend,
    free_bytes: u64,
    report: &Report,
) -> Notice {
    let rate = trend.burn_rate_bytes_per_day.unwrap_or(0.0).max(0.0);
    let days = trend.days_to_full.map_or_else(
        || "soon".to_owned(),
        |days| format!("in ~{}", crate::core::vm::day_count(u64::from(days))),
    );
    let lead = format!(
        "Full {days} at {}/day ({} free now).",
        format_bytes(rate as u64),
        format_bytes(free_bytes)
    );
    notify::compose(id, "diskspace — disk filling up".into(), &lead, report)
}

pub fn install(ctx: &Context, adhoc: bool) -> Result<()> {
    let plist_path = launch_agent_plist_path()?;
    // Build (or refresh) the .app bundle so macOS Background Items has metadata
    // and an icon to display. The launchd plist points at the bundle's binary.
    let signing = if adhoc {
        bundle::Signing::AdHoc
    } else {
        bundle::Signing::Preferred
    };
    let built =
        bundle::ensure_bundle_with(signing).context("creating DiskspaceWatch.app bundle")?;
    let bin = built.exe;
    let log_dir = state_dir()?;
    fs::create_dir_all(&log_dir)?;
    let stdout_log = log_dir.join("watch.stdout.log");
    let stderr_log = log_dir.join("watch.stderr.log");

    let plist = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{label}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{bin}</string>
        <string>watch</string>
        <string>run</string>
    </array>
    <key>StartInterval</key>
    <integer>{interval}</integer>
    <key>RunAtLoad</key>
    <true/>
    <key>StandardOutPath</key>
    <string>{stdout}</string>
    <key>StandardErrorPath</key>
    <string>{stderr}</string>
    <key>ProcessType</key>
    <string>Background</string>
</dict>
</plist>
"#,
        label = PLIST_LABEL,
        bin = bin.display(),
        interval = CHECK_INTERVAL_SECONDS,
        stdout = stdout_log.display(),
        stderr = stderr_log.display(),
    );

    if let Some(parent) = plist_path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&plist_path, plist).context("writing LaunchAgent plist")?;

    // Unload any prior copy (ignore errors — first install will fail this), then load.
    let _ = Command::new("launchctl")
        .args(["unload", "-w"])
        .arg(&plist_path)
        .output();
    let load = Command::new("launchctl")
        .args(["load", "-w"])
        .arg(&plist_path)
        .output()
        .context("launchctl load failed")?;

    if !load.status.success() {
        let stderr = String::from_utf8_lossy(&load.stderr);
        anyhow::bail!("launchctl load failed: {}", stderr.trim());
    }

    // Ask for notification permission now, while the user is at the
    // terminal, so the first real alert is not held behind the prompt.
    let notifications = match &built.helper {
        Ok(helper) => match crate::core::notify::authorize(helper) {
            Ok(report) => format!("buttons: {}", report["authorization"]),
            Err(error) => format!("buttons unavailable until permission is granted: {error:#}"),
        },
        Err(reason) => format!("plain text only: {reason}"),
    };

    if ctx.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "installed": true,
                "label": PLIST_LABEL,
                "plist": plist_path,
                "interval_seconds": CHECK_INTERVAL_SECONDS,
                "soft_pct_free": SOFT_PCT_FREE,
                "urgent_pct_free": URGENT_PCT_FREE,
                "notifications": notifications,
            }))?
        );
    } else {
        let green = Style::new().green().bold();
        let dim = Style::new().dim();
        println!();
        println!("  {}  diskspace watch installed", ctx.style("✓", &green));
        println!(
            "     {}",
            ctx.style(
                &format!(
                    "checks every {}s — soft nudge at {}% free, urgent at {}%",
                    CHECK_INTERVAL_SECONDS, SOFT_PCT_FREE, URGENT_PCT_FREE
                ),
                &dim
            )
        );
        println!(
            "     {}",
            ctx.style(&plist_path.display().to_string(), &dim)
        );
        println!(
            "     {}",
            ctx.style(&format!("notifications: {notifications}"), &dim)
        );
        println!();
        println!(
            "  Run `diskspace watch status` any time, or `diskspace watch uninstall` to remove."
        );
        println!();
    }
    Ok(())
}

pub fn uninstall(ctx: &Context) -> Result<()> {
    let plist_path = launch_agent_plist_path()?;
    if !plist_path.exists() {
        if ctx.json {
            println!(r#"{{"installed":false,"message":"not installed"}}"#);
        } else {
            println!("\n  diskspace watch is not installed.\n");
        }
        return Ok(());
    }
    let _ = Command::new("launchctl")
        .args(["unload", "-w"])
        .arg(&plist_path)
        .output();
    fs::remove_file(&plist_path)?;
    // Also remove the .app bundle (the metadata wrapper); state files stay.
    let _ = bundle::remove_bundle();
    if ctx.json {
        println!(r#"{{"uninstalled":true}}"#);
    } else {
        let yellow = Style::new().yellow();
        println!();
        println!("  {}  diskspace watch uninstalled", ctx.style("○", &yellow));
        println!();
    }
    Ok(())
}

pub fn status(ctx: &Context) -> Result<()> {
    let plist_path = launch_agent_plist_path()?;
    let installed = plist_path.exists();
    let loaded = if installed {
        Command::new("launchctl")
            .arg("list")
            .output()
            .ok()
            .map(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .any(|l| l.contains(PLIST_LABEL))
            })
            .unwrap_or(false)
    } else {
        false
    };

    let state = load_state().unwrap_or_default();

    if ctx.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "installed": installed,
                "loaded": loaded,
                "plist": plist_path,
                "interval_seconds": CHECK_INTERVAL_SECONDS,
                "soft_pct_free": SOFT_PCT_FREE,
                "urgent_pct_free": URGENT_PCT_FREE,
                "last": {
                    "level": state.last_level,
                    "ts": state.last_ts,
                    "pct_free": state.last_pct_free,
                    "free_bytes": state.last_free_bytes,
                    "total_bytes": state.last_total_bytes,
                }
            }))?
        );
        return Ok(());
    }

    let bold = Style::new().bold();
    let dim = Style::new().dim();
    let green = Style::new().green().bold();
    let yellow = Style::new().yellow().bold();
    let red = Style::new().red().bold();

    println!();
    println!("  {}  diskspace watch", ctx.style("·", &dim));
    println!(
        "    {:<14}  {}",
        ctx.style("installed", &bold),
        if installed {
            ctx.style("yes", &green)
        } else {
            ctx.style("no", &dim)
        }
    );
    println!(
        "    {:<14}  {}",
        ctx.style("loaded", &bold),
        if loaded {
            ctx.style("yes", &green)
        } else {
            ctx.style("no", &dim)
        }
    );
    println!(
        "    {:<14}  every {}s ({}% soft / {}% urgent)",
        ctx.style("interval", &bold),
        CHECK_INTERVAL_SECONDS,
        SOFT_PCT_FREE,
        URGENT_PCT_FREE
    );

    if let (Some(pct), Some(level), Some(ts)) =
        (state.last_pct_free, state.last_level, state.last_ts)
    {
        let level_styled = match level {
            Level::Ok => ctx.style("ok", &green),
            Level::Soft => ctx.style("soft", &yellow),
            Level::Urgent => ctx.style("urgent", &red),
        };
        println!();
        println!(
            "    {:<14}  {} ({:.1}% free)",
            ctx.style("last check", &bold),
            level_styled,
            pct
        );
        println!(
            "    {:<14}  {}",
            ctx.style("", &bold),
            ctx.style(&ts.format("%Y-%m-%d %H:%M UTC").to_string(), &dim)
        );
    } else {
        println!();
        println!(
            "    {:<14}  {}",
            ctx.style("last check", &bold),
            ctx.style("none yet", &dim)
        );
    }
    println!();
    Ok(())
}

pub fn run(ctx: &Context) -> Result<()> {
    let scan_budget = watch_scan_budget();
    let poster = notify::MacPoster {
        helper: notify::own_helper(),
    };
    let effects = Effects {
        clean: &|classes, env| autoclean::run(classes, true, Trigger::Watch, env),
        // Never reads app containers: the watch has no permission prompt to show.
        advise: &|cleaned, env| {
            advise::gather(&advise::Sources {
                env,
                cleaned,
                interactive: false,
            })
        },
        poster: &poster,
        #[cfg(target_os = "macos")]
        drives: &|| drive::read(false),
    };
    run_with_scan_budget(ctx, &scan_budget, &effects)
}

fn level_for(pct_free: f32) -> Level {
    if pct_free < URGENT_PCT_FREE {
        Level::Urgent
    } else if pct_free < SOFT_PCT_FREE {
        Level::Soft
    } else {
        Level::Ok
    }
}

fn pct_of(free_bytes: u64, total_bytes: u64) -> f32 {
    if total_bytes > 0 {
        (free_bytes as f64 / total_bytes as f64 * 100.0) as f32
    } else {
        100.0
    }
}

fn watch_scan_budget() -> scanner::ScanBudget {
    scanner::ScanBudget::for_duration(
        std::time::Duration::from_secs(WATCH_SCAN_BUDGET_SECS),
        WATCH_SCAN_MAX_WORK,
        scanner::ScanParallelism::Serial,
    )
}

/// Canonical HOME (FSEvents reports canonical paths, not aliases such as /var
/// on macOS), the data dir, and the held watch lock, so two ticks never
/// overlap.
fn tick_context() -> Result<(PathBuf, PathBuf, fs::File)> {
    let home = home_dir()?.canonicalize().context("resolving HOME")?;
    let data_dir = profile::data_dir();
    fs::create_dir_all(&data_dir)?;
    let lock = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(data_dir.join("watch.lock"))?;
    lock.try_lock().context("acquiring the watch tick lock")?;
    Ok((home, data_dir, lock))
}

/// `watch record`: one measurement tick on the production budget (a df
/// sample, then [`record`]) with no notification, clean-up or reclaim. Prints
/// how long it took and what the recorder did.
pub fn record_once(ctx: &Context) -> Result<()> {
    let started = std::time::Instant::now();
    let (home, data_dir, _lock) = tick_context()?;
    let (free_bytes, total_bytes) = df_free_and_total(&home).context("reading df")?;
    let now = chrono::Utc::now();
    metrics::append_df_sample(&DfSample {
        ts: now,
        free_bytes,
        total_bytes,
    })?;
    let mut notes = Vec::new();
    let growth = record(&home, &data_dir, &watch_scan_budget(), now, &mut notes);
    let secs = started.elapsed().as_secs_f64();

    if ctx.json {
        println!(
            "{}",
            serde_json::to_string(&serde_json::json!({
                "duration_secs": secs,
                "free_bytes": free_bytes,
                "total_bytes": total_bytes,
                "growth": growth,
                "notes": notes,
            }))?
        );
        return Ok(());
    }
    let dim = Style::new().dim();
    let summary = match &growth {
        None => "no growth recorder".to_owned(),
        Some(g) if g.partial => format!(
            "partial: {} folder(s) measured, {} waiting, {} dir(s) left to list; resumes next tick",
            g.measured.len(),
            g.pending,
            g.frontier
        ),
        Some(g) => format!("complete: {} folder(s) measured", g.measured.len()),
    };
    println!("  record: {summary} ({secs:.1}s)");
    for line in growth.iter().flat_map(|g| growth_lines(&home, &g.top)) {
        println!("  {}", ctx.style(&line, &dim));
    }
    for note in &notes {
        println!("  {}", ctx.style(note, &dim));
    }
    Ok(())
}

fn run_with_scan_budget(
    ctx: &Context,
    scan_budget: &scanner::ScanBudget,
    effects: &Effects,
) -> Result<()> {
    let (home, data_dir, _lock) = tick_context()?;
    let (free_bytes, total_bytes) = df_free_and_total(&home).context("reading df")?;
    let pct_free = pct_of(free_bytes, total_bytes);

    // Record the cheap whole-volume signal first, so a recorder tick that runs
    // out of budget never leaves a gap in burn-rate history.
    let df_sample = DfSample {
        ts: chrono::Utc::now(),
        free_bytes,
        total_bytes,
    };
    if let Err(e) = metrics::append_df_sample(&df_sample) {
        eprintln!("(watch: failed to append df sample: {})", e);
    }

    // Trailing-window burn trend (reads only the small df_series log — cheap
    // enough for every tick). Advisory: it can notify below, never actuate.
    let trend = metrics::burn_trend(TREND_WINDOW_DAYS).unwrap_or_default();

    let prior = load_state().unwrap_or_default();
    let now = chrono::Utc::now();
    let mut notes: Vec<String> = Vec::new();

    // --- Safe-class auto-clean ----------------------------------------------
    // Below the soft threshold, clear the classes the profile switches on (idle
    // agent scratch and old agent tmp by default). Each removal gets a receipt
    // inside autoclean::run. An unreadable profile switches it off this tick.
    let (profile, classes) = match profile::load() {
        Ok(profile) => {
            let classes = autoclean::enabled_classes(&profile);
            (profile, classes)
        }
        Err(error) => {
            notes.push(format!("profile unreadable, auto-clean skipped: {error:#}"));
            (profile::Profile::default(), Vec::new())
        }
    };
    let env = autoclean::Env {
        profile: &profile,
        home: &home,
        ledger: &data_dir,
        now: now.timestamp(),
    };
    let cleaned = should_autoclean(&classes, level_for(pct_free), prior.last_autoclean_ts, now)
        .then(|| (effects.clean)(&classes, &env));
    let last_autoclean_ts = if cleaned.is_some() {
        Some(now)
    } else {
        prior.last_autoclean_ts
    };
    for outcome in cleaned.iter().flatten() {
        if let Some(error) = &outcome.error {
            notes.push(format!("auto-clean {}: {error}", outcome.class.slug()));
        }
    }
    let freed: u64 = cleaned
        .iter()
        .flatten()
        .map(ClassOutcome::removed_bytes)
        .sum();
    // Judge the level after the clean, so the notice reports what is left.
    let (free_bytes, pct_free) = if freed > 0 {
        let (free, total) = df_free_and_total(&home).context("reading df after auto-clean")?;
        (free, pct_of(free, total))
    } else {
        (free_bytes, pct_free)
    };
    let level = level_for(pct_free);

    // A clean always earns a notice, so nothing disappears unannounced.
    let should_notify = decide_notify(&prior, level, pct_free, now) || freed > 0;

    // Forecast alert: the disk is still Ok but the trailing burn rate projects
    // it full within TREND_ALERT_DAYS_TO_FULL. Separate bookkeeping from the
    // threshold alerts so the once-a-day forecast cadence never interacts with
    // the urgent re-nag timers.
    let should_trend_notify =
        decide_trend_notify(level, trend.days_to_full, prior.last_trend_notified_ts, now);

    // --- Autonomous reclaim (gated) ----------------------------------------
    // Only when the user has turned on the standing opt-in AND we are urgent AND
    // the rate-limit has elapsed. It works from the recorder's folder sizes, so
    // it never waits on a walk of HOME. Self-contained and best-effort: a
    // reclaim error must never crash the tick, and any attempt (even a skipped
    // one) starts the rate-limit, so a skip logs at most once per interval.
    let autoreclaim = should_autoreclaim(
        prof_watch_autoreclaim(),
        level,
        prior.last_autoreclaim_ts,
        now,
    )
    .then(|| auto_reclaim(&home, &data_dir));
    let last_autoreclaim_ts = if autoreclaim.is_some() {
        Some(now)
    } else {
        prior.last_autoreclaim_ts
    };

    // Advisory measurement runs after urgent actuation, on the same budget.
    let growth = record(&home, &data_dir, scan_budget, now, &mut notes);

    let critical = pct_free < notify::CRITICAL_PCT_FREE;
    let mut noted = |result: Result<Posted>| match result {
        Ok(posted) => Some(posted),
        Err(error) => {
            notes.push(format!("notification failed: {error:#}"));
            None
        }
    };
    let posted = should_notify
        .then(|| {
            noted(post(
                &data_dir,
                now.timestamp(),
                critical,
                effects.poster,
                || {
                    let report =
                        (level != Level::Ok).then(|| (effects.advise)(cleaned.as_deref(), &env));
                    let notice = level_notice(
                        notify::new_id(now.timestamp()),
                        level,
                        pct_free,
                        free_bytes,
                        cleaned.as_deref().unwrap_or_default(),
                        report.as_ref(),
                    );
                    (notice, report)
                },
            ))
        })
        .flatten();
    let trend_posted = should_trend_notify
        .then(|| {
            noted(post(
                &data_dir,
                now.timestamp(),
                false,
                effects.poster,
                || {
                    let report = (effects.advise)(None, &env);
                    let notice =
                        trend_notice(notify::new_id(now.timestamp()), &trend, free_bytes, &report);
                    (notice, Some(report))
                },
            ))
        })
        .flatten();
    #[cfg(target_os = "macos")]
    let drive = Some(drive_tick(&data_dir, now, effects, &mut notes));
    #[cfg(not(target_os = "macos"))]
    let drive: Option<()> = None;
    for note in &notes {
        eprintln!("diskspace watch: {note}");
    }

    // Advance the cadence bookkeeping only for a notice that went out, so the
    // re-nag timer and drop measure from the last one the user saw.
    let notified = matches!(posted, Some(Posted::Sent(_)));
    let (last_notified_ts, last_notified_pct) = if notified {
        (Some(now), Some(pct_free))
    } else {
        (prior.last_notified_ts, prior.last_notified_pct)
    };
    let trend_notified = matches!(trend_posted, Some(Posted::Sent(_)));
    let last_trend_notified_ts = if trend_notified {
        Some(now)
    } else {
        prior.last_trend_notified_ts
    };

    let new_state = WatchState {
        last_level: Some(level),
        last_ts: Some(now),
        last_pct_free: Some(pct_free),
        last_free_bytes: Some(free_bytes),
        last_total_bytes: Some(total_bytes),
        last_notified_ts,
        last_notified_pct,
        last_autoreclaim_ts,
        last_trend_notified_ts,
        last_autoclean_ts,
    };
    save_state(&new_state).ok();

    if ctx.json {
        println!(
            "{}",
            serde_json::to_string(&serde_json::json!({
                "level": level,
                "pct_free": pct_free,
                "free_bytes": free_bytes,
                "total_bytes": total_bytes,
                "notified": notified,
                "posted": posted,
                "autoclean": cleaned,
                "autoreclaim": autoreclaim,
                "trend": trend,
                "trend_notified": trend_notified,
                "trend_posted": trend_posted,
                "growth": growth,
                "drive": drive,
                "notes": notes,
            }))?
        );
    } else if !ctx.quiet {
        let dim = Style::new().dim();
        println!(
            "  watch: {} — {:.1}% free ({} / {}){}",
            match level {
                Level::Ok => "ok",
                Level::Soft => "soft",
                Level::Urgent => "urgent",
            },
            pct_free,
            crate::output::format_bytes(free_bytes),
            crate::output::format_bytes(total_bytes),
            ctx.style(if notified { "  · notified" } else { "" }, &dim),
        );
        if freed > 0 {
            let items: usize = cleaned.iter().flatten().map(|o| o.removed.len()).sum();
            println!(
                "  {}",
                ctx.style(
                    &format!(
                        "auto-clean: cleared {} across {items} item(s)",
                        format_bytes(freed)
                    ),
                    &dim
                )
            );
        }
        if let Some(Posted::Held(gate)) = &posted {
            println!("  {}", ctx.style(&format!("notice held: {gate:?}"), &dim));
        }
        if let (Some(rate), Some(days)) = (trend.burn_rate_bytes_per_day, trend.days_to_full) {
            if rate > 0.0 {
                println!(
                    "  {}",
                    ctx.style(
                        &format!(
                            "trend: filling at {}/day — full in ~{} day(s) at this rate{}",
                            crate::output::format_bytes(rate as u64),
                            days,
                            if trend_notified { "  · notified" } else { "" }
                        ),
                        &dim
                    )
                );
            }
        }
        if let Some(g) = &growth {
            for line in growth_lines(&home, &g.top) {
                println!("  {}", ctx.style(&line, &dim));
            }
        }
        if let Some(ar) = &autoreclaim {
            println!(
                "  {}",
                ctx.style(
                    &format!(
                        "auto-reclaim: freed {} across {} item(s)",
                        crate::output::format_bytes(ar.bytes_freed),
                        ar.items
                    ),
                    &dim
                )
            );
        }
        #[cfg(target_os = "macos")]
        if let Some(tick) = drive.as_ref().filter(|tick| !tick.alerts.is_empty()) {
            let problems: Vec<&str> = tick
                .alerts
                .iter()
                .map(|alert| alert.problem.text.as_str())
                .collect();
            println!(
                "  {}",
                ctx.style(
                    &format!(
                        "drive: {}{}",
                        problems.join("; "),
                        if matches!(tick.posted, Some(Posted::Sent(_))) {
                            "  · notified"
                        } else {
                            ""
                        }
                    ),
                    &dim
                )
            );
        }
    }
    Ok(())
}

/// What the drive check did this tick.
#[cfg(target_os = "macos")]
#[derive(Debug, Serialize)]
struct DriveTick {
    /// Whether this tick read the drives (once a day) or used the cache.
    checked: bool,
    alerts: Vec<drive::Alert>,
    posted: Option<Posted>,
}

/// Read the drives at most once a day and notify only on a real problem.
/// A held notice is retried on later ticks from the cached readings, so the
/// drives are never read more often to deliver it.
#[cfg(target_os = "macos")]
fn drive_tick(
    data_dir: &Path,
    now: chrono::DateTime<chrono::Utc>,
    effects: &Effects,
    notes: &mut Vec<String>,
) -> DriveTick {
    let mut cache = drive::WatchCache::load(data_dir).unwrap_or_else(|error| {
        notes.push(format!(
            "drive health cache unreadable, starting over: {error:#}"
        ));
        drive::WatchCache::default()
    });
    let checked = cache.due(now);
    if checked {
        let read = (effects.drives)().map(|report| {
            notes.extend(
                report
                    .notes
                    .into_iter()
                    .map(|note| format!("drive health: {note}")),
            );
            report.drives
        });
        cache.record(now, read);
        if let Some(error) = &cache.error {
            notes.push(format!("drive health: {error}"));
        }
    }
    let posted = if cache.should_notify(now) {
        let (title, body) = cache.notice();
        match post(
            data_dir,
            now.timestamp(),
            cache.failing(),
            effects.poster,
            || {
                let notice = Notice {
                    id: notify::new_id(now.timestamp()),
                    title,
                    body,
                    actions: Vec::new(),
                };
                (notice, None)
            },
        ) {
            Ok(posted) => Some(posted),
            Err(error) => {
                notes.push(format!("drive notification failed: {error:#}"));
                None
            }
        }
    } else {
        None
    };
    if matches!(posted, Some(Posted::Sent(_))) {
        cache.mark_notified(now);
    }
    if let Err(error) = cache.save(data_dir) {
        notes.push(format!("drive health: {error:#}"));
    }
    DriveTick {
        checked,
        alerts: cache.alerts,
        posted,
    }
}

/// One line per top grower for the human watch output, `~`-relative.
fn growth_lines(home: &Path, top: &[velocity::Grower]) -> Vec<String> {
    top.iter()
        .map(|g| {
            let shown = match g.path.strip_prefix(home) {
                Ok(rel) => format!("~/{}", rel.display()),
                Err(_) => g.path.display().to_string(),
            };
            // Anyone can name a file in /private/tmp; never print raw escapes
            // or characters that reorder or hide text (bidi overrides,
            // zero-width marks).
            let shown: String = shown
                .chars()
                .flat_map(|c| {
                    let hidden = matches!(
                        c,
                        '\u{200B}'..='\u{200F}'
                            | '\u{202A}'..='\u{202E}'
                            | '\u{2060}'..='\u{2069}'
                            | '\u{FEFF}'
                    );
                    let escaped: Vec<char> = if c.is_control() || hidden {
                        c.escape_default().collect()
                    } else {
                        vec![c]
                    };
                    escaped
                })
                .collect();
            format!(
                "growing: {} +{}/day (now {})",
                shown,
                crate::output::format_bytes(g.bytes_per_day as u64),
                crate::output::format_bytes(g.bytes_now)
            )
        })
        .collect()
}

/// One recorder tick: retire the old recorder's state (once, keeping a
/// `.bak`), then let the growth recorder re-measure what changed. Advisory
/// only: it never actuates, a budget hit saves its progress for the next tick
/// (`partial`), and a failure costs only this tick's growth report, with a
/// line in `notes`. Shared by `watch run` and `watch record`.
fn record(
    home: &Path,
    data_dir: &Path,
    scan_budget: &scanner::ScanBudget,
    now: chrono::DateTime<chrono::Utc>,
    notes: &mut Vec<String>,
) -> Option<velocity::GrowthOutcome> {
    retire_legacy_state(data_dir, now, notes);
    match growth_tick(home, data_dir, scan_budget, now) {
        Ok(outcome) => outcome,
        Err(e) => {
            notes.push(format!("growth recorder skipped: {e:#}"));
            None
        }
    }
}

/// The old recorder walked all of HOME and kept every entry it saw:
/// `tick_state.json` grew past 150 MB and `series.jsonl` past 400 MB. Move the
/// first aside (nothing reads it now; the growth recorder keeps its own
/// cursor in `growth.json`) and cut the second to its recent days. Both keep a
/// full `.bak`. After the first run this costs two `stat` calls.
fn retire_legacy_state(
    data_dir: &Path,
    now: chrono::DateTime<chrono::Utc>,
    notes: &mut Vec<String>,
) {
    let tick_state = data_dir.join("tick_state.json");
    if let Ok(md) = fs::metadata(&tick_state) {
        let backup = series::backup_path(&tick_state, now);
        match fs::rename(&tick_state, &backup) {
            Ok(()) => notes.push(format!(
                "retired tick_state.json ({}) to {}",
                format_bytes(md.len()),
                backup.display()
            )),
            Err(e) => notes.push(format!("could not retire tick_state.json: {e}")),
        }
    }
    match series::compact_in(data_dir, series::COMPACT_ABOVE_BYTES, now) {
        Ok(Some(done)) => notes.push(format!(
            "compacted series.jsonl from {} to {} (last {} days kept, full copy at {})",
            format_bytes(done.bytes_before),
            format_bytes(done.bytes_after),
            series::KEEP_DAYS,
            done.backup.display()
        )),
        Ok(None) => {}
        Err(e) => notes.push(format!("could not compact series.jsonl: {e:#}")),
    }
}

#[cfg(target_os = "macos")]
fn growth_tick(
    home: &Path,
    data_dir: &Path,
    scan_budget: &scanner::ScanBudget,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<Option<velocity::GrowthOutcome>> {
    use crate::core::growth;
    growth::tick(
        &growth::GrowthConfig::for_home(home, data_dir),
        scan_budget,
        now.timestamp(),
    )
    .map(Some)
}

/// FSEvents is macOS-only; elsewhere the watch has no growth recorder.
#[cfg(not(target_os = "macos"))]
fn growth_tick(
    _home: &Path,
    _data_dir: &Path,
    _scan_budget: &scanner::ScanBudget,
    _now: chrono::DateTime<chrono::Utc>,
) -> Result<Option<velocity::GrowthOutcome>> {
    Ok(None)
}

/// Each tracked folder's latest size from the growth recorder.
#[cfg(target_os = "macos")]
fn recorder_folders(data_dir: &Path) -> Result<Vec<(PathBuf, u64)>> {
    let state = crate::core::growth::load_state(&data_dir.join(velocity::GROWTH_STATE_FILE))?;
    Ok(state
        .samples
        .into_iter()
        .filter_map(|(path, samples)| Some((path, samples.last()?.bytes)))
        .collect())
}

#[cfg(not(target_os = "macos"))]
fn recorder_folders(_data_dir: &Path) -> Result<Vec<(PathBuf, u64)>> {
    anyhow::bail!("no growth recorder on this platform")
}

/// Read the standing `watch_autoreclaim` opt-in from the profile. Best-effort: a
/// missing/garbage profile means the feature is OFF (fail-closed to notify-only).
fn prof_watch_autoreclaim() -> bool {
    profile::load()
        .map(|p| p.preferences.watch_autoreclaim)
        .unwrap_or(false)
}

/// Outcome of one autonomous reclaim pass, surfaced in output and recorded to the
/// receipts ledger (via `reclaim`'s own history append inside `auto_reclaim`).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct AutoReclaimOutcome {
    bytes_freed: u64,
    items: usize,
}

/// Perform one gated, autonomous reclaim of SAFE regenerable caches. Called only
/// when [`should_autoreclaim`] returned true (opt-in on, urgent, rate-limit
/// elapsed). Best-effort: any failure returns a zero-outcome rather than
/// propagating, so the watch tick never crashes.
///
/// Selection is deliberately conservative and defense-in-depth:
///   1. Take the growth recorder's folders under `$HOME` (latest size each; the
///      recorder never reads app containers) and build candidates the same way
///      `detect`/`reclaim` do. There is no walk of HOME, so a huge HOME can't
///      starve it.
///   2. Keep only [`is_autoreclaim_safe`] items (confidence floor + recovery class
///      in {auto, redownload, rebuild} — never `recreate`/`manual`/`irreversible`).
///   3. Pressure-test each survivor (the same check `reclaim` runs); the test
///      independently blocks databases, secret stores, and in-use paths.
///   4. Delete survivors, appending each to the receipts ledger with an
///      `auto: true` context marker so the action is auditable.
fn auto_reclaim(home: &Path, data_dir: &Path) -> AutoReclaimOutcome {
    use crate::commands::check;
    use crate::commands::detect::build_candidates_pub;
    use crate::core::history::{self, ActionKind, Entry as HistEntry};

    let zero = AutoReclaimOutcome {
        bytes_freed: 0,
        items: 0,
    };

    let rules = match rules::load_builtin() {
        Ok(r) => r,
        Err(e) => {
            eprintln!(
                "(watch: auto-reclaim skipped — failed to load rules: {})",
                e
            );
            return zero;
        }
    };
    let folders = match recorder_folders(data_dir) {
        Ok(folders) => folders,
        Err(e) => {
            eprintln!("(watch: auto-reclaim skipped — no recorder data: {e:#})");
            return zero;
        }
    };
    let in_home: Vec<_> = folders
        .into_iter()
        .filter(|(path, _)| path.starts_with(home))
        .collect();
    let scan = scanner::scan_from_measured(home, &rules, &in_home);
    let prof = profile::load().unwrap_or_default();
    let home_str = home.to_string_lossy().to_string();
    let candidates = build_candidates_pub(&scan, &rules, &prof, &home_str);

    let safe: Vec<_> = candidates
        .into_iter()
        .filter(|c| {
            is_autoreclaim_safe(
                c.confidence,
                c.consequences.as_ref().map(|q| q.recovery.as_str()),
            )
        })
        .collect();

    let mut bytes_freed = 0u64;
    let mut items = 0usize;
    for c in &safe {
        // Independent pressure test — blocks databases, secret stores, in-use paths.
        match check::pressure_test(&c.id, &c.path, &prof) {
            Ok(r) if r.safe => {}
            _ => continue,
        }
        let del = if c.path.is_dir() {
            fs::remove_dir_all(&c.path)
        } else {
            fs::remove_file(&c.path)
        };
        if del.is_ok() {
            bytes_freed += c.size_bytes;
            items += 1;
            let mut context = serde_json::Map::new();
            context.insert("auto".into(), serde_json::Value::Bool(true));
            context.insert(
                "trigger".into(),
                serde_json::Value::String("watch-urgent".into()),
            );
            history::append(&HistEntry {
                ts: chrono::Utc::now(),
                command: ActionKind::Reclaim,
                candidate_id: Some(c.id.clone()),
                rule_id: Some(c.rule_id.clone()),
                path: c.path.clone(),
                size_bytes: c.size_bytes,
                df_before: None,
                df_after: None,
                actually_freed: None,
                reversible: false,
                undo_cmd: None,
                rule_confidence: Some(c.confidence),
                context,
            });
        }
    }

    AutoReclaimOutcome { bytes_freed, items }
}

fn launch_agent_plist_path() -> Result<PathBuf> {
    let home = home_dir()?;
    Ok(home
        .join("Library")
        .join("LaunchAgents")
        .join(format!("{}.plist", PLIST_LABEL)))
}

fn state_dir() -> Result<PathBuf> {
    Ok(profile::data_dir())
}

fn state_file() -> Result<PathBuf> {
    Ok(state_dir()?.join("watch_state.json"))
}

fn load_state() -> Result<WatchState> {
    let path = state_file()?;
    load_state_from(&path)
}

/// Load state from `path`, tolerating a missing or garbage file (returns
/// [`WatchState::default`]). A stray `.json.tmp` from an interrupted
/// [`save_state_to`] is irrelevant here — we only ever read the renamed target.
fn load_state_from(path: &Path) -> Result<WatchState> {
    if !path.exists() {
        return Ok(WatchState::default());
    }
    let s = fs::read_to_string(path)?;
    Ok(serde_json::from_str(&s).unwrap_or_default())
}

fn save_state(state: &WatchState) -> Result<()> {
    let dir = state_dir()?;
    fs::create_dir_all(&dir)?;
    let path = state_file()?;
    save_state_to(&path, state)
}

/// Atomically persist `state` to `path`: serialize, write+flush a sibling
/// `.json.tmp`, then `fs::rename` it over the target. Rename is atomic on the
/// same filesystem (always `~/.diskspace` here), so a crash or concurrent
/// reader never observes a torn/half-written state file.
fn save_state_to(path: &Path, state: &WatchState) -> Result<()> {
    let s = serde_json::to_string_pretty(state)?;
    let tmp = path.with_extension("json.tmp");
    {
        use std::io::Write as _;
        let mut f = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp)?;
        f.write_all(s.as_bytes())?;
        f.flush()?;
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

fn home_dir() -> Result<PathBuf> {
    std::env::var("HOME")
        .map(PathBuf::from)
        .context("HOME not set")
}

/// Reads `df -kP <path>` and returns (free_bytes, total_bytes).
///
/// Delegates to the single consolidated POSIX parser in
/// [`crate::core::fsutil`], shared with `history` / `reclaim`, so the watch tick
/// reads disk free identically on macOS and Linux (POSIX `-P` keeps the columns
/// stable even when GNU `df` would otherwise line-wrap a long device name).
fn df_free_and_total(path: &Path) -> Result<(u64, u64)> {
    crate::core::fsutil::df_free_and_total(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn production_scan_budget_is_short_work_capped_and_serial() {
        let budget = watch_scan_budget();

        assert_eq!(budget.remaining_work(), WATCH_SCAN_MAX_WORK);
        assert_eq!(budget.parallelism(), scanner::ScanParallelism::Serial);
        assert!(
            budget.remaining_duration().unwrap()
                <= std::time::Duration::from_secs(WATCH_SCAN_BUDGET_SECS)
        );
    }

    struct TempBase {
        path: PathBuf,
    }
    impl TempBase {
        fn new(tag: &str) -> Self {
            let mut p = std::env::temp_dir();
            let uniq = format!(
                "diskspace-watch-test-{}-{}-{}",
                tag,
                std::process::id(),
                chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
            );
            p.push(uniq);
            fs::create_dir_all(&p).unwrap();
            Self { path: p }
        }
        fn state_file(&self) -> PathBuf {
            self.path.join("watch_state.json")
        }
    }
    impl Drop for TempBase {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn sample_state() -> WatchState {
        WatchState {
            last_level: Some(Level::Soft),
            last_ts: Some(chrono::Utc::now()),
            last_pct_free: Some(7.5),
            last_free_bytes: Some(1234),
            last_total_bytes: Some(98765),
            last_notified_ts: None,
            last_notified_pct: None,
            last_autoreclaim_ts: None,
            last_trend_notified_ts: None,
            last_autoclean_ts: None,
        }
    }

    // ---- safe-class auto-clean and actionable notices ----------------------

    #[test]
    fn autoclean_waits_for_the_soft_threshold_and_its_interval() {
        let now = chrono::Utc::now();
        let both = SafeClass::ALL;
        assert!(!should_autoclean(&both, Level::Ok, None, now));
        assert!(should_autoclean(&both, Level::Soft, None, now));
        assert!(should_autoclean(&both, Level::Urgent, None, now));
        assert!(!should_autoclean(&[], Level::Urgent, None, now));
        let recent = Some(now - chrono::Duration::seconds(AUTOCLEAN_MIN_INTERVAL_SECS - 1));
        assert!(!should_autoclean(&both, Level::Urgent, recent, now));
        let stale = Some(now - chrono::Duration::seconds(AUTOCLEAN_MIN_INTERVAL_SECS));
        assert!(should_autoclean(&both, Level::Urgent, stale, now));
    }

    #[test]
    fn the_watch_clears_only_the_two_safe_classes_and_only_those_switched_on() {
        let mut profile = profile::Profile::default();
        profile.preferences.auto_clean_agent_scratch = true;
        profile.preferences.auto_clean_agent_tmp = true;
        assert_eq!(
            autoclean::enabled_classes(&profile),
            vec![SafeClass::AgentScratch, SafeClass::AgentTmp]
        );
        profile.preferences.auto_clean_agent_tmp = false;
        assert_eq!(
            autoclean::enabled_classes(&profile),
            vec![SafeClass::AgentScratch]
        );
        // The defaults a fresh install gets.
        let fresh: profile::Profile = serde_json::from_str("{}").unwrap();
        assert_eq!(autoclean::enabled_classes(&fresh), SafeClass::ALL.to_vec());
    }

    #[derive(Default)]
    struct FakePoster {
        native_fails: bool,
        posted: std::cell::RefCell<Vec<String>>,
    }
    impl Poster for FakePoster {
        fn native(&self, notice: &Notice) -> Result<()> {
            anyhow::ensure!(!self.native_fails, "not allowed");
            self.posted
                .borrow_mut()
                .push(format!("native:{}", notice.title));
            Ok(())
        }
        fn basic(&self, title: &str, _body: &str) -> Result<()> {
            self.posted.borrow_mut().push(format!("basic:{title}"));
            Ok(())
        }
    }

    fn report_with(findings: Vec<crate::core::finding::Finding>) -> Report {
        Report {
            generated_at: chrono::Utc::now(),
            free_bytes: None,
            findings,
            notes: Vec::new(),
        }
    }

    fn plain_notice(id: &str) -> Notice {
        Notice {
            id: id.into(),
            title: format!("t-{id}"),
            body: String::new(),
            actions: Vec::new(),
        }
    }

    #[test]
    fn snooze_and_the_gap_hold_a_notice_before_it_is_built() {
        let base = TempBase::new("post-gate");
        let poster = FakePoster::default();
        let now = 1_000_000;
        let built = std::cell::Cell::new(0);
        let build = |id: &str| {
            built.set(built.get() + 1);
            (plain_notice(id), None)
        };

        let first = post(&base.path, now, false, &poster, || build("a")).unwrap();
        assert!(matches!(first, Posted::Sent(notify::Delivered::Native)));

        // Inside the minimum gap: held, and the report is never gathered.
        let soon = post(&base.path, now + 60, false, &poster, || build("b")).unwrap();
        assert!(matches!(soon, Posted::Held(notify::Gate::TooSoon { .. })));
        assert_eq!(built.get(), 1);

        // Critical free space overrides the gap.
        let critical = post(&base.path, now + 120, true, &poster, || build("c")).unwrap();
        assert!(matches!(critical, Posted::Sent(_)));

        // Snoozed: held past the gap, until the snooze ends.
        let mut store = notify::Store::load(&base.path).unwrap();
        store.snoozed_until = Some(now + 86_400);
        store.save(&base.path).unwrap();
        let snoozed = post(&base.path, now + 3_600, false, &poster, || build("d")).unwrap();
        assert!(matches!(
            snoozed,
            Posted::Held(notify::Gate::Snoozed { .. })
        ));
        let after = post(&base.path, now + 86_401, false, &poster, || build("e")).unwrap();
        assert!(matches!(after, Posted::Sent(_)));

        assert_eq!(built.get(), 3);
        assert_eq!(
            *poster.posted.borrow(),
            ["native:t-a", "native:t-c", "native:t-e"]
        );
    }

    #[test]
    fn a_notice_with_buttons_is_recorded_before_it_posts_and_falls_back_to_text() {
        let base = TempBase::new("post-record");
        let poster = FakePoster {
            native_fails: true,
            ..FakePoster::default()
        };
        let report = report_with(Vec::new());
        let notice = notify::compose("n1".into(), "t".into(), "lead", &report);
        assert!(!notice.actions.is_empty());

        let missing = post(&base.path, 10, false, &poster, || (notice.clone(), None));
        assert!(
            missing.is_err(),
            "buttons without a record could never be checked"
        );

        let posted = post(&base.path, 20, false, &poster, || {
            (notice.clone(), Some(report_with(Vec::new())))
        })
        .unwrap();
        assert!(matches!(
            posted,
            Posted::Sent(notify::Delivered::Basic { .. })
        ));
        assert_eq!(*poster.posted.borrow(), ["basic:t"]);
        let store = notify::Store::load(&base.path).unwrap();
        assert!(store.resolve("n1", "snooze").is_ok());
    }

    #[test]
    fn the_notice_says_what_was_cleared_and_never_offers_to_run_a_destructive_finding() {
        use crate::core::finding::{Action, Finding, Safety};
        let outcome = ClassOutcome {
            class: SafeClass::AgentScratch,
            applied: true,
            found: Vec::new(),
            removed: vec![autoclean::Item {
                path: PathBuf::from("/x"),
                bytes: 5 << 30,
            }],
            kept: Vec::new(),
            error: None,
        };
        let vm = Finding {
            id: "vm:orbstack".into(),
            title: "OrbStack disk: 53.5 GB".into(),
            bytes: 53 << 30,
            safety: Safety::Destructive,
            why: String::new(),
            actions: vec![Action::new(
                "Delete the OrbStack disk",
                "diskspace vm delete orbstack",
                Safety::Destructive,
            )],
            items: Vec::new(),
            score: 0.0,
        };
        let report = report_with(vec![vm]);
        let notice = level_notice(
            "n".into(),
            Level::Soft,
            8.0,
            40 << 30,
            std::slice::from_ref(&outcome),
            Some(&report),
        );
        assert_eq!(notice.title, "diskspace — disk getting low");
        assert!(notice
            .body
            .starts_with("Cleared 5.0 GB of idle agent scratch. Only 8.0% free"));
        assert!(notice.body.contains("OrbStack disk"));
        let ids: Vec<&str> = notice.actions.iter().map(|a| a.id.as_str()).collect();
        assert_eq!(ids, ["review", "snooze", "handoff"]);

        let recovered = level_notice("r".into(), Level::Ok, 12.0, 60 << 30, &[outcome], None);
        assert_eq!(recovered.title, "diskspace — cleared 5.0 GB");
        assert!(recovered.actions.is_empty());
    }

    // ---- decide_notify: the "silent slide" regression -----------------------

    /// Entering urgent from a lesser level always notifies.
    #[test]
    fn notify_on_entering_urgent() {
        let prior = WatchState {
            last_level: Some(Level::Soft),
            ..Default::default()
        };
        assert!(decide_notify(
            &prior,
            Level::Urgent,
            4.0,
            chrono::Utc::now()
        ));
    }

    /// THE BUG: a disk that stays urgent while sliding must keep re-notifying.
    /// Under the old transition-only logic this returned false; now, once the
    /// re-nag timer has elapsed, it must be true even though the level is
    /// unchanged.
    #[test]
    fn notify_renags_while_urgent_after_timer() {
        let now = chrono::Utc::now();
        let prior = WatchState {
            last_level: Some(Level::Urgent),
            last_notified_ts: Some(now - chrono::Duration::seconds(URGENT_RENOTIFY_SECS + 1)),
            last_notified_pct: Some(4.0),
            ..Default::default()
        };
        assert!(
            decide_notify(&prior, Level::Urgent, 3.9, now),
            "urgent must re-nag once the timer elapses, not go silent"
        );
    }

    /// Still urgent, timer NOT elapsed, no meaningful further drop → stay quiet
    /// (don't spam every 5-minute tick).
    #[test]
    fn notify_quiet_while_urgent_within_timer_no_drop() {
        let now = chrono::Utc::now();
        let prior = WatchState {
            last_level: Some(Level::Urgent),
            last_notified_ts: Some(now - chrono::Duration::seconds(60)),
            last_notified_pct: Some(4.0),
            ..Default::default()
        };
        assert!(!decide_notify(&prior, Level::Urgent, 3.9, now));
    }

    /// Still urgent, within timer, but a fast further drop ≥ threshold → notify
    /// immediately (don't wait for the timer while the disk craters).
    #[test]
    fn notify_on_fast_drop_within_timer() {
        let now = chrono::Utc::now();
        let prior = WatchState {
            last_level: Some(Level::Urgent),
            last_notified_ts: Some(now - chrono::Duration::seconds(60)),
            last_notified_pct: Some(4.0),
            ..Default::default()
        };
        assert!(decide_notify(
            &prior,
            Level::Urgent,
            4.0 - RENOTIFY_PCT_DROP,
            now
        ));
    }

    /// Recovery to Ok notifies once (was in a worse state); staying Ok is silent.
    #[test]
    fn notify_recovery_once_then_silent() {
        let now = chrono::Utc::now();
        let recovering = WatchState {
            last_level: Some(Level::Urgent),
            ..Default::default()
        };
        assert!(decide_notify(&recovering, Level::Ok, 20.0, now));

        let healthy = WatchState {
            last_level: Some(Level::Ok),
            ..Default::default()
        };
        assert!(!decide_notify(&healthy, Level::Ok, 20.0, now));
    }

    /// Soft re-nags on the (longer) soft timer.
    #[test]
    fn notify_soft_renags_on_timer() {
        let now = chrono::Utc::now();
        let fresh = WatchState {
            last_level: Some(Level::Soft),
            last_notified_ts: Some(now - chrono::Duration::seconds(60)),
            last_notified_pct: Some(8.0),
            ..Default::default()
        };
        assert!(!decide_notify(&fresh, Level::Soft, 8.0, now));

        let stale = WatchState {
            last_level: Some(Level::Soft),
            last_notified_ts: Some(now - chrono::Duration::seconds(SOFT_RENOTIFY_SECS + 1)),
            last_notified_pct: Some(8.0),
            ..Default::default()
        };
        assert!(decide_notify(&stale, Level::Soft, 8.0, now));
    }

    // ---- decide_trend_notify: the slow-slide early warning -------------------

    /// THE GAP the 2026-07 incident exposed: a disk declining steadily while
    /// still above the Ok threshold produced zero signal. A sub-30-day
    /// projection must alert even at Ok.
    #[test]
    fn trend_notifies_when_projection_under_horizon_at_ok() {
        let now = chrono::Utc::now();
        assert!(decide_trend_notify(
            Level::Ok,
            Some(TREND_ALERT_DAYS_TO_FULL),
            None,
            now
        ));
        assert!(decide_trend_notify(Level::Ok, Some(3), None, now));
    }

    /// No projection, or a comfortable one, stays silent.
    #[test]
    fn trend_quiet_without_scary_projection() {
        let now = chrono::Utc::now();
        assert!(!decide_trend_notify(Level::Ok, None, None, now));
        assert!(!decide_trend_notify(
            Level::Ok,
            Some(TREND_ALERT_DAYS_TO_FULL + 1),
            None,
            now
        ));
    }

    /// Below Ok the threshold alerts own the channel — no forecast on top.
    #[test]
    fn trend_defers_to_threshold_alerts_below_ok() {
        let now = chrono::Utc::now();
        assert!(!decide_trend_notify(Level::Soft, Some(3), None, now));
        assert!(!decide_trend_notify(Level::Urgent, Some(3), None, now));
    }

    /// Once-a-day cadence: quiet inside 24 h of the last forecast, re-nag after.
    #[test]
    fn trend_renags_daily_not_per_tick() {
        let now = chrono::Utc::now();
        let fresh = Some(now - chrono::Duration::seconds(TREND_RENOTIFY_SECS - 60));
        assert!(!decide_trend_notify(Level::Ok, Some(5), fresh, now));
        let stale = Some(now - chrono::Duration::seconds(TREND_RENOTIFY_SECS + 60));
        assert!(decide_trend_notify(Level::Ok, Some(5), stale, now));
    }

    // ---- should_autoreclaim gate --------------------------------------------

    #[test]
    fn autoreclaim_off_by_default() {
        // Opt-in false → never, even when urgent.
        assert!(!should_autoreclaim(
            false,
            Level::Urgent,
            None,
            chrono::Utc::now()
        ));
    }

    #[test]
    fn autoreclaim_only_when_urgent() {
        let now = chrono::Utc::now();
        assert!(!should_autoreclaim(true, Level::Ok, None, now));
        assert!(!should_autoreclaim(true, Level::Soft, None, now));
        assert!(should_autoreclaim(true, Level::Urgent, None, now));
    }

    #[test]
    fn autoreclaim_rate_limited() {
        let now = chrono::Utc::now();
        // Just ran → blocked.
        assert!(!should_autoreclaim(
            true,
            Level::Urgent,
            Some(now - chrono::Duration::seconds(60)),
            now
        ));
        // Long enough ago → allowed again.
        assert!(should_autoreclaim(
            true,
            Level::Urgent,
            Some(now - chrono::Duration::seconds(AUTORECLAIM_MIN_INTERVAL_SECS + 1)),
            now
        ));
    }

    // ---- is_autoreclaim_safe subset filter ----------------------------------

    #[test]
    fn autoreclaim_safe_recovery_classes() {
        // Safe, regenerable caches at/above the floor.
        assert!(is_autoreclaim_safe(0.90, Some("auto")));
        assert!(is_autoreclaim_safe(0.85, Some("redownload")));
        assert!(is_autoreclaim_safe(0.88, Some("rebuild")));
    }

    #[test]
    fn autoreclaim_excludes_project_envs_and_low_confidence() {
        // `recreate` = venvs / node_modules — a project won't run until reinstalled.
        assert!(!is_autoreclaim_safe(0.99, Some("recreate")));
        assert!(!is_autoreclaim_safe(0.99, Some("manual")));
        assert!(!is_autoreclaim_safe(0.99, Some("irreversible")));
        // Below the confidence floor, even a safe class is excluded.
        assert!(!is_autoreclaim_safe(0.50, Some("auto")));
        // Fail-closed: no recovery metadata → not eligible.
        assert!(!is_autoreclaim_safe(0.99, None));
    }

    /// Extended state round-trips including the new fields, and a LEGACY state
    /// file (without them) still parses (serde defaults).
    #[test]
    fn legacy_state_without_new_fields_parses() {
        let base = TempBase::new("legacy");
        let path = base.state_file();
        // A pre-fix state file: only the original five fields.
        fs::write(
            &path,
            r#"{"last_level":"urgent","last_ts":"2026-07-04T00:00:00Z","last_pct_free":1.0,"last_free_bytes":100,"last_total_bytes":1000}"#,
        )
        .unwrap();
        let loaded = load_state_from(&path).unwrap();
        assert_eq!(loaded.last_level, Some(Level::Urgent));
        assert_eq!(loaded.last_notified_ts, None);
        assert_eq!(loaded.last_autoreclaim_ts, None);
    }

    #[test]
    fn save_then_load_roundtrips() {
        let base = TempBase::new("roundtrip");
        let path = base.state_file();
        let state = sample_state();
        save_state_to(&path, &state).unwrap();

        let loaded = load_state_from(&path).unwrap();
        assert_eq!(loaded.last_level, state.last_level);
        assert_eq!(loaded.last_pct_free, state.last_pct_free);
        assert_eq!(loaded.last_free_bytes, state.last_free_bytes);
        assert_eq!(loaded.last_total_bytes, state.last_total_bytes);
    }

    /// A stray/garbage `.json.tmp` left by an interrupted save must NOT corrupt
    /// the real state file: load reads only the renamed target, and a fresh
    /// atomic save renames a complete temp over it. Rename semantics mean the
    /// reader never sees a half-written file.
    #[test]
    fn interrupted_temp_does_not_corrupt_real_state() {
        let base = TempBase::new("interrupted");
        let path = base.state_file();

        // 1. A good, complete state file exists.
        let good = sample_state();
        save_state_to(&path, &good).unwrap();

        // 2. Simulate an interrupted save: a garbage half-written temp is left
        //    behind. It is a sibling, never renamed over the target.
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, b"{ this is not valid json, torn mid-wri").unwrap();

        // 3. The real state file is still intact and parses correctly — the
        //    garbage temp is irrelevant to the reader.
        let loaded = load_state_from(&path).unwrap();
        assert_eq!(
            loaded.last_free_bytes, good.last_free_bytes,
            "real state survived the interrupted temp"
        );

        // 4. A subsequent atomic save overwrites the target via rename and the
        //    new value is observed (no corruption from the stale temp).
        let mut next = sample_state();
        next.last_free_bytes = Some(42);
        save_state_to(&path, &next).unwrap();
        let reloaded = load_state_from(&path).unwrap();
        assert_eq!(reloaded.last_free_bytes, Some(42));
    }

    // =======================================================================
    // Recorder wiring — integration-style test against a tempdir $HOME.
    //
    // The watch tick resolves its state from `profile::data_dir()` → `$HOME`.
    // Pointing `$HOME` at a throwaway tempdir exercises the real paths
    // (df sample, legacy-state retirement, growth state) WITHOUT ever touching
    // the real `~/.diskspace`.
    //
    // `$HOME` is process-global, so this test serializes itself via the SHARED
    // crate-wide `HOME_TEST_LOCK` (also held by the `doctor` and `selfcheck`
    // tests) and restores the prior value on the way out. The shared lock is what
    // keeps those modules from flipping `$HOME` concurrently with each other.
    // =======================================================================

    use crate::core::HOME_TEST_LOCK;

    /// RAII guard: swap `$HOME` to `new_home` for the test, restore on drop.
    struct HomeGuard {
        prior: Option<String>,
        _lock: std::sync::MutexGuard<'static, ()>,
    }
    impl HomeGuard {
        fn set(new_home: &Path) -> Self {
            // Poisoning is fine — we only guard a unit `()`; recover the guard.
            let lock = HOME_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let prior = std::env::var("HOME").ok();
            std::env::set_var("HOME", new_home);
            Self { prior, _lock: lock }
        }
    }
    impl Drop for HomeGuard {
        fn drop(&mut self) {
            match &self.prior {
                Some(h) => std::env::set_var("HOME", h),
                None => std::env::remove_var("HOME"),
            }
        }
    }

    /// A rule-matched cache folder (`**/node_modules`), a symlink cycle and an
    /// app container with data in it, under `home`.
    fn seed_tree(home: &Path) {
        let nm = home.join("proj").join("node_modules");
        fs::create_dir_all(&nm).unwrap();
        for (name, n) in [("a.bin", 8 * 1024usize), ("b.bin", 16 * 1024)] {
            let mut f = fs::File::create(nm.join(name)).unwrap();
            use std::io::Write as _;
            f.write_all(&vec![b'x'; n]).unwrap();
            f.flush().unwrap();
        }

        #[cfg(unix)]
        std::os::unix::fs::symlink(home, home.join("cycle-to-home")).unwrap();
        let container = home.join("Library/Containers/com.example.app/Data/node_modules");
        fs::create_dir_all(&container).unwrap();
        fs::write(container.join("private.bin"), vec![b'x'; 8192]).unwrap();
    }

    #[test]
    fn watch_tick_survives_an_exhausted_budget_and_retires_the_old_tick_state() {
        let base = TempBase::new("budget-exhaustion");
        let home = base.path.clone();
        seed_tree(&home);
        let _guard = HomeGuard::set(&home);
        let data_dir = crate::profile::data_dir();
        fs::create_dir_all(&data_dir).unwrap();
        let series = data_dir.join("series.jsonl");
        let tick_state = data_dir.join("tick_state.json");
        fs::write(&series, b"existing-series\n").unwrap();
        fs::write(&tick_state, b"existing-tick-state\n").unwrap();
        // No work at all: the recorder can only save its cursor and stop.
        let budget = scanner::ScanBudget::for_work(0);
        let ctx = Context {
            json: false,
            yes: false,
            no_color: true,
            verbose: false,
            quiet: true,
        };

        // This Mac's real free space picks the level, so the effects are inert:
        // nothing is cleared or posted whatever the level turns out to be.
        let poster = FakePoster::default();
        let cleared = std::cell::RefCell::new(Vec::new());
        let clean = |classes: &[SafeClass], _: &autoclean::Env| {
            cleared.borrow_mut().extend_from_slice(classes);
            Vec::new()
        };
        let effects = Effects {
            clean: &clean,
            advise: &|_, _| report_with(Vec::new()),
            poster: &poster,
            #[cfg(target_os = "macos")]
            drives: &|| {
                Ok(drive::Report {
                    drives: Vec::new(),
                    mac: None,
                    smartctl_installed: false,
                    notes: Vec::new(),
                })
            },
        };

        let started = std::time::Instant::now();
        run_with_scan_budget(&ctx, &budget, &effects).unwrap();
        assert!(cleared
            .borrow()
            .iter()
            .all(|class| SafeClass::ALL.contains(class)));

        assert!(started.elapsed() < std::time::Duration::from_secs(2));
        assert!(home.join(".diskspace/watch_state.json").exists());
        assert_eq!(
            fs::read(&series).unwrap(),
            b"existing-series\n",
            "small: kept"
        );
        assert!(!tick_state.exists(), "nothing reads the old tick state now");
        assert_eq!(
            fs::read(data_dir.join("tick_state.json.bak")).unwrap(),
            b"existing-tick-state\n",
            "the old tick state is kept as a backup"
        );
        assert_eq!(
            fs::read_to_string(home.join(".diskspace/df_series.jsonl"))
                .unwrap()
                .lines()
                .count(),
            1,
            "df history is recorded even when the recorder has no budget"
        );
    }

    #[test]
    fn retiring_the_old_state_never_overwrites_a_backup_and_is_quiet_once_done() {
        let base = TempBase::new("retire");
        let data_dir = base.path.clone();
        let now = chrono::Utc::now();
        let tick_state = data_dir.join("tick_state.json");
        fs::write(data_dir.join("tick_state.json.bak"), b"older backup").unwrap();
        fs::write(&tick_state, b"legacy").unwrap();

        let mut notes = Vec::new();
        retire_legacy_state(&data_dir, now, &mut notes);
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(notes[0].starts_with("retired tick_state.json"), "{notes:?}");
        let stamped = data_dir.join(format!("tick_state.json.{}.bak", now.timestamp()));
        assert_eq!(fs::read(&stamped).unwrap(), b"legacy");
        assert_eq!(
            fs::read(data_dir.join("tick_state.json.bak")).unwrap(),
            b"older backup"
        );

        notes.clear();
        retire_legacy_state(&data_dir, now, &mut notes);
        assert!(notes.is_empty(), "nothing left to retire: {notes:?}");
    }

    #[test]
    fn auto_reclaim_candidates_come_from_recorder_folders_without_a_walk() {
        let base = TempBase::new("measured");
        let home = base.path.clone();
        seed_tree(&home);
        let _guard = HomeGuard::set(&home);
        let rules = rules::load_builtin().unwrap();
        let nm = home.join("proj/node_modules");
        let measured = vec![
            (nm.clone(), 123),
            (home.join("proj/gone/node_modules"), 5),
            (home.join("cycle-to-home"), 7),
            (home.join("proj"), 9),
        ];
        let scan = scanner::scan_from_measured(&home, &rules, &measured);
        let kept: Vec<_> = scan
            .entries
            .iter()
            .map(|e| (e.path.clone(), e.size_bytes))
            .collect();
        assert_eq!(
            kept,
            vec![(nm, 123)],
            "only rule-matched folders that still exist, at the recorder's size"
        );
        assert!(
            scan.entries[0].ino.is_some(),
            "identity comes from a fresh lstat"
        );
    }

    #[test]
    fn growth_lines_escape_control_characters_in_path_names() {
        let top = vec![velocity::Grower {
            path: PathBuf::from("/private/tmp/evil\u{1b}]0;owned\u{7}\n(watch: forged line)"),
            bytes_now: 1 << 30,
            bytes_per_day: (1u64 << 30) as f64,
        }];
        let line = &growth_lines(Path::new("/Users/t"), &top)[0];
        assert!(
            !line.chars().any(char::is_control),
            "raw control characters reach the terminal: {line:?}"
        );
        assert!(line.contains("/private/tmp/evil"), "{line}");
    }

    #[test]
    fn growth_lines_escape_bidi_overrides_and_invisible_characters() {
        let top = vec![velocity::Grower {
            path: PathBuf::from("/private/tmp/gpj.\u{202E}exe\u{200B}\u{2066}\u{FEFF}"),
            bytes_now: 1 << 30,
            bytes_per_day: (1u64 << 30) as f64,
        }];
        let line = &growth_lines(Path::new("/Users/t"), &top)[0];
        for hidden in ['\u{202E}', '\u{200B}', '\u{2066}', '\u{FEFF}'] {
            assert!(!line.contains(hidden), "{hidden:?} printed raw: {line:?}");
        }
    }

    #[test]
    fn growth_lines_name_each_folder_with_its_daily_rate() {
        let home = Path::new("/Users/t");
        let top = vec![
            velocity::Grower {
                path: PathBuf::from("/Users/t/.cache/uv"),
                bytes_now: 8 << 30,
                bytes_per_day: (2u64 << 30) as f64,
            },
            velocity::Grower {
                path: PathBuf::from("/private/tmp/big.dmg"),
                bytes_now: 1 << 30,
                bytes_per_day: (512u64 << 20) as f64,
            },
        ];
        let lines = growth_lines(home, &top);
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains("~/.cache/uv"), "{}", lines[0]);
        assert!(
            lines[0].contains(&format!("+{}/day", crate::output::format_bytes(2 << 30))),
            "{}",
            lines[0]
        );
        assert!(lines[1].contains("/private/tmp/big.dmg"), "{}", lines[1]);
    }

    // ---- the daily drive check ---------------------------------------------

    #[cfg(target_os = "macos")]
    fn drive_report(smartctl: &[u8]) -> drive::Report {
        let (_, mut drives) =
            drive::parse_system_profiler(include_bytes!("../../tests/fixtures/sysprof.json"))
                .unwrap();
        drive::apply_smartctl(&mut drives[0], smartctl).unwrap();
        drive::Report {
            drives,
            mac: None,
            smartctl_installed: true,
            notes: Vec::new(),
        }
    }

    /// Runs the drive check with `report` standing in for smartctl, counting
    /// how often the drives are read.
    #[cfg(target_os = "macos")]
    struct DriveHarness {
        base: TempBase,
        poster: FakePoster,
        reads: std::cell::Cell<u32>,
        fixture: &'static [u8],
    }

    #[cfg(target_os = "macos")]
    impl DriveHarness {
        fn new(tag: &str, fixture: &'static [u8]) -> Self {
            Self {
                base: TempBase::new(tag),
                poster: FakePoster::default(),
                reads: std::cell::Cell::new(0),
                fixture,
            }
        }

        fn tick(&self, at: chrono::DateTime<chrono::Utc>) -> (DriveTick, Vec<String>) {
            let read = || {
                self.reads.set(self.reads.get() + 1);
                Ok(drive_report(self.fixture))
            };
            let effects = Effects {
                clean: &|_, _| Vec::new(),
                advise: &|_, _| report_with(Vec::new()),
                poster: &self.poster,
                drives: &read,
            };
            let mut notes = Vec::new();
            let tick = drive_tick(&self.base.path, at, &effects, &mut notes);
            (tick, notes)
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_failing_drive_notifies_and_the_drives_are_read_once_a_day() {
        let harness = DriveHarness::new(
            "drive-failing",
            include_bytes!("../../tests/fixtures/smartctl-failing.json"),
        );
        let now = chrono::Utc::now();
        let (first, notes) = harness.tick(now);
        assert!(notes.is_empty(), "{notes:?}");
        assert!(first.checked);
        assert!(matches!(first.posted, Some(Posted::Sent(_))));
        assert_eq!(
            *harness.poster.posted.borrow(),
            ["native:diskspace — drive failing"]
        );

        let (later, _) = harness.tick(now + chrono::Duration::hours(1));
        assert!(!later.checked, "the cache answers within the day");
        assert!(later.posted.is_none(), "already told");
        assert_eq!(harness.reads.get(), 1);

        let (next_day, _) = harness.tick(now + chrono::Duration::hours(24));
        assert!(next_day.checked);
        assert_eq!(harness.reads.get(), 2);
        assert!(
            matches!(next_day.posted, Some(Posted::Sent(_))),
            "a failing drive is repeated daily"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_healthy_drive_is_checked_but_never_notified() {
        let harness = DriveHarness::new(
            "drive-healthy",
            include_bytes!("../../tests/fixtures/smartctl-disk0.json"),
        );
        let (tick, notes) = harness.tick(chrono::Utc::now());
        assert!(notes.is_empty(), "{notes:?}");
        assert!(tick.checked);
        assert!(tick.alerts.is_empty());
        assert!(tick.posted.is_none());
        assert!(harness.poster.posted.borrow().is_empty());
        assert!(drive::WatchCache::path(&harness.base.path).exists());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_held_drive_notice_is_retried_from_the_cache_without_rereading() {
        // A warning (not failing) waits behind the gap after another notice.
        let harness = DriveHarness::new(
            "drive-held",
            include_bytes!("../../tests/fixtures/smartctl-disk0.json"),
        );
        let now = chrono::Utc::now();
        let mut cache = drive::WatchCache::default();
        let mut worn = drive_report(harness.fixture).drives;
        worn[0].percentage_used = Some(85);
        cache.record(now - chrono::Duration::hours(1), Ok(worn));
        cache.save(&harness.base.path).unwrap();
        let store = notify::Store {
            last_posted: Some(now.timestamp()),
            ..notify::Store::default()
        };
        store.save(&harness.base.path).unwrap();

        let (held, _) = harness.tick(now);
        assert!(matches!(held.posted, Some(Posted::Held(_))), "{held:?}");
        let retry = now + chrono::Duration::seconds(notify::MIN_GAP_SECS);
        let (sent, _) = harness.tick(retry);
        assert!(matches!(sent.posted, Some(Posted::Sent(_))), "{sent:?}");
        assert_eq!(harness.reads.get(), 0, "both ticks used the cached reading");
        assert_eq!(
            *harness.poster.posted.borrow(),
            ["native:diskspace — drive needs attention"]
        );
    }
}
