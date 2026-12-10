//! `notify-action` (what a notification button runs) and `watch preview`.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{ensure, Context as _, Result};

use crate::commands::advise::{gather, Sources};
use crate::core::autoclean::{self, Env, Trigger};
use crate::core::bundle::{self, HelperSpec, Signing};
use crate::core::notify::{self, Choice, MacPoster, Notice, Store};
use crate::output::{format_bytes, Context};
use crate::profile;

const PREVIEW_BUNDLE_ID: &str = "com.tymrtn.diskspace.notify.preview";

fn home() -> Result<PathBuf> {
    PathBuf::from(std::env::var_os("HOME").context("HOME not set")?)
        .canonicalize()
        .context("resolving HOME")
}

/// Carry out one click. The action must be one the notice offered.
pub fn action(
    id: &str,
    action: &str,
    state_dir: Option<PathBuf>,
    dry_run: bool,
    ctx: &Context,
) -> Result<()> {
    let dir = state_dir.unwrap_or_else(profile::data_dir);
    let mut store = Store::load(&dir)?;
    let (record, choice) = store.resolve(id, action)?;
    let report = record.report.clone();
    let now = chrono::Utc::now();
    if dry_run {
        let line = serde_json::json!({
            "at": now,
            "id": id,
            "action": action,
            "choice": choice,
        });
        let mut log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(dir.join("notify-actions.log"))?;
        writeln!(log, "{line}")?;
        println!("{line}");
        return Ok(());
    }
    let poster = MacPoster {
        helper: notify::own_helper(),
    };
    let confirm = |title: String, body: String| {
        let notice = Notice {
            id: notify::new_id(now.timestamp()),
            title,
            body,
            actions: Vec::new(),
        };
        if let Err(error) = notify::deliver(&notice, &poster) {
            eprintln!("diskspace: could not confirm by notification: {error:#}");
        }
    };
    match choice {
        Choice::Clean { classes } => {
            let profile = profile::load()?;
            let home = home()?;
            let ledger = profile::data_dir();
            let env = Env {
                profile: &profile,
                home: &home,
                ledger: &ledger,
                now: now.timestamp(),
            };
            let outcomes = autoclean::run(&classes, true, Trigger::Notification, &env);
            let freed: u64 = outcomes.iter().map(|outcome| outcome.removed_bytes()).sum();
            let removed: usize = outcomes.iter().map(|outcome| outcome.removed.len()).sum();
            let errors: Vec<String> = outcomes
                .iter()
                .filter_map(|outcome| outcome.error.clone())
                .collect();
            let mut body = format!("Removed {removed} item(s).");
            if !errors.is_empty() {
                body.push_str(&format!(" Could not finish: {}", errors.join("; ")));
            }
            confirm(format!("diskspace — cleared {}", format_bytes(freed)), body);
            if ctx.json {
                println!("{}", serde_json::to_string(&outcomes)?);
            }
            ensure!(
                errors.is_empty(),
                "cleanup incomplete: {}",
                errors.join("; ")
            );
        }
        Choice::Review => {
            let cli = std::env::current_exe().context("resolving the diskspace binary")?;
            let script = notify::write_review_script(&dir, &cli)?;
            let status = Command::new("/usr/bin/open")
                .args(["-a", "Terminal"])
                .arg(&script)
                .status()
                .context("opening Terminal")?;
            ensure!(
                status.success(),
                "open -a Terminal {} failed",
                script.display()
            );
        }
        Choice::Snooze { hours } => {
            store.snoozed_until = Some(now.timestamp() + i64::from(hours) * 3_600);
            store.save(&dir)?;
        }
        Choice::Handoff => {
            let (path, prompt) = notify::write_handoff(&dir, &report)?;
            copy_to_clipboard(&prompt)?;
            confirm(
                "diskspace — ready for your agent".into(),
                format!(
                    "Prompt copied. Paste it into your agent; it reads {}.",
                    path.display()
                ),
            );
        }
    }
    Ok(())
}

fn copy_to_clipboard(text: &str) -> Result<()> {
    let mut child = Command::new("/usr/bin/pbcopy")
        .stdin(Stdio::piped())
        .spawn()
        .context("starting pbcopy")?;
    child
        .stdin
        .take()
        .context("pbcopy stdin")?
        .write_all(text.as_bytes())?;
    ensure!(child.wait()?.success(), "pbcopy failed");
    Ok(())
}

/// Build a throwaway bundle in `dir`, then post one notification with this
/// Mac's real top findings. Its buttons log to `dir` and run nothing.
pub fn preview(dir: &Path, ctx: &Context) -> Result<()> {
    std::fs::create_dir_all(dir)?;
    let dir = dir.canonicalize()?;
    let live = bundle::bundle_root_path()?;
    ensure!(
        !live.parent().is_some_and(|parent| dir.starts_with(parent)),
        "preview builds outside {}; pick another folder",
        live.display()
    );
    // Seen on macOS 26: usernoted answers "Notifications are not allowed for
    // this application" to any app under /tmp, so the buttons never show.
    ensure!(
        !dir.starts_with("/private/tmp"),
        "macOS refuses notification permission to apps under /tmp; pick a folder in your home (e.g. target/notify-preview)"
    );
    let bundle_root = dir.join("DiskspaceWatch.app");
    let built = bundle::ensure_bundle_at(
        &bundle_root,
        Signing::AdHoc,
        &HelperSpec {
            bundle_id: PREVIEW_BUNDLE_ID,
            state_dir: Some(&dir),
            dry_run: true,
        },
    )?;
    let helper = built
        .helper
        .map_err(anyhow::Error::msg)
        .context("building the notification helper")?;
    let selftest = notify::selftest(&helper)?;
    let authorization = notify::authorize(&helper)?;

    let profile = profile::load()?;
    let home = home()?;
    let ledger = profile::data_dir();
    let now = chrono::Utc::now().timestamp();
    let env = Env {
        profile: &profile,
        home: &home,
        ledger: &ledger,
        now,
    };
    let report = gather(&Sources {
        env: &env,
        cleaned: None,
        interactive: false,
    });
    let (free, total) = crate::core::fsutil::df_free_and_total(&home)?;
    let pct = free as f64 / total.max(1) as f64 * 100.0;
    let notice = notify::compose(
        notify::new_id(now),
        format!("diskspace — {pct:.1}% free"),
        &format!("{} free.", format_bytes(free)),
        &report,
    );
    let mut store = Store::load(&dir)?;
    store.remember(&notice, &report, now)?;
    store.last_posted = Some(now);
    store.save(&dir)?;
    let delivered = notify::deliver(
        &notice,
        &MacPoster {
            helper: Some(helper.clone()),
        },
    )?;
    let out = serde_json::json!({
        "bundle": bundle_root,
        "helper": helper,
        "selftest": selftest,
        "authorization": authorization,
        "notice": notice,
        "delivered": delivered,
        "click_log": dir.join("notify-actions.log"),
    });
    if ctx.json {
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(());
    }
    println!("  built {}", bundle_root.display());
    match &delivered {
        notify::Delivered::Native => println!(
            "  posted \"{}\" with {} button(s)",
            notice.title,
            notice.actions.len()
        ),
        notify::Delivered::Basic { reason } => {
            println!("  posted as plain text; the buttons were unavailable: {reason}")
        }
    }
    println!(
        "  clicks run nothing; they are logged to {}",
        dir.join("notify-actions.log").display()
    );
    Ok(())
}
