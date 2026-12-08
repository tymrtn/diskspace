//! `diskspace sweep`: stream each item under the cache and temp roots as soon
//! as it is measured, then optionally remove the safe ones after a fresh
//! recheck. `--json` prints one JSON object per line (NDJSON): a `finding` per
//! item, any `removed` / `skipped` / `failed` records, and a final `summary`.

use anyhow::{bail, Context as _, Result};
use serde::Serialize;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::core::scanner::{ScanBudget, ScanParallelism};
use crate::core::sweep::{self, Cache, Dirty, Finding, Stop, Sweep, Totals};
use crate::output::{format_bytes, Context};
use crate::profile;

const CACHE_FILE: &str = "sweep-cache.json";
#[cfg(target_os = "macos")]
const REPLAY_TIMEOUT: Duration = Duration::from_secs(5);
/// Summary lists at most this many unmeasured items by name.
const UNFINISHED_SHOWN: usize = 100;

pub struct Options {
    pub roots: Vec<PathBuf>,
    pub max_seconds: u64,
    pub max_entries: u64,
    pub fresh: bool,
    pub clean: bool,
}

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum Line<'a> {
    Finding(&'a Finding),
    Removed { path: &'a str, bytes: u64 },
    Skipped { path: &'a str, reason: String },
    Failed { path: &'a str, error: String },
    Summary(Summary<'a>),
}

#[derive(Serialize)]
struct Summary<'a> {
    schema: u32,
    roots: Vec<String>,
    /// Every item under every root was measured to the end.
    complete: bool,
    stopped_by: Option<Stop>,
    reason: String,
    /// How changed directories were found since the last run: `fsevents`,
    /// `mtime` (directory mtimes, listings at most a day old) or `none` (cold).
    change_feed: &'static str,
    findings: usize,
    bytes: u64,
    safe_bytes: u64,
    dirs_read: u64,
    dirs_reused: u64,
    unfinished_count: usize,
    unfinished: &'a [String],
    elapsed_ms: u128,
    #[serde(skip_serializing_if = "Option::is_none")]
    clean: Option<CleanReport>,
}

#[derive(Serialize, Default)]
struct CleanReport {
    /// False for a preview: nothing was removed.
    applied: bool,
    candidates: usize,
    candidate_bytes: u64,
    removed: usize,
    removed_bytes: u64,
    skipped: usize,
    failed: usize,
}

pub fn run(opts: Options, ctx: &Context) -> Result<()> {
    let started = Instant::now();
    let home = PathBuf::from(std::env::var_os("HOME").context("HOME not set")?)
        .canonicalize()
        .context("resolving HOME")?;
    let roots = resolve_roots(&opts.roots, &home)?;
    let cache_path = profile::data_dir().join(CACHE_FILE);
    let old = if opts.fresh {
        Cache::default()
    } else {
        Cache::load(&cache_path).context("rerun with --fresh to rebuild the sweep cache")?
    };
    let (dirty, cursor, feed) = change_feed(&roots, &old);
    let budget = ScanBudget::for_duration(
        Duration::from_secs(opts.max_seconds),
        opts.max_entries,
        ScanParallelism::Serial,
    );
    let now = chrono::Utc::now().timestamp();

    let mut out = std::io::stdout().lock();
    let mut safe = Vec::new();
    let mut reader_gone = false;
    let (totals, mut next) = sweep::run(
        &Sweep {
            roots: &roots,
            home: &home,
            budget: &budget,
            dirty: &dirty,
            now,
        },
        &old,
        &mut |finding| {
            if finding.safe {
                safe.push(finding.clone());
            }
            let ok = print(&mut out, ctx, &Line::Finding(finding)).is_ok();
            reader_gone |= !ok;
            ok
        },
    )?;
    next.last_event_id = cursor;
    next.save(&cache_path)?;
    if reader_gone {
        return Ok(());
    }

    let clean = if opts.clean {
        Some(clean(&mut out, ctx, safe, totals.stopped_by.is_none())?)
    } else {
        None
    };
    let failed = clean.as_ref().map_or(0, |c| c.failed);
    let summary = Summary {
        schema: sweep::SCHEMA,
        roots: roots
            .iter()
            .map(|r| r.to_string_lossy().into_owned())
            .collect(),
        complete: totals.stopped_by.is_none(),
        stopped_by: totals.stopped_by,
        reason: stop_reason(&totals, &opts),
        change_feed: feed,
        findings: totals.findings,
        bytes: totals.bytes,
        safe_bytes: totals.safe_bytes,
        dirs_read: totals.dirs_read,
        dirs_reused: totals.dirs_reused,
        unfinished_count: totals.unfinished.len(),
        unfinished: &totals.unfinished[..totals.unfinished.len().min(UNFINISHED_SHOWN)],
        elapsed_ms: started.elapsed().as_millis(),
        clean,
    };
    print(&mut out, ctx, &Line::Summary(summary))?;
    if failed > 0 {
        bail!("{failed} removal(s) failed");
    }
    Ok(())
}

/// Defaults are the per-user cache root and the shared temp root. Explicit
/// roots must exist; a root nested in another would be walked twice.
fn resolve_roots(given: &[PathBuf], home: &Path) -> Result<Vec<PathBuf>> {
    let mut roots = Vec::new();
    if given.is_empty() {
        let defaults = if cfg!(target_os = "macos") {
            [home.join("Library/Caches"), PathBuf::from("/private/tmp")]
        } else {
            [home.join(".cache"), PathBuf::from("/tmp")]
        };
        roots.extend(defaults.iter().filter_map(|r| r.canonicalize().ok()));
    } else {
        for root in given {
            let expanded = match root.strip_prefix("~") {
                Ok(rest) => home.join(rest),
                Err(_) => root.clone(),
            };
            let root = expanded
                .canonicalize()
                .with_context(|| format!("sweep root {}", expanded.display()))?;
            if !root.is_dir() {
                bail!("sweep root {} is not a directory", root.display());
            }
            roots.push(root);
        }
    }
    roots.sort();
    roots.dedup();
    for (i, root) in roots.iter().enumerate() {
        if let Some(outer) = roots[..i].iter().find(|o| root.starts_with(o)) {
            bail!(
                "sweep root {} is inside {}; pass only the outer one",
                root.display(),
                outer.display()
            );
        }
    }
    if roots.is_empty() {
        bail!("no sweep roots exist; pass one or more directories");
    }
    Ok(roots)
}

/// Replay FSEvents since the cached cursor to mark the directories that
/// changed, including files that grew in place. Returns the dirty set, the
/// cursor to save, and the feed name the summary reports.
#[cfg(target_os = "macos")]
fn change_feed(roots: &[PathBuf], old: &Cache) -> (Dirty, Option<u64>, &'static str) {
    use crate::core::fsevents::{self, Change};
    let Some(since) = old.last_event_id.filter(|_| !old.is_empty()) else {
        // Cold: start the cursor before the walk, so writes during it replay
        // next time.
        return (Dirty::default(), Some(fsevents::current_event_id()), "none");
    };
    let mut dirty = Dirty::default();
    let mut lost = false;
    let replay =
        fsevents::replay_since(
            roots,
            &[],
            since,
            REPLAY_TIMEOUT,
            &mut |change| match change {
                Change::Path { path, is_dir } => {
                    if let Some(parent) = path.parent() {
                        dirty.dirs.insert(parent.to_path_buf());
                    }
                    if is_dir {
                        dirty.dirs.insert(path);
                    }
                }
                Change::RescanUnder(path) => dirty.under.push(path),
                Change::RescanAll => lost = true,
            },
        );
    match replay {
        Ok(r) if r.complete && !lost => (dirty, Some(r.resume_from), "fsevents"),
        Ok(r) => (dirty, Some(r.resume_from), "mtime"),
        Err(e) => {
            eprintln!("(sweep: FSEvents replay failed, using directory mtimes: {e:#})");
            (Dirty::default(), old.last_event_id, "mtime")
        }
    }
}

#[cfg(not(target_os = "macos"))]
fn change_feed(_roots: &[PathBuf], old: &Cache) -> (Dirty, Option<u64>, &'static str) {
    let feed = if old.is_empty() { "none" } else { "mtime" };
    (Dirty::default(), None, feed)
}

fn stop_reason(totals: &Totals, opts: &Options) -> String {
    let left = totals.unfinished.len();
    match totals.stopped_by {
        None => format!("measured all {} item(s)", totals.findings),
        Some(Stop::Time) => format!(
            "stopped at the {}s time budget; {left} item(s) not fully measured (raise --max-seconds)",
            opts.max_seconds
        ),
        Some(Stop::Entries) => format!(
            "stopped at the {} entry budget; {left} item(s) not fully measured (raise --max-entries)",
            opts.max_entries
        ),
        Some(Stop::Cancelled) => format!("reader closed the stream; {left} item(s) not reported"),
    }
}

/// Preview by default. With --yes, recheck each safe item from disk right
/// before removing it, largest first.
fn clean(
    out: &mut impl Write,
    ctx: &Context,
    mut safe: Vec<Finding>,
    complete: bool,
) -> Result<CleanReport> {
    safe.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.path.cmp(&b.path)));
    let mut report = CleanReport {
        applied: ctx.yes,
        candidates: safe.len(),
        candidate_bytes: safe.iter().map(|f| f.bytes).sum(),
        ..CleanReport::default()
    };
    if !ctx.yes {
        if !ctx.json {
            writeln!(
                out,
                "\n  {} safe item(s), {} — preview only. Rerun with --clean --yes to remove them; each is rechecked first.",
                report.candidates,
                format_bytes(report.candidate_bytes)
            )?;
        }
        return Ok(report);
    }
    if !complete && !ctx.json {
        writeln!(
            out,
            "\n  The sweep stopped early; removing only the safe items it measured."
        )?;
    }
    let ledger = profile::data_dir();
    for finding in &safe {
        let path = finding.path.as_str();
        match remove_one(finding, chrono::Utc::now().timestamp(), &ledger) {
            Ok(None) => {
                report.removed += 1;
                report.removed_bytes += finding.bytes;
                print(
                    out,
                    ctx,
                    &Line::Removed {
                        path,
                        bytes: finding.bytes,
                    },
                )?;
            }
            Ok(Some(reason)) => {
                report.skipped += 1;
                print(out, ctx, &Line::Skipped { path, reason })?;
            }
            Err(e) => {
                report.failed += 1;
                print(
                    out,
                    ctx,
                    &Line::Failed {
                        path,
                        error: format!("{e:#}"),
                    },
                )?;
            }
        }
    }
    Ok(report)
}

/// `Ok(None)` when removed, `Ok(Some(reason))` when the recheck kept it. The
/// receipt goes to `<ledger>/history.jsonl`.
#[cfg(target_os = "macos")]
fn remove_one(finding: &Finding, now: i64, ledger: &Path) -> Result<Option<String>> {
    use crate::commands::tmp_cleanup::{handles, Identity, NoAtime};
    use std::os::unix::fs::MetadataExt;

    let identity = |md: &std::fs::Metadata| (md.dev(), md.ino());
    match std::fs::symlink_metadata(&finding.fs_path) {
        Ok(md) if identity(&md) == finding.identity => {}
        Ok(_) => return Ok(Some("replaced since the sweep".into())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Some("already gone".into()))
        }
        Err(e) => return Err(e.into()),
    }
    // Reading file headers must not refresh their access times: a kept item
    // would otherwise look freshly used for days.
    let _no_atime = NoAtime::enter()?;
    let (fresh, seen) = sweep::recheck(&finding.fs_path, finding.kind, now)?;
    if fresh.identity != finding.identity {
        return Ok(Some("replaced since the sweep".into()));
    }
    if !fresh.safe {
        return Ok(Some(format!("recheck: {}", fresh.reason)));
    }
    let live = handles()?;
    if seen.iter().any(|&(dev, ino)| {
        live.contains(&Identity {
            device: dev as u32,
            inode: ino,
        })
    }) {
        return Ok(Some(
            "a process has a file open in it or is working inside it".into(),
        ));
    }
    let md = std::fs::symlink_metadata(&finding.fs_path)?;
    if identity(&md) != finding.identity {
        return Ok(Some("replaced since the sweep".into()));
    }
    let free_before = crate::core::history::free_bytes(&finding.fs_path);
    if md.is_dir() {
        std::fs::remove_dir_all(&finding.fs_path)
    } else {
        std::fs::remove_file(&finding.fs_path)
    }
    .with_context(|| format!("removing {}", finding.path))?;
    let mut context = serde_json::Map::new();
    context.insert("source".into(), "sweep".into());
    context.insert("reason".into(), fresh.reason.clone().into());
    crate::core::history::append_to_base(
        ledger,
        &crate::core::history::Entry {
            ts: chrono::Utc::now(),
            command: crate::core::history::ActionKind::Reclaim,
            candidate_id: None,
            rule_id: None,
            path: finding.fs_path.clone(),
            size_bytes: fresh.bytes,
            df_before: free_before,
            df_after: None,
            actually_freed: None,
            reversible: false,
            undo_cmd: None,
            rule_confidence: None,
            context,
        },
    );
    Ok(None)
}

#[cfg(not(target_os = "macos"))]
fn remove_one(_finding: &Finding, _now: i64, _ledger: &Path) -> Result<Option<String>> {
    bail!("sweep removal needs the macOS open-file check; nothing was removed")
}

fn print(out: &mut impl Write, ctx: &Context, line: &Line) -> std::io::Result<()> {
    if ctx.json {
        serde_json::to_writer(&mut *out, line)?;
        writeln!(out)?;
        return out.flush();
    }
    match line {
        Line::Finding(f) => writeln!(
            out,
            "  {:>9}  {:<6}  {:<8}  {:>10}  {}\n  {:>9}  {}",
            format_bytes(f.bytes),
            format!("{:?}", f.safety).to_lowercase(),
            format!("{:?}", f.kind).to_lowercase(),
            f.age_seconds.map(sweep::span).unwrap_or_default(),
            f.path.escape_default(),
            "",
            // Reasons quote names from world-writable roots.
            f.reason.escape_debug()
        )?,
        Line::Removed { path, bytes } => writeln!(
            out,
            "  removed  {}  {}",
            format_bytes(*bytes),
            path.escape_default()
        )?,
        Line::Skipped { path, reason } => writeln!(
            out,
            "  kept     {}  ({})",
            path.escape_default(),
            reason.escape_debug()
        )?,
        Line::Failed { path, error } => writeln!(
            out,
            "  failed   {}  ({})",
            path.escape_default(),
            error.escape_debug()
        )?,
        Line::Summary(s) => {
            writeln!(
                out,
                "\n  {} item(s), {} ({} safe) in {:.1}s — {}; {} dirs read, {} reused (feed: {})",
                s.findings,
                format_bytes(s.bytes),
                format_bytes(s.safe_bytes),
                s.elapsed_ms as f64 / 1000.0,
                s.reason,
                s.dirs_read,
                s.dirs_reused,
                s.change_feed
            )?;
            if let Some(c) = &s.clean {
                if c.applied {
                    writeln!(
                        out,
                        "  removed {} item(s), {}; kept {} after recheck; {} failed",
                        c.removed,
                        format_bytes(c.removed_bytes),
                        c.skipped,
                        c.failed
                    )?;
                }
            }
        }
    }
    out.flush()
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;
    use crate::core::sweep::{recheck, Kind};
    use std::fs;

    #[test]
    fn removal_rechecks_identity_contents_and_open_files_first() {
        let root = std::env::temp_dir().join(format!("ds-sweep-rm-{:016x}", rand::random::<u64>()));
        fs::create_dir_all(&root).unwrap();
        let root = root.canonicalize().unwrap();
        let ledger = root.join("ledger");
        let later = chrono::Utc::now().timestamp() + 4 * 86_400;
        let item = |name: &str, file: &str, bytes: &[u8]| {
            let dir = root.join(name);
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join(file), bytes).unwrap();
            dir
        };
        let found = |dir: &Path| {
            let (finding, _) = recheck(dir, Kind::Tmp, later).unwrap();
            assert!(finding.safe, "{}: {}", finding.path, finding.reason);
            finding
        };

        let old = item("old-build", "a.o", &[1; 4096]);
        let removable = found(&old);
        // Each of these was safe when swept, then changed before removal.
        let keyed = item("keyed", "blob", b"x");
        let keyed_finding = found(&keyed);
        fs::write(
            keyed.join("blob"),
            b"-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n",
        )
        .unwrap();
        let busy = item("busy", "log", b"x");
        let busy_finding = found(&busy);
        let _open = fs::File::open(busy.join("log")).unwrap();
        let swapped = item("swapped", "f", b"x");
        let swapped_finding = found(&swapped);
        fs::remove_dir_all(&swapped).unwrap();
        item("swapped", "f", b"x");

        assert_eq!(remove_one(&removable, later, &ledger).unwrap(), None);
        assert!(!old.exists());
        let receipt = fs::read_to_string(ledger.join("history.jsonl")).unwrap();
        assert!(receipt.contains("\"source\":\"sweep\""), "{receipt}");

        let kept = |finding: &Finding| remove_one(finding, later, &ledger).unwrap().unwrap();
        assert!(kept(&keyed_finding).starts_with("recheck:"));
        assert!(kept(&busy_finding).contains("file open"));
        assert_eq!(kept(&swapped_finding), "replaced since the sweep");
        for dir in [&keyed, &busy, &swapped] {
            assert!(dir.exists(), "{} was removed", dir.display());
        }
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn names_in_reasons_cannot_write_terminal_escapes() {
        let root =
            std::env::temp_dir().join(format!("ds-sweep-esc-{:016x}", rand::random::<u64>()));
        let item = root.join("item");
        fs::create_dir_all(&item).unwrap();
        fs::write(item.join("\u{1b}[2Jstate.sqlite"), b"x").unwrap();
        let (finding, _) = recheck(&item, Kind::Tmp, chrono::Utc::now().timestamp()).unwrap();
        assert!(finding.reason.contains('\u{1b}'), "{}", finding.reason);
        let ctx = Context {
            json: false,
            yes: false,
            no_color: true,
            verbose: false,
            quiet: false,
        };
        let mut out = Vec::new();
        print(&mut out, &ctx, &Line::Finding(&finding)).unwrap();
        let reason = finding.reason.clone();
        let path = finding.path.as_str();
        print(&mut out, &ctx, &Line::Skipped { path, reason }).unwrap();
        assert!(!out.contains(&0x1b), "{}", String::from_utf8_lossy(&out));
        fs::remove_dir_all(&root).ok();
    }
}
