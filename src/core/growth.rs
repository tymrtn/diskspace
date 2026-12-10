//! The watch's growth recorder: change-driven folder growth.
//!
//! Each watch tick replays the FSEvents journal from a persisted cursor (so a
//! restarted process resumes where the last tick stopped), maps every changed
//! path to the watched folder it belongs to, re-measures only those folders,
//! and keeps a few size samples per folder so the fastest growers can be named
//! in bytes per day, hidden folders included. `trend`, `top` and `advise` read
//! the same folder history.
//!
//! When the cursor is lost or too old, a rescan lists every root again. Its
//! walk frontier is saved with the rest of the state, so a home too big for one
//! tick is covered over several, and a tick that runs out of budget keeps what
//! it measured instead of failing.

use anyhow::{Context as _, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::fsevents::{self, Change};
use super::scanner::{self, PathSize, ScanBudget};
use super::velocity::{self, Grower, GrowthOutcome, Sample};

/// How long one tick may spend replaying the journal.
const REPLAY_TIMEOUT: Duration = Duration::from_secs(15);
/// A cursor older than this (the Mac slept, or the watch was off for days)
/// would make fseventsd read back that whole stretch of its journal. Jump to
/// the journal head instead and re-measure the tracked folders, which the
/// shared budget bounds.
const MAX_REPLAY_GAP_SECS: i64 = 3_600;
/// A folder whose walk would visit more entries than this is split: its
/// children become the folders instead, so one huge tree (a synced code folder)
/// cannot eat the shared watch budget every tick.
const FOLDER_MAX_ENTRIES: u64 = 50_000;
/// Growth is measured over a trailing week, matching `diskspace trend`.
const WINDOW_SECS: i64 = 7 * 86_400;
/// Consecutive kept samples sit at least this far apart; the newest sample is
/// always current. Bounds a folder's history to about one sample per hour.
const SAMPLE_SPACING_SECS: i64 = 3_600;
/// Rates over shorter spans extrapolate a single write into a daily figure.
const MIN_RATE_SPAN_SECS: i64 = 3_600;
/// Folders growing slower than this are not worth a line in the watch output.
const MIN_GROWER_BYTES_PER_DAY: f64 = 1024.0 * 1024.0;
/// Cap on tracked folders; the least recently changed are dropped first.
const MAX_TRACKED_FOLDERS: usize = 2_000;
/// fseventsd can deliver a change minutes late or drop it, and a file growing
/// in place leaves its directory's mtime alone, so tracked folders not
/// measured for this long are re-measured directly, oldest check first.
const VERIFY_AFTER_SECS: i64 = 900;
/// Entries one tick may spend on those re-checks; a check already started
/// finishes, so a tick can overrun this by at most one folder.
const VERIFY_MAX_ENTRIES: u64 = 20_000;
pub const TOP_GROWERS: usize = 3;

/// A tree whose folders sit `depth` path components below `path`.
#[derive(Debug, Clone)]
pub struct WatchRoot {
    pub path: PathBuf,
    pub depth: usize,
    /// Other users can write here, so new folders under it count against
    /// `MAX_PENDING`; a flood there cannot crowd out changes in `$HOME`.
    pub world_writable: bool,
}

#[derive(Debug, Clone)]
pub struct GrowthConfig {
    /// The most specific root containing a change decides its folder depth.
    pub roots: Vec<WatchRoot>,
    /// `$HOME`, so measurement prunes app containers the same way scans do.
    pub home: PathBuf,
    /// Never reported by the feed and never measured.
    pub excludes: Vec<PathBuf>,
    pub state_file: PathBuf,
    pub max_entries_per_folder: u64,
}

impl GrowthConfig {
    /// `~/Library/<area>/<app>`, `~/<dir>/<child>` (hidden dirs included) and
    /// `/private/tmp/<item>`; app containers (TCC prompt) and diskspace's own
    /// state excluded. The state file lives in `data_dir`.
    /// `$DISKSPACE_SHARED_TMP` replaces `/private/tmp`, so a test can run the
    /// shipped binary without measuring this Mac's shared scratch.
    pub fn for_home(home: &Path, data_dir: &Path) -> Self {
        let shared_tmp = std::env::var_os("DISKSPACE_SHARED_TMP")
            .filter(|dir| !dir.is_empty())
            .map_or_else(|| PathBuf::from("/private/tmp"), PathBuf::from);
        Self {
            roots: vec![
                WatchRoot {
                    path: home.join("Library"),
                    depth: 2,
                    world_writable: false,
                },
                WatchRoot {
                    path: home.to_path_buf(),
                    depth: 2,
                    world_writable: false,
                },
                WatchRoot {
                    path: shared_tmp,
                    depth: 1,
                    world_writable: true,
                },
            ],
            home: home.to_path_buf(),
            excludes: scanner::appdata_excludes(home)
                .into_iter()
                .chain([home.join(".diskspace"), data_dir.to_path_buf()])
                .collect(),
            state_file: data_dir.join(velocity::GROWTH_STATE_FILE),
            max_entries_per_folder: FOLDER_MAX_ENTRIES,
        }
    }

    /// Roots handed to FSEvents: nested roots are already covered by a parent.
    fn stream_roots(&self) -> Vec<PathBuf> {
        self.roots
            .iter()
            .filter(|r| {
                !self
                    .roots
                    .iter()
                    .any(|o| o.path != r.path && r.path.starts_with(&o.path))
            })
            .map(|r| r.path.clone())
            .collect()
    }
}

/// Persisted between watch ticks at `~/.diskspace/growth.json`.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct GrowthState {
    /// FSEvents id to resume the replay from. `None` until the first tick.
    #[serde(default)]
    pub last_event_id: Option<u64>,
    /// When the cursor last moved (unix seconds). `None` on state written
    /// before this field existed, which counts as too old to replay from.
    #[serde(default)]
    pub last_replay_at: Option<i64>,
    /// Folders changed but not yet re-measured (the budget ran out).
    #[serde(default)]
    pub pending: BTreeSet<PathBuf>,
    /// Folders too large to measure whole; their children are measured instead.
    #[serde(default)]
    pub splits: BTreeSet<PathBuf>,
    /// Size history per folder, oldest first.
    #[serde(default)]
    pub samples: BTreeMap<PathBuf, Vec<Sample>>,
    /// When a direct re-check last found a folder unchanged. An unchanged size
    /// adds no sample, so the history keeps its shape.
    #[serde(default)]
    pub verified: BTreeMap<PathBuf, i64>,
    /// Directories whose entries still have to be listed into `pending`: the
    /// walk frontier of a rescan or a split, saved so it resumes next tick.
    #[serde(default)]
    pub frontier: BTreeSet<PathBuf>,
    /// When the rescan in progress began (unix seconds); `None` when idle.
    #[serde(default)]
    pub rescan_started_at: Option<i64>,
    /// When the last rescan finished.
    #[serde(default)]
    pub rescan_finished_at: Option<i64>,
}

/// Load the state. A missing file is a fresh start; an unreadable or corrupt
/// one is an error, so it is never reset silently.
pub fn load_state(path: &Path) -> Result<GrowthState> {
    match fs::read_to_string(path) {
        Ok(s) => serde_json::from_str(&s)
            .with_context(|| format!("corrupt growth state {}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(GrowthState::default()),
        Err(e) => Err(e).with_context(|| format!("reading growth state {}", path.display())),
    }
}

/// Atomically persist the state (temp file + rename), so a killed tick never
/// leaves a torn file for the next one.
pub fn save_state(path: &Path, state: &GrowthState) -> Result<()> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, serde_json::to_vec(state)?)?;
    fs::rename(&tmp, path)?;
    Ok(())
}

/// Feed every change since `cursor` to `sink` and advance the cursor. With no
/// cursor yet, record the current journal position and report nothing, because
/// there is no earlier point to compare against. Returns whether the replay
/// finished (see [`fsevents::Replay`]).
pub fn poll_changes(
    cursor: &mut Option<u64>,
    roots: &[PathBuf],
    excludes: &[PathBuf],
    sink: &mut dyn FnMut(Change),
) -> Result<bool> {
    let Some(since) = *cursor else {
        *cursor = Some(fsevents::current_event_id());
        return Ok(true);
    };
    let replay = fsevents::replay_since(roots, excludes, since, REPLAY_TIMEOUT, sink)?;
    *cursor = Some(replay.resume_from);
    Ok(replay.complete)
}

/// True when the cursor is too old to replay from (see [`MAX_REPLAY_GAP_SECS`]).
fn replay_gap_exceeded(last_replay_at: Option<i64>, now: i64) -> bool {
    last_replay_at.is_none_or(|at| now - at > MAX_REPLAY_GAP_SECS)
}

/// The watched folder a changed path belongs to, or `None` when the change has
/// no folder of its own: a root itself, or a directory above folder depth
/// (whose changed contents arrive as their own deeper events).
pub fn folder_for(
    roots: &[WatchRoot],
    splits: &BTreeSet<PathBuf>,
    path: &Path,
    is_dir: bool,
) -> Option<PathBuf> {
    let root = roots
        .iter()
        .filter(|r| path.starts_with(&r.path))
        .max_by_key(|r| r.path.components().count())?;
    let below = path.strip_prefix(&root.path).ok()?.components().count();
    if below == 0 {
        return None;
    }
    if below < root.depth {
        return (!is_dir).then(|| path.to_path_buf());
    }
    let mut folder = velocity::folder_for_change(&root.path, path, root.depth)?;
    while splits.contains(&folder) {
        let next = path.strip_prefix(&folder).ok()?.components().next()?;
        folder.push(next);
    }
    Some(folder)
}

/// Most new folders queued for re-measure at once under a world-writable root,
/// so a flood of loose files in /private/tmp cannot crowd out home folders.
const MAX_PENDING: usize = MAX_TRACKED_FOLDERS;
/// Hard cap for new folders under the user's own roots. Folders with history
/// always queue, and those are bounded by MAX_TRACKED_FOLDERS, so pending never
/// exceeds this cap plus MAX_TRACKED_FOLDERS.
const MAX_PENDING_TRUSTED: usize = MAX_PENDING * 4;

fn queue_folder(
    roots: &[WatchRoot],
    samples: &BTreeMap<PathBuf, Vec<Sample>>,
    pending: &mut BTreeSet<PathBuf>,
    folder: PathBuf,
) {
    let untrusted = roots
        .iter()
        .any(|r| r.world_writable && folder.starts_with(&r.path));
    let cap = if untrusted {
        MAX_PENDING
    } else {
        MAX_PENDING_TRUSTED
    };
    if folder.to_str().is_some() && (pending.len() < cap || samples.contains_key(&folder)) {
        pending.insert(folder);
    }
}

fn queue_change(
    roots: &[WatchRoot],
    splits: &BTreeSet<PathBuf>,
    samples: &BTreeMap<PathBuf, Vec<Sample>>,
    pending: &mut BTreeSet<PathBuf>,
    change: Change,
) {
    let mut queue = |folder: PathBuf| queue_folder(roots, samples, pending, folder);
    match change {
        Change::Path { path, is_dir } => {
            if let Some(folder) = folder_for(roots, splits, &path, is_dir) {
                queue(folder);
            }
        }
        Change::RescanUnder(under) => {
            for known in samples.keys().filter(|k| k.starts_with(&under)) {
                queue(known.clone());
            }
            if let Some(folder) = folder_for(roots, splits, &under, true) {
                queue(folder);
            }
        }
        Change::RescanAll => {
            for known in samples.keys() {
                queue(known.clone());
            }
        }
    }
}

/// Append a sample, replacing the newest instead when it sits within
/// `SAMPLE_SPACING_SECS` of the one before it. The oldest sample (the baseline)
/// is never replaced, but a size below it starts a new baseline: growth counts
/// from the lowest point, so a folder regrowing after a cleanup shows up.
pub fn record_sample(samples: &mut Vec<Sample>, sample: Sample) {
    if samples
        .first()
        .is_some_and(|base| sample.bytes < base.bytes)
    {
        samples.clear();
    }
    let n = samples.len();
    if n >= 2 && sample.at_unix - samples[n - 2].at_unix < SAMPLE_SPACING_SECS {
        samples[n - 1] = sample;
    } else {
        samples.push(sample);
    }
}

/// Fastest growers, measured from each folder's oldest sample to `now`. A
/// folder with no event since its last sample has not changed size, so its rate
/// decays as time passes instead of repeating an old burst forever.
pub fn rank(samples: &BTreeMap<PathBuf, Vec<Sample>>, now: i64, limit: usize) -> Vec<Grower> {
    let to_now: BTreeMap<PathBuf, Vec<Sample>> = samples
        .iter()
        .filter_map(|(path, v)| {
            rate_to_now(v, now)?;
            let newest = v.last()?;
            let mut v = v.clone();
            v.push(Sample {
                at_unix: now,
                bytes: newest.bytes,
            });
            Some((path.clone(), v))
        })
        .collect();
    velocity::top_growers(&to_now, usize::MAX)
        .into_iter()
        .filter(|g| g.bytes_per_day >= MIN_GROWER_BYTES_PER_DAY)
        .take(limit)
        .collect()
}

/// Bytes per day from a folder's oldest sample to `now`, or `None` when that
/// span is too short to call a rate.
fn rate_to_now(samples: &[Sample], now: i64) -> Option<f64> {
    let oldest = samples.first()?;
    let newest = samples.last()?;
    if now - oldest.at_unix < MIN_RATE_SPAN_SECS {
        return None;
    }
    velocity::bytes_per_day(&[
        *oldest,
        Sample {
            at_unix: now,
            bytes: newest.bytes,
        },
    ])
}

/// Drop samples older than the window and splits whose folder is gone, then
/// evict beyond the tracking cap, slowest first (no rate counts as slowest), so
/// a flood of new folders cannot push out a real grower.
fn prune(state: &mut GrowthState, now: i64) {
    let cutoff = now - WINDOW_SECS;
    for v in state.samples.values_mut() {
        v.retain(|s| s.at_unix >= cutoff);
    }
    state.samples.retain(|_, v| !v.is_empty());
    state.splits.retain(|p| p.symlink_metadata().is_ok());
    let excess = state.samples.len().saturating_sub(MAX_TRACKED_FOLDERS);
    if excess > 0 {
        // Among folders with no rate yet, the smallest go first: a rescan
        // measures more folders than fit, and a big folder's baseline is the
        // one that later shows gigabytes of growth.
        let mut slowest_first: Vec<(f64, u64, PathBuf)> = state
            .samples
            .iter()
            .map(|(p, v)| {
                (
                    rate_to_now(v, now).unwrap_or(f64::NEG_INFINITY),
                    v.last().map_or(0, |s| s.bytes),
                    p.clone(),
                )
            })
            .collect();
        slowest_first.sort_by(|a, b| a.0.total_cmp(&b.0).then(a.1.cmp(&b.1)));
        for (_, _, p) in slowest_first.into_iter().take(excess) {
            state.samples.remove(&p);
        }
    }
    let GrowthState {
        verified, samples, ..
    } = state;
    verified.retain(|p, _| samples.contains_key(p));
}

/// A folder too large to measure whole: its children become the folders, and
/// listing it puts them in the queue.
fn split(state: &mut GrowthState, folder: PathBuf) {
    state.samples.remove(&folder);
    state.splits.insert(folder.clone());
    state.frontier.insert(folder);
}

/// Re-measure pending folders until the shared budget runs out: tracked
/// folders first (smallest first), so live growth stays current during a long
/// rescan, then new ones. Returns the folders measured.
fn measure_pending(
    state: &mut GrowthState,
    cfg: &GrowthConfig,
    budget: &ScanBudget,
    now: i64,
) -> Vec<PathBuf> {
    let mut order: Vec<PathBuf> = state.pending.iter().cloned().collect();
    order.sort_by_key(|p| {
        state
            .samples
            .get(p)
            .and_then(|v| v.last())
            .map_or((1, 0), |s| (0, s.bytes))
    });
    let mut measured = Vec::new();
    for folder in order {
        match scanner::measure_path_bounded(&folder, &cfg.home, budget, cfg.max_entries_per_folder)
        {
            Ok(PathSize::Bytes(bytes)) => {
                let sample = Sample {
                    at_unix: now,
                    bytes,
                };
                record_sample(state.samples.entry(folder.clone()).or_default(), sample);
                measured.push(folder.clone());
            }
            Ok(PathSize::Missing) => {
                state.samples.remove(&folder);
            }
            Ok(PathSize::TooLarge) => split(state, folder.clone()),
            // Shared budget spent: this folder and the rest wait for next tick.
            Err(_) if budget.is_exhausted() => break,
            // Unreadable (permissions): retrying would fail the same way.
            Err(_) => {}
        }
        state.pending.remove(&folder);
    }
    measured
}

/// Re-measure tracked folders whose last check is older than
/// `VERIFY_AFTER_SECS`, oldest first, within `VERIFY_MAX_ENTRIES`. A folder
/// whose size moved gets a sample and is returned; an unchanged one only has
/// its check time updated.
fn verify_tracked(
    state: &mut GrowthState,
    cfg: &GrowthConfig,
    budget: &ScanBudget,
    now: i64,
) -> Vec<PathBuf> {
    let mut due: Vec<(i64, PathBuf)> = state
        .samples
        .iter()
        .filter(|(path, _)| !state.pending.contains(*path))
        .filter_map(|(path, v)| {
            let sampled = v.last()?.at_unix;
            let checked = state
                .verified
                .get(path)
                .map_or(sampled, |&t| t.max(sampled));
            (now - checked >= VERIFY_AFTER_SECS).then(|| (checked, path.clone()))
        })
        .collect();
    due.sort_unstable();
    let mut spent = 0u64;
    let mut changed = Vec::new();
    for (_, folder) in due {
        if spent >= VERIFY_MAX_ENTRIES {
            break;
        }
        let before = budget.remaining_work();
        let size =
            scanner::measure_path_bounded(&folder, &cfg.home, budget, cfg.max_entries_per_folder);
        spent += before.saturating_sub(budget.remaining_work());
        match size {
            Ok(PathSize::Bytes(bytes)) => {
                let history = state.samples.entry(folder.clone()).or_default();
                if history.last().map(|s| s.bytes) != Some(bytes) {
                    record_sample(
                        history,
                        Sample {
                            at_unix: now,
                            bytes,
                        },
                    );
                    changed.push(folder.clone());
                }
                state.verified.insert(folder, now);
            }
            Ok(PathSize::Missing) => {
                state.samples.remove(&folder);
            }
            Ok(PathSize::TooLarge) => split(state, folder),
            Err(_) if budget.is_exhausted() => break,
            // Unreadable: check again after the interval, not every tick.
            Err(_) => {
                state.verified.insert(folder, now);
            }
        }
    }
    changed
}

/// List every root again: the cursor was lost or is too old, so which folders
/// changed in the meantime is unknown. The listing happens a slice per tick.
fn start_rescan(state: &mut GrowthState, cfg: &GrowthConfig, now: i64) {
    state
        .frontier
        .extend(cfg.roots.iter().map(|root| root.path.clone()));
    state.rescan_started_at.get_or_insert(now);
}

/// Measured, or re-checked and found unchanged, at or after `since`.
fn checked_since(state: &GrowthState, folder: &Path, since: i64) -> bool {
    let sampled = state
        .samples
        .get(folder)
        .and_then(|v| v.last())
        .is_some_and(|s| s.at_unix >= since);
    sampled || state.verified.get(folder).is_some_and(|&at| at >= since)
}

/// Put one directory's entries in the queue: folders into `pending`, and
/// directories above folder depth (or split) back into the frontier. Fails only
/// when the budget runs out, and then the directory is listed again next tick.
fn list_dir(
    state: &mut GrowthState,
    cfg: &GrowthConfig,
    dir: &Path,
    budget: &ScanBudget,
) -> Result<()> {
    budget.checkpoint()?;
    // Gone or unreadable: there is nothing to list.
    let (Ok(md), Ok(entries)) = (fs::metadata(dir), fs::read_dir(dir)) else {
        return Ok(());
    };
    for entry in entries.flatten() {
        budget.checkpoint()?;
        let path = entry.path();
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_symlink() || cfg.excludes.iter().any(|e| path.starts_with(e)) {
            continue;
        }
        let is_dir = file_type.is_dir();
        // Another volume mounted inside a root is not this disk's growth.
        if is_dir && !entry.metadata().is_ok_and(|child| child.dev() == md.dev()) {
            continue;
        }
        match folder_for(&cfg.roots, &state.splits, &path, is_dir) {
            // Already measured since this rescan began (the requeue of known
            // folders, or an earlier tick of it): measuring again is waste.
            Some(folder)
                if state
                    .rescan_started_at
                    .is_some_and(|since| checked_since(state, &folder, since)) => {}
            Some(folder) => queue_folder(&cfg.roots, &state.samples, &mut state.pending, folder),
            None if is_dir => {
                state.frontier.insert(path);
            }
            None => {}
        }
    }
    Ok(())
}

/// List frontier directories while the queue has room. A directory leaves the
/// frontier only once fully listed, so a budget hit costs one re-listing.
fn expand_frontier(state: &mut GrowthState, cfg: &GrowthConfig, budget: &ScanBudget) {
    while state.pending.len() < MAX_PENDING {
        let Some(dir) = state.frontier.first().cloned() else {
            break;
        };
        if list_dir(state, cfg, &dir, budget).is_err() {
            break;
        }
        state.frontier.remove(&dir);
    }
}

/// One recorder tick: replay changes, re-measure the folders they touched,
/// re-check stale ones, continue any rescan, rank. Running out of budget is
/// not an error: what was measured is saved and the rest waits for next tick.
pub fn tick(cfg: &GrowthConfig, budget: &ScanBudget, now: i64) -> Result<GrowthOutcome> {
    let mut state = match load_state(&cfg.state_file) {
        Ok(state) => state,
        Err(e) => {
            // Keep the evidence and let the next tick start fresh, rather than
            // failing on the same file forever.
            let _ = fs::rename(
                &cfg.state_file,
                cfg.state_file.with_extension("json.corrupt"),
            );
            return Err(e.context("moved aside; the next tick starts fresh"));
        }
    };
    let started = state.last_event_id.is_none();
    let included = |path: &PathBuf| !cfg.excludes.iter().any(|e| path.starts_with(e));
    state.samples.retain(|path, _| included(path));
    state.pending.retain(included);
    state.frontier.retain(included);
    // A first tick has no history to compare against: list everything.
    let mut history_lost = started;
    let replay_complete = if !started && replay_gap_exceeded(state.last_replay_at, now) {
        state.last_event_id = Some(fsevents::current_event_id());
        history_lost = true;
        let GrowthState {
            pending,
            splits,
            samples,
            ..
        } = &mut state;
        queue_change(&cfg.roots, splits, samples, pending, Change::RescanAll);
        false
    } else {
        let GrowthState {
            last_event_id,
            pending,
            splits,
            samples,
            ..
        } = &mut state;
        poll_changes(
            last_event_id,
            &cfg.stream_roots(),
            &cfg.excludes,
            &mut |change| {
                history_lost |= change == Change::RescanAll;
                queue_change(&cfg.roots, splits, samples, pending, change)
            },
        )?
    };
    if history_lost {
        start_rescan(&mut state, cfg, now);
    }
    state.last_replay_at = Some(now);
    // Cursor, pending folders and frontier land together, so a tick killed
    // while measuring loses no changes.
    save_state(&cfg.state_file, &state)?;

    let mut measured = measure_pending(&mut state, cfg, budget, now);
    if !started {
        measured.extend(verify_tracked(&mut state, cfg, budget, now));
    }
    // Each pass lists at least one directory or spends the budget.
    while !state.frontier.is_empty() && !budget.is_exhausted() {
        expand_frontier(&mut state, cfg, budget);
        measured.extend(measure_pending(&mut state, cfg, budget, now));
    }
    let partial = !state.frontier.is_empty() || !state.pending.is_empty();
    if !partial && state.rescan_started_at.take().is_some() {
        state.rescan_finished_at = Some(now);
    }
    prune(&mut state, now);
    save_state(&cfg.state_file, &state)?;
    Ok(GrowthOutcome {
        started,
        measured,
        pending: state.pending.len(),
        frontier: state.frontier.len(),
        rescanning: state.rescan_started_at.is_some(),
        partial,
        replay_complete,
        top: rank(&state.samples, now, TOP_GROWERS),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: i64 = 86_400;

    fn temp_root(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "diskspace-growth-{}-{}-{}",
            tag,
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        fs::create_dir_all(&p).unwrap();
        p.canonicalize().unwrap()
    }

    fn s(at: i64, bytes: u64) -> Sample {
        Sample { at_unix: at, bytes }
    }

    fn mentions(seen: &[Change], p: &Path) -> bool {
        seen.iter()
            .any(|c| matches!(c, Change::Path { path, .. } if path == p))
    }

    /// Poll as a fresh process would: load the cursor from disk, replay, save.
    /// A replay that misses its timeout moves the cursor to the journal head
    /// and asks for a rescan, by design. A busy fseventsd can do that to the
    /// very poll this test waits on, so that poll is dropped unsaved (as if
    /// the process died) and `None` comes back.
    fn poll_like_a_new_tick(state_file: &Path, root: &Path) -> Option<Vec<Change>> {
        let mut state = load_state(state_file).unwrap();
        let mut seen = Vec::new();
        let complete = poll_changes(
            &mut state.last_event_id,
            &[root.to_path_buf()],
            &[],
            &mut |c| seen.push(c),
        )
        .unwrap();
        complete.then(|| {
            save_state(state_file, &state).unwrap();
            seen
        })
    }

    /// Finished polls until one shows `want` or `JOURNAL_WAIT` passes, calling
    /// `missed` after each finished poll that does not.
    fn poll_until(
        state_file: &Path,
        root: &Path,
        want: impl Fn(&[Change]) -> bool,
        mut missed: impl FnMut(),
    ) -> Vec<Change> {
        let deadline = std::time::Instant::now() + fsevents::tests::JOURNAL_WAIT;
        let mut unfinished = 0;
        loop {
            match poll_like_a_new_tick(state_file, root) {
                Some(seen) if want(&seen) || std::time::Instant::now() >= deadline => return seen,
                Some(_) => missed(),
                None => {
                    unfinished += 1;
                    assert!(
                        std::time::Instant::now() < deadline,
                        "no replay finished ({unfinished} timed out)"
                    );
                }
            }
            std::thread::sleep(Duration::from_millis(500));
        }
    }

    #[test]
    fn restart_resumes_from_the_saved_cursor() {
        if fsevents::current_event_id() == 0 {
            eprintln!("skipping live replay: host FSEvents journal is unavailable");
            return;
        }
        let root = temp_root("cursor");
        let watched = root.join("watched");
        fs::create_dir_all(&watched).unwrap();
        let state_file = root.join("growth.json");

        assert_eq!(poll_like_a_new_tick(&state_file, &watched), Some(vec![]));
        assert!(load_state(&state_file).unwrap().last_event_id.is_some());

        // On a loaded host, a write made just after its folder was created
        // has stayed out of every replay for minutes, while writes made
        // seconds later arrived. So each finished poll that misses every
        // write so far makes a new one; the first to arrive must arrive once.
        let file = |n: usize| watched.join(format!("new-{n}.bin"));
        let written = std::cell::Cell::new(0);
        let write = || {
            fs::write(file(written.get()), vec![0u8; 8192]).unwrap();
            written.set(written.get() + 1);
        };
        let arrived = |seen: &[Change]| -> Vec<PathBuf> {
            (0..written.get())
                .map(file)
                .filter(|path| mentions(seen, path))
                .collect()
        };
        write();
        let seen = poll_until(&state_file, &watched, |s| !arrived(s).is_empty(), &write);
        let first = arrived(&seen);
        assert!(!first.is_empty(), "restart lost the change: {seen:?}");

        let again = poll_until(&state_file, &watched, |_| true, || {});
        assert!(
            !first.iter().any(|path| mentions(&again, path)),
            "change replayed twice: {again:?}"
        );
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn corrupt_state_file_is_an_error_and_a_missing_one_is_a_fresh_start() {
        let root = temp_root("garbage");
        let state_file = root.join("growth.json");
        assert!(load_state(&state_file).unwrap().last_event_id.is_none());
        fs::write(&state_file, b"{not json").unwrap();
        assert!(
            load_state(&state_file).is_err(),
            "corruption must not reset silently"
        );
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn regrowth_after_a_cleanup_is_reported() {
        let gib = 1u64 << 30;
        let mut v = Vec::new();
        record_sample(&mut v, s(0, 10 * gib));
        record_sample(&mut v, s(DAY, 0)); // cleaned
        record_sample(&mut v, s(2 * DAY, gib)); // regrowing
        let h: BTreeMap<_, _> = [(PathBuf::from("/c"), v)].into();
        let top = rank(&h, 2 * DAY, 5);
        assert_eq!(top.len(), 1, "regrowing folder hidden: {top:?}");
        assert!((top[0].bytes_per_day - gib as f64).abs() < 1.0);
    }

    #[test]
    fn a_flood_of_new_folders_cannot_evict_a_real_grower() {
        let now = 10 * DAY;
        let mut state = GrowthState::default();
        state.samples.insert(
            PathBuf::from("/grower"),
            vec![s(now - DAY, 0), s(now - DAY / 2, 1 << 30)],
        );
        for i in 0..MAX_TRACKED_FOLDERS + 50 {
            state
                .samples
                .insert(PathBuf::from(format!("/private/tmp/f{i}")), vec![s(now, 1)]);
        }
        prune(&mut state, now);
        assert_eq!(state.samples.len(), MAX_TRACKED_FOLDERS);
        assert!(state.samples.contains_key(Path::new("/grower")));
    }

    fn cfg_for(home: &str) -> GrowthConfig {
        GrowthConfig::for_home(Path::new(home), &Path::new(home).join(".diskspace"))
    }

    #[test]
    fn pending_is_capped_but_tracked_folders_still_queue() {
        let cfg = cfg_for("/Users/t");
        let tracked = PathBuf::from("/Users/t/.cache/uv");
        let samples: BTreeMap<_, _> = [(tracked.clone(), vec![s(0, 1)])].into();
        let mut pending = BTreeSet::new();
        for i in 0..MAX_PENDING + 100 {
            queue_change(
                &cfg.roots,
                &BTreeSet::new(),
                &samples,
                &mut pending,
                Change::Path {
                    path: PathBuf::from(format!("/private/tmp/f{i}")),
                    is_dir: false,
                },
            );
        }
        queue_change(
            &cfg.roots,
            &BTreeSet::new(),
            &samples,
            &mut pending,
            Change::Path {
                path: tracked.join("wheels/x.whl"),
                is_dir: false,
            },
        );
        assert!(pending.len() <= MAX_PENDING + 1, "{}", pending.len());
        assert!(pending.contains(&tracked));
    }

    #[test]
    fn a_tmp_flood_cannot_block_new_home_folders() {
        let cfg = cfg_for("/Users/t");
        let none = BTreeMap::new();
        let mut pending = BTreeSet::new();
        let mut change = |path: PathBuf| {
            queue_change(
                &cfg.roots,
                &BTreeSet::new(),
                &none,
                &mut pending,
                Change::Path {
                    path,
                    is_dir: false,
                },
            )
        };
        for i in 0..MAX_PENDING + 100 {
            change(PathBuf::from(format!("/private/tmp/f{i}")));
        }
        change(PathBuf::from("/Users/t/.hermes/sessions/new.db"));
        assert!(pending.contains(Path::new("/Users/t/.hermes/sessions")));
    }

    #[test]
    fn a_flood_under_a_trusted_root_is_still_bounded() {
        let cfg = cfg_for("/Users/t");
        let mut pending = BTreeSet::new();
        for i in 0..MAX_PENDING * 5 {
            queue_change(
                &cfg.roots,
                &BTreeSet::new(),
                &BTreeMap::new(),
                &mut pending,
                Change::Path {
                    path: PathBuf::from(format!("/Users/t/shared/d{i}/x")),
                    is_dir: false,
                },
            );
        }
        assert_eq!(pending.len(), MAX_PENDING_TRUSTED);
    }

    #[test]
    fn splits_for_deleted_paths_are_pruned() {
        let root = temp_root("splits");
        let kept = root.join("kept");
        fs::create_dir_all(&kept).unwrap();
        let mut state = GrowthState {
            splits: [kept.clone(), root.join("gone")].into(),
            ..Default::default()
        };
        prune(&mut state, 0);
        assert_eq!(state.splits, [kept].into());
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn changes_map_to_folders_under_the_most_specific_root() {
        let cfg = cfg_for("/Users/t");
        let none = BTreeSet::new();
        let f = |p: &str, is_dir| folder_for(&cfg.roots, &none, Path::new(p), is_dir);

        assert_eq!(
            f("/Users/t/Library/Caches/com.x/a/b.db", false),
            Some(PathBuf::from("/Users/t/Library/Caches/com.x"))
        );
        assert_eq!(
            f("/Users/t/.cache/uv/wheels/x.whl", false),
            Some(PathBuf::from("/Users/t/.cache/uv"))
        );
        assert_eq!(
            f("/private/tmp/big.dmg", false),
            Some(PathBuf::from("/private/tmp/big.dmg"))
        );
        // A loose file above folder depth is its own folder; a directory there
        // is not (its contents report themselves).
        assert_eq!(
            f("/Users/t/huge.log", false),
            Some(PathBuf::from("/Users/t/huge.log"))
        );
        assert_eq!(f("/Users/t/Library/Caches", true), None);
        assert_eq!(f("/Users/t", true), None);
    }

    #[test]
    fn split_folder_routes_changes_to_its_children() {
        let cfg = cfg_for("/Users/t");
        let splits: BTreeSet<_> = [PathBuf::from("/Users/t/Dropbox/Code")].into();
        assert_eq!(
            folder_for(
                &cfg.roots,
                &splits,
                Path::new("/Users/t/Dropbox/Code/diskspace/target/x.o"),
                false
            ),
            Some(PathBuf::from("/Users/t/Dropbox/Code/diskspace"))
        );
        assert_eq!(
            folder_for(
                &cfg.roots,
                &splits,
                Path::new("/Users/t/Dropbox/Code"),
                true
            ),
            None
        );
    }

    #[test]
    fn samples_keep_the_baseline_and_stay_about_hourly() {
        let mut v = Vec::new();
        for minute in (0..=180).step_by(5) {
            record_sample(&mut v, s(minute * 60, minute as u64));
        }
        assert_eq!(v.first(), Some(&s(0, 0)), "baseline kept");
        assert_eq!(v.last(), Some(&s(180 * 60, 180)), "newest is current");
        assert!(
            v.len() <= 5,
            "three hours of 5-minute ticks kept {} samples",
            v.len()
        );
    }

    #[test]
    fn rank_measures_to_now_and_ignores_short_spans() {
        let gib = 1u64 << 30;
        let mut h = BTreeMap::new();
        // Grew 1 GiB over a day, then nothing for another day: 0.5 GiB/day.
        h.insert(PathBuf::from("/burst"), vec![s(0, 0), s(DAY, gib)]);
        // Grew 1 GiB in 10 minutes just now: too short to call a rate.
        h.insert(
            PathBuf::from("/blip"),
            vec![s(2 * DAY - 600, 0), s(2 * DAY, gib)],
        );
        // Shrank.
        h.insert(PathBuf::from("/shrink"), vec![s(0, gib), s(DAY, 0)]);

        let top = rank(&h, 2 * DAY, 5);
        assert_eq!(top.len(), 1, "{top:?}");
        assert_eq!(top[0].path, PathBuf::from("/burst"));
        assert!((top[0].bytes_per_day - gib as f64 / 2.0).abs() < 1.0);
    }

    #[test]
    fn too_large_folder_is_split_and_unchanged_folders_are_left_alone() {
        let root = temp_root("split");
        let big = root.join("big");
        let small = root.join("small");
        fs::create_dir_all(&big).unwrap();
        fs::create_dir_all(&small).unwrap();
        for i in 0..10 {
            fs::write(big.join(format!("{i}.bin")), b"x").unwrap();
        }
        fs::write(small.join("a.bin"), vec![0u8; 4096]).unwrap();
        let cfg = GrowthConfig {
            roots: vec![WatchRoot {
                path: root.clone(),
                depth: 1,
                world_writable: false,
            }],
            home: root.clone(),
            excludes: vec![],
            state_file: root.join("growth.json"),
            max_entries_per_folder: 5,
        };
        let mut state = GrowthState {
            pending: [big.clone(), small.clone()].into(),
            ..Default::default()
        };
        state.samples.insert(root.join("untouched"), vec![s(0, 7)]);

        let budget = ScanBudget::for_duration(
            Duration::from_secs(5),
            1_000,
            scanner::ScanParallelism::Serial,
        );
        let measured = measure_pending(&mut state, &cfg, &budget, 100);

        assert_eq!(measured, vec![small.clone()]);
        assert!(state.splits.contains(&big));
        assert!(
            state.frontier.contains(&big),
            "a split folder is listed so its children get measured"
        );
        assert!(state.pending.is_empty());
        assert_eq!(state.samples[&root.join("untouched")], vec![s(0, 7)]);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn growth_the_feed_never_reported_is_caught_by_the_direct_recheck() {
        use std::os::unix::fs::MetadataExt;
        let root = temp_root("verify");
        let [grown, same, fresh, stale] = ["grown", "same", "fresh", "stale"].map(|n| root.join(n));
        for d in [&grown, &same, &fresh, &stale] {
            fs::create_dir_all(d).unwrap();
            fs::write(d.join("f.bin"), vec![0u8; 4096]).unwrap();
        }
        let bytes = |d: &Path| fs::metadata(d.join("f.bin")).unwrap().blocks() * 512;
        let cfg = GrowthConfig {
            roots: vec![WatchRoot {
                path: root.clone(),
                depth: 1,
                world_writable: false,
            }],
            home: root.clone(),
            excludes: vec![],
            state_file: root.join("growth.json"),
            max_entries_per_folder: FOLDER_MAX_ENTRIES,
        };
        let now = 10 * DAY;
        let mut state = GrowthState::default();
        for d in [&grown, &same, &fresh] {
            state
                .samples
                .insert(d.clone(), vec![s(now - DAY, bytes(d))]);
        }
        state
            .samples
            .insert(stale.clone(), vec![s(now - 2 * DAY, bytes(&stale))]);
        state.verified.insert(fresh.clone(), now - 60);
        // Rewritten in place: no new entry, so the directory mtime is unchanged.
        for d in [&grown, &fresh, &stale] {
            fs::write(d.join("f.bin"), vec![0u8; 64 * 1024]).unwrap();
        }

        // Work for one folder and its one file: only the oldest due folder
        // gets its check.
        let changed = verify_tracked(&mut state, &cfg, &ScanBudget::for_work(2), now);
        assert_eq!(changed, vec![stale.clone()]);

        let changed = verify_tracked(&mut state, &cfg, &ScanBudget::for_work(1_000), now);
        assert_eq!(changed, vec![grown.clone()]);
        assert_eq!(state.samples[&grown].last(), Some(&s(now, bytes(&grown))));
        assert_eq!(
            state.samples[&same],
            vec![s(now - DAY, bytes(&same))],
            "an unchanged size adds no sample"
        );
        assert_eq!(state.verified[&same], now);
        assert_eq!(
            state.samples[&fresh].len(),
            1,
            "checked a minute ago, so not due yet"
        );
        assert!(
            verify_tracked(&mut state, &cfg, &ScanBudget::for_work(1_000), now + 60).is_empty()
        );
        fs::remove_dir_all(&root).ok();
    }

    /// Acceptance: a real write seen through the FSEvents feed re-measures only
    /// the folder it landed in.
    #[test]
    fn only_the_folder_a_real_change_touched_is_remeasured() {
        if fsevents::current_event_id() == 0 {
            eprintln!("skipping live replay: host FSEvents journal is unavailable");
            return;
        }
        let root = temp_root("live");
        let watched = root.join("watched");
        let a = watched.join("a");
        let b = watched.join("b");
        fs::create_dir_all(&a).unwrap();
        fs::create_dir_all(&b).unwrap();
        let cfg = GrowthConfig {
            roots: vec![WatchRoot {
                path: watched.clone(),
                depth: 1,
                world_writable: false,
            }],
            home: root.clone(),
            excludes: vec![],
            // Outside the watched tree, so saving state is not itself a change.
            state_file: root.join("growth.json"),
            max_entries_per_folder: FOLDER_MAX_ENTRIES,
        };
        let budget = || {
            ScanBudget::for_duration(
                Duration::from_secs(10),
                100_000,
                scanner::ScanParallelism::Serial,
            )
        };
        // A tick whose replay misses its timeout rescans every tracked folder
        // and moves the cursor to the journal head, by design. A busy
        // fseventsd can do that to the very tick this test waits on, so such
        // a tick is undone (as if killed before saving) and retried.
        let finished_tick = || {
            let deadline = std::time::Instant::now() + fsevents::tests::JOURNAL_WAIT;
            let mut unfinished = 0;
            loop {
                let saved = fs::read(&cfg.state_file).unwrap();
                let out = tick(&cfg, &budget(), chrono::Utc::now().timestamp()).unwrap();
                if out.replay_complete {
                    return out;
                }
                fs::write(&cfg.state_file, saved).unwrap();
                unfinished += 1;
                assert!(
                    std::time::Instant::now() < deadline,
                    "no replay finished ({unfinished} timed out)"
                );
                std::thread::sleep(Duration::from_millis(500));
            }
        };
        let tick_until = |want: &dyn Fn(&GrowthOutcome) -> bool| {
            let deadline = std::time::Instant::now() + fsevents::tests::JOURNAL_WAIT;
            loop {
                let out = finished_tick();
                if want(&out) || std::time::Instant::now() >= deadline {
                    return out;
                }
                std::thread::sleep(Duration::from_millis(500));
            }
        };

        let first = tick(&cfg, &budget(), chrono::Utc::now().timestamp()).unwrap();
        assert!(first.started);
        fs::write(a.join("1.bin"), vec![0u8; 4096]).unwrap();
        fs::write(b.join("1.bin"), vec![0u8; 4096]).unwrap();
        let out = tick_until(&|o| o.measured.contains(&b));
        assert!(
            out.measured.contains(&b),
            "b's write never arrived: {out:?}"
        );
        // Drain any trailing journal entries for b before the real check.
        finished_tick();

        fs::write(a.join("2.bin"), vec![0u8; 8192]).unwrap();
        let out = tick_until(&|o| !o.measured.is_empty());
        assert_eq!(out.measured, vec![a.clone()], "only a/ changed");
        let state = load_state(&cfg.state_file).unwrap();
        assert!(state.samples.contains_key(&b), "b keeps its earlier sample");
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn replay_gap_counts_missing_and_old_cursors_as_too_old() {
        assert!(replay_gap_exceeded(None, 10));
        assert!(!replay_gap_exceeded(Some(10), 10 + MAX_REPLAY_GAP_SECS));
        assert!(replay_gap_exceeded(Some(10), 11 + MAX_REPLAY_GAP_SECS));
        // A clock that moved backwards is not a gap.
        assert!(!replay_gap_exceeded(Some(100), 50));
    }

    /// A cursor from days ago must not make fseventsd read back days of
    /// history: the tick jumps to the head and re-measures tracked folders.
    #[test]
    fn old_cursor_jumps_to_the_head_instead_of_replaying_history() {
        let home = temp_root("old-cursor");
        let a = home.join(".hermes/a");
        fs::create_dir_all(&a).unwrap();
        let mut cfg = GrowthConfig::for_home(&home, &home.join(".diskspace"));
        cfg.roots.retain(|root| root.path == home);
        let now = chrono::Utc::now().timestamp();
        save_state(
            &cfg.state_file,
            &GrowthState {
                last_event_id: Some(1),
                last_replay_at: Some(now - 3 * DAY),
                samples: [(a.clone(), vec![s(now - 3 * DAY, 0)])].into(),
                ..Default::default()
            },
        )
        .unwrap();
        let head = fsevents::current_event_id();

        let started = std::time::Instant::now();
        let out = tick(&cfg, &ScanBudget::for_work(1_000), now).unwrap();
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "an old cursor must not trigger a long replay"
        );
        assert!(!out.replay_complete);
        assert!(out.measured.contains(&a), "{out:?}");
        let saved = load_state(&cfg.state_file).unwrap();
        assert!(saved.last_event_id.unwrap() >= head);
        assert_eq!(saved.last_replay_at, Some(now));
        fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn eviction_keeps_the_biggest_baselines_when_too_many_folders_have_no_rate() {
        let now = 10 * DAY;
        let mut state = GrowthState::default();
        for i in 0..=MAX_TRACKED_FOLDERS as u64 {
            state
                .samples
                .insert(PathBuf::from(format!("/f{i}")), vec![s(now, i)]);
        }
        prune(&mut state, now);
        assert_eq!(state.samples.len(), MAX_TRACKED_FOLDERS);
        assert!(
            !state.samples.contains_key(Path::new("/f0")),
            "smallest goes"
        );
        assert!(state
            .samples
            .contains_key(Path::new(&format!("/f{MAX_TRACKED_FOLDERS}"))));
    }

    /// Acceptance: a rescan that runs out of budget saves what it listed and
    /// measured, reports `partial`, and the next tick carries on from there
    /// instead of failing or starting over.
    #[test]
    fn a_budget_hit_saves_partial_rescan_progress_and_the_next_tick_resumes() {
        if fsevents::current_event_id() == 0 {
            eprintln!("skipping live replay: host FSEvents journal is unavailable");
            return;
        }
        let home = temp_root("resume");
        let mut folders = Vec::new();
        for d in 0..5 {
            for f in 0..3 {
                let folder = home.join(format!("d{d}/f{f}"));
                fs::create_dir_all(&folder).unwrap();
                fs::write(folder.join("x.bin"), vec![0u8; 4096]).unwrap();
                folders.push(folder);
            }
        }
        let mut cfg = GrowthConfig::for_home(&home, &home.join(".diskspace"));
        cfg.roots.retain(|root| root.path == home);
        let t1 = chrono::Utc::now().timestamp();

        // Listing the whole tree costs about 27 units and each folder 2, so 40
        // lists everything and measures only some of it.
        let first = tick(&cfg, &ScanBudget::for_work(40), t1).unwrap();
        assert!(
            first.started && first.rescanning && first.partial,
            "{first:?}"
        );
        let saved = load_state(&cfg.state_file).unwrap();
        let measured_first: Vec<PathBuf> = saved.samples.keys().cloned().collect();
        assert!(
            !measured_first.is_empty() && measured_first.len() < folders.len(),
            "tick 1 measured {measured_first:?}"
        );
        assert!(
            !saved.pending.is_empty() || !saved.frontier.is_empty(),
            "the unfinished part of the rescan was saved"
        );
        assert_eq!(saved.rescan_started_at, Some(t1));

        let t2 = t1 + 300;
        let budget = ScanBudget::for_duration(
            Duration::from_secs(30),
            100_000,
            scanner::ScanParallelism::Serial,
        );
        let second = tick(&cfg, &budget, t2).unwrap();
        assert!(!second.partial && !second.rescanning, "{second:?}");
        let saved = load_state(&cfg.state_file).unwrap();
        assert_eq!(saved.rescan_finished_at, Some(t2));
        let tracked: Vec<&PathBuf> = saved.samples.keys().collect();
        assert_eq!(tracked, folders.iter().collect::<Vec<_>>());
        for folder in &measured_first {
            assert_eq!(
                saved.samples[folder][0].at_unix,
                t1,
                "{} kept its first-tick baseline",
                folder.display()
            );
        }
        fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn stale_cursor_persists_unmeasured_folders_when_work_runs_out() {
        let home = temp_root("stale");
        let a = home.join(".hermes/a");
        let b = home.join(".hermes/b");
        fs::create_dir_all(&a).unwrap();
        fs::create_dir_all(&b).unwrap();
        let mut cfg = GrowthConfig::for_home(&home, &home.join(".diskspace"));
        cfg.roots.retain(|root| root.path == home);
        save_state(
            &cfg.state_file,
            &GrowthState {
                last_event_id: Some(u64::MAX),
                samples: [(a.clone(), vec![s(0, 0)]), (b.clone(), vec![s(0, 0)])].into(),
                ..Default::default()
            },
        )
        .unwrap();

        let first = tick(&cfg, &ScanBudget::for_work(1), 1).unwrap();
        assert!(!first.replay_complete);
        assert_eq!(first.measured, [a]);
        let persisted = load_state(&cfg.state_file).unwrap();
        assert!(persisted.last_event_id.unwrap() < u64::MAX);
        assert_eq!(persisted.pending, [b.clone()].into());

        // The persisted retry queue can drain independently of journal input.
        let mut reloaded = persisted;
        let resumed = measure_pending(&mut reloaded, &cfg, &ScanBudget::for_work(10), 2);
        assert_eq!(resumed, [b]);
        assert!(reloaded.pending.is_empty());
        fs::remove_dir_all(&home).unwrap();
    }
}
