//! Change-driven folder growth for `diskspace watch`.
//!
//! Each watch tick replays the FSEvents journal from a persisted cursor (so a
//! restarted process resumes where the last tick stopped), maps every changed
//! path to the watched folder it belongs to, re-measures only those folders,
//! and keeps a few size samples per folder so the fastest growers can be named
//! in bytes per day, hidden folders included.

use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::fsevents::{self, Change};
use super::scanner::{self, PathSize, ScanBudget};
use super::velocity::{self, Grower, GrowthOutcome, Sample};

/// How long one tick may spend replaying the journal.
const REPLAY_TIMEOUT: Duration = Duration::from_secs(15);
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
pub const TOP_GROWERS: usize = 3;

/// A tree whose folders sit `depth` path components below `path`.
#[derive(Debug, Clone)]
pub struct WatchRoot {
    pub path: PathBuf,
    pub depth: usize,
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
    /// `/private/tmp/<item>`; app containers excluded (TCC prompt).
    pub fn for_home(home: &Path) -> Self {
        Self {
            roots: vec![
                WatchRoot {
                    path: home.join("Library"),
                    depth: 2,
                },
                WatchRoot {
                    path: home.to_path_buf(),
                    depth: 2,
                },
                WatchRoot {
                    path: PathBuf::from("/private/tmp"),
                    depth: 1,
                },
            ],
            home: home.to_path_buf(),
            excludes: scanner::appdata_excludes(home).to_vec(),
            state_file: home.join(".diskspace").join("growth.json"),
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
    /// Folders changed but not yet re-measured (the budget ran out).
    #[serde(default)]
    pub pending: BTreeSet<PathBuf>,
    /// Folders too large to measure whole; their children are measured instead.
    #[serde(default)]
    pub splits: BTreeSet<PathBuf>,
    /// Size history per folder, oldest first.
    #[serde(default)]
    pub samples: BTreeMap<PathBuf, Vec<Sample>>,
}

/// Load the state, treating a missing or unreadable file as a fresh start.
pub fn load_state(path: &Path) -> GrowthState {
    fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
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
/// there is no earlier point to compare against. An incomplete replay leaves the
/// cursor alone so the next tick retries it.
pub fn poll_changes(
    cursor: &mut Option<u64>,
    roots: &[PathBuf],
    excludes: &[PathBuf],
    sink: &mut dyn FnMut(Change),
) -> Result<()> {
    let Some(since) = *cursor else {
        *cursor = Some(fsevents::current_event_id());
        return Ok(());
    };
    let replay = fsevents::replay_since(roots, excludes, since, REPLAY_TIMEOUT, sink)?;
    *cursor = Some(replay.resume_from);
    Ok(())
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

/// Append a sample, replacing the newest instead when it sits within
/// `SAMPLE_SPACING_SECS` of the one before it. The oldest sample (the baseline)
/// is never replaced.
pub fn record_sample(samples: &mut Vec<Sample>, sample: Sample) {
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
            let oldest = v.first()?;
            let newest = v.last()?;
            if now - oldest.at_unix < MIN_RATE_SPAN_SECS {
                return None;
            }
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

/// Drop samples older than the window, then the least recently changed folders
/// beyond the tracking cap.
fn prune(state: &mut GrowthState, now: i64) {
    let cutoff = now - WINDOW_SECS;
    for v in state.samples.values_mut() {
        v.retain(|s| s.at_unix >= cutoff);
    }
    state.samples.retain(|_, v| !v.is_empty());
    let excess = state.samples.len().saturating_sub(MAX_TRACKED_FOLDERS);
    if excess > 0 {
        let mut by_last_change: Vec<(i64, PathBuf)> = state
            .samples
            .iter()
            .map(|(p, v)| (v.last().map_or(i64::MIN, |s| s.at_unix), p.clone()))
            .collect();
        by_last_change.sort();
        for (_, p) in by_last_change.into_iter().take(excess) {
            state.samples.remove(&p);
        }
    }
}

/// Re-measure pending folders, smallest known first, until the shared budget
/// runs out. Returns the folders measured.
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
            .map_or(0, |s| s.bytes)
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
            Ok(PathSize::TooLarge) => {
                state.samples.remove(&folder);
                state.splits.insert(folder.clone());
            }
            // Shared budget spent: this folder and the rest wait for next tick.
            Err(_) if budget.is_exhausted() => break,
            // Unreadable (permissions): retrying would fail the same way.
            Err(_) => {}
        }
        state.pending.remove(&folder);
    }
    measured
}

/// One watch tick: replay changes, re-measure the folders they touched, rank.
pub fn tick(cfg: &GrowthConfig, budget: &ScanBudget, now: i64) -> Result<GrowthOutcome> {
    let mut state = load_state(&cfg.state_file);
    let started = state.last_event_id.is_none();
    {
        let GrowthState {
            last_event_id,
            pending,
            splits,
            samples,
        } = &mut state;
        poll_changes(
            last_event_id,
            &cfg.stream_roots(),
            &cfg.excludes,
            &mut |change| match change {
                Change::Path { path, is_dir } => {
                    pending.extend(folder_for(&cfg.roots, splits, &path, is_dir));
                }
                Change::RescanUnder(under) => {
                    pending.extend(samples.keys().filter(|k| k.starts_with(&under)).cloned());
                    pending.extend(folder_for(&cfg.roots, splits, &under, true));
                }
                Change::RescanAll => pending.extend(samples.keys().cloned()),
            },
        )?;
    }
    // Cursor and pending folders land together, so a tick killed while
    // measuring loses no changes.
    save_state(&cfg.state_file, &state)?;
    let measured = measure_pending(&mut state, cfg, budget, now);
    prune(&mut state, now);
    save_state(&cfg.state_file, &state)?;
    Ok(GrowthOutcome {
        started,
        measured,
        pending: state.pending.len(),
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
    fn poll_like_a_new_tick(state_file: &Path, root: &Path) -> Vec<Change> {
        let mut state = load_state(state_file);
        let mut seen = Vec::new();
        poll_changes(
            &mut state.last_event_id,
            &[root.to_path_buf()],
            &[],
            &mut |c| seen.push(c),
        )
        .unwrap();
        save_state(state_file, &state).unwrap();
        seen
    }

    #[test]
    fn restart_resumes_from_the_saved_cursor() {
        let root = temp_root("cursor");
        let watched = root.join("watched");
        fs::create_dir_all(&watched).unwrap();
        let state_file = root.join("growth.json");

        assert!(poll_like_a_new_tick(&state_file, &watched).is_empty());
        assert!(load_state(&state_file).last_event_id.is_some());

        let file = watched.join("new.bin");
        fs::write(&file, vec![0u8; 8192]).unwrap();
        let mut seen = Vec::new();
        for _ in 0..20 {
            seen = poll_like_a_new_tick(&state_file, &watched);
            if mentions(&seen, &file) {
                break;
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        assert!(mentions(&seen, &file), "restart lost the change: {seen:?}");

        let again = poll_like_a_new_tick(&state_file, &watched);
        assert!(!mentions(&again, &file), "change replayed twice: {again:?}");
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn unreadable_state_file_starts_fresh() {
        let root = temp_root("garbage");
        let state_file = root.join("growth.json");
        fs::write(&state_file, b"{not json").unwrap();
        assert!(load_state(&state_file).last_event_id.is_none());
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn changes_map_to_folders_under_the_most_specific_root() {
        let cfg = GrowthConfig::for_home(Path::new("/Users/t"));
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
        let cfg = GrowthConfig::for_home(Path::new("/Users/t"));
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
            folder_for(&cfg.roots, &splits, Path::new("/Users/t/Dropbox/Code"), true),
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
        assert!(v.len() <= 5, "three hours of 5-minute ticks kept {} samples", v.len());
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
        assert!(state.pending.is_empty());
        assert_eq!(state.samples[&root.join("untouched")], vec![s(0, 7)]);
        fs::remove_dir_all(&root).ok();
    }

    /// Acceptance: a real write seen through the FSEvents feed re-measures only
    /// the folder it landed in.
    #[test]
    fn only_the_folder_a_real_change_touched_is_remeasured() {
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
        let tick_until = |want: &dyn Fn(&GrowthOutcome) -> bool| {
            let mut out = GrowthOutcome::default();
            for _ in 0..20 {
                out = tick(&cfg, &budget(), chrono::Utc::now().timestamp()).unwrap();
                if want(&out) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(500));
            }
            out
        };

        assert!(tick(&cfg, &budget(), 0).unwrap().started);
        fs::write(a.join("1.bin"), vec![0u8; 4096]).unwrap();
        fs::write(b.join("1.bin"), vec![0u8; 4096]).unwrap();
        tick_until(&|o| o.measured.contains(&b));
        // Drain any trailing journal entries for b before the real check.
        tick(&cfg, &budget(), chrono::Utc::now().timestamp()).unwrap();

        fs::write(a.join("2.bin"), vec![0u8; 8192]).unwrap();
        let out = tick_until(&|o| !o.measured.is_empty());
        assert_eq!(out.measured, vec![a.clone()], "only a/ changed");
        let state = load_state(&cfg.state_file);
        assert!(state.samples.contains_key(&b), "b keeps its earlier sample");
        fs::remove_dir_all(&root).ok();
    }
}
