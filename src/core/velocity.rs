//! Per-folder growth velocity from change-driven measurements.
//!
//! FSEvents tells us WHICH paths changed, not how big they are. This module
//! does the arithmetic that turns those changed paths into a short list of
//! folders, and turns repeated size samples of those folders into bytes/day,
//! so the fastest growers can be reported before the disk goes critical.
//! It has no I/O, so it can be tested without a live event stream.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

/// Reduce one changed path to the watched folder it belongs to.
///
/// `depth` is how many path components below `root` define a folder
/// (for example depth 2 maps `root/.cache/uv/x` to `root/.cache/uv`).
/// Paths outside `root`, or shallower than `depth`, map to their own parent
/// so nothing is silently dropped.
pub fn folder_for_change(root: &Path, changed: &Path, depth: usize) -> Option<PathBuf> {
    let rel = changed.strip_prefix(root).ok()?;
    let parts: Vec<_> = rel
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s),
            _ => None,
        })
        .collect();
    if parts.is_empty() {
        return None;
    }
    let keep = depth.min(parts.len());
    let mut out = root.to_path_buf();
    for p in &parts[..keep] {
        out.push(p);
    }
    Some(out)
}

/// One size measurement of one folder at one moment (unix seconds).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Sample {
    pub at_unix: i64,
    pub bytes: u64,
}

/// Bytes per day between the oldest and newest sample, or None if there is
/// not enough history to say anything (fewer than two samples, or no time
/// elapsed). Negative values mean the folder shrank.
pub fn bytes_per_day(samples: &[Sample]) -> Option<f64> {
    if samples.len() < 2 {
        return None;
    }
    let first = samples.iter().min_by_key(|s| s.at_unix)?;
    let last = samples.iter().max_by_key(|s| s.at_unix)?;
    let secs = last.at_unix - first.at_unix;
    if secs <= 0 {
        return None;
    }
    let delta = last.bytes as f64 - first.bytes as f64;
    Some(delta / (secs as f64 / 86_400.0))
}

/// A folder ranked by how fast it is growing.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Grower {
    pub path: PathBuf,
    pub bytes_now: u64,
    pub bytes_per_day: f64,
}

/// The growth recorder's state file in the data dir. Its `samples` map (folder
/// to size history, oldest first) is what `trend` ranks.
pub const GROWTH_STATE_FILE: &str = "growth.json";

/// What one watch growth tick did. Plain data, so the watch can report it on
/// every platform even though only macOS has the FSEvents feed behind it.
#[derive(Debug, Default, Serialize)]
pub struct GrowthOutcome {
    /// First tick: the cursor was just set, so there is nothing to compare yet.
    pub started: bool,
    /// Folders re-measured this tick.
    pub measured: Vec<PathBuf>,
    /// Folders still waiting for budget.
    pub pending: usize,
    /// Directories a rescan still has to list.
    pub frontier: usize,
    /// A rescan (lost or stale cursor) is under way.
    pub rescanning: bool,
    /// The budget ran out with work left; it was saved and resumes next tick.
    pub partial: bool,
    /// The journal replay finished; when false, changes may have been skipped
    /// and only already-tracked folders were re-measured.
    pub replay_complete: bool,
    pub top: Vec<Grower>,
}

/// Rank folders by growth rate, fastest first, keeping only those that grew.
/// Folders with too little history are left out rather than guessed at.
pub fn top_growers(history: &BTreeMap<PathBuf, Vec<Sample>>, limit: usize) -> Vec<Grower> {
    let mut out: Vec<Grower> = history
        .iter()
        .filter_map(|(path, samples)| {
            let rate = bytes_per_day(samples)?;
            if rate <= 0.0 {
                return None;
            }
            let bytes_now = samples.iter().max_by_key(|s| s.at_unix)?.bytes;
            Some(Grower {
                path: path.clone(),
                bytes_now,
                bytes_per_day: rate,
            })
        })
        .collect();
    out.sort_by(|a, b| {
        b.bytes_per_day
            .partial_cmp(&a.bytes_per_day)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    out.truncate(limit);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(at: i64, bytes: u64) -> Sample {
        Sample { at_unix: at, bytes }
    }

    #[test]
    fn change_maps_to_folder_at_requested_depth() {
        let root = Path::new("/Users/t");
        let got = folder_for_change(root, Path::new("/Users/t/.cache/uv/wheel/x.whl"), 2);
        assert_eq!(got, Some(PathBuf::from("/Users/t/.cache/uv")));
    }

    #[test]
    fn shallow_change_keeps_itself_and_root_is_ignored() {
        let root = Path::new("/Users/t");
        assert_eq!(
            folder_for_change(root, Path::new("/Users/t/.npm"), 2),
            Some(PathBuf::from("/Users/t/.npm"))
        );
        assert_eq!(folder_for_change(root, root, 2), None);
    }

    #[test]
    fn rate_is_bytes_per_day_across_window() {
        let day = 86_400;
        let rate = bytes_per_day(&[s(0, 1_000), s(2 * day, 5_000)]).unwrap();
        assert!((rate - 2_000.0).abs() < 1e-6);
    }

    #[test]
    fn insufficient_history_gives_no_rate() {
        assert_eq!(bytes_per_day(&[s(0, 1_000)]), None);
        assert_eq!(bytes_per_day(&[s(5, 1), s(5, 9)]), None);
    }

    #[test]
    fn growers_are_ranked_fastest_first_and_shrinkers_excluded() {
        let day = 86_400;
        let mut h = BTreeMap::new();
        h.insert(PathBuf::from("/a"), vec![s(0, 0), s(day, 100)]);
        h.insert(PathBuf::from("/b"), vec![s(0, 0), s(day, 900)]);
        h.insert(PathBuf::from("/c"), vec![s(0, 500), s(day, 100)]);
        let top = top_growers(&h, 5);
        let names: Vec<_> = top.iter().map(|g| g.path.clone()).collect();
        assert_eq!(names, vec![PathBuf::from("/b"), PathBuf::from("/a")]);
    }
}
