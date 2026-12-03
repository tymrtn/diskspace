//! Change-driven folder growth for `diskspace watch`.
//!
//! Each watch tick replays the FSEvents journal from a persisted cursor, so a
//! restarted process (or a reboot) resumes where the last tick stopped instead
//! of losing or re-reading changes.

use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::fsevents::{self, Change};

/// How long one tick may spend replaying the journal.
const REPLAY_TIMEOUT: Duration = Duration::from_secs(15);

/// Persisted between watch ticks at `~/.diskspace/growth.json`.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct GrowthState {
    /// FSEvents id to resume the replay from. `None` until the first tick.
    #[serde(default)]
    pub last_event_id: Option<u64>,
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

/// Feed every change since the saved cursor to `sink` and advance the cursor.
/// The first call has no cursor: it records the current journal position and
/// reports nothing, because there is no earlier point to compare against. An
/// incomplete replay leaves the cursor alone so the next tick retries it.
pub fn poll_changes(
    state: &mut GrowthState,
    roots: &[PathBuf],
    excludes: &[PathBuf],
    sink: &mut dyn FnMut(Change),
) -> Result<()> {
    let Some(since) = state.last_event_id else {
        state.last_event_id = Some(fsevents::current_event_id());
        return Ok(());
    };
    let replay = fsevents::replay_since(roots, excludes, since, REPLAY_TIMEOUT, sink)?;
    state.last_event_id = Some(replay.resume_from);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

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

    /// Poll as a fresh process would: load the cursor from disk, replay, save.
    fn poll_like_a_new_tick(state_file: &Path, root: &Path) -> Vec<Change> {
        let mut state = load_state(state_file);
        let mut seen = Vec::new();
        poll_changes(&mut state, &[root.to_path_buf()], &[], &mut |c| seen.push(c)).unwrap();
        save_state(state_file, &state).unwrap();
        seen
    }

    fn mentions(seen: &[Change], p: &Path) -> bool {
        seen.iter()
            .any(|c| matches!(c, Change::Path { path, .. } if path == p))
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
}
