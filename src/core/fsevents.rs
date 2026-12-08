//! macOS FSEvents change feed for `diskspace watch`.
//!
//! The watch is a short-lived launchd tick, not a daemon, so it reads the
//! FSEvents journal by history replay: each tick asks fseventsd for every change
//! since the last event id it saw, stops when fseventsd reports the end of
//! history, and hands back the id to resume from on the next tick. Nothing here
//! opens a file or reads a size; it only learns which paths changed.

use anyhow::{bail, Result};
use fsevent_sys as fse;
use fsevent_sys::core_foundation as cf;
use std::ffi::{c_void, CStr, CString};
use std::os::raw::c_char;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const LOST_HISTORY: u32 = fse::kFSEventStreamEventFlagUserDropped
    | fse::kFSEventStreamEventFlagKernelDropped
    | fse::kFSEventStreamEventFlagEventIdsWrapped
    | fse::kFSEventStreamEventFlagRootChanged;

/// One thing the journal says changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    /// A file or directory at this path was created, written, renamed or removed.
    Path { path: PathBuf, is_dir: bool },
    /// fseventsd coalesced the events beneath this path, so anything under it
    /// may have changed.
    RescanUnder(PathBuf),
    /// Events were dropped or event ids wrapped, so anything may have changed.
    RescanAll,
}

/// Outcome of one history replay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Replay {
    /// Event id to pass as `since` next time. On lost history, skip at least to
    /// the head captured at the start (or reset to it for a foreign cursor).
    /// The sink gets a [`Change::RescanAll`] to cover what was skipped.
    pub resume_from: u64,
    /// fseventsd reported the end of history without dropping events.
    pub complete: bool,
}

/// Map one raw journal entry to a [`Change`], or `None` for entries that carry
/// no size signal (the end-of-history marker, mount and unmount notices).
pub fn classify(path: &Path, flags: u32) -> Option<Change> {
    if flags & LOST_HISTORY != 0 {
        return Some(Change::RescanAll);
    }
    if flags
        & (fse::kFSEventStreamEventFlagHistoryDone
            | fse::kFSEventStreamEventFlagMount
            | fse::kFSEventStreamEventFlagUnmount)
        != 0
    {
        return None;
    }
    if flags & fse::kFSEventStreamEventFlagMustScanSubDirs != 0 {
        return Some(Change::RescanUnder(path.to_path_buf()));
    }
    // File-level streams flag each item's type. An entry with no type flag is a
    // directory-level notice, which also means "something in this directory".
    let is_dir = flags & fse::kFSEventStreamEventFlagItemIsDir != 0
        || flags
            & (fse::kFSEventStreamEventFlagItemIsFile | fse::kFSEventStreamEventFlagItemIsSymlink)
            == 0;
    Some(Change::Path {
        path: path.to_path_buf(),
        is_dir,
    })
}

/// The newest event id fseventsd has issued system-wide.
pub fn current_event_id() -> u64 {
    // SAFETY: no arguments; reads a counter from fseventsd.
    unsafe { fse::FSEventsGetCurrentEventId() }
}

#[link(name = "CoreFoundation", kind = "framework")]
extern "C" {
    // Not exported by fsevent-sys 4.x; needed to run the loop with a timeout.
    fn CFRunLoopRunInMode(
        mode: cf::CFStringRef,
        seconds: cf::CFTimeInterval,
        return_after_source_handled: cf::Boolean,
    ) -> i32;
}

/// Callback state. Lives on `replay_since`'s stack for the whole stream life.
struct Collector<'a> {
    sink: &'a mut dyn FnMut(Change),
    /// fseventsd drops events beneath an exclusion path but still reports the
    /// excluded directory itself, so the callback filters both.
    excludes: &'a [PathBuf],
    history_done: bool,
    dropped: bool,
    /// Highest id among history entries delivered (the end marker excluded).
    last_history_id: u64,
    panicked: bool,
}

extern "C" fn on_events(
    _stream: fse::FSEventStreamRef,
    info: *mut c_void,
    count: usize,
    paths: *mut c_void,
    flags: *const fse::FSEventStreamEventFlags,
    ids: *const fse::FSEventStreamEventId,
) {
    // SAFETY: `info` is the `Collector` registered in `replay_since`, which
    // outlives the stream; fseventsd passes `count` C-string paths, flags and
    // ids (no kFSEventStreamCreateFlagUseCFTypes).
    let collector = unsafe { &mut *(info as *mut Collector) };
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe {
        let paths = paths as *const *const c_char;
        for i in 0..count {
            if collector.history_done {
                // Live events after the end of history are left for the next
                // replay, which starts at `last_history_id`.
                break;
            }
            let flag = *flags.add(i);
            if flag & LOST_HISTORY != 0 {
                collector.dropped = true;
            }
            if flag & fse::kFSEventStreamEventFlagHistoryDone != 0 {
                collector.history_done = true;
                continue;
            }
            collector.last_history_id = collector.last_history_id.max(*ids.add(i));
            if flag & LOST_HISTORY != 0 {
                continue;
            }
            let raw = CStr::from_ptr(*paths.add(i)).to_bytes();
            let path = PathBuf::from(std::ffi::OsString::from_vec(raw.to_vec()));
            if collector.excludes.iter().any(|e| path.starts_with(e)) {
                continue;
            }
            if let Some(change) = classify(&path, flag) {
                (collector.sink)(change);
            }
        }
    }));
    if outcome.is_err() {
        collector.panicked = true;
    }
    if collector.history_done || collector.panicked {
        // SAFETY: called on the thread whose run loop drives this stream.
        unsafe { cf::CFRunLoopStop(cf::CFRunLoopGetCurrent()) };
    }
}

/// A CFArray of CFStrings, released on drop.
struct CfPathArray(cf::CFMutableArrayRef);

impl CfPathArray {
    fn new(paths: &[PathBuf]) -> Result<Self> {
        // SAFETY: plain CoreFoundation constructors; every created string is
        // retained by the array and released here, the array on drop.
        unsafe {
            let array = Self(cf::CFArrayCreateMutable(
                cf::kCFAllocatorDefault,
                0,
                &cf::kCFTypeArrayCallBacks,
            ));
            if array.0.is_null() {
                bail!("FSEvents: could not allocate a path array");
            }
            for p in paths {
                let c = CString::new(p.as_os_str().as_bytes())?;
                let s = cf::CFStringCreateWithCString(
                    cf::kCFAllocatorDefault,
                    c.as_ptr(),
                    cf::kCFStringEncodingUTF8,
                );
                if s.is_null() {
                    bail!("FSEvents: path is not valid UTF-8: {}", p.display());
                }
                cf::CFArrayAppendValue(array.0, s);
                cf::CFRelease(s);
            }
            Ok(array)
        }
    }
}

impl Drop for CfPathArray {
    fn drop(&mut self) {
        // SAFETY: created non-null by `new`, released exactly once.
        unsafe { cf::CFRelease(self.0) }
    }
}

/// Replay every change under `roots` (minus `excludes`) since event id `since`,
/// feeding each to `sink`, until fseventsd reports the end of history or
/// `timeout` passes.
pub fn replay_since(
    roots: &[PathBuf],
    excludes: &[PathBuf],
    since: u64,
    timeout: Duration,
    sink: &mut dyn FnMut(Change),
) -> Result<Replay> {
    let head = current_event_id();
    if since > head {
        // A cursor from another machine or a reset journal: nothing to replay.
        sink(Change::RescanAll);
        return Ok(Replay {
            resume_from: head,
            complete: false,
        });
    }
    let watch = CfPathArray::new(roots)?;
    let exclude = CfPathArray::new(excludes)?;
    let mut collector = Collector {
        sink,
        excludes,
        history_done: false,
        dropped: false,
        last_history_id: since,
        panicked: false,
    };
    // The callback mutates the collector through this pointer, so after this
    // point it is only ever read through the same pointer.
    let collector: *mut Collector = &mut collector;
    let context = fse::FSEventStreamContext {
        version: 0,
        info: collector as *mut c_void,
        retain: None,
        release: None,
        copy_description: None,
    };

    // SAFETY: `collector` and `context` outlive the stream, which is stopped,
    // invalidated and released before this block ends on every path.
    unsafe {
        let stream = fse::FSEventStreamCreate(
            cf::kCFAllocatorDefault,
            on_events,
            &context,
            watch.0,
            since,
            0.0,
            fse::kFSEventStreamCreateFlagNoDefer | fse::kFSEventStreamCreateFlagFileEvents,
        );
        if stream.is_null() {
            bail!("FSEvents: could not create a stream");
        }
        if !excludes.is_empty() && fse::FSEventStreamSetExclusionPaths(stream, exclude.0) == 0 {
            fse::FSEventStreamRelease(stream);
            bail!("FSEvents: could not set exclusion paths");
        }
        fse::FSEventStreamScheduleWithRunLoop(
            stream,
            cf::CFRunLoopGetCurrent(),
            cf::kCFRunLoopDefaultMode,
        );
        let started = fse::FSEventStreamStart(stream) != 0;
        if started {
            let deadline = Instant::now() + timeout;
            // `loop`, not `while`: the flags change inside the FFI call, which
            // clippy's immutable-condition lint cannot see.
            loop {
                let state = &*collector;
                let left = deadline.saturating_duration_since(Instant::now());
                if state.history_done || state.panicked || left.is_zero() {
                    break;
                }
                CFRunLoopRunInMode(cf::kCFRunLoopDefaultMode, left.as_secs_f64(), 0);
            }
            fse::FSEventStreamStop(stream);
        }
        fse::FSEventStreamInvalidate(stream);
        fse::FSEventStreamRelease(stream);
        if !started {
            bail!("FSEvents: could not start the stream");
        }
    }
    // SAFETY: the stream is released, so nothing else touches the collector.
    let collector = unsafe { &mut *collector };
    if collector.panicked {
        bail!("FSEvents: change handler panicked");
    }
    let complete = collector.history_done && !collector.dropped;
    if !complete {
        (collector.sink)(Change::RescanAll);
    }
    Ok(Replay {
        resume_from: if complete {
            collector.last_history_id
        } else {
            head.max(collector.last_history_id)
        },
        complete,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::fs;

    fn journal_available() -> bool {
        let available = current_event_id() != 0;
        if !available {
            eprintln!("skipping live replay: host FSEvents journal is unavailable");
        }
        available
    }

    #[test]
    fn dropped_or_coalesced_events_ask_for_a_rescan() {
        let p = Path::new("/Users/t/.cache");
        assert_eq!(
            classify(p, fse::kFSEventStreamEventFlagKernelDropped),
            Some(Change::RescanAll)
        );
        assert_eq!(
            classify(p, fse::kFSEventStreamEventFlagMustScanSubDirs),
            Some(Change::RescanUnder(p.to_path_buf()))
        );
    }

    #[test]
    fn item_events_carry_the_path_and_history_marker_is_skipped() {
        let p = Path::new("/Users/t/.cache/uv/x.whl");
        assert_eq!(
            classify(
                p,
                fse::kFSEventStreamEventFlagItemCreated | fse::kFSEventStreamEventFlagItemIsFile
            ),
            Some(Change::Path {
                path: p.to_path_buf(),
                is_dir: false
            })
        );
        assert_eq!(classify(p, fse::kFSEventStreamEventFlagHistoryDone), None);
    }

    /// A real, canonical (symlink-free) temp root: fseventsd reports real paths,
    /// and `/var` is a symlink to `/private/var` on macOS.
    fn temp_root(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "diskspace-fsevents-{}-{}-{}",
            tag,
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        fs::create_dir_all(&p).unwrap();
        p.canonicalize().unwrap()
    }

    /// How long a live test waits for fseventsd to journal its write. A write
    /// reaches the history replay only once fseventsd has logged it; under
    /// load (a build, a large sync) that has taken over a minute.
    pub(crate) const JOURNAL_WAIT: Duration = Duration::from_secs(180);

    /// Replay from `since` until a finished replay shows `want`, or
    /// `JOURNAL_WAIT` passes. A busy fseventsd can miss the per-replay timeout;
    /// such a replay only asks for a rescan, so it is retried, and the replay
    /// handed back must have finished.
    fn replay_until(
        root: &Path,
        excludes: &[PathBuf],
        since: u64,
        want: impl Fn(&[Change]) -> bool,
    ) -> (Replay, Vec<Change>) {
        let deadline = Instant::now() + JOURNAL_WAIT;
        let mut unfinished = 0;
        loop {
            let mut seen = Vec::new();
            let replay = replay_since(
                &[root.to_path_buf()],
                excludes,
                since,
                Duration::from_secs(5),
                &mut |c| seen.push(c),
            )
            .unwrap();
            assert!(replay.resume_from >= since, "cursor never moves backwards");
            unfinished += usize::from(!replay.complete);
            if (replay.complete && want(&seen)) || Instant::now() >= deadline {
                assert!(
                    replay.complete,
                    "history replay must finish ({unfinished} replays timed out)"
                );
                return (replay, seen);
            }
            std::thread::sleep(Duration::from_millis(500));
        }
    }

    fn touched(seen: &[Change], under: &Path) -> bool {
        seen.iter().any(|c| match c {
            Change::Path { path, .. } | Change::RescanUnder(path) => path.starts_with(under),
            Change::RescanAll => false,
        })
    }

    #[test]
    fn replay_reports_a_real_write_under_the_root_and_skips_excluded_paths() {
        if !journal_available() {
            return;
        }
        let root = temp_root("replay");
        let kept = root.join("kept");
        let excluded = root.join("excluded");
        fs::create_dir_all(&kept).unwrap();
        fs::create_dir_all(&excluded).unwrap();
        let since = current_event_id();

        fs::write(excluded.join("secret.bin"), vec![0u8; 4096]).unwrap();
        fs::write(kept.join("grow.bin"), vec![0u8; 4096]).unwrap();

        let (_, seen) = replay_until(&root, std::slice::from_ref(&excluded), since, |s| {
            touched(s, &kept)
        });
        assert!(
            touched(&seen, &kept),
            "write under kept/ not reported: {seen:?}"
        );
        assert!(
            !touched(&seen, &excluded),
            "excluded subtree leaked into the feed: {seen:?}"
        );
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn timed_out_replay_jumps_to_the_journal_head_and_asks_for_a_rescan() {
        if !journal_available() {
            return;
        }
        let root = temp_root("timeout");
        let since = current_event_id();
        fs::write(root.join("x.bin"), b"x").unwrap();
        for _ in 0..50 {
            if current_event_id() > since {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let mut seen = Vec::new();
        let replay = replay_since(
            std::slice::from_ref(&root),
            &[],
            since,
            Duration::ZERO,
            &mut |c| seen.push(c),
        )
        .unwrap();
        assert!(!replay.complete);
        assert!(
            replay.resume_from > since,
            "a timeout must not pin the cursor"
        );
        assert!(seen.contains(&Change::RescanAll), "{seen:?}");
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn cursor_ahead_of_the_journal_resets_to_the_head_and_asks_for_a_rescan() {
        let root = temp_root("foreign");
        let mut seen = Vec::new();
        let replay = replay_since(
            std::slice::from_ref(&root),
            &[],
            u64::MAX - 1,
            Duration::from_secs(1),
            &mut |c| seen.push(c),
        )
        .unwrap();
        assert!(replay.resume_from <= current_event_id());
        assert!(seen.contains(&Change::RescanAll), "{seen:?}");
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn resuming_from_the_returned_cursor_does_not_replay_old_changes() {
        if !journal_available() {
            return;
        }
        let root = temp_root("resume");
        let since = current_event_id();
        fs::write(root.join("first.bin"), b"x").unwrap();
        let first = root.join("first.bin");
        let (replay, seen) = replay_until(&root, &[], since, |s| touched(s, &first));
        let (_, again) = replay_until(&root, &[], replay.resume_from, |_| true);
        assert!(touched(&seen, &first));
        assert!(
            !touched(&again, &first),
            "change before the cursor was replayed again: {again:?}"
        );
        fs::remove_dir_all(&root).ok();
    }
}
