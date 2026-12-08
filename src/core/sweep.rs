//! Streaming, incremental sweep of cache and temporary roots, built for agents.
//!
//! Each direct child of a root is one item. Worker threads walk items in
//! parallel and hand each finished item to the caller at once, so the first
//! findings arrive long before the walk ends. Per-directory listings persist in
//! `~/.diskspace/sweep-cache.json`. A later run reuses a directory's listing
//! while its inode and mtime are unchanged, the change feed did not mark it,
//! and the listing is under a day old; every other directory is read again.
//! Sizes are allocated blocks, not apparent size.

use anyhow::{Context as _, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::OsStr;
use std::fs;
use std::io::Read;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Mutex};

use super::safety;
use super::scanner::ScanBudget;

/// Version of the NDJSON records `diskspace sweep --json` prints.
pub const SCHEMA: u32 = 1;
const CACHE_SCHEMA: u32 = 1;
/// Untouched (atime, mtime and ctime) for at least this long before an item
/// can be called safe, matching `diskspace tmp`.
pub const MIN_AGE_SECS: i64 = 3 * 86_400;
/// A file that grows in place leaves its directory's mtime alone, so a cached
/// listing is trusted for at most this long even when nothing marked it.
const LISTING_MAX_AGE_SECS: i64 = 86_400;
const MAX_WORKERS: usize = 8;

/// Each walked item's path, whether its walk finished, and its fresh listings.
type Walked = Vec<(PathBuf, bool, Vec<(String, Listing)>)>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Worktree,
    Cache,
    Tmp,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Safety {
    Safe,
    Review,
    Keep,
}

/// One item under a root, as streamed to the caller.
#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub path: String,
    /// Allocated bytes (blocks on disk), not apparent size.
    pub bytes: u64,
    pub kind: Kind,
    /// Seconds since anything in the item was last read, written or changed.
    pub age_seconds: Option<i64>,
    pub safety: Safety,
    pub safe: bool,
    pub reason: String,
    /// False when the walk stopped inside this item: `bytes` is a lower bound.
    pub complete: bool,
    pub files: u64,
    #[serde(skip)]
    pub fs_path: PathBuf,
    /// (device, inode) at sweep time, so removal can tell the item was swapped.
    #[serde(skip)]
    pub identity: (u64, u64),
}

/// Something found inside an item that rules out calling it safe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Flag {
    /// Another volume is mounted here (empty: the item itself). A recursive
    /// removal would cross into it, so the walk never enters it.
    Mount(String),
    /// Named or shaped like a database, model, credential, lock, socket or
    /// agent session.
    Protected(String),
    /// Owned by another user.
    Foreign(String),
}

impl Flag {
    fn rank(&self) -> u8 {
        match self {
            Flag::Mount(_) => 3,
            Flag::Protected(_) => 2,
            Flag::Foreign(_) => 1,
        }
    }

    fn within(&self, dir: &Path, item: &Path) -> Flag {
        let rel = |name: &str| {
            dir.strip_prefix(item)
                .unwrap_or(Path::new(""))
                .join(name)
                .to_string_lossy()
                .into_owned()
        };
        match self {
            Flag::Mount(n) => Flag::Mount(rel(n)),
            Flag::Protected(n) => Flag::Protected(rel(n)),
            Flag::Foreign(n) => Flag::Foreign(rel(n)),
        }
    }
}

fn raise(slot: &mut Option<Flag>, flag: Flag) {
    if slot.as_ref().is_none_or(|f| flag.rank() > f.rank()) {
        *slot = Some(flag);
    }
}

/// One directory's own entries, as last read from disk.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Listing {
    dev: u64,
    ino: u64,
    mtime: (i64, i64),
    read_at: i64,
    bytes: u64,
    files: u64,
    /// Newest atime, mtime or ctime among the files listed here.
    newest: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    flag: Option<Flag>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    git: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    subdirs: Vec<String>,
}

/// Persisted between runs at `~/.diskspace/sweep-cache.json`.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Cache {
    schema: u32,
    /// FSEvents id the next run replays from.
    #[serde(default)]
    pub last_event_id: Option<u64>,
    #[serde(default)]
    dirs: BTreeMap<String, Listing>,
}

impl Cache {
    /// A missing file is a cold start; a corrupt or older one is an error the
    /// caller reports, never a silent reset.
    pub fn load(path: &Path) -> Result<Self> {
        let bytes = match fs::read(path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
        };
        let cache: Self = serde_json::from_slice(&bytes)
            .with_context(|| format!("corrupt sweep cache {}", path.display()))?;
        anyhow::ensure!(
            cache.schema == CACHE_SCHEMA,
            "sweep cache {} has schema {}, expected {CACHE_SCHEMA}",
            path.display(),
            cache.schema
        );
        Ok(cache)
    }

    /// Atomic replace (temp file + rename), so a killed run never leaves a
    /// torn cache behind.
    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir)?;
        }
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, serde_json::to_vec(self)?)?;
        fs::rename(&tmp, path)?;
        Ok(())
    }

    pub fn is_empty(&self) -> bool {
        self.dirs.is_empty()
    }

    fn subtree<'a>(&'a self, item: &str) -> impl Iterator<Item = (&'a String, &'a Listing)> {
        // Every descendant key starts with "<item>/"; '0' sorts right after '/'.
        self.dirs
            .get_key_value(item)
            .into_iter()
            .chain(self.dirs.range(format!("{item}/")..format!("{item}0")))
    }
}

/// Directories the change feed says changed since the cached listings.
#[derive(Debug, Default)]
pub struct Dirty {
    pub dirs: HashSet<PathBuf>,
    /// Everything at or under these paths.
    pub under: Vec<PathBuf>,
}

impl Dirty {
    fn contains(&self, dir: &Path) -> bool {
        self.dirs.contains(dir) || self.under.iter().any(|u| dir.starts_with(u))
    }
}

/// Why a walk stopped before covering every item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Stop {
    Time,
    Entries,
    Cancelled,
}

#[derive(Debug, Default, Serialize)]
pub struct Totals {
    pub findings: usize,
    pub bytes: u64,
    pub safe_bytes: u64,
    pub dirs_read: u64,
    pub dirs_reused: u64,
    /// Items not walked to the end (stopped inside or never started).
    pub unfinished: Vec<String>,
    pub stopped_by: Option<Stop>,
}

pub struct Sweep<'a> {
    pub roots: &'a [PathBuf],
    pub home: &'a Path,
    pub budget: &'a ScanBudget,
    pub dirty: &'a Dirty,
    pub now: i64,
}

/// Walk every item under `roots`, calling `emit` as each one finishes. `emit`
/// returns false to stop early (the reader went away). Returns the totals and
/// the cache to persist for the next run.
pub fn run(
    sweep: &Sweep,
    old: &Cache,
    emit: &mut dyn FnMut(&Finding) -> bool,
) -> Result<(Totals, Cache)> {
    let uid = current_uid();
    let mut items = Vec::new();
    for root in sweep.roots {
        let kind = root_kind(root, sweep.home);
        for entry in fs::read_dir(root).with_context(|| format!("reading {}", root.display()))? {
            items.push((entry?.path(), kind));
        }
    }
    // Largest last-known size first, so the items that matter most stream early.
    let size = |p: &Path| {
        p.to_str()
            .map_or(0, |k| old.subtree(k).map(|(_, l)| l.bytes).sum::<u64>())
    };
    items.sort_by_cached_key(|(p, _)| size(p));
    let queue = Mutex::new(items);
    let cancel = AtomicBool::new(false);
    let walker = Walker {
        old: &old.dirs,
        dirty: sweep.dirty,
        budget: sweep.budget,
        cancel: &cancel,
        uid,
        now: sweep.now,
        sniff: false,
    };
    let workers = std::thread::available_parallelism()
        .map_or(1, |n| n.get())
        .min(MAX_WORKERS);

    let mut totals = Totals::default();
    let mut walked: Walked = Vec::new();
    std::thread::scope(|scope| {
        let (tx, rx) = mpsc::channel();
        for _ in 0..workers {
            let tx = tx.clone();
            let (queue, walker) = (&queue, &walker);
            scope.spawn(move || loop {
                let Some((path, kind)) = queue.lock().unwrap().pop() else {
                    return;
                };
                let done = if walker.stopped() {
                    Done::Skipped(path)
                } else {
                    walker.item(&path, kind)
                };
                if tx.send(done).is_err() {
                    return;
                }
            });
        }
        drop(tx);
        for done in rx {
            match done {
                Done::Walked {
                    finding,
                    listings,
                    dirs_read,
                    dirs_reused,
                } => {
                    totals.dirs_read += dirs_read;
                    totals.dirs_reused += dirs_reused;
                    walked.push((finding.fs_path.clone(), finding.complete, listings));
                    // Measured but never delivered: the reader did not get it.
                    if cancel.load(Ordering::Relaxed) || !emit(&finding) {
                        cancel.store(true, Ordering::Relaxed);
                        totals.unfinished.push(finding.path.clone());
                        continue;
                    }
                    if !finding.complete {
                        totals.unfinished.push(finding.path.clone());
                    }
                    totals.findings += 1;
                    totals.bytes += finding.bytes;
                    if finding.safe {
                        totals.safe_bytes += finding.bytes;
                    }
                }
                Done::Skipped(path) => totals.unfinished.push(path.to_string_lossy().into()),
                Done::Vanished => {}
            }
        }
    });

    if !totals.unfinished.is_empty() {
        totals.stopped_by = Some(if cancel.load(Ordering::Relaxed) {
            Stop::Cancelled
        } else if sweep.budget.deadline_passed() {
            Stop::Time
        } else {
            Stop::Entries
        });
    }
    totals.unfinished.sort();
    Ok((totals, next_cache(sweep.roots, old, walked)))
}

/// Old listings outside this run's roots stay. Under the roots, a fully walked
/// item's listings replace its old ones; an unfinished item keeps its old
/// listings with any fresh ones laid over them; vanished items drop out.
fn next_cache(roots: &[PathBuf], old: &Cache, walked: Walked) -> Cache {
    let complete: HashMap<&Path, bool> = walked
        .iter()
        .map(|(p, done, _)| (p.as_path(), *done))
        .collect();
    let mut exists: HashMap<PathBuf, bool> = HashMap::new();
    let mut dirs = BTreeMap::new();
    for (key, listing) in &old.dirs {
        let path = Path::new(key);
        let Some(root) = roots.iter().find(|r| path.starts_with(r)) else {
            dirs.insert(key.clone(), listing.clone());
            continue;
        };
        let Some(first) = path
            .strip_prefix(root)
            .ok()
            .and_then(|rest| rest.components().next())
        else {
            continue;
        };
        let item = root.join(first);
        let keep = match complete.get(item.as_path()) {
            Some(done) => !done,
            // Not walked this run: keep it while the item still exists.
            None => *exists.entry(item).or_insert_with_key(|p| p.exists()),
        };
        if keep {
            dirs.insert(key.clone(), listing.clone());
        }
    }
    for (_, _, listings) in walked {
        dirs.extend(listings);
    }
    Cache {
        schema: CACHE_SCHEMA,
        last_event_id: old.last_event_id,
        dirs,
    }
}

enum Done {
    Walked {
        finding: Finding,
        listings: Vec<(String, Listing)>,
        dirs_read: u64,
        dirs_reused: u64,
    },
    Skipped(PathBuf),
    /// Removed between listing the root and walking it.
    Vanished,
}

/// What one item's walk found.
#[derive(Debug, Default)]
struct Tally {
    bytes: u64,
    files: u64,
    newest: Option<i64>,
    flag: Option<Flag>,
    unreadable: Option<String>,
    git: bool,
    complete: bool,
    /// Every (device, inode) seen, kept only for a removal recheck.
    identities: Vec<(u64, u64)>,
}

impl Tally {
    fn touch(&mut self, time: i64) {
        self.newest = Some(self.newest.map_or(time, |n| n.max(time)));
    }
}

struct Walker<'a> {
    old: &'a BTreeMap<String, Listing>,
    dirty: &'a Dirty,
    budget: &'a ScanBudget,
    cancel: &'a AtomicBool,
    uid: u32,
    now: i64,
    /// Read each file's first bytes for database/model/credential signatures
    /// and keep every identity. Only the removal recheck turns this on.
    sniff: bool,
}

impl Walker<'_> {
    fn stopped(&self) -> bool {
        self.budget.is_exhausted() || self.cancel.load(Ordering::Relaxed)
    }

    fn item(&self, path: &Path, kind: Kind) -> Done {
        let Ok(md) = fs::symlink_metadata(path) else {
            return Done::Vanished;
        };
        let mut listings = Vec::new();
        let (mut dirs_read, mut dirs_reused) = (0, 0);
        let tally = if md.is_dir() {
            self.walk(path, &md, &mut listings, &mut dirs_read, &mut dirs_reused)
        } else {
            self.single(path, &md)
        };
        Done::Walked {
            finding: finding(path, &md, kind, &tally, self.uid, self.now),
            listings,
            dirs_read,
            dirs_reused,
        }
    }

    fn single(&self, path: &Path, md: &fs::Metadata) -> Tally {
        let mut t = Tally {
            complete: self.budget.checkpoint().is_ok(),
            identities: vec![(md.dev(), md.ino())],
            ..Tally::default()
        };
        if md.is_file() {
            t.bytes = allocated(md);
            t.files = 1;
            if self.sniff && sniffs_protected(path, md) {
                raise(&mut t.flag, Flag::Protected(file_name(path)));
            }
        } else if md.file_type().is_socket() || md.file_type().is_fifo() {
            raise(&mut t.flag, Flag::Protected(file_name(path)));
        }
        t.touch(md.atime().max(md.mtime()).max(md.ctime()));
        t
    }

    fn walk(
        &self,
        item: &Path,
        md: &fs::Metadata,
        listings: &mut Vec<(String, Listing)>,
        dirs_read: &mut u64,
        dirs_reused: &mut u64,
    ) -> Tally {
        let dev = md.dev();
        let mut t = Tally::default();
        if item
            .parent()
            .and_then(|p| fs::symlink_metadata(p).ok())
            .is_some_and(|p| p.dev() != dev)
        {
            raise(&mut t.flag, Flag::Mount(String::new()));
            t.complete = true;
            return t;
        }
        let mut stack = vec![item.to_path_buf()];
        while let Some(dir) = stack.pop() {
            if self.cancel.load(Ordering::Relaxed) || self.budget.checkpoint().is_err() {
                return t;
            }
            let dmd = match fs::symlink_metadata(&dir) {
                Ok(dmd) if dmd.is_dir() => dmd,
                _ => {
                    t.unreadable.get_or_insert_with(|| rel(&dir, item));
                    continue;
                }
            };
            // Mounted since a cached listing named it as a plain subdirectory.
            if dmd.dev() != dev {
                raise(&mut t.flag, Flag::Mount(rel(&dir, item)));
                continue;
            }
            // A directory's atime moves whenever anyone lists it, this sweep
            // included, so only its mtime and ctime count as use.
            t.touch(dmd.mtime().max(dmd.ctime()));
            if self.sniff {
                t.identities.push((dmd.dev(), dmd.ino()));
            }
            let key = dir.to_str();
            if let Some(listing) = key
                .and_then(|k| self.old.get(k))
                .filter(|l| self.reusable(l, &dir, &dmd, dev))
            {
                self.absorb(&mut t, listing, &dir, item);
                stack.extend(listing.subdirs.iter().map(|s| dir.join(s)));
                listings.push((key.unwrap_or_default().to_owned(), listing.clone()));
                *dirs_reused += 1;
                continue;
            }
            match self.read(&dir, &dmd, dev, &mut t) {
                Ok(Some((listing, subdirs, cacheable))) => {
                    self.absorb(&mut t, &listing, &dir, item);
                    stack.extend(subdirs);
                    if let (Some(key), true) = (key, cacheable) {
                        listings.push((key.to_owned(), listing));
                    }
                    *dirs_read += 1;
                }
                // Budget or cancel hit inside this directory.
                Ok(None) => return t,
                Err(_) => {
                    t.unreadable.get_or_insert_with(|| rel(&dir, item));
                }
            }
        }
        t.complete = true;
        t
    }

    fn reusable(&self, l: &Listing, dir: &Path, dmd: &fs::Metadata, dev: u64) -> bool {
        !self.sniff
            && l.dev == dev
            && l.ino == dmd.ino()
            && l.mtime == (dmd.mtime(), dmd.mtime_nsec())
            && self.now - l.read_at < LISTING_MAX_AGE_SECS
            && !self.dirty.contains(dir)
    }

    fn absorb(&self, t: &mut Tally, l: &Listing, dir: &Path, item: &Path) {
        t.bytes += l.bytes;
        t.files += l.files;
        if let Some(newest) = l.newest {
            t.touch(newest);
        }
        if let Some(flag) = &l.flag {
            raise(&mut t.flag, flag.within(dir, item));
        }
        t.git |= l.git && dir == item;
    }

    /// Read one directory from disk. `Ok(None)` when the budget ran out midway.
    #[allow(clippy::type_complexity)]
    fn read(
        &self,
        dir: &Path,
        dmd: &fs::Metadata,
        dev: u64,
        t: &mut Tally,
    ) -> std::io::Result<Option<(Listing, Vec<PathBuf>, bool)>> {
        let mut l = Listing {
            dev,
            ino: dmd.ino(),
            mtime: (dmd.mtime(), dmd.mtime_nsec()),
            read_at: self.now,
            bytes: 0,
            files: 0,
            newest: None,
            flag: None,
            git: false,
            subdirs: Vec::new(),
        };
        let mut subdirs = Vec::new();
        let mut cacheable = true;
        for entry in fs::read_dir(dir)? {
            if self.cancel.load(Ordering::Relaxed) || self.budget.checkpoint().is_err() {
                return Ok(None);
            }
            let Ok(entry) = entry else { continue };
            let name = entry.file_name();
            let Ok(md) = entry.metadata() else { continue };
            let label = || name.to_string_lossy().into_owned();
            if name == ".git" {
                l.git = true;
            }
            if safety::protected_name(&name) {
                raise(&mut l.flag, Flag::Protected(label()));
            } else if md.uid() != self.uid {
                raise(&mut l.flag, Flag::Foreign(label()));
            }
            if self.sniff {
                t.identities.push((md.dev(), md.ino()));
            }
            let ft = md.file_type();
            if ft.is_dir() {
                if md.dev() == dev {
                    match name.to_str() {
                        Some(s) => l.subdirs.push(s.to_owned()),
                        None => cacheable = false,
                    }
                    subdirs.push(entry.path());
                } else {
                    raise(&mut l.flag, Flag::Mount(label()));
                }
            } else if ft.is_file() {
                l.files += 1;
                l.bytes += allocated(&md);
                let used = md.atime().max(md.mtime()).max(md.ctime());
                l.newest = Some(l.newest.map_or(used, |n| n.max(used)));
                if self.sniff && sniffs_protected(&entry.path(), &md) {
                    raise(&mut l.flag, Flag::Protected(label()));
                }
            } else if ft.is_socket() || ft.is_fifo() {
                raise(&mut l.flag, Flag::Protected(label()));
            }
        }
        Ok(Some((l, subdirs, cacheable)))
    }
}

/// Walk `path` from disk again, ignoring every cached listing, sniffing file
/// contents and keeping every identity: the recheck right before a removal.
pub(crate) fn recheck(path: &Path, kind: Kind, now: i64) -> Result<(Finding, Vec<(u64, u64)>)> {
    let md = fs::symlink_metadata(path)?;
    let none = BTreeMap::new();
    let cancel = AtomicBool::new(false);
    let budget = ScanBudget::for_duration(
        std::time::Duration::from_secs(300),
        u64::MAX,
        super::scanner::ScanParallelism::Serial,
    );
    let walker = Walker {
        old: &none,
        dirty: &Dirty::default(),
        budget: &budget,
        cancel: &cancel,
        uid: current_uid(),
        now,
        sniff: true,
    };
    let tally = if md.is_dir() {
        walker.walk(path, &md, &mut Vec::new(), &mut 0, &mut 0)
    } else {
        walker.single(path, &md)
    };
    let found = finding(path, &md, kind, &tally, walker.uid, now);
    Ok((found, tally.identities))
}

fn finding(
    path: &Path,
    md: &fs::Metadata,
    root_kind: Kind,
    t: &Tally,
    uid: u32,
    now: i64,
) -> Finding {
    let (kind, safety, reason) = classify(path, md, root_kind, t, uid, now);
    Finding {
        path: path.to_string_lossy().into_owned(),
        bytes: t.bytes,
        kind,
        age_seconds: t.newest.map(|n| (now - n).max(0)),
        safety,
        safe: safety == Safety::Safe,
        reason,
        complete: t.complete,
        files: t.files,
        fs_path: path.to_path_buf(),
        identity: (md.dev(), md.ino()),
    }
}

/// The verdict for one item, most protective rule first.
fn classify(
    path: &Path,
    md: &fs::Metadata,
    root_kind: Kind,
    t: &Tally,
    uid: u32,
    now: i64,
) -> (Kind, Safety, String) {
    let name = path.file_name().unwrap_or(OsStr::new(""));
    let kind = if t.git { Kind::Worktree } else { root_kind };
    let keep = |why: String| (kind, Safety::Keep, why);
    let review = |why: String| (kind, Safety::Review, why);
    if name.to_str().is_some_and(safety::is_agent_session) {
        return keep("agent session (claude-*); never removed".into());
    }
    if let Some(Flag::Mount(inner)) = &t.flag {
        return keep(if inner.is_empty() {
            "a mounted volume; not measured and never removed".into()
        } else {
            format!("{inner} is a mounted volume; removal would cross into it")
        });
    }
    if name.to_str().is_none() {
        return keep("name is not valid UTF-8".into());
    }
    if md.uid() != uid {
        return keep("owned by another user".into());
    }
    if safety::protected_name(name) {
        return keep("name marks a database, model, credential, lock or socket".into());
    }
    if let Some(Flag::Protected(inner)) = &t.flag {
        return keep(format!(
            "contains {inner} (database, model, credential, lock or socket)"
        ));
    }
    if !t.complete {
        return review("walk stopped inside this item; bytes is a lower bound".into());
    }
    if t.git {
        return review(
            "Git checkout; `diskspace git plan` checks it for unpushed or uncommitted work".into(),
        );
    }
    if let Some(Flag::Foreign(inner)) = &t.flag {
        return review(format!("{inner} is owned by another user"));
    }
    if md.is_file() && md.nlink() > 1 {
        return review("hard-linked elsewhere; removing this link frees no space".into());
    }
    if let Some(dir) = &t.unreadable {
        return review(format!("could not read {dir}"));
    }
    let Some(age) = t.newest.map(|n| now - n) else {
        return review("no timestamps to judge use".into());
    };
    if age < MIN_AGE_SECS {
        return review(format!("used {} ago; may be in use", span(age)));
    }
    match kind {
        Kind::Cache => (
            kind,
            Safety::Safe,
            format!("app cache unused for {}; the app rebuilds it", span(age)),
        ),
        Kind::Tmp => (
            kind,
            Safety::Safe,
            format!("temporary item unused for {}", span(age)),
        ),
        Kind::Worktree | Kind::Other => review("not under a cache or temporary root".into()),
    }
}

/// Cache roots hold regenerable app data; temp roots hold scratch space.
pub fn root_kind(root: &Path, home: &Path) -> Kind {
    if [home.join("Library/Caches"), home.join(".cache")]
        .iter()
        .any(|c| root.starts_with(c))
    {
        return Kind::Cache;
    }
    let temp = std::env::temp_dir().canonicalize().ok();
    let tmp_roots = [
        Some(PathBuf::from("/private/tmp")),
        Some(PathBuf::from("/private/var/tmp")),
        Some(PathBuf::from("/tmp")),
        Some(PathBuf::from("/var/tmp")),
        temp,
    ];
    if tmp_roots.iter().flatten().any(|t| root.starts_with(t))
        || root.file_name() == Some(OsStr::new("tmp"))
    {
        Kind::Tmp
    } else {
        Kind::Other
    }
}

fn allocated(md: &fs::Metadata) -> u64 {
    md.blocks() * 512
}

fn current_uid() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// Does this regular file's header give away a database, model or credential?
/// A file that cannot be read, or that changed identity since it was listed,
/// counts as protected.
fn sniffs_protected(path: &Path, md: &fs::Metadata) -> bool {
    use rustix::fs::OFlags;
    use std::os::unix::fs::OpenOptionsExt;
    // A file swapped for a FIFO since the stat must not block the recheck,
    // nor a symlink lead it elsewhere; the identity check catches the rest.
    let Ok(mut file) = fs::OpenOptions::new()
        .read(true)
        .custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32)
        .open(path)
    else {
        return true;
    };
    match file.metadata() {
        Ok(now) if now.dev() == md.dev() && now.ino() == md.ino() => {}
        _ => return true,
    }
    let mut prefix = Vec::new();
    if file
        .by_ref()
        .take(safety::CONTENT_SNIFF_BYTES)
        .read_to_end(&mut prefix)
        .is_err()
    {
        return true;
    }
    safety::protected_content(&prefix)
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned()
}

fn rel(dir: &Path, item: &Path) -> String {
    match dir.strip_prefix(item) {
        Ok(r) if !r.as_os_str().is_empty() => r.to_string_lossy().into_owned(),
        _ => ".".into(),
    }
}

/// "3 days", "5 hours", "12 minutes".
pub fn span(secs: i64) -> String {
    let (n, unit) = match secs.max(0) {
        s if s >= 86_400 => (s / 86_400, "day"),
        s if s >= 3_600 => (s / 3_600, "hour"),
        s => (s / 60, "minute"),
    };
    format!("{n} {unit}{}", if n == 1 { "" } else { "s" })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::scanner::ScanParallelism;
    use std::time::Duration;

    struct Scratch(PathBuf);

    impl Scratch {
        fn new() -> Self {
            let p = std::env::temp_dir().join(format!("ds-sweep-{:016x}", rand::random::<u64>()));
            fs::create_dir_all(&p).unwrap();
            Self(p.canonicalize().unwrap())
        }

        fn file(&self, rel: &str, bytes: &[u8]) -> PathBuf {
            let path = self.0.join(rel);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, bytes).unwrap();
            path
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// ctime cannot be backdated, so judge the fixture as if days had passed.
    fn later() -> i64 {
        chrono::Utc::now().timestamp() + 4 * 86_400
    }

    fn budget(work: u64) -> ScanBudget {
        ScanBudget::for_duration(Duration::from_secs(60), work, ScanParallelism::Serial)
    }

    fn sweep_root(
        root: &Path,
        home: &Path,
        old: &Cache,
        dirty: &Dirty,
        work: u64,
        now: i64,
    ) -> (Vec<Finding>, Totals, Cache) {
        let mut seen = Vec::new();
        let roots = [root.to_path_buf()];
        let (totals, cache) = run(
            &Sweep {
                roots: &roots,
                home,
                budget: &budget(work),
                dirty,
                now,
            },
            old,
            &mut |f| {
                seen.push(f.clone());
                true
            },
        )
        .unwrap();
        seen.sort_by(|a, b| a.path.cmp(&b.path));
        (seen, totals, cache)
    }

    fn named<'a>(found: &'a [Finding], name: &str) -> &'a Finding {
        found
            .iter()
            .find(|f| f.fs_path.file_name() == Some(OsStr::new(name)))
            .unwrap_or_else(|| panic!("no finding for {name}: {found:#?}"))
    }

    #[test]
    fn items_get_kind_safety_and_a_reason() {
        let s = Scratch::new();
        let caches = s.0.join("home/Library/Caches");
        s.file("home/Library/Caches/app/a/blob.bin", &[1; 10_000]);
        s.file("home/Library/Caches/browser/Cache.db", b"x");
        s.file("home/Library/Caches/claude-501/session.json", b"{}");
        s.file("home/Library/Caches/checkout/.git", b"gitdir: /elsewhere");
        s.file("home/Library/Caches/weights.safetensors", b"x");
        let (found, totals, _) = sweep_root(
            &caches,
            &s.0.join("home"),
            &Cache::default(),
            &Dirty::default(),
            1_000,
            later(),
        );

        let app = named(&found, "app");
        assert_eq!(
            (app.kind, app.safety, app.safe),
            (Kind::Cache, Safety::Safe, true)
        );
        assert!(app.bytes >= 10_000, "allocated blocks: {}", app.bytes);
        assert!(app.age_seconds.unwrap() >= MIN_AGE_SECS);
        assert!(app.complete);
        assert_eq!(named(&found, "browser").safety, Safety::Keep);
        assert!(named(&found, "browser").reason.contains("Cache.db"));
        assert_eq!(named(&found, "claude-501").safety, Safety::Keep);
        assert_eq!(named(&found, "weights.safetensors").safety, Safety::Keep);
        let checkout = named(&found, "checkout");
        assert_eq!(
            (checkout.kind, checkout.safety),
            (Kind::Worktree, Safety::Review)
        );
        assert_eq!(totals.stopped_by, None);
        assert_eq!(totals.safe_bytes, app.bytes);

        // The same tree judged today: everything was just written.
        let (today, _, _) = sweep_root(
            &caches,
            &s.0.join("home"),
            &Cache::default(),
            &Dirty::default(),
            1_000,
            chrono::Utc::now().timestamp(),
        );
        assert_eq!(named(&today, "app").safety, Safety::Review);
        assert!(named(&today, "app").reason.contains("may be in use"));
    }

    #[test]
    fn a_second_run_rereads_only_changed_directories() {
        let s = Scratch::new();
        let root = s.0.join("tmp");
        for i in 0..5 {
            s.file(&format!("tmp/item{i}/deep/x.bin"), &[0; 4096]);
        }
        let (now, home) = (later(), s.0.join("home"));
        let (_, first, cache) = sweep_root(
            &root,
            &home,
            &Cache::default(),
            &Dirty::default(),
            1_000,
            now,
        );
        assert_eq!((first.dirs_read, first.dirs_reused), (10, 0));

        let (found, second, cache) =
            sweep_root(&root, &home, &cache, &Dirty::default(), 1_000, now);
        assert_eq!((second.dirs_read, second.dirs_reused), (0, 10));
        assert_eq!(found.len(), 5);

        // A new file bumps its directory's mtime; an in-place write does not,
        // so only the change feed can flag it.
        s.file("tmp/item0/deep/new.bin", &[0; 8192]);
        fs::write(root.join("item1/deep/x.bin"), [0; 65_536]).unwrap();
        let dirty = Dirty {
            dirs: [root.join("item1/deep")].into(),
            under: vec![],
        };
        let (found, third, cache) = sweep_root(&root, &home, &cache, &dirty, 1_000, now);
        assert_eq!((third.dirs_read, third.dirs_reused), (2, 8));
        assert!(named(&found, "item0").bytes >= 4096 + 8192);
        assert!(named(&found, "item1").bytes >= 65_536);

        // Without any change, a day-old listing is read again anyway.
        let (_, stale, _) =
            sweep_root(&root, &home, &cache, &Dirty::default(), 1_000, now + 86_400);
        assert_eq!((stale.dirs_read, stale.dirs_reused), (10, 0));
    }

    #[test]
    fn a_budget_stop_is_reported_and_never_called_safe() {
        let s = Scratch::new();
        let root = s.0.join("tmp");
        for i in 0..4 {
            for j in 0..20 {
                s.file(&format!("tmp/item{i}/{j}.bin"), b"x");
            }
        }
        let home = s.0.join("home");
        let (found, totals, cache) = sweep_root(
            &root,
            &home,
            &Cache::default(),
            &Dirty::default(),
            30,
            later(),
        );
        assert!(matches!(totals.stopped_by, Some(Stop::Entries)));
        assert!(!totals.unfinished.is_empty());
        assert_eq!(
            found.len() + totals.unfinished.len() - found.iter().filter(|f| !f.complete).count(),
            4
        );
        for f in found.iter().filter(|f| !f.complete) {
            assert_eq!(f.safety, Safety::Review, "{f:?}");
            assert!(totals.unfinished.contains(&f.path));
        }
        // Only finished directories are cached.
        assert!(cache.dirs.len() < 4);
    }

    #[test]
    fn findings_stream_before_the_walk_ends_and_a_closed_reader_stops_it() {
        let s = Scratch::new();
        let root = s.0.join("tmp");
        for i in 0..50 {
            s.file(&format!("tmp/item{i}/f.bin"), b"x");
        }
        let roots = [root.clone()];
        let mut calls = 0;
        let (totals, _) = run(
            &Sweep {
                roots: &roots,
                home: &s.0,
                budget: &budget(10_000),
                dirty: &Dirty::default(),
                now: later(),
            },
            &Cache::default(),
            &mut |_| {
                calls += 1;
                calls < 3
            },
        )
        .unwrap();
        assert_eq!(calls, 3);
        assert_eq!(totals.stopped_by, Some(Stop::Cancelled));
        // Two delivered; the third write failed, so it was never received.
        assert_eq!(totals.findings, 2);
        assert_eq!(totals.unfinished.len(), 48);
    }

    /// `remove_dir_all` does not stop at mount points, so a mount anywhere in
    /// an item keeps it, and the walk never enters the other volume.
    #[test]
    fn a_subdirectory_on_another_device_is_kept_and_not_entered() {
        let s = Scratch::new();
        s.file("item/child/f.bin", b"x");
        let item = s.0.join("item");
        let md = fs::symlink_metadata(&item).unwrap();
        let (none, dirty, cancel, work) = (
            BTreeMap::new(),
            Dirty::default(),
            AtomicBool::new(false),
            budget(100),
        );
        let walker = Walker {
            old: &none,
            dirty: &dirty,
            budget: &work,
            cancel: &cancel,
            uid: current_uid(),
            now: later(),
            sniff: false,
        };
        let mut t = Tally::default();
        // As if `child` were a mount point: its device differs from the item's.
        let (listing, subdirs, _) = walker
            .read(&item, &md, md.dev() + 1, &mut t)
            .unwrap()
            .unwrap();
        assert!(subdirs.is_empty(), "the walk entered another volume");
        assert_eq!(listing.flag, Some(Flag::Mount("child".into())));
        walker.absorb(&mut t, &listing, &item, &item);
        t.complete = true;
        let f = finding(&item, &md, Kind::Tmp, &t, walker.uid, later());
        assert_eq!(f.safety, Safety::Keep);
        assert!(
            f.reason.starts_with("child is a mounted volume"),
            "{}",
            f.reason
        );
    }

    #[test]
    fn the_content_sniff_never_blocks_on_a_fifo_or_follows_a_symlink() {
        let s = Scratch::new();
        let f = s.file("f", b"plain");
        let md = fs::symlink_metadata(&f).unwrap();
        assert!(!sniffs_protected(&f, &md));
        fs::remove_file(&f).unwrap();
        let made = std::process::Command::new("/usr/bin/mkfifo")
            .arg(&f)
            .status()
            .unwrap();
        assert!(made.success());
        // Blocks forever if opened without O_NONBLOCK and no writer appears.
        assert!(
            sniffs_protected(&f, &md),
            "a swapped path counts as protected"
        );
        fs::remove_file(&f).unwrap();
        std::os::unix::fs::symlink(s.file("g", b"plain"), &f).unwrap();
        assert!(sniffs_protected(&f, &md));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn an_item_that_is_itself_a_mounted_volume_is_kept_unwalked() {
        // devfs is a different filesystem from `/`.
        let (dev, _) = recheck(Path::new("/dev"), Kind::Other, later()).unwrap();
        assert_eq!(dev.safety, Safety::Keep);
        assert!(dev.reason.starts_with("a mounted volume"), "{}", dev.reason);
        assert_eq!((dev.files, dev.bytes), (0, 0), "the walk entered it");
    }

    #[test]
    fn recheck_reads_contents_and_ignores_the_cache() {
        let s = Scratch::new();
        let item = s.0.join("tmp/export");
        s.file("tmp/export/notes.bin", b"SQLite format 3\0rest");
        let (found, ids) = recheck(&item, Kind::Tmp, later()).unwrap();
        assert_eq!(found.safety, Safety::Keep, "{found:?}");
        assert!(found.reason.contains("notes.bin"));
        assert_eq!(ids.len(), 2, "the folder and its file");
    }

    #[test]
    fn roots_are_classified_by_location() {
        let home = Path::new("/Users/u");
        assert_eq!(
            root_kind(Path::new("/Users/u/Library/Caches"), home),
            Kind::Cache
        );
        assert_eq!(
            root_kind(Path::new("/Users/u/.cache/pip"), home),
            Kind::Cache
        );
        assert_eq!(root_kind(Path::new("/private/tmp"), home), Kind::Tmp);
        assert_eq!(root_kind(Path::new("/Users/u/.codex/tmp"), home), Kind::Tmp);
        assert_eq!(
            root_kind(Path::new("/Users/u/Documents"), home),
            Kind::Other
        );
    }
}
