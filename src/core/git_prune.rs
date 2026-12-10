//! Local Git inventory and conservative, rechecked removal.

use anyhow::{anyhow, bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs;
use std::io::{ErrorKind, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const STALE: Duration = Duration::from_secs(7 * 24 * 60 * 60);
const HEADS: &str = "refs/heads/";
const MAIN: &str = "refs/heads/main";
const ORIGIN: &str = "refs/remotes/origin/";
/// Git checks wait on process spawns and disk, so a few more than the cores.
const MAX_WORKERS: usize = 8;
/// Dependency and build-output folders hold no repositories worth an
/// inventory, and they are the bulk of a checkout's directories.
const SKIP_DIRS: [&str; 9] = [
    "node_modules",
    "target",
    "dist",
    ".next",
    ".nuxt",
    ".build",
    ".venv",
    "venv",
    "__pycache__",
];

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    PrimaryCheckout,
    CurrentCheckout,
    MainBranch,
    Locked,
    MissingWorktree,
    Recent,
    ScratchActive,
    OpenFiles,
    SymlinkTarget,
    AgeUnknown,
    TrackedChanges,
    UntrackedFiles,
    UnknownIgnoredFiles,
    HiddenIndexEntries,
    TrackedFilter,
    Submodules,
    GitOperationInProgress,
    NoReachableCopy,
    UnpushedCommits,
    NoUpstream,
    Unmerged,
    GitDeleteWouldRefuse,
    CheckedOut,
    CheckFailed,
    ChangedSincePlan,
    GitRefused,
}

impl Reason {
    pub fn label(self) -> &'static str {
        match self {
            Self::PrimaryCheckout => "primary checkout",
            Self::CurrentCheckout => "current checkout",
            Self::MainBranch => "main branch",
            Self::Locked => "locked worktree",
            Self::MissingWorktree => "missing or prunable worktree",
            Self::Recent => "modified within seven days",
            Self::ScratchActive => "agent scratch modified within the idle window",
            Self::OpenFiles => "a process has files open in the worktree",
            Self::SymlinkTarget => "another checkout's symlink points into it",
            Self::AgeUnknown => "activity age unavailable",
            Self::TrackedChanges => "tracked changes",
            Self::UntrackedFiles => "untracked files",
            Self::UnknownIgnoredFiles => "ignored files outside verified build output",
            Self::HiddenIndexEntries => "index entries that can hide tracked changes",
            Self::TrackedFilter => "tracked paths use a Git filter",
            Self::Submodules => "checkout contains submodules",
            Self::GitOperationInProgress => "Git operation in progress",
            Self::NoReachableCopy => "HEAD unreachable from main or origin branch",
            Self::UnpushedCommits => "unpushed commits",
            Self::NoUpstream => "no usable upstream",
            Self::Unmerged => "merge into main could not be verified",
            Self::GitDeleteWouldRefuse => "Git's branch deletion base lacks the tip",
            Self::CheckedOut => "checked out in a kept worktree",
            Self::CheckFailed => "safety check failed",
            Self::ChangedSincePlan => "item changed since the plan",
            Self::GitRefused => "Git refused removal",
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Identity {
    device: u64,
    inode: u64,
}

impl From<&fs::Metadata> for Identity {
    fn from(metadata: &fs::Metadata) -> Self {
        Self {
            device: metadata.dev(),
            inode: metadata.ino(),
        }
    }
}

#[derive(Debug, Deserialize, Serialize)]
pub struct Worktree {
    pub path: PathBuf,
    pub head: Option<String>,
    pub branch: Option<String>,
    pub age_days: Option<u64>,
    pub reasons: BTreeSet<Reason>,
    pub detail: Option<String>,
    marker: Option<Identity>,
    /// Under an agent scratch root, so judged by the idle rule.
    #[serde(default)]
    pub scratch: bool,
    /// Disk blocks only this checkout holds (hard-linked files left out),
    /// counted while proving a scratch worktree idle.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct Branch {
    pub name: String,
    pub tip: String,
    pub upstream_gone: bool,
    pub merged_into_main: bool,
    pub squash_tree_match: bool,
    pub age_days: Option<u64>,
    pub reasons: BTreeSet<Reason>,
    pub detail: Option<String>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct RepoReport {
    pub path: PathBuf,
    common: PathBuf,
    identity: Identity,
    pub worktrees: Vec<Worktree>,
    pub branches: Vec<Branch>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Issue {
    pub path: String,
    pub detail: String,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Inventory {
    pub roots: Vec<PathBuf>,
    pub repos: Vec<RepoReport>,
    pub issues: Vec<Issue>,
}

#[derive(Debug, Default, Serialize)]
pub struct PruneResult {
    pub removed_worktrees: usize,
    pub removed_branches: usize,
    pub skipped: Vec<Skipped>,
    /// Each removed worktree, with the blocks the plan measured for it.
    pub removed: Vec<Removed>,
}

#[derive(Debug, Serialize)]
pub struct Removed {
    pub repo: PathBuf,
    pub path: PathBuf,
    pub scratch: bool,
    pub bytes: Option<u64>,
}

#[derive(Debug, Serialize)]
pub struct Skipped {
    pub repo: PathBuf,
    pub item: String,
    pub reasons: BTreeSet<Reason>,
    pub detail: Option<String>,
}

/// Milestones of a scan, reported as they happen.
pub enum Progress<'a> {
    Discovered {
        repositories: usize,
        worktrees: usize,
        branches: usize,
    },
    Repo(&'a RepoReport),
}

/// How far below a glob's literal prefix a `**` may reach when finding the
/// folders a scratch root names. Claude Code's are three levels down.
const SCRATCH_SEARCH_DEPTH: usize = 6;

/// Where agent scratch checkouts live and how long one must sit untouched.
pub struct Scratch {
    roots: Vec<glob::Pattern>,
    idle: Duration,
}

/// One path component of a scratch root glob.
enum Part {
    Any,
    Literal(String),
    Name(glob::Pattern),
}

impl Scratch {
    /// `roots` are globs over directories; `~/` expands to `home`.
    pub fn new(roots: &[String], idle: Duration, home: &Path) -> Result<Self> {
        let roots = roots
            .iter()
            .map(|root| {
                let root = match root.strip_prefix("~/") {
                    Some(relative) => home.join(relative),
                    None => PathBuf::from(root),
                };
                let text = root.to_str().context("agent scratch root is not UTF-8")?;
                ensure!(
                    root.is_absolute(),
                    "agent scratch root {text:?} is not absolute"
                );
                glob::Pattern::new(text.trim_end_matches('/'))
                    .with_context(|| format!("agent scratch root {text:?}"))
            })
            .collect::<Result<_>>()?;
        Ok(Self { roots, idle })
    }

    fn contains(&self, path: &Path) -> bool {
        let options = glob::MatchOptions {
            require_literal_separator: true,
            ..glob::MatchOptions::new()
        };
        path.ancestors().any(|ancestor| {
            self.roots
                .iter()
                .any(|root| root.matches_path_with(ancestor, options))
        })
    }

    /// The existing folders the roots name. The walk descends only into
    /// folders that can still match and never into a match, so the
    /// checkouts inside are not read.
    pub fn existing_roots(&self) -> Vec<PathBuf> {
        let mut found = Vec::new();
        for root in &self.roots {
            let mut parts = Vec::new();
            for component in Path::new(root.as_str()).components().skip(1) {
                let text = component.as_os_str().to_string_lossy();
                parts.push(match text.as_ref() {
                    "**" => Part::Any,
                    text if !text.contains(['*', '?', '[']) => Part::Literal(text.to_owned()),
                    text => match glob::Pattern::new(text) {
                        Ok(pattern) => Part::Name(pattern),
                        Err(_) => continue,
                    },
                });
            }
            find_matches(Path::new("/"), &parts, 0, &mut found);
        }
        found.sort();
        found.dedup();
        found
    }
}

fn find_matches(dir: &Path, parts: &[Part], depth: usize, found: &mut Vec<PathBuf>) {
    use std::os::unix::fs::MetadataExt as _;
    let uid = rustix::process::geteuid().as_raw();
    let Some((part, rest)) = parts.split_first() else {
        // Another user's folder in a shared tmp is never our scratch.
        if fs::metadata(dir).is_ok_and(|meta| meta.uid() == uid) {
            found.push(dir.to_owned());
        }
        return;
    };
    if let Part::Literal(name) = part {
        // A symlink is followed only when root or we own it, which covers
        // `/tmp` and `/var` on macOS but not a link planted in a shared tmp.
        let next = dir.join(name);
        let trusted = fs::symlink_metadata(&next)
            .is_ok_and(|meta| !meta.file_type().is_symlink() || [0, uid].contains(&meta.uid()));
        if trusted && next.is_dir() {
            find_matches(&next, rest, depth, found);
        }
        return;
    }
    if matches!(part, Part::Any) {
        find_matches(dir, rest, depth, found);
        if depth >= SCRATCH_SEARCH_DEPTH {
            return;
        }
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        // Not followed through symlinks, and never into another user's folder.
        let ours = entry
            .metadata()
            .is_ok_and(|meta| meta.is_dir() && [0, uid].contains(&meta.uid()));
        if !ours {
            continue;
        }
        let name = entry.file_name();
        let name = name.to_string_lossy();
        match part {
            Part::Any if name != ".git" && !SKIP_DIRS.contains(&name.as_ref()) => {
                let path = entry.path();
                // A folder already matched holds checkouts, not more roots.
                if !found.iter().any(|root| path.starts_with(root)) {
                    find_matches(&path, parts, depth + 1, found);
                }
            }
            Part::Name(pattern) if pattern.matches(&name) => {
                find_matches(&entry.path(), rest, depth, found);
            }
            _ => {}
        }
    }
}

/// Every file the user's processes hold open, listed on first need, so a
/// scan with no idle scratch checkout never runs lsof.
#[derive(Default)]
struct OpenFiles(OnceLock<Result<Vec<(String, PathBuf)>>>);

impl OpenFiles {
    fn holder(&self, path: &Path) -> Result<Option<String>> {
        // lsof escapes unusual bytes in names, which could hide a match.
        let plain = |byte: u8| byte != b'\\' && (byte == b' ' || byte.is_ascii_graphic());
        ensure!(
            path.to_str().is_some_and(|text| text.bytes().all(plain)),
            "lsof output cannot be matched against this path"
        );
        let listed = self.0.get_or_init(list_open_files);
        let listed = listed.as_ref().map_err(|error| anyhow!("{error:#}"))?;
        Ok(listed
            .iter()
            .find(|(_, open)| open.starts_with(path))
            .map(|(pid, open)| format!("process {pid} has {open:?} open")))
    }
}

fn list_open_files() -> Result<Vec<(String, PathBuf)>> {
    // Agents run as this user; other users' processes are not readable anyway.
    let output = Command::new("lsof")
        .args(["-n", "-P", "-w", "-F", "pn", "-u"])
        .arg(rustix::process::getuid().as_raw().to_string())
        .stdin(Stdio::null())
        .output()
        .context("running lsof to find open files")?;
    ensure!(
        output.status.success(),
        "lsof exited {}: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr).trim()
    );
    let mut files = Vec::new();
    let mut pid = "";
    for line in output.stdout.split(|byte| *byte == b'\n') {
        match line.split_first() {
            Some((b'p', rest)) => pid = std::str::from_utf8(rest)?,
            Some((b'n', rest)) => {
                files.push((pid.to_owned(), PathBuf::from(OsStr::from_bytes(rest))));
            }
            _ => {}
        }
    }
    Ok(files)
}

/// Runs `task` over `items` on a bounded pool of threads, keeping input order.
fn parallel<T: Sync, R: Send>(items: &[T], task: impl Fn(&T) -> R + Sync) -> Vec<R> {
    let next = AtomicUsize::new(0);
    let workers = std::thread::available_parallelism()
        .map_or(1, |count| count.get())
        .min(MAX_WORKERS)
        .min(items.len());
    let mut results: Vec<Option<R>> = std::iter::repeat_with(|| None).take(items.len()).collect();
    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..workers)
            .map(|_| {
                scope.spawn(|| {
                    let mut done = Vec::new();
                    loop {
                        let index = next.fetch_add(1, Ordering::Relaxed);
                        let Some(item) = items.get(index) else {
                            return done;
                        };
                        done.push((index, task(item)));
                    }
                })
            })
            .collect();
        for handle in handles {
            for (index, result) in handle.join().expect("Git check worker panicked") {
                results[index] = Some(result);
            }
        }
    });
    results
        .into_iter()
        .map(|result| result.expect("every item was checked"))
        .collect()
}

fn git(path: &Path) -> Command {
    let mut command = Command::new("git");
    // Only the explicit -C may choose the repository. Retain normal ignore
    // configuration, including the user's global excludes.
    for (name, _) in std::env::vars_os() {
        if name.to_str().is_some_and(|name| {
            name.starts_with("GIT_CONFIG_")
                || matches!(
                    name,
                    "GIT_CONFIG"
                        | "GIT_DIR"
                        | "GIT_WORK_TREE"
                        | "GIT_COMMON_DIR"
                        | "GIT_INDEX_FILE"
                        | "GIT_OBJECT_DIRECTORY"
                        | "GIT_ALTERNATE_OBJECT_DIRECTORIES"
                        | "GIT_NAMESPACE"
                        | "GIT_REPLACE_REF_BASE"
                        | "GIT_GRAFT_FILE"
                        | "GIT_SHALLOW_FILE"
                        | "GIT_ATTR_SOURCE"
                )
        }) {
            command.env_remove(name);
        }
    }
    command
        .env("LC_ALL", "C")
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_GRAFT_FILE", "/dev/null")
        .args([
            "--no-pager",
            "--no-optional-locks",
            "--no-replace-objects",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.untrackedCache=false",
            "-c",
            "advice.graftFileDeprecated=false",
            "-C",
        ])
        .arg(path);
    command
}

fn checked(output: Output) -> Result<Vec<u8>> {
    ensure!(
        output.status.success(),
        "Git exited {}: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(output.stdout)
}

fn read_git(path: &Path, args: &[&str]) -> Result<String> {
    let bytes = checked(git(path).args(args).output()?)
        .with_context(|| format!("git {}", args.join(" ")))?;
    Ok(String::from_utf8(bytes)?)
}

fn git_path(path: &Path, arg: &str, value: Option<&str>) -> Result<PathBuf> {
    let mut args = vec!["rev-parse", "--path-format=absolute", arg];
    args.extend(value);
    let output = read_git(path, &args)?;
    Ok(PathBuf::from(
        output.strip_suffix('\n').context("missing Git path")?,
    ))
}

fn ancestor(path: &Path, commit: &str, base: &str) -> Result<bool> {
    let output = git(path)
        .args(["merge-base", "--is-ancestor", commit, base])
        .output()?;
    match output.status.code() {
        Some(0) => Ok(true),
        Some(1) if output.stderr.is_empty() => Ok(false),
        _ => checked(output)
            .map(|_| false)
            .context("checking commit ancestry"),
    }
}

fn oid(value: &str) -> bool {
    matches!(value.len(), 40 | 64) && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

#[derive(Default)]
struct Checkout {
    path: PathBuf,
    head: Option<String>,
    branch: Option<String>,
    locked: bool,
    prunable: bool,
    bare: bool,
}

fn worktrees(path: &Path) -> Result<Vec<Checkout>> {
    let output = read_git(path, &["worktree", "list", "--porcelain", "-z"])?;
    let mut records = Vec::new();
    let mut fields = output.split('\0');
    while let Some(path) = fields.next().filter(|field| !field.is_empty()) {
        let path = PathBuf::from(
            path.strip_prefix("worktree ")
                .context("invalid worktree record")?,
        );
        ensure!(path.is_absolute(), "worktree path is relative");
        let mut entry = Checkout {
            path,
            ..Checkout::default()
        };
        for field in fields.by_ref().take_while(|field| !field.is_empty()) {
            let (key, value) = field.split_once(' ').unwrap_or((field, ""));
            match key {
                "HEAD" if oid(value) => entry.head = Some(value.to_owned()),
                "branch" if value.starts_with(HEADS) => entry.branch = Some(value.to_owned()),
                "locked" => entry.locked = true,
                "prunable" => entry.prunable = true,
                "bare" => entry.bare = true,
                "detached" => {}
                _ => bail!("unrecognized worktree record field {key:?}"),
            }
        }
        records.push(entry);
    }
    ensure!(!records.is_empty(), "Git listed no primary checkout");
    Ok(records)
}

struct Ref {
    tip: String,
    /// Empty for refs to objects other than commits.
    tree: Option<String>,
    upstream: Option<String>,
    committed: Option<SystemTime>,
}

struct Repo {
    primary: PathBuf,
    common: PathBuf,
    identity: Identity,
    worktrees: Vec<Checkout>,
    refs: BTreeMap<String, Ref>,
    merged: BTreeSet<String>,
}

impl Repo {
    fn read(path: &Path, common: PathBuf) -> Result<Self> {
        let mut worktrees = worktrees(path)?;
        let primary = worktrees[0].path.canonicalize()?;
        ensure!(
            git_path(&primary, "--git-common-dir", None)?.canonicalize()? == common,
            "primary checkout belongs to another repository"
        );
        let identity = Identity::from(&fs::metadata(&common)?);
        let mut refs = BTreeMap::new();
        let output = read_git(
            &primary,
            &[
                "for-each-ref",
                "--format=%(refname)%00%(objectname)%00%(upstream)%00%(committerdate:unix)%00%(tree)",
            ],
        )?;
        for line in output.lines() {
            let fields: Vec<_> = line.split('\0').collect();
            let [name, tip, upstream, committed, tree] = fields.as_slice() else {
                bail!("invalid Git reference record");
            };
            ensure!(oid(tip), "invalid reference object ID");
            ensure!(tree.is_empty() || oid(tree), "invalid reference tree ID");
            refs.insert(
                (*name).to_owned(),
                Ref {
                    tip: (*tip).to_owned(),
                    tree: (!tree.is_empty()).then(|| (*tree).to_owned()),
                    upstream: (!upstream.is_empty()).then(|| (*upstream).to_owned()),
                    committed: committed
                        .parse()
                        .ok()
                        .and_then(|seconds| UNIX_EPOCH.checked_add(Duration::from_secs(seconds))),
                },
            );
        }
        if worktrees[0].head.is_none() {
            // A bare primary record carries no HEAD fields in porcelain output.
            let head = git(&primary)
                .args(["symbolic-ref", "-q", "HEAD"])
                .output()?;
            if head.status.code() != Some(1) || !head.stderr.is_empty() {
                let name = String::from_utf8(checked(head)?)?.trim_end().to_owned();
                worktrees[0].head = refs.get(&name).map(|reference| reference.tip.clone());
                worktrees[0].branch = Some(name);
            }
        }
        let merged = match refs.get(MAIN) {
            Some(main) => read_git(
                &primary,
                &[
                    "for-each-ref",
                    &format!("--merged={}", main.tip),
                    "--format=%(refname)",
                    "refs/heads",
                ],
            )?
            .lines()
            .map(str::to_owned)
            .collect(),
            None => BTreeSet::new(),
        };
        Ok(Self {
            primary,
            common,
            identity,
            worktrees,
            refs,
            merged,
        })
    }

    fn upstream_tip(&self, upstream: Option<&str>) -> Option<&str> {
        self.refs
            .get(upstream?)
            .map(|reference| reference.tip.as_str())
    }

    fn check_worktree(
        &self,
        index: usize,
        cwd: &Path,
        now: SystemTime,
        scratch: &Scratch,
        open: &OpenFiles,
    ) -> Worktree {
        let checkout = &self.worktrees[index];
        let mut item = Worktree {
            path: checkout.path.clone(),
            head: checkout.head.clone(),
            branch: checkout.branch.clone(),
            age_days: None,
            reasons: BTreeSet::new(),
            detail: None,
            marker: None,
            scratch: false,
            bytes: None,
        };
        if index == 0 {
            item.reasons.insert(Reason::PrimaryCheckout);
            return item;
        }
        if checkout.locked {
            item.reasons.insert(Reason::Locked);
        }
        if checkout.branch.as_deref() == Some(MAIN) {
            item.reasons.insert(Reason::MainBranch);
        }
        if checkout.prunable || !checkout.path.exists() {
            item.reasons.insert(Reason::MissingWorktree);
            return item;
        }
        if let Err(error) = self.inspect_worktree(&mut item, cwd, now, scratch, open) {
            item.reasons.insert(Reason::CheckFailed);
            item.detail = Some(format!("{error:#}"));
        }
        item
    }

    fn inspect_worktree(
        &self,
        item: &mut Worktree,
        cwd: &Path,
        now: SystemTime,
        scratch: &Scratch,
        open: &OpenFiles,
    ) -> Result<()> {
        let path = item.path.canonicalize()?;
        if cwd.starts_with(&path) {
            item.reasons.insert(Reason::CurrentCheckout);
        }
        let marker = fs::symlink_metadata(path.join(".git"))?;
        ensure!(
            marker.is_file() && item.path == path,
            "worktree path or .git file changed"
        );
        item.marker = Some(Identity::from(&marker));
        ensure!(
            git_path(&path, "--git-common-dir", None)?.canonicalize()? == self.common,
            "worktree points to a different repository"
        );
        item.scratch = scratch.contains(&path);
        let (window, recent) = if item.scratch {
            (scratch.idle, Reason::ScratchActive)
        } else {
            (STALE, Reason::Recent)
        };
        let head_log = git_path(&path, "--git-path", Some("logs/HEAD"))?;
        set_age(
            &mut item.age_days,
            &mut item.reasons,
            now,
            fs::metadata(head_log)
                .and_then(|metadata| metadata.modified())
                .ok()
                .zip(marker.modified().ok())
                .map(|(log, marker)| log.max(marker)),
            window,
            recent,
        );

        if !item.reasons.is_empty() {
            return Ok(());
        }
        ensure!(
            git_path(&path, "--show-toplevel", None)?.canonicalize()? == path,
            "Git status would inspect a different checkout"
        );
        let head = item.head.as_deref().context("worktree has no HEAD")?;
        ensure!(
            read_git(&path, &["rev-parse", "--verify", "HEAD"])?.trim_end() == head,
            "worktree HEAD changed during the check"
        );
        let symbol = git(&path).args(["symbolic-ref", "-q", "HEAD"]).output()?;
        let actual_branch = match symbol.status.code() {
            Some(1) if symbol.stderr.is_empty() => None,
            _ => Some(String::from_utf8(checked(symbol)?)?.trim_end().to_owned()),
        };
        ensure!(
            actual_branch == item.branch,
            "worktree branch changed during the check"
        );

        let main = self.refs.get(MAIN);
        let on_main = match main {
            Some(main) => ancestor(&path, head, &main.tip)?,
            None => false,
        };
        let local = item
            .branch
            .as_ref()
            .and_then(|branch| self.refs.get(branch));
        if let Some(local) = local {
            ensure!(
                local.tip == head,
                "worktree branch tip changed during the check"
            );
        }
        if !on_main {
            let origin = item
                .branch
                .as_deref()
                .and_then(|name| name.strip_prefix(HEADS))
                .and_then(|name| self.refs.get(&format!("{ORIGIN}{name}")));
            if !match origin {
                Some(origin) => ancestor(&path, head, &origin.tip)?,
                None => false,
            } {
                item.reasons.insert(Reason::NoReachableCopy);
            }
            match self.upstream_tip(local.and_then(|reference| reference.upstream.as_deref())) {
                Some(upstream) => {
                    let range = format!("{upstream}..{head}");
                    let count = read_git(&path, &["rev-list", "--count", &range])?;
                    if count.trim_end().parse::<u64>()? != 0 {
                        item.reasons.insert(Reason::UnpushedCommits);
                    }
                }
                None => {
                    item.reasons.insert(Reason::NoUpstream);
                }
            }
        }

        let git_dir = git_path(&path, "--absolute-git-dir", None)?;
        for entry in [
            "rebase-apply",
            "rebase-merge",
            "BISECT_START",
            "MERGE_HEAD",
            "CHERRY_PICK_HEAD",
            "REVERT_HEAD",
            "sequencer",
        ] {
            if git_dir.join(entry).try_exists()? {
                item.reasons.insert(Reason::GitOperationInProgress);
            }
        }
        inspect_status(&path, item.scratch, &mut item.reasons)?;

        // Walking every file is the costliest check, so it runs last and only
        // for a scratch checkout nothing else keeps.
        if item.scratch && item.reasons.is_empty() {
            let since = now
                .checked_sub(scratch.idle)
                .context("idle window reaches before the epoch")?;
            match idle_walk(&path, since)? {
                Activity::Recent(entry, modified) => {
                    item.age_days = Some(days(now, modified));
                    item.reasons.insert(Reason::ScratchActive);
                    item.detail = Some(format!("modified {entry:?}"));
                }
                Activity::Repository(directory) => {
                    item.reasons.insert(Reason::UnknownIgnoredFiles);
                    item.detail = Some(format!("{directory:?} holds a Git repository"));
                }
                Activity::Idle { bytes } => {
                    item.bytes = Some(bytes);
                    if let Some(holder) = open.holder(&path)? {
                        item.reasons.insert(Reason::OpenFiles);
                        item.detail = Some(holder);
                    }
                }
            }
        }
        Ok(())
    }

    fn check_branch(
        &self,
        name: &str,
        reference: &Ref,
        removable: &BTreeSet<&Path>,
        now: SystemTime,
    ) -> Branch {
        let mut item = Branch {
            name: name.strip_prefix(HEADS).unwrap_or(name).to_owned(),
            tip: reference.tip.clone(),
            upstream_gone: false,
            merged_into_main: self.merged.contains(name),
            squash_tree_match: false,
            age_days: None,
            reasons: BTreeSet::new(),
            detail: None,
        };
        if name == MAIN {
            item.reasons.insert(Reason::MainBranch);
        }
        if self.worktrees.iter().any(|checkout| {
            checkout.branch.as_deref() == Some(name) && !removable.contains(checkout.path.as_path())
        }) {
            item.reasons.insert(Reason::CheckedOut);
        }
        let log = self.common.join("logs").join(name);
        let activity = [log, self.common.join(name)]
            .iter()
            .filter_map(|path| fs::metadata(path).and_then(|meta| meta.modified()).ok())
            .max()
            .map(|updated| {
                reference
                    .committed
                    .map_or(updated, |commit| updated.max(commit))
            });
        set_age(
            &mut item.age_days,
            &mut item.reasons,
            now,
            activity,
            STALE,
            Reason::Recent,
        );
        if let Err(error) = self.inspect_branch(&mut item, reference) {
            item.reasons.insert(Reason::CheckFailed);
            item.detail = Some(format!("{error:#}"));
        }
        item
    }

    fn inspect_branch(&self, item: &mut Branch, reference: &Ref) -> Result<()> {
        let upstream = self.upstream_tip(reference.upstream.as_deref());
        item.upstream_gone = reference.upstream.is_some() && upstream.is_none();
        if !item.merged_into_main && item.upstream_gone {
            let tree = reference
                .tree
                .as_deref()
                .context("branch tip has no tree")?;
            let matches = |base: &str| {
                self.refs.get(base).and_then(|base| base.tree.as_deref()) == Some(tree)
            };
            item.squash_tree_match = matches(MAIN) || matches("refs/remotes/origin/main");
        }
        if !item.merged_into_main && !item.squash_tree_match {
            item.reasons.insert(Reason::Unmerged);
        }
        if item.reasons.is_empty() {
            // Git -d prefers its configured upstream and falls back to the
            // primary checkout's HEAD if that ref is unavailable.
            let base = upstream.or(self.worktrees[0].head.as_deref());
            if !match base {
                Some(base) if base == reference.tip => true,
                Some(base) => ancestor(&self.primary, &reference.tip, base)?,
                None => false,
            } {
                item.reasons.insert(Reason::GitDeleteWouldRefuse);
            }
        }
        Ok(())
    }

    fn branch_refs(&self) -> Vec<(&String, &Ref)> {
        self.refs
            .iter()
            .filter(|(name, _)| name.starts_with(HEADS))
            .collect()
    }

    fn report(
        self,
        cwd: &Path,
        scratch: &Scratch,
        scratch_only: bool,
        open: &OpenFiles,
    ) -> RepoReport {
        let now = SystemTime::now();
        let under_scratch = |checkout: &Checkout| {
            scratch.contains(&checkout.path)
                || checkout
                    .path
                    .canonicalize()
                    .is_ok_and(|path| scratch.contains(&path))
        };
        let indexes: Vec<_> = (0..self.worktrees.len())
            .filter(|&index| !scratch_only || (index > 0 && under_scratch(&self.worktrees[index])))
            .collect();
        let mut worktrees = parallel(&indexes, |&index| {
            self.check_worktree(index, cwd, now, scratch, open)
        });
        if scratch_only {
            worktrees.retain(|item| item.scratch);
        }
        if worktrees.iter().any(|item| item.reasons.is_empty()) {
            let links = parallel(&self.worktrees, read_links);
            for item in worktrees.iter_mut().filter(|item| item.reasons.is_empty()) {
                guard_links(item, &self.worktrees, &links);
            }
        }
        let removable = worktrees
            .iter()
            .filter(|item| item.reasons.is_empty())
            .map(|item| item.path.as_path())
            .collect();
        let branches = if scratch_only {
            Vec::new()
        } else {
            parallel(&self.branch_refs(), |&(name, reference)| {
                self.check_branch(name, reference, &removable, now)
            })
        };
        RepoReport {
            path: self.primary,
            common: self.common,
            identity: self.identity,
            worktrees,
            branches,
        }
    }
}

fn days(now: SystemTime, time: SystemTime) -> u64 {
    now.duration_since(time).unwrap_or_default().as_secs() / (24 * 60 * 60)
}

fn set_age(
    age_days: &mut Option<u64>,
    reasons: &mut BTreeSet<Reason>,
    now: SystemTime,
    activity: Option<SystemTime>,
    window: Duration,
    recent: Reason,
) {
    match activity {
        Some(time) => {
            *age_days = Some(days(now, time));
            if now.duration_since(time).unwrap_or_default() < window {
                reasons.insert(recent);
            }
        }
        None => {
            reasons.insert(Reason::AgeUnknown);
        }
    }
}

enum Activity {
    Recent(PathBuf, SystemTime),
    Repository(PathBuf),
    Idle { bytes: u64 },
}

/// The first entry in a checkout modified after `since`, or a directory in
/// it holding a repository of its own, or else the disk blocks only this
/// checkout holds. Symlinks are not followed.
fn idle_walk(path: &Path, since: SystemTime) -> Result<Activity> {
    let root = fs::symlink_metadata(path)?;
    if root.modified()? > since {
        return Ok(Activity::Recent(path.to_owned(), root.modified()?));
    }
    let mut bytes = root.blocks() * 512;
    let mut pending = vec![path.to_owned()];
    while let Some(directory) = pending.pop() {
        let mut bare_markers = 0;
        for entry in fs::read_dir(&directory)? {
            let entry = entry?;
            let metadata = entry.metadata()?;
            let modified = metadata.modified()?;
            if modified > since {
                return Ok(Activity::Recent(entry.path(), modified));
            }
            // The checkout's own `.git` is the file at its top.
            match entry.file_name().to_str() {
                Some(".git") if directory != path => return Ok(Activity::Repository(directory)),
                Some("HEAD") if metadata.is_file() => bare_markers += 1,
                Some("objects" | "refs") if metadata.is_dir() => bare_markers += 1,
                _ => {}
            }
            if metadata.is_dir() {
                pending.push(entry.path());
            }
            // A hard-linked file (a pnpm store, say) outlives the checkout.
            if metadata.is_dir() || metadata.nlink() == 1 {
                bytes += metadata.blocks() * 512;
            }
        }
        if bare_markers == 3 {
            return Ok(Activity::Repository(directory));
        }
    }
    Ok(Activity::Idle { bytes })
}

/// Where a checkout's untracked and ignored symlinks resolve. Git lists a
/// wholly untracked or ignored directory once, so no directory is walked.
fn read_links(checkout: &Checkout) -> Result<Vec<PathBuf>> {
    if checkout.bare || !checkout.path.try_exists()? {
        return Ok(Vec::new());
    }
    let listed = read_git(
        &checkout.path,
        &["ls-files", "-z", "--others", "--directory"],
    )?;
    let mut targets = Vec::new();
    // A trailing slash marks a real directory; Git lists a symlink as a file.
    for name in listed
        .split_terminator('\0')
        .filter(|name| !name.ends_with('/'))
    {
        let entry = checkout.path.join(name);
        let link = match fs::read_link(&entry) {
            Ok(link) => link,
            // Not a symlink, or deleted since Git listed it.
            Err(error) if matches!(error.kind(), ErrorKind::InvalidInput | ErrorKind::NotFound) => {
                continue
            }
            Err(error) => return Err(error).with_context(|| format!("reading link {entry:?}")),
        };
        let parent = entry.parent().context("symlink has no parent")?;
        match parent.join(link).canonicalize() {
            Ok(target) => targets.push(target),
            // A dangling link has nothing left to break.
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(error).with_context(|| format!("resolving link {entry:?}")),
        }
    }
    Ok(targets)
}

/// Keeps a checkout any other checkout links into. A holder the plan would
/// also remove still counts: its own removal can fail the recheck, and its
/// link would then point at nothing.
fn guard_links(item: &mut Worktree, checkouts: &[Checkout], links: &[Result<Vec<PathBuf>>]) {
    for (holder, targets) in checkouts.iter().zip(links) {
        if holder.path == item.path {
            continue;
        }
        match targets {
            Ok(targets) => {
                if let Some(target) = targets.iter().find(|target| target.starts_with(&item.path)) {
                    item.reasons.insert(Reason::SymlinkTarget);
                    item.detail = Some(format!("{:?} links to {target:?}", holder.path));
                    return;
                }
            }
            Err(error) => {
                item.reasons.insert(Reason::CheckFailed);
                item.detail = Some(format!("reading symlinks in {:?}: {error:#}", holder.path));
                return;
            }
        }
    }
}

fn inspect_status(path: &Path, scratch: bool, reasons: &mut BTreeSet<Reason>) -> Result<()> {
    let tracked = read_git(path, &["ls-files", "-v", "--stage", "-z"])?;
    let mut index = BTreeSet::new();
    for line in tracked.split_terminator('\0') {
        let (entry, name) = line.split_once('\t').context("invalid Git index record")?;
        let (tag, mode) = entry.split_once(' ').context("missing Git index tag")?;
        if tag == "S" || tag.bytes().any(|byte| byte.is_ascii_lowercase()) {
            reasons.insert(Reason::HiddenIndexEntries);
        }
        if mode.starts_with("160000 ") {
            reasons.insert(Reason::Submodules);
        }
        index.insert(name);
    }
    // Status can launch a configured clean filter or inspect a separate Git
    // repository through a gitlink. Keep those checkouts out of the plan.
    if reasons.contains(&Reason::Submodules) || reasons.contains(&Reason::HiddenIndexEntries) {
        return Ok(());
    }
    if has_tracked_filter(path, &index)? {
        reasons.insert(Reason::TrackedFilter);
        return Ok(());
    }
    let status = read_git(
        path,
        &[
            "status",
            "--porcelain=v1",
            "-z",
            "--untracked-files=all",
            "--ignored=matching",
            "--ignore-submodules=none",
            "--no-renames",
        ],
    )?;
    let mut outputs = Vec::new();
    for line in status.split_terminator('\0') {
        let (status, name) = line
            .split_at_checked(3)
            .context("invalid Git status record")?;
        match status {
            "?? " => {
                reasons.insert(Reason::UntrackedFiles);
            }
            // A scratch session owns its ignored files; the idle walk that
            // follows proves them untouched and free of repositories.
            "!! " if scratch => {}
            "!! " if build_output(name, &index) => {
                outputs.push(name);
            }
            "!! " => {
                reasons.insert(Reason::UnknownIgnoredFiles);
            }
            _ => {
                reasons.insert(Reason::TrackedChanges);
            }
        }
    }
    // Searching build output for nested repositories reads every directory
    // in it. A checkout already kept needs no second reason.
    if reasons.is_empty() {
        for name in outputs {
            if !holds_no_repository(&path.join(name.trim_end_matches('/')))? {
                reasons.insert(Reason::UnknownIgnoredFiles);
                break;
            }
        }
    }
    Ok(())
}

fn has_tracked_filter(path: &Path, index: &BTreeSet<&str>) -> Result<bool> {
    if index.is_empty() {
        return Ok(false);
    }
    let mut child = git(path)
        .args(["check-attr", "-z", "--stdin", "filter"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut input = child.stdin.take().context("missing Git attribute input")?;
    let output = std::thread::scope(|scope| {
        let write = scope.spawn(move || {
            for name in index {
                input.write_all(name.as_bytes())?;
                input.write_all(b"\0")?;
            }
            std::io::Result::Ok(())
        });
        let output = child.wait_with_output();
        write
            .join()
            .map_err(|_| std::io::Error::other("Git attribute input thread failed"))??;
        output
    })?;
    let output = String::from_utf8(checked(output)?)?;
    let fields = output.split_terminator('\0').collect::<Vec<_>>();
    ensure!(
        fields.len() == 3 * index.len(),
        "incomplete Git attribute output"
    );
    Ok(fields
        .chunks_exact(3)
        .any(|fields| !matches!(fields[2], "unspecified" | "unset" | "set")))
}

/// Whether an ignored name is build output of a project with a tracked
/// manifest. Matching mode lists a whole ignored directory with a trailing
/// slash, and only known top-level output qualifies.
fn build_output(name: &str, index: &BTreeSet<&str>) -> bool {
    let manifest = match name {
        "target/" => "Cargo.toml",
        "node_modules/" | "dist/" | ".next/" | ".nuxt/" => "package.json",
        ".build/" => "Package.swift",
        _ => return false,
    };
    index.contains(manifest)
}

/// Whether ignored build output is a real directory with no checkout inside.
fn holds_no_repository(output: &Path) -> Result<bool> {
    if !fs::symlink_metadata(output)?.is_dir() {
        return Ok(false);
    }
    // An ignored output directory can still contain an independent checkout.
    let mut pending = vec![output.to_owned()];
    while let Some(directory) = pending.pop() {
        let mut bare_markers = 0;
        for entry in fs::read_dir(directory)? {
            let entry = entry?;
            let name = entry.file_name();
            if name == ".git" {
                return Ok(false);
            }
            if matches!(name.to_str(), Some("HEAD" | "objects" | "refs")) {
                bare_markers += 1;
            }
            if entry.file_type()?.is_dir() {
                pending.push(entry.path());
            }
        }
        if bare_markers == 3 {
            return Ok(false);
        }
    }
    Ok(true)
}

impl Inventory {
    fn issue(&mut self, path: &Path, error: impl std::fmt::Display) {
        self.issues.push(Issue {
            path: path.to_string_lossy().into_owned(),
            detail: format!("{error:#}"),
        });
    }

    /// Directories under the roots holding a `.git` entry or the three marks
    /// of a bare repository. The walk stops at bare repositories and at linked
    /// checkouts (a `.git` file), whose repository lists them, and skips
    /// dependency and build-output folders.
    fn discover(&mut self) -> Vec<PathBuf> {
        let found = Arc::new(Mutex::new(Vec::new()));
        for root in self.roots.clone() {
            let sink = Arc::clone(&found);
            let walk = jwalk::WalkDir::new(&root)
                .skip_hidden(false)
                .follow_links(false)
                .process_read_dir(move |_, directory, _, children| {
                    let mut dot_git = None;
                    let mut bare_markers = 0;
                    for child in children.iter().flatten() {
                        let kind = child.file_type();
                        match child.file_name().to_str() {
                            Some(".git") => dot_git = Some(kind.is_dir()),
                            Some("HEAD") if kind.is_file() => bare_markers += 1,
                            Some("refs" | "objects") if kind.is_dir() => bare_markers += 1,
                            _ => {}
                        }
                    }
                    let bare = bare_markers == 3 && dot_git.is_none();
                    if bare || dot_git.is_some() {
                        let mut found = sink.lock().expect("repository list lock");
                        found.push(directory.to_owned());
                    }
                    let stop = bare || dot_git == Some(false);
                    for child in children.iter_mut().flatten() {
                        let name = child.file_name().to_str().unwrap_or_default();
                        if stop || name == ".git" || SKIP_DIRS.contains(&name) {
                            child.read_children_path = None;
                        }
                    }
                });
            for entry in walk {
                if let Err(error) = entry {
                    let path = error.path().map_or_else(|| root.clone(), Path::to_owned);
                    self.issue(&path, error);
                }
            }
        }
        let mut found = std::mem::take(&mut *found.lock().expect("repository list lock"));
        found.sort();
        found.dedup();
        found
    }

    pub fn scan(
        roots: Vec<PathBuf>,
        scratch: &Scratch,
        progress: &mut dyn FnMut(Progress) -> Result<()>,
    ) -> Result<Self> {
        Self::scan_scoped(roots, scratch, false, progress)
    }

    /// Inventory only the agent scratch checkouts: repositories are found
    /// from the scratch roots rather than the code roots, and each report
    /// holds just its scratch worktrees (no branches, no primary checkout).
    pub fn scan_scratch(scratch: &Scratch) -> Result<Self> {
        Self::scan_scoped(scratch.existing_roots(), scratch, true, &mut |_| Ok(()))
    }

    fn scan_scoped(
        roots: Vec<PathBuf>,
        scratch: &Scratch,
        scratch_only: bool,
        progress: &mut dyn FnMut(Progress) -> Result<()>,
    ) -> Result<Self> {
        read_git(Path::new("."), &["--version"]).context("starting Git")?;
        let mut inventory = Self::default();
        for root in roots {
            match root.canonicalize() {
                Ok(root) if root.is_dir() && root.to_str().is_some() => inventory.roots.push(root),
                Ok(_) => inventory.issue(&root, "scan root must be a UTF-8 directory"),
                Err(error) => inventory.issue(&root, error),
            }
        }
        inventory.roots.sort();
        inventory.roots.dedup();
        let cwd = std::env::current_dir()?.canonicalize()?;
        let mut repos = Vec::new();
        let mut commons = BTreeSet::new();
        // Checkouts a repository already read has listed need no Git call.
        let mut listed = BTreeSet::new();
        for path in inventory.discover() {
            if listed.contains(&path) {
                continue;
            }
            let result = (|| {
                ensure!(path.to_str().is_some(), "repository path is not UTF-8");
                let common = git_path(&path, "--git-common-dir", None)?.canonicalize()?;
                if commons.contains(&common) {
                    return Ok(None);
                }
                let repo = Repo::read(&path, common.clone())?;
                ensure!(
                    repo.primary.to_str().is_some() && common.to_str().is_some(),
                    "repository path is not UTF-8"
                );
                commons.insert(common);
                Ok(Some(repo))
            })();
            match result {
                Ok(Some(repo)) => {
                    let checkouts = repo.worktrees.iter();
                    listed.extend(checkouts.filter_map(|item| item.path.canonicalize().ok()));
                    repos.push(repo);
                }
                Ok(None) => {}
                Err(error) => inventory.issue(&path, error),
            }
        }
        repos.sort_by(|first, second| first.primary.cmp(&second.primary));
        progress(Progress::Discovered {
            repositories: repos.len(),
            worktrees: repos.iter().map(|repo| repo.worktrees.len()).sum(),
            branches: repos.iter().map(|repo| repo.branch_refs().len()).sum(),
        })?;
        let open = OpenFiles::default();
        for repo in repos {
            let report = repo.report(&cwd, scratch, scratch_only, &open);
            progress(Progress::Repo(&report))?;
            inventory.repos.push(report);
        }
        inventory
            .issues
            .sort_by(|first, second| first.path.cmp(&second.path));
        Ok(inventory)
    }

    pub fn apply(&self, scratch: &Scratch) -> Result<PruneResult> {
        self.apply_scoped(scratch, false)
    }

    /// Recheck and remove only idle agent scratch worktrees; never a branch.
    pub fn apply_scratch(&self, scratch: &Scratch) -> Result<PruneResult> {
        self.apply_scoped(scratch, true)
    }

    fn apply_scoped(&self, scratch: &Scratch, scratch_only: bool) -> Result<PruneResult> {
        let cwd = std::env::current_dir()?.canonicalize()?;
        let mut result = PruneResult::default();
        for report in &self.repos {
            let mut scratch_removed = false;
            for item in report
                .worktrees
                .iter()
                .filter(|item| item.reasons.is_empty() && (item.scratch || !scratch_only))
            {
                let outcome = report.remove_worktree(item, &cwd, scratch);
                if result.record(report, item.path.to_string_lossy().into_owned(), outcome) {
                    result.removed_worktrees += 1;
                    scratch_removed |= item.scratch;
                    result.removed.push(Removed {
                        repo: report.path.clone(),
                        path: item.path.clone(),
                        scratch: item.scratch,
                        bytes: item.bytes,
                    });
                }
            }
            if scratch_removed {
                let outcome = git(&report.path)
                    .args(["worktree", "prune"])
                    .output()
                    .map_err(anyhow::Error::from)
                    .and_then(git_removal);
                result.record(report, "git worktree prune".to_owned(), outcome);
            }
            for item in report
                .branches
                .iter()
                .filter(|item| item.reasons.is_empty() && !scratch_only)
            {
                let outcome = report.remove_branch(item);
                if result.record(report, item.name.clone(), outcome) {
                    result.removed_branches += 1;
                }
            }
        }
        Ok(result)
    }
}

type Outcome = Result<(BTreeSet<Reason>, Option<String>)>;

impl RepoReport {
    fn recheck(&self) -> Result<Repo> {
        let common = git_path(&self.path, "--git-common-dir", None)?.canonicalize()?;
        let repo = Repo::read(&self.path, common)?;
        ensure!(
            repo.primary == self.path
                && repo.common == self.common
                && repo.identity == self.identity,
            "repository identity changed since the plan"
        );
        Ok(repo)
    }

    fn remove_worktree(&self, planned: &Worktree, cwd: &Path, scratch: &Scratch) -> Outcome {
        let repo = self.recheck()?;
        let Some(index) = repo
            .worktrees
            .iter()
            .position(|checkout| checkout.path == planned.path)
        else {
            return Ok((BTreeSet::from([Reason::ChangedSincePlan]), None));
        };
        // Open files are listed afresh for every removal.
        let open = OpenFiles::default();
        let mut live = repo.check_worktree(index, cwd, SystemTime::now(), scratch, &open);
        if live.head != planned.head
            || live.branch != planned.branch
            || live.marker != planned.marker
        {
            live.reasons.insert(Reason::ChangedSincePlan);
        }
        if live.reasons.is_empty() {
            let links = parallel(&repo.worktrees, read_links);
            guard_links(&mut live, &repo.worktrees, &links);
        }
        if !live.reasons.is_empty() {
            return Ok((live.reasons, live.detail));
        }
        let mut remove = git(&repo.primary);
        remove.args(["worktree", "remove"]);
        // Forced, so the recheck above is the only gate a scratch removal passes.
        if live.scratch {
            remove.arg("--force");
        }
        git_removal(remove.arg("--").arg(&live.path).output()?)
    }

    fn remove_branch(&self, planned: &Branch) -> Outcome {
        let repo = self.recheck()?;
        let name = format!("{HEADS}{}", planned.name);
        let Some(reference) = repo.refs.get(&name) else {
            return Ok((BTreeSet::from([Reason::ChangedSincePlan]), None));
        };
        let mut live = repo.check_branch(&name, reference, &BTreeSet::new(), SystemTime::now());
        if live.tip != planned.tip {
            live.reasons.insert(Reason::ChangedSincePlan);
        }
        if !live.reasons.is_empty() {
            return Ok((live.reasons, live.detail));
        }
        let output = git(&repo.primary)
            .args(["branch", "-d", "--", &live.name])
            .output()?;
        git_removal(output)
    }
}

fn git_removal(output: Output) -> Outcome {
    match checked(output) {
        Ok(_) => Ok((BTreeSet::new(), None)),
        Err(error) => Ok((
            BTreeSet::from([Reason::GitRefused]),
            Some(error.to_string()),
        )),
    }
}

impl PruneResult {
    fn record(&mut self, report: &RepoReport, item: String, outcome: Outcome) -> bool {
        let (reasons, detail) = outcome.unwrap_or_else(|error| {
            (
                BTreeSet::from([Reason::CheckFailed]),
                Some(format!("{error:#}")),
            )
        });
        if reasons.is_empty() {
            return true;
        }
        self.skipped.push(Skipped {
            repo: report.path.clone(),
            item,
            reasons,
            detail,
        });
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scratch_roots_match_checkouts_at_any_depth_below_them() {
        let roots = [
            "/private/tmp/claude-*/**/scratchpad/".to_owned(),
            "~/.codex/worktrees".to_owned(),
        ];
        let home = Path::new("/Users/u");
        let scratch = Scratch::new(&roots, Duration::ZERO, home).unwrap();
        for path in [
            "/private/tmp/claude-501/-Users-u-Code-x/0f3a/scratchpad/wt",
            "/private/tmp/claude-501/scratchpad/wt",
            "/private/tmp/claude-501/p/s/scratchpad/wt/nested",
            "/Users/u/.codex/worktrees/1a2b/repo",
        ] {
            assert!(scratch.contains(Path::new(path)), "{path}");
        }
        for path in [
            "/private/tmp/claude-501/p/s/notes/wt",
            "/private/tmp/other/p/scratchpad/wt",
            "/private/tmp/claude-501/p/scratchpad-old/wt",
            "/Users/u/Code/repo",
            "/Users/u/.codex/sessions/1a2b",
        ] {
            assert!(!scratch.contains(Path::new(path)), "{path}");
        }
        let relative = ["tmp/*".to_owned()];
        assert!(Scratch::new(&relative, Duration::ZERO, home).is_err());
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "diskspace-git-{tag}-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir.canonicalize().unwrap()
    }

    fn run_git(dir: &Path, args: &[&str]) {
        let output = Command::new("git")
            .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
            .args(["-c", "commit.gpgsign=false"])
            .args(args)
            .current_dir(dir)
            .output()
            .unwrap();
        assert!(output.status.success(), "git {args:?}: {output:?}");
    }

    #[test]
    fn existing_roots_stop_at_the_first_match_and_skip_other_folders() {
        let base = temp_dir("roots");
        let wanted = base.join("claude-501/proj/session/scratchpad");
        fs::create_dir_all(wanted.join("wt/scratchpad")).unwrap();
        fs::create_dir_all(base.join("other/proj/session/scratchpad")).unwrap();
        fs::create_dir_all(base.join("claude-501/proj/node_modules/scratchpad")).unwrap();
        let roots = [format!("{}/claude-*/**/scratchpad", base.display())];
        let scratch = Scratch::new(&roots, Duration::ZERO, &base).unwrap();
        assert_eq!(scratch.existing_roots(), [wanted]);
        fs::remove_dir_all(&base).unwrap();
    }

    /// The scratch-only scope reports and removes the idle scratch worktree
    /// and nothing else: not the other worktree, the primary, or a branch.
    #[test]
    fn scratch_scope_removes_only_idle_scratch_worktrees() {
        let base = temp_dir("scope");
        let repo = base.join("repo");
        fs::create_dir_all(&repo).unwrap();
        run_git(&repo, &["init", "-q", "-b", "main"]);
        fs::write(repo.join("README"), "x").unwrap();
        run_git(&repo, &["add", "README"]);
        run_git(&repo, &["commit", "-q", "-m", "init"]);
        run_git(&repo, &["branch", "merged-topic"]);
        let scratch_root = base.join("scratchpad");
        fs::create_dir_all(&scratch_root).unwrap();
        let idle = scratch_root.join("wt");
        let other = base.join("elsewhere");
        run_git(
            &repo,
            &["worktree", "add", "-q", "--detach", idle.to_str().unwrap()],
        );
        run_git(
            &repo,
            &["worktree", "add", "-q", "--detach", other.to_str().unwrap()],
        );

        let roots = [scratch_root.to_string_lossy().into_owned()];
        let scratch = Scratch::new(&roots, Duration::ZERO, &base).unwrap();
        let inventory = Inventory::scan_scratch(&scratch).unwrap();
        assert_eq!(inventory.repos.len(), 1, "{inventory:?}");
        let report = &inventory.repos[0];
        assert!(report.branches.is_empty());
        let paths: Vec<_> = report.worktrees.iter().map(|w| w.path.clone()).collect();
        assert_eq!(paths, std::slice::from_ref(&idle));
        assert!(report.worktrees[0].reasons.is_empty(), "{report:?}");
        assert!(report.worktrees[0].bytes.is_some());

        let result = inventory.apply_scratch(&scratch).unwrap();
        assert_eq!(result.removed_worktrees, 1, "{result:?}");
        assert_eq!(result.removed_branches, 0);
        assert_eq!(result.removed[0].path, idle);
        assert!(!idle.exists());
        assert!(other.join("README").exists());
        let branches = read_git(&repo, &["branch", "--format=%(refname)"]).unwrap();
        assert!(branches.contains("refs/heads/merged-topic"));
        fs::remove_dir_all(&base).unwrap();
    }
}
