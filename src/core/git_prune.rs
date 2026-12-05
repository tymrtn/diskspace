//! Local Git inventory and conservative, rechecked removal.

use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const STALE: Duration = Duration::from_secs(7 * 24 * 60 * 60);
const HEADS: &str = "refs/heads/";
const MAIN: &str = "refs/heads/main";
const ORIGIN: &str = "refs/remotes/origin/";

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    PrimaryCheckout,
    CurrentCheckout,
    MainBranch,
    Locked,
    MissingWorktree,
    Recent,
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
}

#[derive(Debug, Serialize)]
pub struct Skipped {
    pub repo: PathBuf,
    pub item: String,
    pub reasons: BTreeSet<Reason>,
    pub detail: Option<String>,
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
                "detached" | "bare" => {}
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
                "--format=%(refname)%00%(objectname)%00%(upstream)%00%(committerdate:unix)",
            ],
        )?;
        for line in output.lines() {
            let fields: Vec<_> = line.split('\0').collect();
            let [name, tip, upstream, committed] = fields.as_slice() else {
                bail!("invalid Git reference record");
            };
            ensure!(oid(tip), "invalid reference object ID");
            refs.insert(
                (*name).to_owned(),
                Ref {
                    tip: (*tip).to_owned(),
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

    fn tree(&self, tip: &str) -> Result<String> {
        Ok(read_git(
            &self.primary,
            &["rev-parse", "--verify", &format!("{tip}^{{tree}}")],
        )?
        .trim_end()
        .to_owned())
    }

    fn check_worktree(&self, index: usize, cwd: &Path, now: SystemTime) -> Worktree {
        let checkout = &self.worktrees[index];
        let mut item = Worktree {
            path: checkout.path.clone(),
            head: checkout.head.clone(),
            branch: checkout.branch.clone(),
            age_days: None,
            reasons: BTreeSet::new(),
            detail: None,
            marker: None,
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
        if let Err(error) = self.inspect_worktree(&mut item, cwd, now) {
            item.reasons.insert(Reason::CheckFailed);
            item.detail = Some(format!("{error:#}"));
        }
        item
    }

    fn inspect_worktree(&self, item: &mut Worktree, cwd: &Path, now: SystemTime) -> Result<()> {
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
        inspect_status(&path, &mut item.reasons)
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
        set_age(&mut item.age_days, &mut item.reasons, now, activity);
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
            let tree = self.tree(&reference.tip)?;
            for base in [MAIN, "refs/remotes/origin/main"] {
                if let Some(base) = self.refs.get(base) {
                    if self.tree(&base.tip)? == tree {
                        item.squash_tree_match = true;
                        break;
                    }
                }
            }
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

    fn report(self, cwd: &Path) -> RepoReport {
        let now = SystemTime::now();
        let worktrees: Vec<_> = (0..self.worktrees.len())
            .map(|index| self.check_worktree(index, cwd, now))
            .collect();
        let removable = worktrees
            .iter()
            .filter(|item| item.reasons.is_empty())
            .map(|item| item.path.as_path())
            .collect();
        let branches = self
            .refs
            .iter()
            .filter(|(name, _)| name.starts_with(HEADS))
            .map(|(name, reference)| self.check_branch(name, reference, &removable, now))
            .collect();
        RepoReport {
            path: self.primary,
            common: self.common,
            identity: self.identity,
            worktrees,
            branches,
        }
    }
}

fn set_age(
    days: &mut Option<u64>,
    reasons: &mut BTreeSet<Reason>,
    now: SystemTime,
    activity: Option<SystemTime>,
) {
    match activity {
        Some(time) => {
            let age = now.duration_since(time).unwrap_or_default();
            *days = Some(age.as_secs() / (24 * 60 * 60));
            if age < STALE {
                reasons.insert(Reason::Recent);
            }
        }
        None => {
            reasons.insert(Reason::AgeUnknown);
        }
    }
}

fn inspect_status(path: &Path, reasons: &mut BTreeSet<Reason>) -> Result<()> {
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
    for line in status.split_terminator('\0') {
        let (status, name) = line
            .split_at_checked(3)
            .context("invalid Git status record")?;
        match status {
            "?? " => {
                reasons.insert(Reason::UntrackedFiles);
            }
            "!! " if ignored_build_output(path, name, &index)? => {}
            "!! " => {
                reasons.insert(Reason::UnknownIgnoredFiles);
            }
            _ => {
                reasons.insert(Reason::TrackedChanges);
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

fn ignored_build_output(path: &Path, name: &str, index: &BTreeSet<&str>) -> Result<bool> {
    // Matching mode lists a whole ignored directory with a trailing slash.
    // Only known top-level output for a project with a tracked manifest qualifies.
    let manifest = match name {
        "target/" => "Cargo.toml",
        "node_modules/" | "dist/" | ".next/" | ".nuxt/" => "package.json",
        ".build/" => "Package.swift",
        _ => return Ok(false),
    };
    if !index.contains(manifest) {
        return Ok(false);
    }
    if !fs::symlink_metadata(path.join(name.trim_end_matches('/')))?.is_dir() {
        return Ok(false);
    }
    // An ignored output directory can still contain an independent checkout.
    let mut pending = vec![path.join(name)];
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

    pub fn scan(roots: Vec<PathBuf>) -> Result<Self> {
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
        let mut pending = inventory.roots.clone();
        let mut roots_seen = BTreeSet::new();
        let mut repositories_seen = BTreeSet::new();
        while let Some(path) = pending.pop() {
            if inventory.roots.contains(&path) && !roots_seen.insert(path.clone()) {
                continue;
            }
            let entries = match fs::read_dir(&path) {
                Ok(entries) => entries,
                Err(error) => {
                    inventory.issue(&path, error);
                    continue;
                }
            };
            let mut dot_git = false;
            let mut bare_markers = 0;
            let mut directories = Vec::new();
            for entry in entries {
                let (entry, kind) =
                    match entry.and_then(|entry| Ok((entry.path(), entry.file_type()?))) {
                        Ok(entry) => entry,
                        Err(error) => {
                            inventory.issue(&path, error);
                            continue;
                        }
                    };
                match entry.file_name().and_then(|name| name.to_str()) {
                    Some(".git") => {
                        dot_git = true;
                        continue;
                    }
                    Some("HEAD") if kind.is_file() => bare_markers += 1,
                    Some("refs" | "objects") if kind.is_dir() => bare_markers += 1,
                    _ => {}
                }
                if kind.is_dir() {
                    directories.push(entry);
                }
            }
            let bare = bare_markers == 3 && !dot_git;
            if !bare {
                pending.extend(directories);
            }
            if dot_git || bare {
                let result = (|| {
                    ensure!(path.to_str().is_some(), "repository path is not UTF-8");
                    let common = git_path(&path, "--git-common-dir", None)?.canonicalize()?;
                    if !repositories_seen.contains(&common) {
                        let repo = Repo::read(&path, common.clone())?;
                        ensure!(
                            repo.primary.to_str().is_some() && common.to_str().is_some(),
                            "repository path is not UTF-8"
                        );
                        inventory.repos.push(repo.report(&cwd));
                        repositories_seen.insert(common);
                    }
                    Ok(())
                })();
                if let Err(error) = result as Result<()> {
                    inventory.issue(&path, error);
                }
            }
        }
        inventory
            .repos
            .sort_by(|first, second| first.path.cmp(&second.path));
        inventory
            .issues
            .sort_by(|first, second| first.path.cmp(&second.path));
        Ok(inventory)
    }

    pub fn apply(&self) -> Result<PruneResult> {
        let cwd = std::env::current_dir()?.canonicalize()?;
        let mut result = PruneResult::default();
        for report in &self.repos {
            for item in report
                .worktrees
                .iter()
                .filter(|item| item.reasons.is_empty())
            {
                let outcome = report.remove_worktree(item, &cwd);
                if result.record(report, item.path.to_string_lossy().into_owned(), outcome) {
                    result.removed_worktrees += 1;
                }
            }
            for item in report
                .branches
                .iter()
                .filter(|item| item.reasons.is_empty())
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

    fn remove_worktree(&self, planned: &Worktree, cwd: &Path) -> Outcome {
        let repo = self.recheck()?;
        let Some(index) = repo
            .worktrees
            .iter()
            .position(|checkout| checkout.path == planned.path)
        else {
            return Ok((BTreeSet::from([Reason::ChangedSincePlan]), None));
        };
        let mut live = repo.check_worktree(index, cwd, SystemTime::now());
        if live.head != planned.head
            || live.branch != planned.branch
            || live.marker != planned.marker
        {
            live.reasons.insert(Reason::ChangedSincePlan);
        }
        if !live.reasons.is_empty() {
            return Ok((live.reasons, live.detail));
        }
        let output = git(&repo.primary)
            .args(["worktree", "remove", "--"])
            .arg(&live.path)
            .output()?;
        git_removal(output)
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
