//! The only cleanups diskspace runs without asking: idle agent scratch
//! worktrees and old, unopened files in the agent tmp folders.
//!
//! Both regenerate (an agent makes a new checkout or temp file when it needs
//! one), both are rechecked from disk immediately before each removal, and
//! every removal lands in the receipts ledger. Nothing else is reachable from
//! here: caches, model weights, VM images and everything else stay
//! suggestions.

use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::core::git_prune::{Inventory, Scratch};
use crate::core::history::{self, ActionKind, Entry};
use crate::profile::Profile;

/// Old agent tmp entries removed per run, largest first. Each removal runs
/// its own open-file check, so this bounds a watch tick.
pub const TMP_REMOVALS_PER_RUN: usize = 500;

/// Receipts list at most this many paths for one tmp root; the count and
/// byte total cover the rest.
const RECEIPT_PATHS: usize = 50;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum SafeClass {
    /// Agent scratch worktrees idle past `preferences.agent_scratch_idle_hours`.
    AgentScratch,
    /// Files older than three days in the agent tmp folders, open nowhere.
    AgentTmp,
}

impl SafeClass {
    pub const ALL: [SafeClass; 2] = [SafeClass::AgentScratch, SafeClass::AgentTmp];

    pub fn slug(self) -> &'static str {
        match self {
            SafeClass::AgentScratch => "agent-scratch",
            SafeClass::AgentTmp => "agent-tmp",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            SafeClass::AgentScratch => "idle agent scratch",
            SafeClass::AgentTmp => "old agent tmp",
        }
    }
}

/// The classes the watch may clear on its own, per the profile.
pub fn enabled_classes(profile: &Profile) -> Vec<SafeClass> {
    let prefs = &profile.preferences;
    SafeClass::ALL
        .into_iter()
        .filter(|class| match class {
            SafeClass::AgentScratch => prefs.auto_clean_agent_scratch,
            SafeClass::AgentTmp => prefs.auto_clean_agent_tmp,
        })
        .collect()
}

/// Who asked for the cleanup; recorded on each receipt.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Trigger {
    Cli,
    Watch,
    Notification,
}

#[derive(Debug, Clone, Serialize)]
pub struct Item {
    pub path: PathBuf,
    pub bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct Kept {
    pub path: String,
    pub reason: String,
}

#[derive(Debug, Serialize)]
pub struct ClassOutcome {
    pub class: SafeClass,
    pub applied: bool,
    /// Eligible when this run looked.
    pub found: Vec<Item>,
    /// Removed after the recheck (always empty for a preview).
    pub removed: Vec<Item>,
    /// Eligible at first, then kept because the recheck said no.
    pub kept: Vec<Kept>,
    /// The class could not be checked at all.
    pub error: Option<String>,
}

impl ClassOutcome {
    fn new(class: SafeClass, applied: bool) -> Self {
        Self {
            class,
            applied,
            found: Vec::new(),
            removed: Vec::new(),
            kept: Vec::new(),
            error: None,
        }
    }

    pub fn found_bytes(&self) -> u64 {
        self.found.iter().map(|item| item.bytes).sum()
    }

    pub fn removed_bytes(&self) -> u64 {
        self.removed.iter().map(|item| item.bytes).sum()
    }
}

/// Where the cleanup looks and writes its receipts. Production passes `$HOME`
/// and `~/.diskspace`; tests pass a temp tree.
pub struct Env<'a> {
    pub profile: &'a Profile,
    pub home: &'a Path,
    pub ledger: &'a Path,
    /// Unix seconds; the tmp age test measures against it.
    pub now: i64,
}

/// Find, and with `apply` recheck and remove, each class in `classes`.
pub fn run(classes: &[SafeClass], apply: bool, trigger: Trigger, env: &Env) -> Vec<ClassOutcome> {
    classes
        .iter()
        .map(|&class| {
            let mut outcome = ClassOutcome::new(class, apply);
            let result = match class {
                SafeClass::AgentScratch => scratch(&mut outcome, apply, env),
                SafeClass::AgentTmp => agent_tmp(&mut outcome, apply, env),
            };
            if let Err(error) = result {
                outcome.error = Some(format!("{error:#}"));
            }
            if apply {
                record(&outcome, trigger, env);
            }
            outcome
        })
        .collect()
}

fn scratch(outcome: &mut ClassOutcome, apply: bool, env: &Env) -> Result<()> {
    let prefs = &env.profile.preferences;
    let policy = Scratch::new(
        &env.profile.paths.agent_scratch_roots,
        Duration::from_secs(prefs.agent_scratch_idle_hours * 60 * 60),
        env.home,
    )?;
    let inventory = Inventory::scan_scratch(&policy)?;
    for report in &inventory.repos {
        for item in &report.worktrees {
            if item.scratch && item.reasons.is_empty() {
                outcome.found.push(Item {
                    path: item.path.clone(),
                    bytes: item.bytes.unwrap_or_default(),
                });
            }
        }
    }
    if !apply || outcome.found.is_empty() {
        return Ok(());
    }
    let result = inventory.apply_scratch(&policy)?;
    outcome.removed = result
        .removed
        .into_iter()
        .filter(|removed| removed.scratch)
        .map(|removed| Item {
            path: removed.path,
            bytes: removed.bytes.unwrap_or_default(),
        })
        .collect();
    outcome.kept = result
        .skipped
        .into_iter()
        .filter(|skipped| skipped.item != "git worktree prune")
        .map(|skipped| Kept {
            reason: skipped
                .reasons
                .iter()
                .map(|reason| reason.label())
                .collect::<Vec<_>>()
                .join(", "),
            path: skipped.item,
        })
        .collect();
    Ok(())
}

#[cfg(target_os = "macos")]
fn agent_tmp(outcome: &mut ClassOutcome, apply: bool, env: &Env) -> Result<()> {
    use crate::commands::tmp_cleanup;
    let roots: Vec<PathBuf> = tmp_cleanup::agent_roots(env.home)
        .into_iter()
        .filter(|root| root.is_dir())
        .collect();
    if roots.is_empty() {
        return Ok(());
    }
    let sweep = tmp_cleanup::sweep_roots(&roots, env.now, apply, TMP_REMOVALS_PER_RUN)?;
    let item = |swept: tmp_cleanup::Swept| Item {
        path: swept.path,
        bytes: swept.bytes,
    };
    outcome.found = sweep.found.into_iter().map(item).collect();
    outcome.removed = sweep.removed.into_iter().map(item).collect();
    outcome.kept = sweep
        .errors
        .into_iter()
        .map(|error| Kept {
            path: String::new(),
            reason: error,
        })
        .collect();
    Ok(())
}

#[cfg(not(target_os = "macos"))]
fn agent_tmp(_outcome: &mut ClassOutcome, _apply: bool, _env: &Env) -> Result<()> {
    anyhow::bail!("agent tmp cleanup is macOS-only in this build")
}

/// One receipt per removed worktree; one per tmp folder (the files in it can
/// number in the thousands), listing the first paths.
fn record(outcome: &ClassOutcome, trigger: Trigger, env: &Env) {
    let entry = |path: PathBuf, bytes: u64, extra: Option<(usize, Vec<String>)>| {
        let mut context = serde_json::Map::new();
        context.insert("auto".into(), (trigger == Trigger::Watch).into());
        context.insert("class".into(), outcome.class.slug().into());
        context.insert(
            "trigger".into(),
            serde_json::to_value(trigger).unwrap_or_default(),
        );
        if let Some((count, paths)) = extra {
            context.insert("items".into(), count.into());
            context.insert("paths".into(), paths.into());
        }
        Entry {
            ts: chrono::Utc::now(),
            command: ActionKind::Reclaim,
            candidate_id: None,
            rule_id: Some(format!("autoclean:{}", outcome.class.slug())),
            path,
            size_bytes: bytes,
            df_before: None,
            df_after: None,
            actually_freed: None,
            reversible: false,
            undo_cmd: None,
            rule_confidence: None,
            context,
        }
    };
    match outcome.class {
        SafeClass::AgentScratch => {
            for item in &outcome.removed {
                history::append_to_base(env.ledger, &entry(item.path.clone(), item.bytes, None));
            }
        }
        SafeClass::AgentTmp => {
            let mut by_root: std::collections::BTreeMap<PathBuf, (u64, Vec<String>)> =
                Default::default();
            for item in &outcome.removed {
                let root = tmp_root_of(&item.path, env.home);
                let slot = by_root.entry(root).or_default();
                slot.0 += item.bytes;
                slot.1.push(item.path.to_string_lossy().into_owned());
            }
            for (root, (bytes, paths)) in by_root {
                let count = paths.len();
                let listed = paths.into_iter().take(RECEIPT_PATHS).collect();
                history::append_to_base(env.ledger, &entry(root, bytes, Some((count, listed))));
            }
        }
    }
}

/// The agent tmp folder an entry sits in (its receipt groups by this).
fn tmp_root_of(path: &Path, home: &Path) -> PathBuf {
    [".codex/tmp", ".claude/tmp", ".hermes/tmp", ".openclaw/tmp"]
        .iter()
        .map(|root| home.join(root))
        .find(|root| path.starts_with(root))
        .unwrap_or_else(|| path.parent().unwrap_or(path).to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::process::Command;

    fn temp_home(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "diskspace-autoclean-{tag}-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir.canonicalize().unwrap()
    }

    fn git(dir: &Path, args: &[&str]) {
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
    fn defaults_enable_exactly_the_two_safe_classes() {
        let profile = Profile::default();
        assert_eq!(enabled_classes(&profile), SafeClass::ALL);
        let mut off = Profile::default();
        off.preferences.auto_clean_agent_scratch = false;
        assert_eq!(enabled_classes(&off), [SafeClass::AgentTmp]);
        off.preferences.auto_clean_agent_tmp = false;
        assert!(enabled_classes(&off).is_empty());
    }

    /// A watch-triggered run removes the idle scratch worktree and the old
    /// agent tmp file, and nothing else in the tree: not a worktree outside
    /// the scratch roots, a cache, model weights, a VM image, or a file in
    /// /tmp-like folders that are not agent tmp.
    #[cfg(target_os = "macos")]
    #[test]
    fn autoclean_touches_only_the_two_safe_classes() {
        let home = temp_home("only-safe");
        let repo = home.join("Code/repo");
        fs::create_dir_all(&repo).unwrap();
        git(&repo, &["init", "-q", "-b", "main"]);
        fs::write(repo.join("README"), "x").unwrap();
        git(&repo, &["add", "README"]);
        git(&repo, &["commit", "-q", "-m", "init"]);
        let scratch_root = home.join("scratch");
        fs::create_dir_all(&scratch_root).unwrap();
        let idle = scratch_root.join("wt");
        let kept_worktree = home.join("Code/feature");
        git(
            &repo,
            &["worktree", "add", "-q", "--detach", idle.to_str().unwrap()],
        );
        git(
            &repo,
            &[
                "worktree",
                "add",
                "-q",
                "--detach",
                kept_worktree.to_str().unwrap(),
            ],
        );

        let agent_tmp = home.join(".claude/tmp/session.log");
        let untouched = [
            home.join("Library/Caches/com.example/cache.bin"),
            home.join(".cache/huggingface/hub/models--x/blobs/weights.safetensors"),
            home.join(".orbstack/data.img"),
            home.join("tmp/old.log"),
            home.join("Downloads/old.zip"),
        ];
        for path in untouched.iter().chain([&agent_tmp]) {
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, vec![b'x'; 8192]).unwrap();
        }

        let mut profile = Profile::default();
        profile.paths.agent_scratch_roots = vec![scratch_root.to_string_lossy().into_owned()];
        profile.preferences.agent_scratch_idle_hours = 0;
        let ledger = home.join(".diskspace");
        let env = Env {
            profile: &profile,
            home: &home,
            ledger: &ledger,
            // Everything written above looks four days old.
            now: chrono::Utc::now().timestamp() + 4 * 86_400,
        };
        let outcomes = run(&enabled_classes(&profile), true, Trigger::Watch, &env);

        for outcome in &outcomes {
            assert!(outcome.error.is_none(), "{outcome:?}");
        }
        assert!(!idle.exists(), "idle scratch worktree removed");
        assert!(!agent_tmp.exists(), "old agent tmp file removed");
        assert!(kept_worktree.join("README").exists());
        assert!(repo.join("README").exists());
        for path in &untouched {
            assert!(path.exists(), "{path:?} must be left alone");
        }
        let receipts = history::read_all_in_pub(&ledger).unwrap();
        assert_eq!(receipts.len(), 2, "{receipts:?}");
        assert!(receipts
            .iter()
            .all(|r| r.context.get("auto") == Some(&serde_json::Value::Bool(true))));
        fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn a_preview_removes_nothing_and_writes_no_receipt() {
        let home = temp_home("preview");
        let mut profile = Profile::default();
        profile.paths.agent_scratch_roots = vec![home.join("scratch").display().to_string()];
        let ledger = home.join(".diskspace");
        let env = Env {
            profile: &profile,
            home: &home,
            ledger: &ledger,
            now: chrono::Utc::now().timestamp(),
        };
        let outcomes = run(&[SafeClass::AgentScratch], false, Trigger::Cli, &env);
        assert!(!outcomes[0].applied);
        assert!(outcomes[0].removed.is_empty());
        assert!(!ledger.join("history.jsonl").exists());
        fs::remove_dir_all(&home).unwrap();
    }
}
