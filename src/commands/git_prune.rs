use anyhow::{ensure, Context as _, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{BufWriter, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use crate::core::git_prune::{Inventory, Reason};
use crate::{output::Context, profile};

const PLAN_VERSION: u32 = 1;

#[derive(Deserialize, Serialize)]
struct Plan {
    version: u32,
    inventory: Inventory,
}

#[derive(Default, Serialize)]
struct Totals {
    repositories: usize,
    worktrees_removable: usize,
    worktrees_flagged: usize,
    branches_removable: usize,
    branches_flagged: usize,
    issues: usize,
    flag_reasons: BTreeMap<Reason, usize>,
}

impl Totals {
    fn new(inventory: &Inventory) -> Self {
        let mut totals = Self {
            repositories: inventory.repos.len(),
            issues: inventory.issues.len(),
            ..Self::default()
        };
        for repo in &inventory.repos {
            for item in &repo.worktrees {
                if item.reasons.is_empty() {
                    totals.worktrees_removable += 1;
                } else {
                    totals.worktrees_flagged += 1;
                }
                for reason in &item.reasons {
                    *totals.flag_reasons.entry(*reason).or_default() += 1;
                }
            }
            for item in &repo.branches {
                if item.reasons.is_empty() {
                    totals.branches_removable += 1;
                } else {
                    totals.branches_flagged += 1;
                }
                for reason in &item.reasons {
                    *totals.flag_reasons.entry(*reason).or_default() += 1;
                }
            }
        }
        totals
    }
}

fn configured_roots(explicit: Vec<PathBuf>) -> Result<Vec<PathBuf>> {
    let home = profile::profile_path();
    let home = home
        .ancestors()
        .nth(2)
        .context("could not find home directory")?;
    let mut roots = explicit;
    if roots.is_empty() {
        roots = profile::load()?.paths.code_roots;
        if roots.is_empty() {
            roots = [home.join("Code"), home.join("Dropbox/Code")]
                .into_iter()
                .filter(|path| path.is_dir())
                .collect();
        }
    }
    ensure!(
        !roots.is_empty(),
        "no Code folders found; specify --root or paths.code_roots"
    );
    Ok(roots
        .into_iter()
        .map(|root| match root.strip_prefix("~") {
            Ok(relative) => home.join(relative),
            Err(_) => root,
        })
        .collect())
}

fn plan_path() -> PathBuf {
    profile::profile_path().with_file_name("git-prune-plan.json")
}

fn save_plan(path: &Path, plan: &Plan) -> Result<()> {
    let parent = path.parent().context("Git plan has no parent directory")?;
    let mut existing = parent;
    while !existing.try_exists()? {
        existing = existing
            .parent()
            .context("Git plan has no existing ancestor")?;
    }
    let canonical = existing.canonicalize()?;
    for ancestor in canonical.ancestors() {
        ensure!(
            !ancestor.join(".git").try_exists()?
                && !(ancestor.join("HEAD").is_file()
                    && ancestor.join("objects").is_dir()
                    && ancestor.join("refs").is_dir()),
            "the plan directory is inside a Git repository"
        );
    }
    fs::create_dir_all(parent)?;
    let tmp = path.with_extension(format!("{:016x}.tmp", rand::random::<u64>()));
    let file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&tmp)?;
    let result = (|| {
        let mut writer = BufWriter::new(file);
        serde_json::to_writer(&mut writer, plan)?;
        writer.flush()?;
        writer.get_ref().sync_all()?;
        fs::rename(&tmp, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result
}

fn print_inventory(inventory: &Inventory, saved: Option<&Path>, ctx: &Context) -> Result<()> {
    let totals = Totals::new(inventory);
    if ctx.json {
        println!(
            "{}",
            serde_json::to_string(&serde_json::json!({
                "inventory": inventory, "totals": totals, "saved_plan": saved, "dry_run": true
            }))?
        );
        return Ok(());
    }

    if !ctx.quiet {
        for repo in &inventory.repos {
            let gone = repo
                .branches
                .iter()
                .filter(|item| item.upstream_gone)
                .count();
            let merged = repo
                .branches
                .iter()
                .filter(|item| item.merged_into_main)
                .count();
            let squash = repo
                .branches
                .iter()
                .filter(|item| item.squash_tree_match)
                .count();
            println!("{:?}  {} worktrees, {} branches, {} upstreams gone, {} merged into main, {} squash tree matches",
                repo.path, repo.worktrees.len(), repo.branches.len(), gone, merged, squash);
            for item in &repo.worktrees {
                println!(
                    "  {} worktree {:?}{}",
                    decision(&item.reasons),
                    item.path,
                    age(item.age_days)
                );
                if let Some(detail) = &item.detail {
                    println!("    {detail:?}");
                }
            }
            for item in &repo.branches {
                println!(
                    "  {} branch {:?}{}{}{}",
                    decision(&item.reasons),
                    item.name,
                    age(item.age_days),
                    if item.upstream_gone {
                        ", upstream gone"
                    } else {
                        ""
                    },
                    if item.merged_into_main {
                        ", merged into main"
                    } else if item.squash_tree_match {
                        ", squash tree match"
                    } else {
                        ""
                    }
                );
                if let Some(detail) = &item.detail {
                    println!("    {detail:?}");
                }
            }
        }
        for issue in &inventory.issues {
            println!("FLAGGED scan {:?} ({:?})", issue.path, issue.detail);
        }
    }
    println!(
        "{} repositories, {} worktrees and {} branches would be removed, {} worktrees and {} branches flagged, {} scan issues",
        totals.repositories, totals.worktrees_removable, totals.branches_removable,
        totals.worktrees_flagged, totals.branches_flagged, totals.issues,
    );
    let mut reasons: Vec<_> = totals.flag_reasons.iter().collect();
    reasons.sort_by_key(|(reason, count)| (std::cmp::Reverse(**count), **reason));
    for (reason, count) in reasons {
        println!("  {count:>5}  {}", reason.label());
    }
    if let Some(path) = saved {
        println!(
            "Saved plan at {path:?}. Run `diskspace git prune --yes` to recheck and apply it."
        );
    }
    Ok(())
}

fn age(days: Option<u64>) -> String {
    days.map_or_else(String::new, |days| {
        format!(", {days} days since recorded activity")
    })
}

fn decision(reasons: &std::collections::BTreeSet<Reason>) -> String {
    if reasons.is_empty() {
        return "REMOVE".to_owned();
    }
    let reasons: Vec<_> = reasons.iter().map(|reason| reason.label()).collect();
    format!("FLAGGED ({})", reasons.join(", "))
}

pub fn scan(roots: Vec<PathBuf>, save: bool, ctx: &Context) -> Result<()> {
    let inventory = Inventory::scan(configured_roots(roots)?)?;
    if save {
        let path = plan_path();
        let plan = Plan {
            version: PLAN_VERSION,
            inventory,
        };
        save_plan(&path, &plan).with_context(|| format!("saving Git prune plan at {path:?}"))?;
        return print_inventory(&plan.inventory, Some(&path), ctx);
    }
    print_inventory(&inventory, None, ctx)
}

pub fn prune(ctx: &Context) -> Result<()> {
    let path = plan_path();
    let bytes = fs::read(&path)
        .with_context(|| format!("reading {path:?}; run `diskspace git plan` first"))?;
    let plan: Plan = serde_json::from_slice(&bytes).context("reading Git prune plan")?;
    ensure!(
        plan.version == PLAN_VERSION,
        "unsupported Git prune plan version; run `diskspace git plan` again"
    );
    if !ctx.yes {
        return print_inventory(&plan.inventory, None, ctx);
    }
    let result = plan.inventory.apply()?;
    if ctx.json {
        println!("{}", serde_json::to_string(&result)?);
    } else {
        for skipped in &result.skipped {
            println!(
                "{} {:?} in {:?}{}",
                decision(&skipped.reasons),
                skipped.item,
                skipped.repo,
                skipped
                    .detail
                    .as_ref()
                    .map_or_else(String::new, |detail| format!(" ({detail:?})"))
            );
        }
        println!(
            "Removed {} worktrees and {} branches. Kept {} planned items after rechecking.",
            result.removed_worktrees,
            result.removed_branches,
            result.skipped.len()
        );
    }
    Ok(())
}
