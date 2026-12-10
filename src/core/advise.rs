//! Ranking and the findings that need no I/O of their own. The sources
//! that read the disk live in `commands::advise`.

use std::path::PathBuf;

use chrono::{DateTime, Utc};
use serde::Serialize;

use crate::core::autoclean::{ClassOutcome, SafeClass};
use crate::core::finding::{Action, Finding, Item, Safety};
use crate::core::metrics::{BurnTrend, Grower};
use crate::output::format_bytes;

/// The whole advice set, as agents and the handoff file receive it.
#[derive(Debug, Serialize)]
pub struct Report {
    pub generated_at: DateTime<Utc>,
    pub free_bytes: Option<u64>,
    pub findings: Vec<Finding>,
    /// Sources that could not be read, so a short list is never mistaken
    /// for a clean disk.
    pub notes: Vec<String>,
}

/// How much a byte counts in the ranking. A byte that is safe to clear now
/// beats a byte that needs review, which beats one that destroys data.
fn weight(safety: Safety) -> f64 {
    match safety {
        Safety::Safe => 1.0,
        Safety::Review => 0.7,
        Safety::Destructive => 0.5,
        Safety::Info => 0.3,
    }
}

/// Score each finding that has no score of its own, drop empty ones, and
/// sort best first; equal scores put the safer finding first.
pub fn rank(findings: &mut Vec<Finding>) {
    for finding in findings.iter_mut() {
        if finding.score <= 0.0 {
            finding.score = finding.bytes as f64 * weight(finding.safety);
        }
    }
    findings.retain(|finding| finding.score > 0.0);
    findings.sort_by(|a, b| {
        b.score
            .total_cmp(&a.score)
            .then_with(|| a.safety.cmp(&b.safety))
    });
}

/// What is still on disk for one safe class: everything found in a preview,
/// or what a run kept.
pub fn safe_class_finding(outcome: &ClassOutcome) -> Option<Finding> {
    let removed: std::collections::HashSet<&PathBuf> =
        outcome.removed.iter().map(|item| &item.path).collect();
    let left: Vec<_> = outcome
        .found
        .iter()
        .filter(|item| !removed.contains(&item.path))
        .collect();
    let bytes: u64 = left.iter().map(|item| item.bytes).sum();
    if bytes == 0 {
        return None;
    }
    let class = outcome.class;
    let (why, label) = match class {
        SafeClass::AgentScratch => (
            "Checkouts coding agents left in their scratch folders with no open files, no running process and nothing uncommitted. Each is rechecked before removal.",
            format!("Clear {} idle agent scratch", format_bytes(bytes)),
        ),
        SafeClass::AgentTmp => (
            "Temporary files coding agents left behind that no process holds open. Each is rechecked before removal.",
            format!("Clear {} old agent tmp", format_bytes(bytes)),
        ),
    };
    Some(Finding {
        id: class.slug().to_owned(),
        title: format!(
            "{} {}: {}",
            left.len(),
            match class {
                SafeClass::AgentScratch => "idle agent scratch worktree(s)",
                SafeClass::AgentTmp => "old agent tmp file(s)",
            },
            format_bytes(bytes)
        ),
        bytes,
        safety: Safety::Safe,
        why: why.to_owned(),
        actions: vec![Action::new(
            label,
            format!("diskspace autoclean --class {} --yes", class.slug()),
            Safety::Safe,
        )],
        items: left
            .iter()
            .map(|item| Item {
                path: item.path.clone(),
                bytes: item.bytes,
                note: None,
            })
            .collect(),
        score: 0.0,
    })
}

/// The disk is filling fast, or one folder grew a lot this week. Ranked by
/// what the top growers added.
pub fn growth_finding(trend: &BurnTrend, growers: &[Grower]) -> Option<Finding> {
    const BIG_WEEK: u64 = 5 << 30;
    let grew: u64 = growers.iter().map(|grower| grower.delta_bytes).sum();
    let soon = trend.days_to_full.filter(|days| *days <= 30);
    if soon.is_none() && grew < BIG_WEEK {
        return None;
    }
    let mut why = String::new();
    if let (Some(days), Some(rate)) = (soon, trend.burn_rate_bytes_per_day) {
        why.push_str(&format!(
            "At {} a day the disk is full in {}. ",
            format_bytes(rate as u64),
            crate::core::vm::day_count(days.into())
        ));
    }
    if let Some(top) = growers.first() {
        why.push_str(&format!(
            "Fastest grower: {} (+{} in {} days).",
            top.path.display(),
            format_bytes(top.delta_bytes),
            trend.window_days
        ));
    }
    Some(Finding {
        id: "growth".into(),
        title: match soon {
            Some(days) => format!("Disk full in {}", crate::core::vm::day_count(days.into())),
            None => format!("{} added this week", format_bytes(grew)),
        },
        bytes: grew,
        safety: Safety::Info,
        why: why.trim_end().to_owned(),
        actions: vec![Action::new(
            "See what is growing",
            "diskspace trend",
            Safety::Info,
        )],
        items: growers
            .iter()
            .map(|grower| Item {
                path: grower.path.clone(),
                bytes: grower.delta_bytes,
                note: Some(format!("{}/day", format_bytes(grower.per_day_bytes as u64))),
            })
            .collect(),
        score: 0.0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(id: &str, gb: u64, safety: Safety) -> Finding {
        Finding {
            id: id.into(),
            title: id.into(),
            bytes: gb << 30,
            safety,
            why: String::new(),
            actions: Vec::new(),
            items: Vec::new(),
            score: 0.0,
        }
    }

    fn ids(findings: &[Finding]) -> Vec<&str> {
        findings.iter().map(|finding| finding.id.as_str()).collect()
    }

    #[test]
    fn safe_bytes_outrank_more_destructive_bytes_until_the_gap_is_large() {
        let mut findings = vec![
            finding("weights", 15, Safety::Destructive),
            finding("scratch", 10, Safety::Safe),
            finding("vm", 53, Safety::Destructive),
            finding("growth", 40, Safety::Info),
            finding("empty", 0, Safety::Safe),
        ];
        rank(&mut findings);
        assert_eq!(ids(&findings), ["vm", "growth", "scratch", "weights"]);
    }

    #[test]
    fn equal_scores_put_the_safer_finding_first() {
        let mut findings = vec![
            finding("review", 10, Safety::Review),
            finding("safe", 7, Safety::Safe),
        ];
        findings[1].bytes = (7.0 * (1u64 << 30) as f64) as u64;
        findings[0].bytes = ((7u64 << 30) as f64 / 0.7) as u64;
        rank(&mut findings);
        assert!((findings[0].score - findings[1].score).abs() < 1.0);
        assert_eq!(ids(&findings), ["safe", "review"]);
    }

    #[test]
    fn a_source_score_is_kept() {
        let mut health = finding("health", 0, Safety::Review);
        health.score = (20u64 << 30) as f64;
        let mut findings = vec![finding("scratch", 10, Safety::Safe), health];
        rank(&mut findings);
        assert_eq!(ids(&findings), ["health", "scratch"]);
    }

    #[test]
    fn a_run_leaves_only_what_it_kept() {
        use crate::core::autoclean::Item as Cleaned;
        let item = |name: &str, gb: u64| Cleaned {
            path: PathBuf::from(name),
            bytes: gb << 30,
        };
        let outcome = ClassOutcome {
            class: SafeClass::AgentScratch,
            applied: true,
            found: vec![item("/a", 3), item("/b", 2)],
            removed: vec![item("/a", 3)],
            kept: Vec::new(),
            error: None,
        };
        let finding = safe_class_finding(&outcome).unwrap();
        assert_eq!(finding.bytes, 2 << 30);
        assert_eq!(finding.safety, Safety::Safe);
        assert_eq!(
            finding.actions[0].command,
            "diskspace autoclean --class agent-scratch --yes"
        );
        let all_removed = ClassOutcome {
            removed: outcome.found.clone(),
            ..outcome
        };
        assert!(safe_class_finding(&all_removed).is_none());
    }
}
