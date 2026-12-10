//! One advice item: what is taking space, how safe it is to act, and the
//! exact commands that act on it. Shared by `advise`, `vm`, the watch
//! notification and the agent handoff.

use serde::{Deserialize, Serialize};

/// How much care acting on a finding takes, from least to most.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Safety {
    /// Regenerable and rechecked before removal; may run from one click.
    Safe,
    /// Worth a look first; a click opens a review, never a removal.
    Review,
    /// Loses data that cannot be rebuilt. Never automatic, and only after
    /// the user types a confirmation.
    Destructive,
    /// Nothing to remove; a fact the user should know.
    Info,
}

impl Safety {
    pub fn label(self) -> &'static str {
        match self {
            Safety::Safe => "safe",
            Safety::Review => "review",
            Safety::Destructive => "destructive",
            Safety::Info => "info",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Action {
    pub label: String,
    /// The exact command a person or agent runs.
    pub command: String,
    pub safety: Safety,
}

impl Action {
    pub fn new(label: impl Into<String>, command: impl Into<String>, safety: Safety) -> Self {
        Self {
            label: label.into(),
            command: command.into(),
            safety,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    /// Stable across runs, e.g. `agent-scratch` or `vm:orbstack`.
    pub id: String,
    pub title: String,
    pub bytes: u64,
    pub safety: Safety,
    pub why: String,
    pub actions: Vec<Action>,
    /// The paths behind the total, largest first, for agents and reviews.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub items: Vec<Item>,
    /// Ranking weight; higher comes first.
    #[serde(default)]
    pub score: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Item {
    pub path: std::path::PathBuf,
    pub bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}
