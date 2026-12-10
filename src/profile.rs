use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Profile {
    #[serde(default)]
    pub focus: Focus,
    #[serde(default)]
    pub domains: HashMap<String, Domain>,
    #[serde(default)]
    pub paths: PathPolicies,
    #[serde(default)]
    pub preferences: Preferences,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Focus {
    pub current: Option<String>,
    pub updated: Option<String>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Domain {
    pub active: bool,
    #[serde(default)]
    pub never_did: bool,
    pub last_active: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct PathPolicies {
    /// Roots scanned by `diskspace git` when no `--root` is given.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub code_roots: Vec<PathBuf>,
    /// Globs (`~/` allowed) for folders that hold agent scratch checkouts.
    /// `diskspace git` judges a worktree under one by idleness
    /// (`preferences.agent_scratch_idle_hours`) instead of the seven-day rule.
    /// An empty list turns the idle rule off.
    #[serde(default = "default_agent_scratch_roots")]
    pub agent_scratch_roots: Vec<String>,
    #[serde(default)]
    pub never_touch: Vec<String>,
    #[serde(default)]
    pub always_safe: Vec<String>,
    #[serde(default)]
    pub never_suggest: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Preferences {
    pub airlock_retention_days: u32,
    pub min_candidate_size_gb: f32,
    pub confirm_before_airlock: bool,
    /// Below this much free space, `doctor` switches from airlock-then-purge
    /// (reversible) to immediate-delete (irreversible) so bytes free up now.
    #[serde(default = "default_pressure_threshold_gb")]
    pub disk_pressure_threshold_gb: f32,
    /// Default path to the signed capability grant (`grant.json`) the actor reads
    /// when no `--grant <path>` is passed on the command line. `None` falls back to
    /// `grant::grant_path()` (`~/.diskspace/grant.json`). Lets a user pin a grant
    /// location in the profile without re-passing the flag on every invocation.
    /// Additive + serde-default so legacy profiles still parse.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_path: Option<String>,
    /// Standing opt-in for `watch` to autonomously reclaim SAFE regenerable caches
    /// (recovery ∈ {auto, redownload, rebuild}) when disk pressure hits the urgent
    /// threshold. This is the user's durable consent — the background monitor has
    /// no authority to delete anything unless this is `true`. Defaults to `false`
    /// (notify-only), so legacy profiles and fresh installs stay alert-only until
    /// the user explicitly turns self-healing on. Never touches project envs
    /// (recovery == "recreate"), databases, or secret stores — the safety floor and
    /// the recovery-class filter both exclude them.
    #[serde(default)]
    pub watch_autoreclaim: bool,
    /// An agent scratch worktree is idle once nothing in it has been modified
    /// for this many hours and no process has a file open under it.
    #[serde(default = "default_agent_scratch_idle_hours")]
    pub agent_scratch_idle_hours: u64,
    /// Below the soft threshold, `watch` removes idle agent scratch worktrees
    /// on its own (each one rechecked first) and says what it cleared.
    #[serde(default = "default_true")]
    pub auto_clean_agent_scratch: bool,
    /// Below the soft threshold, `watch` removes old, unopened files from the
    /// agent tmp folders (`~/.claude/tmp`, `~/.codex/tmp`, …).
    #[serde(default = "default_true")]
    pub auto_clean_agent_tmp: bool,
    /// A stopped VM or container engine unused this many days gets a
    /// "delete the disk image" suggestion. Never acted on automatically.
    #[serde(default = "default_vm_idle_days")]
    pub vm_idle_days: u64,
    /// Model weights not opened for this many days are suggested for removal.
    /// Never acted on automatically.
    #[serde(default = "default_model_idle_days")]
    pub model_idle_days: u64,
}

fn default_true() -> bool {
    true
}

fn default_vm_idle_days() -> u64 {
    14
}

fn default_model_idle_days() -> u64 {
    30
}

fn default_pressure_threshold_gb() -> f32 {
    5.0
}

fn default_agent_scratch_roots() -> Vec<String> {
    vec![
        "/private/tmp/claude-*/**/scratchpad".to_owned(),
        "~/.codex/worktrees".to_owned(),
    ]
}

fn default_agent_scratch_idle_hours() -> u64 {
    24
}

impl Default for PathPolicies {
    fn default() -> Self {
        Self {
            code_roots: Vec::new(),
            agent_scratch_roots: default_agent_scratch_roots(),
            never_touch: Vec::new(),
            always_safe: Vec::new(),
            never_suggest: Vec::new(),
        }
    }
}

impl Default for Preferences {
    fn default() -> Self {
        Self {
            airlock_retention_days: 7,
            min_candidate_size_gb: 0.1,
            confirm_before_airlock: true,
            disk_pressure_threshold_gb: 5.0,
            grant_path: None,
            watch_autoreclaim: false,
            agent_scratch_idle_hours: default_agent_scratch_idle_hours(),
            auto_clean_agent_scratch: true,
            auto_clean_agent_tmp: true,
            vm_idle_days: default_vm_idle_days(),
            model_idle_days: default_model_idle_days(),
        }
    }
}

pub fn profile_path() -> PathBuf {
    let home = std::env::var("HOME").unwrap_or_else(|_| "/".into());
    PathBuf::from(home).join(".diskspace").join("profile.toml")
}

pub fn load() -> Result<Profile> {
    let path = profile_path();
    if !path.exists() {
        return Ok(Profile::default());
    }
    let content = std::fs::read_to_string(&path)
        .with_context(|| format!("reading profile at {}", path.display()))?;
    let profile: Profile = toml::from_str(&content)
        .with_context(|| "parsing profile.toml — run `diskspace profile edit` to fix it")?;
    Ok(profile)
}

#[allow(dead_code)]
pub fn save(profile: &Profile) -> Result<()> {
    let path = profile_path();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let content = toml::to_string_pretty(profile)?;
    std::fs::write(&path, content)?;
    Ok(())
}

/// `~/.diskspace`, or `$DISKSPACE_DATA_DIR` when set, so a measurement run can
/// read the real home while keeping every state file in a scratch copy.
pub fn data_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("DISKSPACE_DATA_DIR").filter(|d| !d.is_empty()) {
        return PathBuf::from(dir);
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| "/".into());
    let new_dir = PathBuf::from(&home).join(".diskspace");

    // Chain migration: .disk-advisor → .diskspace, .disk-space → .diskspace.
    // Idempotent; runs at most once per historical name.
    if !new_dir.exists() {
        let intermediate = PathBuf::from(&home).join(".disk-space");
        let original = PathBuf::from(&home).join(".disk-advisor");
        if intermediate.exists() {
            let _ = std::fs::rename(&intermediate, &new_dir);
        } else if original.exists() {
            let _ = std::fs::rename(&original, &new_dir);
        }
    }

    new_dir
}
