//! Container and VM engines: where each keeps its disk image, how much it
//! really holds on disk, whether it is running, and what to do about it.
//!
//! A running engine's image is never a removal candidate; its own tools
//! free space inside it. A stopped engine idle for `vm_idle_days` gets a
//! destructive "delete the image" action, which `diskspace vm delete` runs
//! only after a fresh not-running check and a typed confirmation.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime};

use anyhow::{Context as _, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::core::finding::{Action, Finding, Safety};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum EngineKind {
    Orbstack,
    DockerDesktop,
    Colima,
    Podman,
    ClaudeVm,
}

impl EngineKind {
    pub const ALL: [EngineKind; 5] = [
        EngineKind::Orbstack,
        EngineKind::DockerDesktop,
        EngineKind::Colima,
        EngineKind::Podman,
        EngineKind::ClaudeVm,
    ];

    pub fn slug(self) -> &'static str {
        match self {
            EngineKind::Orbstack => "orbstack",
            EngineKind::DockerDesktop => "docker-desktop",
            EngineKind::Colima => "colima",
            EngineKind::Podman => "podman",
            EngineKind::ClaudeVm => "claude-vm",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            EngineKind::Orbstack => "OrbStack",
            EngineKind::DockerDesktop => "Docker Desktop",
            EngineKind::Colima => "Colima",
            EngineKind::Podman => "Podman",
            EngineKind::ClaudeVm => "Claude's VM",
        }
    }

    /// The file or folder holding the engine's disk, relative to home.
    fn store(self) -> &'static str {
        match self {
            // `data.img` there is a symlink to the real image beside it.
            EngineKind::Orbstack => "Library/Group Containers/HUAQ24HBR6.dev.orbstack/data",
            EngineKind::DockerDesktop => {
                "Library/Containers/com.docker.docker/Data/vms/0/data/Docker.raw"
            }
            EngineKind::Colima => ".colima/_lima",
            EngineKind::Podman => ".local/share/containers/podman/machine",
            EngineKind::ClaudeVm => "Library/Application Support/Claude/vm_bundles",
        }
    }

    /// macOS guards app containers per app, so the watch never reads these.
    pub fn in_app_container(self) -> bool {
        matches!(self, EngineKind::Orbstack | EngineKind::DockerDesktop)
    }

    /// Whether `diskspace vm delete` may remove the store. Colima and Podman
    /// keep machine records beside the disk, so their own tools must do it.
    pub fn deletable_by_diskspace(self) -> bool {
        !matches!(self, EngineKind::Colima | EngineKind::Podman)
    }

    fn serves_docker(self) -> bool {
        matches!(
            self,
            EngineKind::Orbstack | EngineKind::DockerDesktop | EngineKind::Colima
        )
    }

    /// Whether any process in `commands` (executable paths from `ps`)
    /// belongs to this engine.
    pub fn is_running(self, commands: &[String]) -> bool {
        commands.iter().any(|command| {
            let name = command.rsplit('/').next().unwrap_or(command);
            match self {
                EngineKind::Orbstack => {
                    command.contains("/OrbStack.app/") || name.starts_with("OrbStack")
                }
                EngineKind::DockerDesktop => {
                    command.contains("/Docker.app/")
                        || name == "com.docker.backend"
                        || name == "Docker Desktop"
                }
                EngineKind::Colima => name == "limactl" || name == "colima",
                EngineKind::Podman => {
                    matches!(name, "vfkit" | "krunkit" | "gvproxy") || name.starts_with("podman")
                }
                EngineKind::ClaudeVm => command.contains("/Claude.app/"),
            }
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Engine {
    pub kind: EngineKind,
    pub path: PathBuf,
    /// Allocated bytes, so a sparse image counts what it really holds.
    pub bytes: u64,
    pub running: bool,
    pub last_used: Option<DateTime<Utc>>,
    pub idle_days: Option<u64>,
    /// Set when the size came from an earlier interactive run because this
    /// run may not read the app container.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub measured_at: Option<DateTime<Utc>>,
}

pub struct Options<'a> {
    pub home: &'a Path,
    pub now: DateTime<Utc>,
    pub include_app_containers: bool,
    /// Where interactive runs save container-backed sizes for the watch.
    pub cache: &'a Path,
}

#[derive(Debug, Default, Serialize)]
pub struct Detection {
    pub engines: Vec<Engine>,
    /// Anything that kept the picture from being complete.
    pub notes: Vec<String>,
}

#[derive(Serialize, Deserialize)]
struct CachedEngine {
    kind: EngineKind,
    path: PathBuf,
    bytes: u64,
    last_used: Option<DateTime<Utc>>,
    measured_at: DateTime<Utc>,
}

/// Find every engine with a disk on this machine. `commands` is the
/// running-process list; when it could not be read every engine counts as
/// running, so nothing is offered for deletion.
pub fn detect(opts: &Options, commands: Option<&[String]>) -> Detection {
    let mut detection = Detection::default();
    if commands.is_none() {
        detection
            .notes
            .push("could not list running processes, so every engine is treated as running".into());
    }
    let cached = if opts.include_app_containers {
        Vec::new()
    } else {
        read_cache(opts.cache, &mut detection.notes)
    };
    let mut measured = Vec::new();
    for kind in EngineKind::ALL {
        let running = commands.is_none_or(|commands| kind.is_running(commands));
        let (path, bytes, last_used, measured_at) =
            if kind.in_app_container() && !opts.include_app_containers {
                match cached.iter().find(|entry| entry.kind == kind) {
                    Some(entry) => (
                        entry.path.clone(),
                        entry.bytes,
                        entry.last_used,
                        Some(entry.measured_at),
                    ),
                    None => continue,
                }
            } else {
                let path = opts.home.join(kind.store());
                match fs::symlink_metadata(&path) {
                    Ok(_) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(error) => {
                        detection
                            .notes
                            .push(format!("could not read {}: {error}", path.display()));
                        continue;
                    }
                }
                let bytes = crate::core::classify::dir_size_on_disk(&path);
                let last_used = newest_mtime(&path, 3).map(DateTime::<Utc>::from);
                if kind.in_app_container() {
                    measured.push(CachedEngine {
                        kind,
                        path: path.clone(),
                        bytes,
                        last_used,
                        measured_at: opts.now,
                    });
                }
                (path, bytes, last_used, None)
            };
        if bytes == 0 {
            continue;
        }
        let idle_days = last_used.map(|at| (opts.now - at).num_days().max(0) as u64);
        detection.engines.push(Engine {
            kind,
            path,
            bytes,
            running,
            last_used,
            idle_days,
            measured_at,
        });
    }
    if opts.include_app_containers {
        if let Err(error) = write_cache(opts.cache, &measured) {
            detection
                .notes
                .push(format!("could not save VM sizes for the watch: {error:#}"));
        }
    }
    detection
        .engines
        .sort_by_key(|engine| std::cmp::Reverse(engine.bytes));
    detection
}

fn read_cache(path: &Path, notes: &mut Vec<String>) -> Vec<CachedEngine> {
    match fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_else(|error| {
            notes.push(format!("ignoring unreadable {}: {error}", path.display()));
            Vec::new()
        }),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(error) => {
            notes.push(format!("could not read {}: {error}", path.display()));
            Vec::new()
        }
    }
}

fn write_cache(path: &Path, engines: &[CachedEngine]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    }
    let staged = path.with_extension("json.tmp");
    fs::write(&staged, serde_json::to_vec_pretty(engines)?)
        .with_context(|| format!("writing {}", staged.display()))?;
    fs::rename(&staged, path).with_context(|| format!("replacing {}", path.display()))
}

/// The newest modification time at or below `path`, `depth` levels down.
fn newest_mtime(path: &Path, depth: usize) -> Option<SystemTime> {
    let meta = fs::symlink_metadata(path).ok()?;
    let own = meta.modified().ok();
    if !meta.is_dir() || depth == 0 {
        return own;
    }
    fs::read_dir(path)
        .ok()?
        .flatten()
        .filter_map(|entry| newest_mtime(&entry.path(), depth - 1))
        .chain(own)
        .max()
}

/// Delete a stopped engine's disk image. The engine must not be running
/// both before `confirm` asks and again just before removal; a process list
/// that cannot be read stops the delete. Returns the engine as it was.
pub fn delete(
    kind: EngineKind,
    opts: &Options,
    processes: &dyn Fn() -> Result<Vec<String>>,
    confirm: &mut dyn FnMut(&Engine) -> bool,
) -> Result<Engine> {
    anyhow::ensure!(
        kind.deletable_by_diskspace(),
        "{} keeps machine records beside its disk; remove it with its own tool ({})",
        kind.label(),
        match kind {
            EngineKind::Colima => "colima delete",
            _ => "podman machine rm",
        }
    );
    let stopped = |kind: EngineKind| -> Result<()> {
        let commands = processes().context("listing processes; nothing was deleted")?;
        anyhow::ensure!(
            !kind.is_running(&commands),
            "{} is running. Quit it first; diskspace never deletes a running engine's disk.",
            kind.label()
        );
        Ok(())
    };
    stopped(kind)?;
    let detection = detect(opts, Some(&[]));
    let engine = detection
        .engines
        .into_iter()
        .find(|engine| engine.kind == kind)
        .with_context(|| format!("no {} disk found", kind.label()))?;
    anyhow::ensure!(confirm(&engine), "not confirmed; nothing was deleted");
    stopped(kind)?;
    let meta = fs::symlink_metadata(&engine.path)
        .with_context(|| format!("reading {}", engine.path.display()))?;
    if meta.is_dir() {
        fs::remove_dir_all(&engine.path)
    } else {
        fs::remove_file(&engine.path)
    }
    .with_context(|| format!("deleting {}", engine.path.display()))?;
    Ok(engine)
}

/// Whether `bin` answers `--help` for a subcommand, so a suggestion never
/// names a command the installed tool lacks. Never use this for OrbStack's
/// `orb`, which runs unknown words inside its Linux machine.
pub fn cli_has(bin: &str, subcommand: &[&str]) -> bool {
    let mut command = Command::new(bin);
    command.args(subcommand).arg("--help");
    crate::core::process::output_within(&mut command, Duration::from_secs(5))
        .is_ok_and(|output| output.status.success())
}

/// One finding per engine. `has` answers whether a CLI subcommand exists
/// (see [`cli_has`]).
pub fn findings(
    engines: &[Engine],
    idle_days: u64,
    has: &dyn Fn(&str, &[&str]) -> bool,
) -> Vec<Finding> {
    engines
        .iter()
        .map(|engine| finding(engine, idle_days, has))
        .collect()
}

fn finding(engine: &Engine, idle_days: u64, has: &dyn Fn(&str, &[&str]) -> bool) -> Finding {
    let kind = engine.kind;
    let label = kind.label();
    let size = crate::output::format_bytes(engine.bytes);
    let review = Action::new("Show VM disks", "diskspace vm", Safety::Info);
    let mut finding = Finding {
        id: format!("vm:{}", kind.slug()),
        title: format!("{label} disk: {size}"),
        bytes: engine.bytes,
        safety: Safety::Info,
        why: String::new(),
        actions: Vec::new(),
        items: vec![crate::core::finding::Item {
            path: engine.path.clone(),
            bytes: engine.bytes,
            note: None,
        }],
        score: 0.0,
    };
    if engine.running {
        finding.why = format!("{label} is running, so diskspace leaves its disk alone.");
        if kind.serves_docker() && has("docker", &["system", "prune"]) {
            finding
                .why
                .push_str(" Docker's own prune frees space inside it.");
            finding.safety = Safety::Review;
            finding.actions = vec![
                Action::new("Show what Docker stores", "docker system df", Safety::Info),
                Action::new(
                    "Remove the build cache",
                    "docker builder prune",
                    Safety::Review,
                ),
                Action::new(
                    "Remove stopped containers, unused networks and dangling images",
                    "docker system prune",
                    Safety::Review,
                ),
            ];
        } else if kind == EngineKind::Podman && has("podman", &["system", "prune"]) {
            finding
                .why
                .push_str(" Podman's own prune frees space inside it.");
            finding.safety = Safety::Review;
            finding.actions = vec![Action::new(
                "Remove unused Podman data",
                "podman system prune",
                Safety::Review,
            )];
        } else {
            finding.actions = vec![review];
        }
        return finding;
    }
    let Some(days) = engine.idle_days.filter(|days| *days >= idle_days) else {
        let when = engine.idle_days.map_or("recently".to_owned(), ago);
        finding.why = format!(
            "{label} is stopped but wrote to its disk {when}, so diskspace offers no delete until it sits unused for {idle_days} days."
        );
        finding.actions = if kind.serves_docker() && has("docker", &["system", "prune"]) {
            vec![
                Action::new(
                    format!("Start {label}, then see what Docker stores"),
                    "docker system df",
                    Safety::Info,
                ),
                Action::new(
                    format!("Start {label}, then remove unused data"),
                    "docker system prune",
                    Safety::Review,
                ),
            ]
        } else {
            vec![review]
        };
        return finding;
    };
    finding.title = format!("{label} disk: {size}, unused for {}", day_count(days));
    finding.why = format!(
        "{label} is not running and has not written to its disk in {}. \
         Deleting the image frees {size} and erases every container, image and volume in it.",
        day_count(days)
    );
    let delete = match kind {
        _ if kind.deletable_by_diskspace() => Some(format!("diskspace vm delete {}", kind.slug())),
        EngineKind::Colima if has("colima", &["delete"]) => Some("colima delete".to_owned()),
        EngineKind::Podman if has("podman", &["machine", "rm"]) => {
            Some("podman machine rm".to_owned())
        }
        _ => None,
    };
    match delete {
        Some(command) => {
            finding.safety = Safety::Destructive;
            finding.actions = vec![Action::new(
                format!("Delete the {label} disk image"),
                command,
                Safety::Destructive,
            )];
            if kind.serves_docker() && has("docker", &["system", "prune"]) {
                finding.actions.push(Action::new(
                    format!("Or start {label} and prune inside it"),
                    "docker system prune",
                    Safety::Review,
                ));
            }
        }
        None => finding.actions = vec![review],
    }
    finding
}

pub fn day_count(days: u64) -> String {
    if days == 1 {
        "1 day".to_owned()
    } else {
        format!("{days} days")
    }
}

/// "today", "1 day ago", "9 days ago".
pub fn ago(days: u64) -> String {
    if days == 0 {
        "today".to_owned()
    } else {
        format!("{} ago", day_count(days))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn engine(kind: EngineKind, running: bool, idle_days: Option<u64>) -> Engine {
        Engine {
            kind,
            path: PathBuf::from("/nowhere"),
            bytes: 50 << 30,
            running,
            last_used: None,
            idle_days,
            measured_at: None,
        }
    }

    fn every_cli(_: &str, _: &[&str]) -> bool {
        true
    }

    fn is_deletion(action: &Action) -> bool {
        action.safety == Safety::Destructive
            || ["vm delete", "colima delete", "machine rm"]
                .iter()
                .any(|word| action.command.contains(word))
    }

    #[test]
    fn a_running_engine_is_never_offered_for_deletion() {
        for kind in EngineKind::ALL {
            for idle in [None, Some(0), Some(400)] {
                let finding = finding(&engine(kind, true, idle), 14, &every_cli);
                assert_ne!(finding.safety, Safety::Destructive, "{kind:?}");
                assert!(
                    !finding.actions.iter().any(is_deletion),
                    "{kind:?} running offered {:?}",
                    finding.actions
                );
                assert!(!finding.actions.is_empty());
            }
        }
    }

    #[test]
    fn a_stopped_idle_engine_gets_a_destructive_delete() {
        let finding = finding(
            &engine(EngineKind::Orbstack, false, Some(30)),
            14,
            &every_cli,
        );
        assert_eq!(finding.safety, Safety::Destructive);
        assert_eq!(finding.actions[0].command, "diskspace vm delete orbstack");
        assert_eq!(finding.actions[0].safety, Safety::Destructive);
        assert_eq!(finding.actions[1].command, "docker system prune");
    }

    #[test]
    fn a_recently_used_or_undated_engine_is_never_offered_for_deletion() {
        for kind in EngineKind::ALL {
            for idle in [None, Some(3), Some(13)] {
                let finding = finding(&engine(kind, false, idle), 14, &every_cli);
                assert_eq!(finding.safety, Safety::Info, "{kind:?}");
                assert!(!finding.actions.iter().any(is_deletion), "{kind:?}");
            }
        }
    }

    #[test]
    fn engine_commands_are_only_named_when_the_cli_has_them() {
        let none = |_: &str, _: &[&str]| false;
        let running = finding(&engine(EngineKind::Orbstack, true, None), 14, &none);
        assert_eq!(running.actions[0].command, "diskspace vm");
        let colima = finding(&engine(EngineKind::Colima, false, Some(90)), 14, &none);
        assert_eq!(colima.safety, Safety::Info);
        assert_eq!(colima.actions[0].command, "diskspace vm");
        let colima = finding(&engine(EngineKind::Colima, false, Some(90)), 14, &every_cli);
        assert_eq!(colima.actions[0].command, "colima delete");
    }

    #[test]
    fn running_is_read_from_process_paths() {
        let ps = |list: &[&str]| list.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let orb = ps(&["/Applications/OrbStack.app/Contents/Frameworks/OrbStack Helper.app/Contents/MacOS/OrbStack Helper"]);
        assert!(EngineKind::Orbstack.is_running(&orb));
        assert!(!EngineKind::DockerDesktop.is_running(&orb));
        let vmnetd = ps(&["/Library/PrivilegedHelperTools/com.docker.vmnetd"]);
        assert!(!EngineKind::DockerDesktop.is_running(&vmnetd));
        let claude_code = ps(&["/opt/homebrew/bin/claude", "node"]);
        assert!(!EngineKind::ClaudeVm.is_running(&claude_code));
        let claude_app = ps(&["/Applications/Claude.app/Contents/MacOS/Claude"]);
        assert!(EngineKind::ClaudeVm.is_running(&claude_app));
    }

    fn temp_home(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("diskspace-vm-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn detect_measures_allocated_bytes_and_fails_closed_without_a_process_list() {
        let home = temp_home("detect");
        let data = home.join(EngineKind::Orbstack.store());
        fs::create_dir_all(&data).unwrap();
        let image = data.join("data.img.raw");
        std::os::unix::fs::symlink("data.img.raw", data.join("data.img")).unwrap();
        let file = fs::File::create(&image).unwrap();
        // A sparse 64 GiB image with 1 MiB written holds about 1 MiB.
        file.set_len(64 << 30).unwrap();
        use std::os::unix::fs::FileExt as _;
        file.write_all_at(&vec![1u8; 1 << 20], 0).unwrap();
        let cache = home.join("vm-cache.json");
        let opts = Options {
            home: &home,
            now: Utc::now(),
            include_app_containers: true,
            cache: &cache,
        };

        let detection = detect(&opts, None);
        assert_eq!(detection.engines.len(), 1, "{detection:?}");
        let found = &detection.engines[0];
        assert!(found.running, "no process list must mean running");
        assert!(
            found.bytes >= 1 << 20 && found.bytes < 8 << 20,
            "sparse image sized {}",
            found.bytes
        );
        assert!(!detection.notes.is_empty());

        // The watch path reads the size from the cache, not the container.
        let watch = Options {
            include_app_containers: false,
            ..opts
        };
        fs::remove_dir_all(&data).unwrap();
        let cached = detect(&watch, Some(&[]));
        assert_eq!(cached.engines.len(), 1, "{cached:?}");
        assert!(cached.engines[0].measured_at.is_some());
        assert!(!cached.engines[0].running);
        fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn delete_refuses_a_running_engine_or_an_unreadable_process_list() {
        let home = temp_home("delete");
        let image = home.join(EngineKind::Orbstack.store());
        fs::create_dir_all(&image).unwrap();
        fs::write(image.join("data.img.raw"), vec![1u8; 4096]).unwrap();
        let cache = home.join("vm-cache.json");
        let opts = Options {
            home: &home,
            now: Utc::now(),
            include_app_containers: true,
            cache: &cache,
        };
        let asked = std::cell::Cell::new(0);
        let mut yes = |_: &Engine| {
            asked.set(asked.get() + 1);
            true
        };

        let running = || {
            Ok(vec![
                "/Applications/OrbStack.app/Contents/MacOS/OrbStack".into()
            ])
        };
        let error = delete(EngineKind::Orbstack, &opts, &running, &mut yes).unwrap_err();
        assert!(error.to_string().contains("is running"), "{error}");
        let broken = || anyhow::bail!("ps is gone");
        assert!(delete(EngineKind::Orbstack, &opts, &broken, &mut yes).is_err());
        assert_eq!(
            asked.get(),
            0,
            "asked to confirm a delete that could not run"
        );

        // Started between the question and the removal: still refused.
        let calls = std::cell::Cell::new(0);
        let starts_later = || {
            calls.set(calls.get() + 1);
            Ok(if calls.get() > 1 {
                running()?
            } else {
                Vec::new()
            })
        };
        assert!(delete(EngineKind::Orbstack, &opts, &starts_later, &mut yes).is_err());
        assert!(image.exists());

        let stopped = || Ok(Vec::new());
        let mut no = |_: &Engine| false;
        assert!(delete(EngineKind::Orbstack, &opts, &stopped, &mut no).is_err());
        assert!(image.exists());
        let error = delete(EngineKind::Colima, &opts, &stopped, &mut yes).unwrap_err();
        assert!(error.to_string().contains("colima delete"), "{error}");

        delete(EngineKind::Orbstack, &opts, &stopped, &mut yes).unwrap();
        assert!(!image.exists());
        fs::remove_dir_all(&home).unwrap();
    }
}
