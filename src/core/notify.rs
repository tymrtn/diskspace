//! Notifications with actions.
//!
//! A notice carries at most four buttons, each one of a closed set of
//! [`Choice`]s: clear one of the two safe classes, open a review, snooze, or
//! hand the findings to an agent. A click comes back as `diskspace
//! notify-action --id … --action …`; the CLI looks the action up in the record
//! saved when the notice was posted, so the helper app can never ask for
//! anything that was not offered. Destructive findings have no choice that
//! runs them; their only route is the review.
//!
//! Posting goes through the native helper inside DiskspaceWatch.app when it
//! is built and falls back to `osascript` text when it is not, or when it
//! fails.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use anyhow::{bail, ensure, Context as _, Result};
use serde::{Deserialize, Serialize};

use crate::core::advise::Report;
use crate::core::autoclean::SafeClass;
use crate::core::finding::Safety;
use crate::core::process::output_within;

const HELPER_SOURCE: &str = include_str!("../../assets/notify/DiskspaceNotify.swift");
pub const HELPER_BUNDLE_ID: &str = "com.tymrtn.diskspace.notify";
const HELPER_APP: &str = "DiskspaceNotify.app";
const HELPER_EXE: &str = "DiskspaceNotify";
const LSREGISTER: &str = "/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister";

/// Fewer than this many seconds after a notice, another waits.
pub const MIN_GAP_SECS: i64 = 600;
/// Below this share of free space, snooze and the gap are ignored.
pub const CRITICAL_PCT_FREE: f32 = 2.0;
pub const SNOOZE_HOURS: u32 = 24;
const KEPT_RECORDS: usize = 20;
const STORE_FILE: &str = "notifications.json";

/// What a button does. Nothing here can delete outside the two safe classes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Choice {
    Clean { classes: Vec<SafeClass> },
    Review,
    Snooze { hours: u32 },
    Handoff,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NoticeAction {
    pub id: String,
    pub title: String,
    pub choice: Choice,
}

#[derive(Debug, Clone, Serialize)]
pub struct Notice {
    pub id: String,
    pub title: String,
    pub body: String,
    pub actions: Vec<NoticeAction>,
}

/// A notice id: timestamp plus randomness, safe in a category identifier.
pub fn new_id(now: i64) -> String {
    format!("{now}-{:08x}", rand::random::<u32>())
}

/// Build a notice from a headline and the ranked report: the lead line,
/// the top two findings, and the buttons that fit them.
pub fn compose(id: String, title: String, lead: &str, report: &Report) -> Notice {
    let top: Vec<&str> = report
        .findings
        .iter()
        .take(2)
        .map(|finding| finding.title.as_str())
        .collect();
    let mut body = lead.trim().to_owned();
    if !top.is_empty() {
        if !body.is_empty() {
            body.push(' ');
        }
        body.push_str(&format!("Top: {}.", top.join("; ")));
    }
    let mut actions = Vec::new();
    for finding in &report.findings {
        let Some(class) = SafeClass::ALL
            .into_iter()
            .find(|class| class.slug() == finding.id)
        else {
            continue;
        };
        if finding.safety != Safety::Safe || actions.len() == 2 {
            continue;
        }
        actions.push(NoticeAction {
            id: format!("clean-{}", class.slug()),
            title: finding.actions.first().map_or_else(
                || format!("Clear {}", class.label()),
                |action| action.label.clone(),
            ),
            choice: Choice::Clean {
                classes: vec![class],
            },
        });
    }
    actions.push(NoticeAction {
        id: "review".into(),
        title: "Review".into(),
        choice: Choice::Review,
    });
    actions.push(NoticeAction {
        id: "snooze".into(),
        title: format!("Snooze {SNOOZE_HOURS}h"),
        choice: Choice::Snooze {
            hours: SNOOZE_HOURS,
        },
    });
    actions.push(NoticeAction {
        id: "handoff".into(),
        title: "Hand to agent".into(),
        choice: Choice::Handoff,
    });
    Notice {
        id,
        title,
        body,
        actions,
    }
}

/// One posted notice, kept so a click can be checked against it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Record {
    pub id: String,
    pub created: i64,
    pub actions: Vec<NoticeAction>,
    /// The report the notice was built from, for the agent handoff.
    pub report: serde_json::Value,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Store {
    #[serde(default)]
    pub last_posted: Option<i64>,
    #[serde(default)]
    pub snoozed_until: Option<i64>,
    #[serde(default)]
    pub records: Vec<Record>,
}

impl Store {
    pub fn load(dir: &Path) -> Result<Self> {
        let path = dir.join(STORE_FILE);
        match fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .with_context(|| format!("corrupt notification store {}", path.display())),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(error) => Err(error).with_context(|| format!("reading {}", path.display())),
        }
    }

    pub fn save(&self, dir: &Path) -> Result<()> {
        fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        let path = dir.join(STORE_FILE);
        let staged = path.with_extension("json.tmp");
        fs::write(&staged, serde_json::to_vec_pretty(self)?)
            .with_context(|| format!("writing {}", staged.display()))?;
        fs::rename(&staged, &path).with_context(|| format!("replacing {}", path.display()))
    }

    pub fn remember(&mut self, notice: &Notice, report: &Report, now: i64) -> Result<()> {
        self.records.push(Record {
            id: notice.id.clone(),
            created: now,
            actions: notice.actions.clone(),
            report: serde_json::to_value(report)?,
        });
        let excess = self.records.len().saturating_sub(KEPT_RECORDS);
        self.records.drain(..excess);
        Ok(())
    }

    /// The choice behind a click. The body click (`default`) is a review.
    pub fn resolve(&self, id: &str, action: &str) -> Result<(&Record, Choice)> {
        let record = self
            .records
            .iter()
            .find(|record| record.id == id)
            .with_context(|| format!("no record of notification {id:?}; it may be too old"))?;
        if action == "default" {
            return Ok((record, Choice::Review));
        }
        let choice = record
            .actions
            .iter()
            .find(|offered| offered.id == action)
            .with_context(|| format!("notification {id:?} never offered {action:?}"))?
            .choice
            .clone();
        Ok((record, choice))
    }
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "gate", rename_all = "kebab-case")]
pub enum Gate {
    Post,
    Snoozed { until: i64 },
    TooSoon { last: i64 },
}

/// Snooze and the minimum gap hold a notice back unless free space is
/// critical.
pub fn gate(store: &Store, now: i64, critical: bool) -> Gate {
    if critical {
        return Gate::Post;
    }
    if let Some(until) = store.snoozed_until.filter(|until| *until > now) {
        return Gate::Snoozed { until };
    }
    if let Some(last) = store.last_posted.filter(|last| now - last < MIN_GAP_SECS) {
        return Gate::TooSoon { last };
    }
    Gate::Post
}

/// The two ways to show a notice; a trait so tests can fail either one.
pub trait Poster {
    fn native(&self, notice: &Notice) -> Result<()>;
    fn basic(&self, title: &str, body: &str) -> Result<()>;
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "via", rename_all = "kebab-case")]
pub enum Delivered {
    Native,
    /// Plain text; `reason` says why the buttons were not available.
    Basic {
        reason: String,
    },
}

/// Post natively, or fall back to text that names the command to run.
pub fn deliver(notice: &Notice, poster: &dyn Poster) -> Result<Delivered> {
    match poster.native(notice) {
        Ok(()) => Ok(Delivered::Native),
        Err(error) => {
            let mut body = notice.body.clone();
            if notice.actions.len() > 1 {
                body.push_str(" Run `diskspace advise` to act.");
            }
            poster
                .basic(&notice.title, &body)
                .with_context(|| format!("after the native helper failed ({error:#})"))?;
            Ok(Delivered::Basic {
                reason: format!("{error:#}"),
            })
        }
    }
}

/// Posts through the helper at `helper`, when there is one, and osascript.
pub struct MacPoster {
    pub helper: Option<PathBuf>,
}

impl Poster for MacPoster {
    fn native(&self, notice: &Notice) -> Result<()> {
        let helper = self
            .helper
            .as_ref()
            .context("the notification helper is not built")?;
        ensure!(
            helper.is_file(),
            "no notification helper at {}",
            helper.display()
        );
        let mut command = Command::new(helper);
        command.args([
            "--post",
            "--id",
            &notice.id,
            "--title",
            &notice.title,
            "--body",
            &notice.body,
        ]);
        for action in &notice.actions {
            command
                .arg("--action")
                .arg(format!("{}::{}", action.id, action.title));
        }
        let output = output_within(&mut command, Duration::from_secs(15))?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        let reply: serde_json::Value = serde_json::from_str(stdout.trim()).with_context(|| {
            format!(
                "helper said {:?} {:?}",
                stdout.trim(),
                String::from_utf8_lossy(&output.stderr).trim()
            )
        })?;
        ensure!(
            output.status.success() && reply["submitted"] == true,
            "helper did not post: {reply}"
        );
        Ok(())
    }

    fn basic(&self, title: &str, body: &str) -> Result<()> {
        let quote = |text: &str| text.replace('\\', "\\\\").replace('"', "\\\"");
        let script = format!(
            "display notification \"{}\" with title \"{}\"",
            quote(body),
            quote(title)
        );
        let output = output_within(
            Command::new("/usr/bin/osascript").arg("-e").arg(script),
            Duration::from_secs(15),
        )?;
        ensure!(
            output.status.success(),
            "osascript failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
        Ok(())
    }
}

/// The nested helper app inside the watch bundle.
pub fn helper_app(bundle: &Path) -> PathBuf {
    bundle.join("Contents/Helpers").join(HELPER_APP)
}

pub fn helper_exe(bundle: &Path) -> PathBuf {
    helper_app(bundle).join("Contents/MacOS").join(HELPER_EXE)
}

/// The helper of the bundle this binary runs from, if it is in one.
pub fn own_helper() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let bundle = exe.parent()?.parent()?.parent()?;
    let helper = helper_exe(bundle);
    helper.is_file().then_some(helper)
}

#[derive(Debug, Serialize)]
pub struct HelperConfig {
    pub cli: PathBuf,
    /// Where clicks find their records; the CLI default when `None`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state_dir: Option<PathBuf>,
    /// Clicks are logged and nothing runs.
    pub dry_run: bool,
}

/// Compile and sign the helper into `bundle` (ad hoc only), then register it
/// with LaunchServices so a click can relaunch it.
pub fn build_helper(bundle: &Path, bundle_id: &str, config: &HelperConfig) -> Result<PathBuf> {
    ensure!(
        cfg!(target_os = "macos"),
        "the notification helper is macOS-only"
    );
    output_within(
        Command::new("/usr/bin/xcrun").args(["--sdk", "macosx", "--find", "swiftc"]),
        Duration::from_secs(30),
    )
    .ok()
    .filter(|output| output.status.success())
    .context("no Swift compiler; install the Command Line Tools (xcode-select --install) for notification buttons")?;

    let app = helper_app(bundle);
    let contents = app.join("Contents");
    let macos = contents.join("MacOS");
    let resources = contents.join("Resources");
    fs::create_dir_all(&macos).context("creating the helper's MacOS folder")?;
    fs::create_dir_all(&resources).context("creating the helper's Resources folder")?;
    fs::write(contents.join("Info.plist"), helper_info_plist(bundle_id))
        .context("writing the helper Info.plist")?;
    fs::write(
        resources.join("AppIcon.icns"),
        crate::core::bundle::APP_ICON_ICNS,
    )
    .context("writing the helper icon")?;
    fs::write(
        resources.join("diskspace-notify.json"),
        serde_json::to_vec_pretty(config)?,
    )
    .context("writing the helper config")?;

    let scratch = std::env::temp_dir().join(format!(
        "diskspace-notify-{}-{:08x}",
        std::process::id(),
        rand::random::<u32>()
    ));
    fs::create_dir_all(&scratch)?;
    let source = scratch.join("DiskspaceNotify.swift");
    fs::write(&source, HELPER_SOURCE)?;
    let staged = scratch.join(HELPER_EXE);
    let arch = if cfg!(target_arch = "aarch64") {
        "arm64"
    } else {
        "x86_64"
    };
    // Through xcrun, which supplies the SDK; the bare binary can't find the
    // Swift standard library for an explicit target.
    let compiled = output_within(
        Command::new("/usr/bin/xcrun")
            .args(["--sdk", "macosx", "swiftc", "-O", "-target"])
            .arg(format!("{arch}-apple-macos11.0"))
            .arg("-o")
            .arg(&staged)
            .arg(&source),
        Duration::from_secs(300),
    );
    let result = compiled.and_then(|output| {
        ensure!(
            output.status.success(),
            "swiftc failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
        let exe = macos.join(HELPER_EXE);
        fs::copy(&staged, &exe).context("installing the compiled helper")?;
        Ok(exe)
    });
    let _ = fs::remove_dir_all(&scratch);
    let exe = result?;

    let signed = output_within(
        Command::new("/usr/bin/codesign")
            .args(["--force", "--sign", "-"])
            .arg(&app),
        Duration::from_secs(60),
    )?;
    ensure!(
        signed.status.success(),
        "codesign failed: {}",
        String::from_utf8_lossy(&signed.stderr).trim()
    );
    let registered = output_within(
        Command::new(LSREGISTER).arg("-f").arg(&app),
        Duration::from_secs(60),
    )?;
    ensure!(
        registered.status.success(),
        "lsregister failed: {}",
        String::from_utf8_lossy(&registered.stderr).trim()
    );
    Ok(exe)
}

/// Ask macOS for permission to post (a one-time prompt). Returns the
/// helper's report.
pub fn authorize(helper: &Path) -> Result<serde_json::Value> {
    let output = output_within(
        Command::new(helper).arg("--authorize"),
        Duration::from_secs(90),
    )?;
    serde_json::from_slice(&output.stdout).with_context(|| {
        format!(
            "helper --authorize said {:?}",
            String::from_utf8_lossy(&output.stderr).trim()
        )
    })
}

pub fn selftest(helper: &Path) -> Result<serde_json::Value> {
    let output = output_within(
        Command::new(helper).arg("--selftest"),
        Duration::from_secs(15),
    )?;
    if !output.status.success() {
        bail!(
            "helper selftest failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    serde_json::from_slice(&output.stdout).context("reading the helper selftest")
}

fn helper_info_plist(bundle_id: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleDisplayName</key>
    <string>diskspace</string>
    <key>CFBundleExecutable</key>
    <string>{HELPER_EXE}</string>
    <key>CFBundleIconFile</key>
    <string>AppIcon</string>
    <key>CFBundleIdentifier</key>
    <string>{bundle_id}</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>diskspace</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>{ver}</string>
    <key>CFBundleVersion</key>
    <string>{ver}</string>
    <key>LSMinimumSystemVersion</key>
    <string>11.0</string>
    <key>LSUIElement</key>
    <true/>
    <key>NSUserNotificationAlertStyle</key>
    <string>alert</string>
</dict>
</plist>
"#,
        ver = env!("CARGO_PKG_VERSION"),
    )
}

/// The file an agent reads when the user clicks "Hand to agent", and the
/// prompt copied for them to paste.
pub fn write_handoff(dir: &Path, report: &serde_json::Value) -> Result<(PathBuf, String)> {
    let path = dir.join("handoff.json");
    let prompt = format!(
        "This Mac is low on disk space. Read {} and work through `report.findings` in order. \
         Run commands marked `safe` as written. Ask me before any `review` command, and never run a \
         `destructive` one unless I approve that exact command. diskspace rechecks each item before it deletes.",
        path.display()
    );
    let document = serde_json::json!({
        "prompt": prompt,
        "rules": {
            "safe": "run as written; each command rechecks before removing",
            "review": "show the user and ask first",
            "destructive": "only with the user's explicit approval of that command",
            "info": "read-only",
        },
        "report": report,
    });
    fs::create_dir_all(dir)?;
    fs::write(&path, serde_json::to_vec_pretty(&document)?)
        .with_context(|| format!("writing {}", path.display()))?;
    Ok((path, prompt))
}

/// A Terminal script that shows the advice and leaves a shell open.
pub fn write_review_script(dir: &Path, cli: &Path) -> Result<PathBuf> {
    use std::os::unix::fs::PermissionsExt as _;
    let path = dir.join("review.command");
    let cli = shell_words::quote(&cli.to_string_lossy()).into_owned();
    fs::create_dir_all(dir)?;
    fs::write(
        &path,
        format!(
            "#!/bin/sh\n{cli} advise\necho\necho 'Run any command above, or close this window.'\nexec \"${{SHELL:-/bin/zsh}}\" -l\n"
        ),
    )?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::finding::{Action, Finding};

    fn finding(id: &str, safety: Safety, label: &str) -> Finding {
        Finding {
            id: id.into(),
            title: format!("{id} title"),
            bytes: 1 << 30,
            safety,
            why: String::new(),
            actions: vec![Action::new(label, "cmd", safety)],
            items: Vec::new(),
            score: 1.0,
        }
    }

    fn report(findings: Vec<Finding>) -> Report {
        Report {
            generated_at: chrono::Utc::now(),
            free_bytes: None,
            findings,
            notes: Vec::new(),
        }
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("diskspace-notify-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn destructive_findings_get_no_button_that_runs_them() {
        let report = report(vec![
            finding(
                "vm:orbstack",
                Safety::Destructive,
                "Delete the OrbStack disk image",
            ),
            finding("models:ollama", Safety::Destructive, "Remove llama3"),
            finding(
                "agent-scratch",
                Safety::Safe,
                "Clear 5.2 GB idle agent scratch",
            ),
            finding("caches", Safety::Review, "Delete the top ones"),
        ]);
        let notice = compose("n1".into(), "Disk low".into(), "4% free.", &report);
        let ids: Vec<_> = notice.actions.iter().map(|a| a.id.as_str()).collect();
        assert_eq!(ids, ["clean-agent-scratch", "review", "snooze", "handoff"]);
        assert_eq!(notice.actions[0].title, "Clear 5.2 GB idle agent scratch");
        assert_eq!(
            notice.actions[0].choice,
            Choice::Clean {
                classes: vec![SafeClass::AgentScratch]
            }
        );
        assert!(notice.body.contains("vm:orbstack title"));
        for action in &notice.actions {
            assert!(!action.title.contains("Delete"), "{action:?}");
        }
    }

    #[test]
    fn a_click_runs_only_what_its_notice_offered() {
        let report = report(vec![finding("agent-tmp", Safety::Safe, "Clear old tmp")]);
        let notice = compose("n2".into(), "t".into(), "", &report);
        let mut store = Store::default();
        store.remember(&notice, &report, 0).unwrap();
        let (_, choice) = store.resolve("n2", "clean-agent-tmp").unwrap();
        assert_eq!(
            choice,
            Choice::Clean {
                classes: vec![SafeClass::AgentTmp]
            }
        );
        assert_eq!(store.resolve("n2", "default").unwrap().1, Choice::Review);
        assert!(store.resolve("n2", "clean-agent-scratch").is_err());
        assert!(store.resolve("nope", "review").is_err());
    }

    #[test]
    fn snooze_and_the_gap_hold_notices_unless_critical() {
        let mut store = Store::default();
        assert_eq!(gate(&store, 1_000, false), Gate::Post);
        store.last_posted = Some(1_000);
        assert_eq!(gate(&store, 1_100, false), Gate::TooSoon { last: 1_000 });
        assert_eq!(gate(&store, 1_000 + MIN_GAP_SECS, false), Gate::Post);
        store.snoozed_until = Some(90_000);
        assert_eq!(gate(&store, 5_000, false), Gate::Snoozed { until: 90_000 });
        assert_eq!(gate(&store, 5_000, true), Gate::Post);
        assert_eq!(gate(&store, 90_001, false), Gate::Post);
    }

    #[test]
    fn the_store_keeps_only_recent_records() {
        let report = report(Vec::new());
        let mut store = Store::default();
        for n in 0..(KEPT_RECORDS + 5) {
            let notice = compose(format!("n{n}"), "t".into(), "", &report);
            store.remember(&notice, &report, n as i64).unwrap();
        }
        assert_eq!(store.records.len(), KEPT_RECORDS);
        assert_eq!(store.records[0].id, "n5");
        let dir = temp_dir("store");
        store.save(&dir).unwrap();
        assert_eq!(Store::load(&dir).unwrap().records.len(), KEPT_RECORDS);
        fs::remove_dir_all(&dir).unwrap();
    }

    struct Fake {
        native: Result<(), String>,
        basic: std::cell::RefCell<Vec<(String, String)>>,
    }

    impl Poster for Fake {
        fn native(&self, _: &Notice) -> Result<()> {
            self.native.clone().map_err(anyhow::Error::msg)
        }
        fn basic(&self, title: &str, body: &str) -> Result<()> {
            self.basic.borrow_mut().push((title.into(), body.into()));
            Ok(())
        }
    }

    #[test]
    fn a_failed_helper_falls_back_to_text_that_names_the_command() {
        let report = report(vec![finding("agent-scratch", Safety::Safe, "Clear")]);
        let notice = compose("n3".into(), "Disk low".into(), "4% free.", &report);
        let fake = Fake {
            native: Err("helper not built".into()),
            basic: Default::default(),
        };
        let delivered = deliver(&notice, &fake).unwrap();
        assert_eq!(
            delivered,
            Delivered::Basic {
                reason: "helper not built".into()
            }
        );
        let sent = fake.basic.borrow();
        assert_eq!(sent[0].0, "Disk low");
        assert!(
            sent[0].1.ends_with("Run `diskspace advise` to act."),
            "{}",
            sent[0].1
        );

        let fake = Fake {
            native: Ok(()),
            basic: Default::default(),
        };
        assert_eq!(deliver(&notice, &fake).unwrap(), Delivered::Native);
        assert!(fake.basic.borrow().is_empty());
    }

    #[test]
    fn the_handoff_names_its_file_and_the_rules() {
        let dir = temp_dir("handoff");
        let report = serde_json::to_value(report(vec![finding(
            "agent-scratch",
            Safety::Safe,
            "Clear",
        )]))
        .unwrap();
        let (path, prompt) = write_handoff(&dir, &report).unwrap();
        assert!(prompt.contains(&path.display().to_string()));
        let written: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(written["report"]["findings"][0]["id"], "agent-scratch");
        assert!(written["rules"]["destructive"].is_string());
        fs::remove_dir_all(&dir).unwrap();
    }
}
