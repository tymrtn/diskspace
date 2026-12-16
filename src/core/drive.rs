//! Health of the Mac's internal drives: the SMART verdict, wear, lifetime
//! writes, and a warranty hint for the Mac itself. Read-only: no sudo, no
//! network. Serial numbers are never read, so no output can carry one.
//!
//! Sources, best first: `smartctl -j -a` (Homebrew smartmontools, the only
//! one that reads the NVMe critical-warning flags), then the SMART counters
//! `diskutil info -plist` carries on recent macOS, then the bare
//! Verified/Failing verdict from `system_profiler`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use anyhow::{bail, Context as _, Result};
use chrono::{DateTime, Months, Utc};
use serde::{Deserialize, Serialize};

use crate::core::finding::{Action, Finding, Safety};
use crate::core::process::output_within;

/// NVMe counts data in units of 1,000 512-byte blocks.
const NVME_DATA_UNIT: u64 = 512_000;

/// Writes per power-on hour above this are heavy. A mainstream 1 TB TLC
/// drive is rated for about 600 TB written; at 20 GB an hour it would use
/// that up in 30,000 power-on hours, under three and a half years if the Mac
/// never slept. Browsing, office work and ordinary builds write a few GB an
/// hour, so a rate past 20 means something writes far more than the work
/// needs.
pub const HEAVY_WRITE_GB_PER_HOUR: f64 = 20.0;

/// Drives report wear in whole percent, so a reading of 1% stands for
/// anything from about half a percent to nearly two, and a projection from
/// it could be off by a factor of two.
const MIN_PCT_TO_EXTRAPOLATE: u32 = 2;

/// Wear at or past this share of the rated endurance earns a warning.
const WORN_PCT: u32 = 80;

const HOURS_PER_YEAR: f64 = 8_766.0;

const SETUP_DONE: &str = "/var/db/.AppleSetupDone";

/// Drive problems lead `advise`: these outrank any byte count a Mac holds.
const FAIL_SCORE: f64 = 2e15;
const WARN_SCORE: f64 = 1e15;

/// The watch reads the drives at most this often.
pub const WATCH_CHECK_SECS: i64 = 86_400;
/// A notice repeats while its problem lasts: daily for a failing drive,
/// weekly for a warning.
const FAIL_RENOTIFY_SECS: i64 = 86_400;
const WARN_RENOTIFY_SECS: i64 = 7 * 86_400;
const WATCH_FILE: &str = "drive_health.json";

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    Smartctl,
    Diskutil,
    #[default]
    SystemProfiler,
}

/// One physical internal drive, as its best available source reports it.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Drive {
    /// BSD name, e.g. `disk0`.
    pub device: String,
    pub model: Option<String>,
    pub capacity_bytes: Option<u64>,
    pub protocol: Option<String>,
    pub firmware: Option<String>,
    pub source: Source,
    /// SMART's overall verdict; `None` when no source could read one.
    pub smart_passed: Option<bool>,
    /// The NVMe critical-warning byte. Only smartctl reads it.
    pub critical_warning: Option<u8>,
    pub percentage_used: Option<u32>,
    pub available_spare: Option<u32>,
    pub available_spare_threshold: Option<u32>,
    pub media_errors: Option<u64>,
    pub error_log_entries: Option<u64>,
    pub unsafe_shutdowns: Option<u64>,
    pub power_on_hours: Option<u64>,
    pub power_cycles: Option<u64>,
    pub temperature_c: Option<i64>,
    pub data_written_bytes: Option<u64>,
}

impl Drive {
    /// "APPLE SSD AP2048Z (disk0)", or the device alone.
    pub fn label(&self) -> String {
        match &self.model {
            Some(model) => format!("{model} ({})", self.device),
            None => self.device.clone(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Warn,
    Fail,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Problem {
    /// Stable, e.g. `smart-failed` or `read-only`.
    pub id: String,
    pub severity: Severity,
    pub text: String,
}

fn problem(id: &str, severity: Severity, text: impl Into<String>) -> Problem {
    Problem {
        id: id.into(),
        severity,
        text: text.into(),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Ok,
    Warn,
    Fail,
    Unknown,
}

/// The NVMe critical-warning bits in spec order: id, how bad, plain words.
const CRITICAL_BITS: [(&str, Severity, &str); 6] = [
    (
        "spare-low",
        Severity::Fail,
        "spare blocks have fallen below the drive's threshold",
    ),
    (
        "temperature",
        Severity::Warn,
        "temperature is outside the drive's safe range",
    ),
    (
        "reliability",
        Severity::Fail,
        "reliability is degraded by media or internal errors",
    ),
    (
        "read-only",
        Severity::Fail,
        "the drive has made itself read-only",
    ),
    (
        "cache-backup",
        Severity::Fail,
        "the power-loss backup for the drive's cache has failed",
    ),
    (
        "memory-region",
        Severity::Warn,
        "the drive's persistent memory region is read-only or unreliable",
    ),
];

/// Each set critical-warning bit in plain words.
pub fn critical_warnings(byte: u8) -> Vec<String> {
    (0..8)
        .filter(|bit| byte & (1 << bit) != 0)
        .map(|bit| match CRITICAL_BITS.get(bit) {
            Some((_, _, words)) => (*words).to_owned(),
            None => format!("reserved critical-warning bit {bit} is set"),
        })
        .collect()
}

/// What is wrong with the drive, worst first. Empty when it is healthy or
/// could not be read.
pub fn problems(drive: &Drive) -> Vec<Problem> {
    let mut found = Vec::new();
    if drive.smart_passed == Some(false) {
        found.push(problem(
            "smart-failed",
            Severity::Fail,
            "SMART reports the drive is failing",
        ));
    }
    if let (Some(spare), Some(threshold)) = (drive.available_spare, drive.available_spare_threshold)
    {
        if spare < threshold {
            found.push(problem(
                "spare-low",
                Severity::Fail,
                format!("spare blocks are at {spare}%, below the drive's {threshold}% threshold"),
            ));
        }
    }
    let byte = drive.critical_warning.unwrap_or(0);
    for bit in 0..8 {
        if byte & (1 << bit) == 0 {
            continue;
        }
        let next = match CRITICAL_BITS.get(bit) {
            Some((id, severity, words)) => problem(id, *severity, *words),
            None => problem(
                &format!("warning-bit-{bit}"),
                Severity::Warn,
                format!("reserved critical-warning bit {bit} is set"),
            ),
        };
        if !found.iter().any(|known| known.id == next.id) {
            found.push(next);
        }
    }
    if let Some(errors) = drive.media_errors.filter(|errors| *errors > 0) {
        let noun = if errors == 1 { "error" } else { "errors" };
        found.push(problem(
            "media-errors",
            Severity::Warn,
            format!("{errors} media or data-integrity {noun} recorded"),
        ));
    }
    if let Some(pct) = drive.percentage_used.filter(|pct| *pct >= WORN_PCT) {
        found.push(problem(
            "worn",
            Severity::Warn,
            if pct >= 100 {
                format!("the rated write endurance is used up ({pct}%)")
            } else {
                format!("{pct}% of the rated write endurance is used")
            },
        ));
    }
    found.sort_by_key(|found| std::cmp::Reverse(found.severity));
    found
}

pub fn status(drive: &Drive, problems: &[Problem]) -> Status {
    match problems.iter().map(|problem| problem.severity).max() {
        Some(Severity::Fail) => Status::Fail,
        Some(Severity::Warn) => Status::Warn,
        None if drive.smart_passed == Some(true) || drive.percentage_used.is_some() => Status::Ok,
        None => Status::Unknown,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct WriteRate {
    pub gb_per_hour: f64,
    /// Per 24 hours of power-on time.
    pub tb_per_power_on_day: f64,
    /// Above [`HEAVY_WRITE_GB_PER_HOUR`].
    pub heavy: bool,
}

/// Lifetime writes over lifetime power-on hours, in decimal units like the
/// drive's own counters.
pub fn write_rate(drive: &Drive) -> Option<WriteRate> {
    let written = drive.data_written_bytes? as f64;
    let hours = drive.power_on_hours.filter(|hours| *hours > 0)? as f64;
    let gb_per_hour = written / hours / 1e9;
    Some(WriteRate {
        gb_per_hour,
        tb_per_power_on_day: gb_per_hour * 24.0 / 1e3,
        heavy: gb_per_hour > HEAVY_WRITE_GB_PER_HOUR,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Life {
    /// An estimate: years of power-on time until `percentage_used` reaches
    /// 100 at the wear rate so far, and the calendar years that is at the
    /// hours a day the Mac has run since setup.
    Projected {
        power_on_years: f64,
        calendar_years: Option<f64>,
        hours_per_day: Option<f64>,
    },
    /// Too little wear yet to extrapolate from.
    TooEarly {
        percentage_used: u32,
    },
    /// The rated endurance is already used.
    UsedUp {
        percentage_used: u32,
    },
    Unknown,
}

/// `hours_since_setup` turns power-on time into calendar time. It only
/// applies to the boot drive, and only when the drive has not run longer
/// than the Mac has been set up (an erase-install resets the setup date).
pub fn life(drive: &Drive, hours_since_setup: Option<f64>) -> Life {
    let (Some(pct), Some(hours)) = (drive.percentage_used, drive.power_on_hours) else {
        return Life::Unknown;
    };
    if pct >= 100 {
        return Life::UsedUp {
            percentage_used: pct,
        };
    }
    if pct < MIN_PCT_TO_EXTRAPOLATE || hours == 0 {
        return Life::TooEarly {
            percentage_used: pct,
        };
    }
    let hours = hours as f64;
    let remaining = hours * f64::from(100 - pct) / f64::from(pct);
    let duty = hours_since_setup
        .filter(|since| *since >= hours)
        .map(|since| hours / since);
    Life::Projected {
        power_on_years: remaining / HOURS_PER_YEAR,
        calendar_years: duty.map(|duty| remaining / (duty * HOURS_PER_YEAR)),
        hours_per_day: duty.map(|duty| duty * 24.0),
    }
}

/// A drive with everything derived from it, as `health --json` prints it.
#[derive(Debug, Serialize)]
pub struct Health<'a> {
    #[serde(flatten)]
    pub drive: &'a Drive,
    pub status: Status,
    pub problems: Vec<Problem>,
    pub critical_warnings: Vec<String>,
    pub write_rate: Option<WriteRate>,
    pub projected_life: Life,
}

impl<'a> Health<'a> {
    pub fn new(drive: &'a Drive, hours_since_setup: Option<f64>) -> Self {
        let problems = problems(drive);
        Self {
            drive,
            status: status(drive, &problems),
            critical_warnings: critical_warnings(drive.critical_warning.unwrap_or(0)),
            problems,
            write_rate: write_rate(drive),
            projected_life: life(drive, hours_since_setup),
        }
    }
}

/// Capacity and data written in powers of ten, the way drive makers and
/// endurance ratings count them ("2.0 TB", "71.8 TB written").
pub fn decimal_size(bytes: u64) -> String {
    let bytes = bytes as f64;
    if bytes >= 1e12 {
        format!("{:.1} TB", bytes / 1e12)
    } else if bytes >= 1e9 {
        format!("{:.0} GB", bytes / 1e9)
    } else {
        format!("{:.0} MB", bytes / 1e6)
    }
}

/// One line for `doctor`: the verdict, wear and writes.
pub fn summary(drive: &Drive) -> (Status, String) {
    let problems = problems(drive);
    let status = status(drive, &problems);
    let said = || {
        problems
            .iter()
            .map(|problem| problem.text.as_str())
            .collect::<Vec<_>>()
            .join("; ")
    };
    let line = match status {
        Status::Fail => format!(
            "{}: FAILING ({}). Back up now; details in `diskspace health`",
            drive.label(),
            said()
        ),
        Status::Warn => format!(
            "{}: needs attention ({}); see `diskspace health`",
            drive.label(),
            said()
        ),
        Status::Ok | Status::Unknown => {
            let mut parts = vec![
                drive.label(),
                if status == Status::Ok {
                    "healthy".to_owned()
                } else {
                    "SMART unreadable".to_owned()
                },
            ];
            parts.extend(drive.percentage_used.map(|pct| format!("{pct}% worn")));
            parts.extend(
                drive
                    .data_written_bytes
                    .map(|bytes| format!("{} written", decimal_size(bytes))),
            );
            parts.join(" · ")
        }
    };
    (status, line)
}

fn sentence(parts: &[&str]) -> String {
    let joined = parts.join("; ");
    let mut chars = joined.chars();
    match chars.next() {
        Some(first) => format!("{}{}.", first.to_uppercase(), chars.as_str()),
        None => String::new(),
    }
}

/// An `advise` finding for a drive with a real problem.
pub fn finding(drive: &Drive) -> Option<Finding> {
    let problems = problems(drive);
    let worst = problems.first()?.severity;
    let texts: Vec<&str> = problems
        .iter()
        .map(|problem| problem.text.as_str())
        .collect();
    let mut why = sentence(&texts);
    let mut actions = vec![Action::new(
        "See the full drive report",
        "diskspace health",
        Safety::Info,
    )];
    match worst {
        Severity::Fail => {
            why.push_str(" Back up now: a failing drive can stop reading without further warning.");
            actions.push(Action::new(
                "Start a Time Machine backup",
                "tmutil startbackup",
                Safety::Info,
            ));
        }
        Severity::Warn => why.push_str(" Keep your backups current."),
    }
    Some(Finding {
        id: format!("drive:{}", drive.device),
        title: match worst {
            Severity::Fail => format!("{} is failing", drive.label()),
            Severity::Warn => format!("{} needs attention", drive.label()),
        },
        bytes: 0,
        safety: Safety::Info,
        why,
        actions,
        items: Vec::new(),
        score: match worst {
            Severity::Fail => FAIL_SCORE,
            Severity::Warn => WARN_SCORE,
        },
    })
}

// ---- Warranty -------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Mac {
    pub model_name: Option<String>,
    pub model_identifier: Option<String>,
    /// Apple's part number, e.g. `Z1MN0017VLL/A`.
    pub model_number: Option<String>,
    pub chip: Option<String>,
    /// When Setup Assistant finished on this install. Usually soon after
    /// purchase; an erase-install moves it later.
    pub first_setup: Option<DateTime<Utc>>,
}

fn day(date: DateTime<Utc>) -> String {
    date.with_timezone(&chrono::Local)
        .format("%-d %b %Y")
        .to_string()
}

/// Plain-language warranty hints. Coverage dates are never stated as fact:
/// only Apple knows the purchase date.
pub fn warranty_hint(mac: &Mac, now: DateTime<Utc>) -> Vec<String> {
    let mut lines = Vec::new();
    let mut identity = mac.model_name.clone().unwrap_or_else(|| "This Mac".into());
    if let Some(id) = &mac.model_identifier {
        identity.push_str(&format!(" ({id})"));
    }
    if let Some(chip) = &mac.chip {
        identity.push_str(&format!(", {chip}"));
    }
    if let Some(part) = &mac.model_number {
        identity.push_str(&format!(" · part {part}"));
        let mut traits = Vec::new();
        if part.ends_with("LL/A") {
            traits.push("a US model");
        }
        if part.starts_with('Z') {
            traits.push("built to order");
        }
        if !traits.is_empty() {
            identity.push_str(&format!(": {}", traits.join(", ")));
        }
    }
    lines.push(identity);
    if let Some(setup) = mac.first_setup {
        if let Some(end) = setup.checked_add_months(Months::new(12)) {
            lines.push(if end > now {
                format!(
                    "First set up {}. If you bought it then, the 1-year limited warranty would run to about {}.",
                    day(setup),
                    day(end)
                )
            } else {
                format!(
                    "First set up {}. If you bought it then, the 1-year limited warranty would have ended about {}.",
                    day(setup),
                    day(end)
                )
            });
        }
    }
    lines.push(
        "Apple's standard limited warranty is 1 year from purchase, but consumer law where you \
         bought it can add more (at least 2 years from the seller in the EU)."
            .into(),
    );
    lines.push(
        "Check exact coverage in System Settings → General → AppleCare & Warranty or at \
         checkcoverage.apple.com."
            .into(),
    );
    lines
}

// ---- Reading the drives ---------------------------------------------------

#[derive(Debug, Serialize)]
pub struct Report {
    pub drives: Vec<Drive>,
    pub mac: Option<Mac>,
    pub smartctl_installed: bool,
    /// Sources that failed, so a thin report is never mistaken for a clean one.
    pub notes: Vec<String>,
}

/// The one-line nudge to install smartmontools; `None` once it is installed.
pub fn install_hint(report: &Report) -> Option<&'static str> {
    if report.smartctl_installed {
        return None;
    }
    Some(
        if report
            .drives
            .iter()
            .any(|drive| drive.percentage_used.is_some())
        {
            "For the drive's critical-warning flags: `brew install smartmontools`"
        } else {
            "For wear and lifetime data: `brew install smartmontools`"
        },
    )
}

/// Read every internal drive. `with_mac` adds the hardware overview and the
/// setup date for the warranty hint.
pub fn read(with_mac: bool) -> Result<Report> {
    let mut args = vec!["-json"];
    if with_mac {
        args.push("SPHardwareDataType");
    }
    args.extend(["SPNVMeDataType", "SPSerialATADataType"]);
    let output = output_within(
        Command::new("/usr/sbin/system_profiler").args(&args),
        Duration::from_secs(60),
    )?;
    if !output.status.success() {
        bail!(
            "system_profiler failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    let (mut mac, mut drives) = parse_system_profiler(&output.stdout)?;
    let mut notes = Vec::new();
    let smartctl = smartctl_path();
    for drive in &mut drives {
        refine(drive, smartctl.as_deref(), &mut notes);
    }
    if let Some(mac) = mac.as_mut() {
        match fs::metadata(SETUP_DONE).and_then(|meta| meta.modified()) {
            Ok(modified) => mac.first_setup = Some(modified.into()),
            Err(error) => notes.push(format!("first-setup date ({SETUP_DONE}): {error}")),
        }
    }
    Ok(Report {
        drives,
        mac,
        smartctl_installed: smartctl.is_some(),
        notes,
    })
}

/// smartctl, wherever Homebrew put it. launchd starts the watch with a bare
/// PATH, so both Homebrew prefixes are checked after PATH.
pub fn smartctl_path() -> Option<PathBuf> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&path)
        .filter(|dir| dir.is_absolute())
        .chain([
            PathBuf::from("/opt/homebrew/bin"),
            PathBuf::from("/usr/local/bin"),
        ])
        .map(|dir| dir.join("smartctl"))
        .find(|candidate| candidate.is_file())
}

/// Fill in health from the best source that answers: smartctl, then
/// diskutil. A source that fails leaves a note and the next one tries.
fn refine(drive: &mut Drive, smartctl: Option<&Path>, notes: &mut Vec<String>) {
    if let Some(smartctl) = smartctl {
        // Its exit status is a bitmask that is non-zero for many readable
        // drives (4: a log page could not be read), so the JSON decides.
        let read = output_within(
            Command::new(smartctl).args(["-j", "-a", drive.device.as_str()]),
            Duration::from_secs(20),
        )
        .and_then(|output| apply_smartctl(drive, &output.stdout));
        match read {
            Ok(()) => return,
            Err(error) => notes.push(format!("smartctl {}: {error:#}", drive.device)),
        }
    }
    let read = output_within(
        Command::new("/usr/sbin/diskutil").args(["info", "-plist", drive.device.as_str()]),
        Duration::from_secs(20),
    )
    .and_then(|output| {
        if !output.status.success() {
            bail!("{}", String::from_utf8_lossy(&output.stderr).trim());
        }
        apply_diskutil(drive, &output.stdout)
    });
    if let Err(error) = read {
        notes.push(format!("diskutil {}: {error:#}", drive.device));
    }
}

#[derive(Deserialize)]
struct SysProf {
    #[serde(rename = "SPHardwareDataType", default)]
    hardware: Vec<SpHardware>,
    #[serde(rename = "SPNVMeDataType", default)]
    nvme: Vec<SpController>,
    #[serde(rename = "SPSerialATADataType", default)]
    sata: Vec<SpController>,
}

#[derive(Deserialize)]
struct SpHardware {
    machine_name: Option<String>,
    machine_model: Option<String>,
    model_number: Option<String>,
    chip_type: Option<String>,
    cpu_type: Option<String>,
}

#[derive(Deserialize)]
struct SpController {
    #[serde(rename = "_items", default)]
    items: Vec<SpDrive>,
}

#[derive(Deserialize)]
struct SpDrive {
    #[serde(rename = "_name")]
    name: Option<String>,
    bsd_name: Option<String>,
    device_model: Option<String>,
    device_revision: Option<String>,
    size_in_bytes: Option<u64>,
    smart_status: Option<String>,
    detachable_drive: Option<String>,
    removable_media: Option<String>,
}

/// `disk0` and the like; anything else never reaches a command line.
fn is_disk_name(name: &str) -> bool {
    name.strip_prefix("disk")
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

fn smart_verdict(status: Option<&str>) -> Option<bool> {
    match status? {
        s if s.eq_ignore_ascii_case("verified") => Some(true),
        s if s.eq_ignore_ascii_case("failing") => Some(false),
        _ => None,
    }
}

/// The Mac and its internal (not detachable, not removable) drives.
pub fn parse_system_profiler(json: &[u8]) -> Result<(Option<Mac>, Vec<Drive>)> {
    let profile: SysProf = serde_json::from_slice(json).context("parsing system_profiler JSON")?;
    let mac = profile.hardware.into_iter().next().map(|hw| Mac {
        model_name: hw.machine_name,
        model_identifier: hw.machine_model,
        model_number: hw.model_number,
        chip: hw.chip_type.or(hw.cpu_type),
        first_setup: None,
    });
    let drives = [("NVMe", profile.nvme), ("SATA", profile.sata)]
        .into_iter()
        .flat_map(|(protocol, controllers)| {
            controllers
                .into_iter()
                .flat_map(|controller| controller.items)
                .filter_map(move |item| {
                    let device = item.bsd_name.filter(|name| is_disk_name(name))?;
                    let external = |flag: &Option<String>| flag.as_deref() == Some("yes");
                    if external(&item.detachable_drive) || external(&item.removable_media) {
                        return None;
                    }
                    Some(Drive {
                        device,
                        model: item.device_model.or(item.name),
                        capacity_bytes: item.size_in_bytes,
                        protocol: Some(protocol.to_owned()),
                        firmware: item.device_revision,
                        smart_passed: smart_verdict(item.smart_status.as_deref()),
                        ..Drive::default()
                    })
                })
        })
        .collect();
    Ok((mac, drives))
}

#[derive(Deserialize)]
struct Smartctl {
    #[serde(default)]
    smartctl: SmartctlMeta,
    model_name: Option<String>,
    firmware_version: Option<String>,
    device: Option<SmartDevice>,
    user_capacity: Option<Capacity>,
    nvme_total_capacity: Option<u64>,
    smart_status: Option<SmartStatus>,
    nvme_smart_health_information_log: Option<NvmeLog>,
    temperature: Option<Current>,
    power_on_time: Option<PowerOnTime>,
    power_cycle_count: Option<u64>,
    endurance_used: Option<Percent>,
    spare_available: Option<Spare>,
}

#[derive(Deserialize, Default)]
struct SmartctlMeta {
    exit_status: Option<i64>,
    #[serde(default)]
    messages: Vec<Message>,
}

#[derive(Deserialize)]
struct Message {
    string: String,
}

#[derive(Deserialize)]
struct SmartDevice {
    protocol: Option<String>,
}

#[derive(Deserialize)]
struct Capacity {
    bytes: u64,
}

#[derive(Deserialize)]
struct SmartStatus {
    passed: Option<bool>,
}

#[derive(Deserialize, Default)]
struct NvmeLog {
    critical_warning: Option<u8>,
    temperature: Option<i64>,
    available_spare: Option<u32>,
    available_spare_threshold: Option<u32>,
    percentage_used: Option<u32>,
    data_units_written: Option<u64>,
    power_cycles: Option<u64>,
    power_on_hours: Option<u64>,
    unsafe_shutdowns: Option<u64>,
    media_errors: Option<u64>,
    num_err_log_entries: Option<u64>,
}

#[derive(Deserialize)]
struct Current {
    current: i64,
}

#[derive(Deserialize)]
struct PowerOnTime {
    hours: u64,
}

#[derive(Deserialize)]
struct Percent {
    current_percent: u32,
}

#[derive(Deserialize)]
struct Spare {
    current_percent: u32,
    threshold_percent: Option<u32>,
}

/// Fill `drive` from `smartctl -j -a` output. Fails, leaving the drive
/// untouched, when the JSON does not parse or carries no SMART data.
pub fn apply_smartctl(drive: &mut Drive, json: &[u8]) -> Result<()> {
    let report: Smartctl = serde_json::from_slice(json).context("parsing smartctl JSON")?;
    let passed = report.smart_status.and_then(|status| status.passed);
    if passed.is_none() && report.nvme_smart_health_information_log.is_none() {
        let said: Vec<&str> = report
            .smartctl
            .messages
            .iter()
            .map(|message| message.string.as_str())
            .collect();
        bail!(
            "no SMART data (exit status {}): {}",
            report
                .smartctl
                .exit_status
                .map_or_else(|| "unknown".to_owned(), |status| status.to_string()),
            if said.is_empty() {
                "smartctl gave no reason".to_owned()
            } else {
                said.join("; ")
            }
        );
    }
    let log = report.nvme_smart_health_information_log.unwrap_or_default();
    drive.source = Source::Smartctl;
    drive.model = drive.model.take().or(report.model_name);
    drive.firmware = drive.firmware.take().or(report.firmware_version);
    drive.protocol = report
        .device
        .and_then(|device| device.protocol)
        .or(drive.protocol.take());
    drive.capacity_bytes = drive
        .capacity_bytes
        .or(report.nvme_total_capacity)
        .or(report.user_capacity.map(|capacity| capacity.bytes));
    drive.smart_passed = passed.or(drive.smart_passed);
    drive.critical_warning = log.critical_warning;
    drive.percentage_used = log
        .percentage_used
        .or(report.endurance_used.map(|used| used.current_percent));
    drive.available_spare = log.available_spare.or(report
        .spare_available
        .as_ref()
        .map(|spare| spare.current_percent));
    drive.available_spare_threshold = log.available_spare_threshold.or(report
        .spare_available
        .and_then(|spare| spare.threshold_percent));
    drive.media_errors = log.media_errors;
    drive.error_log_entries = log.num_err_log_entries;
    drive.unsafe_shutdowns = log.unsafe_shutdowns;
    drive.power_on_hours = report
        .power_on_time
        .map(|time| time.hours)
        .or(log.power_on_hours);
    drive.power_cycles = report.power_cycle_count.or(log.power_cycles);
    drive.temperature_c = report
        .temperature
        .map(|temperature| temperature.current)
        .or(log.temperature);
    drive.data_written_bytes = log
        .data_units_written
        .map(|units| units.saturating_mul(NVME_DATA_UNIT));
    Ok(())
}

#[derive(Deserialize)]
struct DiskutilInfo {
    #[serde(rename = "SMARTStatus")]
    smart_status: Option<String>,
    #[serde(rename = "MediaName")]
    media_name: Option<String>,
    #[serde(rename = "Size")]
    size: Option<u64>,
    #[serde(rename = "SMARTDeviceSpecificKeysMayVaryNotGuaranteed")]
    smart: Option<DiskutilSmart>,
}

/// The NVMe health log as diskutil spells it. The `_1` keys are the high
/// halves of 128-bit counters, zero on any real drive, so only `_0` is read.
#[derive(Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
struct DiskutilSmart {
    available_spare: Option<u32>,
    available_spare_threshold: Option<u32>,
    percentage_used: Option<u32>,
    /// Kelvin, as the NVMe spec reports it.
    temperature: Option<i64>,
    #[serde(rename = "DATA_UNITS_WRITTEN_0")]
    data_units_written: Option<u64>,
    #[serde(rename = "MEDIA_ERRORS_0")]
    media_errors: Option<u64>,
    #[serde(rename = "NUM_ERROR_INFO_LOG_ENTRIES_0")]
    error_log_entries: Option<u64>,
    #[serde(rename = "POWER_CYCLES_0")]
    power_cycles: Option<u64>,
    #[serde(rename = "POWER_ON_HOURS_0")]
    power_on_hours: Option<u64>,
    #[serde(rename = "UNSAFE_SHUTDOWNS_0")]
    unsafe_shutdowns: Option<u64>,
}

/// Fill `drive` from `diskutil info -plist`: the SMART verdict always, and
/// the wear counters when this macOS exposes them.
pub fn apply_diskutil(drive: &mut Drive, plist: &[u8]) -> Result<()> {
    let info: DiskutilInfo = plist::from_bytes(plist).context("parsing diskutil plist")?;
    if let Some(passed) = smart_verdict(info.smart_status.as_deref()) {
        drive.smart_passed = Some(passed);
    }
    drive.model = drive.model.take().or(info.media_name);
    drive.capacity_bytes = drive.capacity_bytes.or(info.size);
    let Some(smart) = info.smart else {
        return Ok(());
    };
    drive.source = Source::Diskutil;
    drive.percentage_used = smart.percentage_used;
    drive.available_spare = smart.available_spare;
    drive.available_spare_threshold = smart.available_spare_threshold;
    drive.media_errors = smart.media_errors;
    drive.error_log_entries = smart.error_log_entries;
    drive.unsafe_shutdowns = smart.unsafe_shutdowns;
    drive.power_on_hours = smart.power_on_hours;
    drive.power_cycles = smart.power_cycles;
    drive.temperature_c = smart
        .temperature
        .filter(|kelvin| *kelvin > 0)
        .map(|kelvin| kelvin - 273);
    drive.data_written_bytes = smart
        .data_units_written
        .map(|units| units.saturating_mul(NVME_DATA_UNIT));
    Ok(())
}

// ---- The watch's daily check ----------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Alert {
    /// A notified alert is remembered by key. A media-error count is part of
    /// its key, so a higher count alerts again.
    pub key: String,
    pub drive: String,
    pub problem: Problem,
}

/// What the watch keeps between drive checks, in `drive_health.json`. A
/// held notice is retried on later ticks from these readings, so smartctl
/// still runs only once a day.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct WatchCache {
    pub checked_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub drives: Vec<Drive>,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub alerts: Vec<Alert>,
    #[serde(default)]
    pub notified_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub notified: Vec<String>,
}

/// What the watch notifies about: every problem, except that media errors
/// count only when the number grew since the last check.
fn alerts(prior: &[Drive], drives: &[Drive]) -> Vec<Alert> {
    let mut alerts = Vec::new();
    for drive in drives {
        let before = prior
            .iter()
            .find(|old| old.device == drive.device)
            .and_then(|old| old.media_errors)
            .unwrap_or(0);
        for problem in problems(drive) {
            let key = if problem.id == "media-errors" {
                let now = drive.media_errors.unwrap_or(0);
                if now <= before {
                    continue;
                }
                format!("{}:media-errors:{now}", drive.device)
            } else {
                format!("{}:{}", drive.device, problem.id)
            };
            alerts.push(Alert {
                key,
                drive: drive.label(),
                problem,
            });
        }
    }
    alerts
}

impl WatchCache {
    pub fn path(dir: &Path) -> PathBuf {
        dir.join(WATCH_FILE)
    }

    pub fn load(dir: &Path) -> Result<Self> {
        let path = Self::path(dir);
        match fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .with_context(|| format!("parsing {}", path.display())),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(error) => Err(error).with_context(|| format!("reading {}", path.display())),
        }
    }

    pub fn save(&self, dir: &Path) -> Result<()> {
        let path = Self::path(dir);
        let temp = path.with_extension("json.tmp");
        fs::write(&temp, serde_json::to_vec_pretty(self)?)
            .with_context(|| format!("writing {}", temp.display()))?;
        fs::rename(&temp, &path).with_context(|| format!("replacing {}", path.display()))
    }

    pub fn due(&self, now: DateTime<Utc>) -> bool {
        self.checked_at
            .is_none_or(|checked| (now - checked).num_seconds() >= WATCH_CHECK_SECS)
    }

    /// Store a check. A failed read keeps the last readings and alerts.
    pub fn record(&mut self, now: DateTime<Utc>, read: Result<Vec<Drive>>) {
        self.checked_at = Some(now);
        match read {
            Ok(drives) => {
                self.alerts = alerts(&self.drives, &drives);
                self.drives = drives;
                self.error = None;
            }
            Err(error) => self.error = Some(format!("{error:#}")),
        }
        if self.alerts.is_empty() {
            self.notified.clear();
            self.notified_at = None;
        }
    }

    pub fn failing(&self) -> bool {
        self.alerts
            .iter()
            .any(|alert| alert.problem.severity == Severity::Fail)
    }

    /// A new problem notifies at once; one that lasts repeats daily while
    /// the drive is failing and weekly for a warning. Healthy never does.
    pub fn should_notify(&self, now: DateTime<Utc>) -> bool {
        if self.alerts.is_empty() {
            return false;
        }
        if self
            .alerts
            .iter()
            .any(|alert| !self.notified.contains(&alert.key))
        {
            return true;
        }
        let every = if self.failing() {
            FAIL_RENOTIFY_SECS
        } else {
            WARN_RENOTIFY_SECS
        };
        self.notified_at
            .is_none_or(|at| (now - at).num_seconds() >= every)
    }

    pub fn mark_notified(&mut self, now: DateTime<Utc>) {
        self.notified = self.alerts.iter().map(|alert| alert.key.clone()).collect();
        self.notified_at = Some(now);
    }

    /// Title and body of the drive notice.
    pub fn notice(&self) -> (String, String) {
        let title = if self.failing() {
            "diskspace — drive failing"
        } else {
            "diskspace — drive needs attention"
        };
        let mut drives: Vec<(&str, Vec<&str>)> = Vec::new();
        for alert in &self.alerts {
            match drives.iter_mut().find(|(drive, _)| *drive == alert.drive) {
                Some((_, texts)) => texts.push(alert.problem.text.as_str()),
                None => drives.push((alert.drive.as_str(), vec![alert.problem.text.as_str()])),
            }
        }
        let mut body: Vec<String> = drives
            .iter()
            .map(|(drive, texts)| format!("{drive}: {}.", texts.join("; ")))
            .collect();
        if self.failing() {
            body.push("Back up now.".into());
        }
        body.push("Run `diskspace health` for details.".into());
        (title.to_owned(), body.join(" "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SERIAL: &str = "FIXTURE-SERIAL-MUST-NOT-PRINT";
    const SYSPROF: &[u8] = include_bytes!("../../tests/fixtures/sysprof.json");

    /// The real disk0 from the fixture Mac, filled from `smartctl` output.
    fn smartctl_drive(fixture: &[u8]) -> Drive {
        let (_, drives) = parse_system_profiler(SYSPROF).unwrap();
        let mut drive = drives.into_iter().next().unwrap();
        apply_smartctl(&mut drive, fixture).unwrap();
        drive
    }

    fn real_drive() -> Drive {
        smartctl_drive(include_bytes!("../../tests/fixtures/smartctl-disk0.json"))
    }

    fn ids(drive: &Drive) -> Vec<String> {
        problems(drive).into_iter().map(|p| p.id).collect()
    }

    #[test]
    fn system_profiler_gives_the_mac_and_its_internal_drive_without_serials() {
        let (mac, drives) = parse_system_profiler(SYSPROF).unwrap();
        let mac = mac.unwrap();
        assert_eq!(mac.model_name.as_deref(), Some("MacBook Pro"));
        assert_eq!(mac.model_identifier.as_deref(), Some("Mac17,7"));
        assert_eq!(mac.model_number.as_deref(), Some("Z1MN0017VLL/A"));
        assert_eq!(mac.chip.as_deref(), Some("Apple M5 Max"));
        assert_eq!(drives.len(), 1);
        let drive = &drives[0];
        assert_eq!(drive.device, "disk0");
        assert_eq!(drive.model.as_deref(), Some("APPLE SSD AP2048Z"));
        assert_eq!(drive.capacity_bytes, Some(2_001_111_162_880));
        assert_eq!(drive.protocol.as_deref(), Some("NVMe"));
        assert_eq!(drive.firmware.as_deref(), Some("2973.120"));
        assert_eq!(drive.smart_passed, Some(true));
        let json = serde_json::to_string(&(&mac, drive)).unwrap();
        assert!(!json.contains(SERIAL), "{json}");
    }

    #[test]
    fn detachable_and_oddly_named_drives_are_left_out() {
        let json = br#"{"SPNVMeDataType":[{"_items":[
            {"bsd_name":"disk4","device_model":"USB NVMe","detachable_drive":"yes"},
            {"bsd_name":"disk5","device_model":"SD card","removable_media":"yes"},
            {"bsd_name":"-a","device_model":"flag-shaped"},
            {"device_model":"no bsd name"},
            {"bsd_name":"disk2","device_model":"Second internal","detachable_drive":"no"}
        ]}]}"#;
        let (mac, drives) = parse_system_profiler(json).unwrap();
        assert!(mac.is_none());
        let devices: Vec<&str> = drives.iter().map(|d| d.device.as_str()).collect();
        assert_eq!(devices, ["disk2"]);
    }

    #[test]
    fn the_real_smartctl_report_is_read_despite_its_non_zero_exit_status() {
        let drive = real_drive();
        assert_eq!(drive.source, Source::Smartctl);
        assert_eq!(drive.smart_passed, Some(true));
        assert_eq!(drive.critical_warning, Some(0));
        assert_eq!(drive.percentage_used, Some(3));
        assert_eq!(drive.available_spare, Some(100));
        assert_eq!(drive.available_spare_threshold, Some(99));
        assert_eq!(drive.media_errors, Some(0));
        assert_eq!(drive.error_log_entries, Some(0));
        assert_eq!(drive.unsafe_shutdowns, Some(8));
        assert_eq!(drive.power_on_hours, Some(1314));
        assert_eq!(drive.power_cycles, Some(134));
        assert_eq!(drive.temperature_c, Some(44));
        assert_eq!(drive.data_written_bytes, Some(140_234_396 * 512_000));
        assert_eq!(decimal_size(drive.data_written_bytes.unwrap()), "71.8 TB");
        assert!(problems(&drive).is_empty());
        assert_eq!(status(&drive, &[]), Status::Ok);
        assert!(finding(&drive).is_none(), "a healthy drive is no finding");
    }

    #[test]
    fn write_rate_is_per_power_on_hour_and_this_one_is_heavy() {
        let rate = write_rate(&real_drive()).unwrap();
        assert!((rate.gb_per_hour - 54.64).abs() < 0.01, "{rate:?}");
        assert!((rate.tb_per_power_on_day - 1.311).abs() < 0.001, "{rate:?}");
        assert!(rate.heavy);
        let light = Drive {
            data_written_bytes: Some(10_000_000_000_000),
            power_on_hours: Some(5_000),
            ..Drive::default()
        };
        assert!(!write_rate(&light).unwrap().heavy, "2 GB/h is ordinary");
        let unpowered = Drive {
            data_written_bytes: Some(1),
            power_on_hours: Some(0),
            ..Drive::default()
        };
        assert!(write_rate(&unpowered).is_none(), "never divides by zero");
    }

    #[test]
    fn projected_life_extrapolates_wear_and_converts_to_calendar_time() {
        let drive = real_drive();
        // 3% in 1,314 h leaves 97% for 42,486 more power-on hours.
        let Life::Projected {
            power_on_years,
            calendar_years,
            hours_per_day,
        } = life(&drive, None)
        else {
            panic!("expected a projection");
        };
        assert!((power_on_years - 42_486.0 / 8_766.0).abs() < 1e-9);
        assert_eq!((calendar_years, hours_per_day), (None, None));

        // Set up 3,504 h ago: the drive ran 9 h a day, so the calendar
        // projection is 24/9 times the power-on one.
        let Life::Projected {
            calendar_years: Some(calendar),
            hours_per_day: Some(per_day),
            ..
        } = life(&drive, Some(3_504.0))
        else {
            panic!("expected a calendar projection");
        };
        assert!((per_day - 9.0).abs() < 1e-9);
        assert!((calendar - power_on_years * 24.0 / 9.0).abs() < 1e-9);

        // A setup date newer than the drive's own hours is an erase-install.
        assert!(matches!(
            life(&drive, Some(100.0)),
            Life::Projected {
                calendar_years: None,
                ..
            }
        ));
    }

    #[test]
    fn a_new_drive_is_too_early_to_project_rather_than_divided_by_zero() {
        let drive = smartctl_drive(include_bytes!(
            "../../tests/fixtures/smartctl-new-drive.json"
        ));
        assert_eq!(drive.percentage_used, Some(0));
        assert_eq!(
            life(&drive, Some(1_000.0)),
            Life::TooEarly { percentage_used: 0 }
        );
        let one_pct = Drive {
            percentage_used: Some(1),
            ..drive.clone()
        };
        assert_eq!(life(&one_pct, None), Life::TooEarly { percentage_used: 1 });
        assert_eq!(life(&Drive::default(), None), Life::Unknown);
        assert_eq!(status(&drive, &problems(&drive)), Status::Ok);
    }

    #[test]
    fn failing_smart_is_a_failure_finding_that_says_back_up() {
        let drive = smartctl_drive(include_bytes!("../../tests/fixtures/smartctl-failing.json"));
        let found = problems(&drive);
        assert_eq!(ids(&drive), ["smart-failed", "reliability", "media-errors"]);
        assert_eq!(status(&drive, &found), Status::Fail);
        let finding = finding(&drive).unwrap();
        assert_eq!(finding.id, "drive:disk0");
        assert!(finding.title.contains("is failing"), "{}", finding.title);
        assert!(finding
            .why
            .starts_with("SMART reports the drive is failing"));
        assert!(finding.why.contains("17 media or data-integrity errors"));
        assert!(finding.why.contains("Back up now"), "{}", finding.why);
        assert_eq!(finding.safety, Safety::Info);
        assert!(finding.score > 1e14, "leads advise despite zero bytes");
        let (status, line) = summary(&drive);
        assert_eq!(status, Status::Fail);
        assert!(
            line.contains("FAILING") && line.contains("Back up now"),
            "{line}"
        );
        let json = serde_json::to_string(&Health::new(&drive, None)).unwrap();
        assert!(
            !json.contains(SERIAL),
            "smartctl's serial never reaches output"
        );
    }

    #[test]
    fn spare_below_threshold_is_one_failure_with_the_numbers() {
        let drive = smartctl_drive(include_bytes!(
            "../../tests/fixtures/smartctl-spare-low.json"
        ));
        let found = problems(&drive);
        let spare: Vec<&Problem> = found.iter().filter(|p| p.id == "spare-low").collect();
        assert_eq!(spare.len(), 1, "bit 0 and the numbers are one problem");
        assert_eq!(spare[0].severity, Severity::Fail);
        assert!(spare[0].text.contains("5%") && spare[0].text.contains("10%"));

        // diskutil gives no warning byte; the numbers alone still fail it.
        let counters_only = Drive {
            critical_warning: None,
            smart_passed: Some(true),
            ..drive
        };
        assert_eq!(ids(&counters_only), ["spare-low"]);
    }

    #[test]
    fn critical_warning_bits_decode_into_plain_words() {
        let drive = smartctl_drive(include_bytes!(
            "../../tests/fixtures/smartctl-critical-warning.json"
        ));
        assert_eq!(drive.critical_warning, Some(0b1010));
        assert_eq!(
            critical_warnings(0b1010),
            [
                "temperature is outside the drive's safe range",
                "the drive has made itself read-only"
            ]
        );
        assert_eq!(ids(&drive), ["smart-failed", "read-only", "temperature"]);
        assert!(critical_warnings(0).is_empty());
        assert_eq!(
            critical_warnings(0b1000_0000),
            ["reserved critical-warning bit 7 is set"]
        );
    }

    #[test]
    fn heavy_wear_warns_and_used_up_endurance_says_so() {
        let worn = Drive {
            smart_passed: Some(true),
            percentage_used: Some(85),
            power_on_hours: Some(30_000),
            ..Drive::default()
        };
        assert_eq!(ids(&worn), ["worn"]);
        assert_eq!(status(&worn, &problems(&worn)), Status::Warn);
        assert!(finding(&worn).unwrap().title.contains("needs attention"));
        let spent = Drive {
            percentage_used: Some(104),
            ..worn
        };
        assert!(problems(&spent)[0].text.contains("used up"));
        assert_eq!(
            life(&spent, None),
            Life::UsedUp {
                percentage_used: 104
            }
        );
    }

    #[test]
    fn unreadable_smartctl_output_fails_with_its_reason_and_changes_nothing() {
        let (_, drives) = parse_system_profiler(SYSPROF).unwrap();
        let before = drives[0].clone();
        let mut drive = before.clone();
        let error = apply_smartctl(
            &mut drive,
            include_bytes!("../../tests/fixtures/smartctl-unreadable.json"),
        )
        .unwrap_err();
        let error = format!("{error:#}");
        assert!(error.contains("exit status 2"), "{error}");
        assert!(error.contains("No such device"), "{error}");
        assert_eq!(drive, before);
        assert!(apply_smartctl(&mut drive, b"not json").is_err());
        assert_eq!(drive, before);
    }

    #[test]
    fn without_smartctl_diskutil_still_gives_the_wear_counters() {
        let (_, drives) = parse_system_profiler(SYSPROF).unwrap();
        let mut drive = drives.into_iter().next().unwrap();
        apply_diskutil(
            &mut drive,
            include_bytes!("../../tests/fixtures/diskutil-disk0.plist"),
        )
        .unwrap();
        assert_eq!(drive.source, Source::Diskutil);
        assert_eq!(drive.smart_passed, Some(true));
        assert_eq!(drive.critical_warning, None, "only smartctl reads it");
        assert_eq!(drive.percentage_used, Some(3));
        assert_eq!(drive.available_spare, Some(100));
        assert_eq!(drive.power_on_hours, Some(1314));
        assert_eq!(drive.data_written_bytes, Some(140_240_050 * 512_000));
        assert_eq!(drive.temperature_c, Some(43), "316 K");
        let report = Report {
            drives: vec![drive],
            mac: None,
            smartctl_installed: false,
            notes: Vec::new(),
        };
        assert_eq!(
            install_hint(&report),
            Some("For the drive's critical-warning flags: `brew install smartmontools`")
        );
    }

    #[test]
    fn without_smartctl_or_counters_the_verdict_stands_alone_with_an_install_hint() {
        let (_, drives) = parse_system_profiler(SYSPROF).unwrap();
        let mut drive = drives.into_iter().next().unwrap();
        apply_diskutil(
            &mut drive,
            include_bytes!("../../tests/fixtures/diskutil-no-smart.plist"),
        )
        .unwrap();
        assert_eq!(drive.source, Source::SystemProfiler);
        assert_eq!(drive.smart_passed, Some(true));
        assert_eq!(drive.percentage_used, None);
        assert_eq!(status(&drive, &problems(&drive)), Status::Ok);
        assert_eq!(life(&drive, None), Life::Unknown);
        let mut report = Report {
            drives: vec![drive],
            mac: None,
            smartctl_installed: false,
            notes: Vec::new(),
        };
        assert_eq!(
            install_hint(&report),
            Some("For wear and lifetime data: `brew install smartmontools`")
        );
        report.smartctl_installed = true;
        assert_eq!(install_hint(&report), None);
    }

    #[test]
    fn warranty_hint_is_conditional_and_points_at_apple() {
        let (mac, _) = parse_system_profiler(SYSPROF).unwrap();
        let mac = Mac {
            first_setup: Some("2026-07-30T12:00:00Z".parse().unwrap()),
            ..mac.unwrap()
        };
        let now = "2026-12-16T12:00:00Z".parse().unwrap();
        let lines = warranty_hint(&mac, now);
        let text = lines.join("\n");
        assert!(lines[0].contains("MacBook Pro (Mac17,7)"), "{text}");
        assert!(lines[0].contains("a US model, built to order"), "{text}");
        assert!(text.contains("If you bought it then"), "{text}");
        assert!(text.contains("would run to about"), "{text}");
        assert!(text.contains("2027"), "{text}");
        assert!(text.contains("1 year from purchase"), "{text}");
        assert!(text.contains("checkcoverage.apple.com"), "{text}");
        assert!(!text.contains(SERIAL));

        let later = "2028-01-01T00:00:00Z".parse().unwrap();
        assert!(warranty_hint(&mac, later)
            .join("\n")
            .contains("would have ended about"));
        let unknown = warranty_hint(&Mac::default(), now);
        assert!(unknown[0].starts_with("This Mac"));
        assert!(!unknown.join("\n").contains("First set up"));
    }

    fn at(hours: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(1_800_000_000, 0).unwrap() + chrono::Duration::hours(hours)
    }

    #[test]
    fn the_watch_checks_once_a_day_and_never_notifies_a_healthy_drive() {
        let mut cache = WatchCache::default();
        assert!(cache.due(at(0)));
        cache.record(at(0), Ok(vec![real_drive()]));
        assert!(!cache.due(at(23)));
        assert!(cache.due(at(24)));
        assert!(cache.alerts.is_empty());
        assert!(!cache.should_notify(at(0)));
        assert!(!cache.should_notify(at(24 * 30)));
    }

    #[test]
    fn the_watch_notifies_a_failing_drive_then_daily_while_it_lasts() {
        let failing = smartctl_drive(include_bytes!("../../tests/fixtures/smartctl-failing.json"));
        let mut cache = WatchCache::default();
        cache.record(at(0), Ok(vec![failing.clone()]));
        assert!(cache.failing());
        assert!(cache.should_notify(at(0)));
        let (title, body) = cache.notice();
        assert_eq!(title, "diskspace — drive failing");
        assert!(
            body.contains("SMART reports the drive is failing"),
            "{body}"
        );
        assert!(body.contains("Back up now."), "{body}");
        assert!(!body.contains(SERIAL));
        cache.mark_notified(at(0));
        assert!(!cache.should_notify(at(23)));
        cache.record(at(24), Ok(vec![failing]));
        assert!(cache.should_notify(at(24)));
    }

    #[test]
    fn media_errors_alert_only_when_the_count_grows() {
        let with_errors = |n: u64| Drive {
            smart_passed: Some(true),
            media_errors: Some(n),
            ..real_drive()
        };
        let mut cache = WatchCache::default();
        cache.record(at(0), Ok(vec![with_errors(3)]));
        assert!(cache.should_notify(at(0)), "first sight of errors");
        cache.mark_notified(at(0));

        cache.record(at(24), Ok(vec![with_errors(3)]));
        assert!(cache.alerts.is_empty(), "a steady count is quiet");
        assert!(!cache.should_notify(at(24 * 8)));

        cache.record(at(48), Ok(vec![with_errors(5)]));
        assert!(cache.should_notify(at(48)), "the count grew");
        assert!(cache.alerts[0].key.ends_with("media-errors:5"));
    }

    #[test]
    fn a_lasting_warning_repeats_weekly_and_a_failed_read_keeps_the_last_readings() {
        let worn = Drive {
            percentage_used: Some(90),
            ..real_drive()
        };
        let mut cache = WatchCache::default();
        cache.record(at(0), Ok(vec![worn.clone()]));
        assert!(!cache.failing());
        cache.mark_notified(at(0));
        cache.record(at(24), Ok(vec![worn]));
        assert!(!cache.should_notify(at(24 * 6)));
        assert!(cache.should_notify(at(24 * 7)));

        cache.record(at(48), Err(anyhow::anyhow!("system_profiler hung")));
        assert_eq!(cache.error.as_deref(), Some("system_profiler hung"));
        assert_eq!(cache.drives.len(), 1);
        assert_eq!(cache.alerts.len(), 1);
        assert!(!cache.due(at(48 + 23)), "a failed read waits a day too");
    }

    #[test]
    fn the_watch_cache_round_trips_and_a_missing_one_is_a_fresh_start() {
        let dir = std::env::temp_dir().join(format!(
            "diskspace-drive-cache-{}-{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        fs::create_dir_all(&dir).unwrap();
        let fresh = WatchCache::load(&dir).unwrap();
        assert!(fresh.checked_at.is_none());
        let mut cache = WatchCache::default();
        cache.record(at(0), Ok(vec![real_drive()]));
        cache.save(&dir).unwrap();
        let loaded = WatchCache::load(&dir).unwrap();
        assert_eq!(loaded.checked_at, Some(at(0)));
        assert_eq!(loaded.drives, cache.drives);
        fs::write(WatchCache::path(&dir), b"{").unwrap();
        assert!(WatchCache::load(&dir).is_err(), "corrupt is an error");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn this_mac_reads_without_root_or_network() {
        // CI runners are VMs that may have no NVMe drive, so only the read
        // itself is required to succeed.
        let report = read(true).unwrap();
        for drive in &report.drives {
            assert!(is_disk_name(&drive.device), "{}", drive.device);
        }
    }
}
