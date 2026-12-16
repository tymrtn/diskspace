//! `diskspace health` — is the drive healthy, how worn is it, how fast is it
//! being written, and what is the warranty? Read-only: no sudo, no network,
//! and never the serial number.

use anyhow::Result;
use chrono::{DateTime, Utc};
use console::Style;
use serde::Serialize;

use crate::core::drive::{self, decimal_size, Health, Life, Report, Severity, Source, Status};
use crate::output::{self, format_bytes, Context};

/// What diskspace already finds when a drive is written heavily.
const HEAVY_WRITE_CAUSES: [&str; 4] = [
    "swap",
    "runaway logs and temp files",
    "build caches",
    "agent worktrees",
];

#[derive(Debug, Serialize)]
struct HeavyWrites {
    device: String,
    gb_per_hour: f64,
    swap_used_bytes: Option<u64>,
    likely_causes: [&'static str; 4],
}

/// Everything `health` shows, as `--json` prints it.
#[derive(Debug, Serialize)]
struct Shown<'a> {
    drives: Vec<Health<'a>>,
    heavy_writes: Option<HeavyWrites>,
    mac: Option<&'a drive::Mac>,
    warranty: Vec<String>,
    smartctl_installed: bool,
    install_hint: Option<&'static str>,
    notes: Vec<String>,
}

pub fn run(ctx: &Context) -> Result<()> {
    let report = drive::read(true)?;
    let shown = build(&report, Utc::now(), crate::core::health::swap_used);
    if ctx.json {
        println!("{}", serde_json::to_string_pretty(&shown)?);
    } else {
        for line in render(&shown, ctx) {
            println!("{line}");
        }
    }
    Ok(())
}

/// The setup date only dates the boot drive, so it is used only when the
/// Mac has a single internal drive.
fn build<'a>(
    report: &'a Report,
    now: DateTime<Utc>,
    swap_used: impl FnOnce() -> Result<u64>,
) -> Shown<'a> {
    let since_setup = report
        .mac
        .as_ref()
        .and_then(|mac| mac.first_setup)
        .filter(|_| report.drives.len() == 1)
        .map(|setup| (now - setup).num_seconds() as f64 / 3_600.0);
    let drives: Vec<Health> = report
        .drives
        .iter()
        .map(|drive| Health::new(drive, since_setup))
        .collect();
    let mut notes = report.notes.clone();
    let heaviest = drives
        .iter()
        .filter_map(|health| Some((health.drive, health.write_rate?)))
        .filter(|(_, rate)| rate.heavy)
        .max_by(|a, b| a.1.gb_per_hour.total_cmp(&b.1.gb_per_hour));
    let heavy_writes = heaviest.map(|(drive, rate)| HeavyWrites {
        device: drive.device.clone(),
        gb_per_hour: rate.gb_per_hour,
        swap_used_bytes: swap_used()
            .map_err(|error| notes.push(format!("swap: {error:#}")))
            .ok(),
        likely_causes: HEAVY_WRITE_CAUSES,
    });
    Shown {
        drives,
        heavy_writes,
        mac: report.mac.as_ref(),
        warranty: report
            .mac
            .as_ref()
            .map(|mac| drive::warranty_hint(mac, now))
            .unwrap_or_default(),
        smartctl_installed: report.smartctl_installed,
        install_hint: drive::install_hint(report),
        notes,
    }
}

fn years(years: f64) -> String {
    if years > 50.0 {
        "over 50 years".to_owned()
    } else if years >= 10.0 {
        format!("about {years:.0} years")
    } else {
        format!("about {years:.1} years")
    }
}

fn life_line(life: &Life) -> Option<String> {
    Some(match *life {
        Life::Projected {
            power_on_years,
            calendar_years: Some(calendar),
            hours_per_day: Some(per_day),
        } => format!(
            "{} at this Mac's {per_day:.1} h a day so far ({} of power-on time); an estimate",
            years(calendar),
            years(power_on_years).trim_start_matches("about "),
        ),
        Life::Projected { power_on_years, .. } => format!(
            "{} of power-on time at this rate; an estimate",
            years(power_on_years)
        ),
        Life::TooEarly { percentage_used: 0 } => {
            "too early to project: no measurable wear yet".to_owned()
        }
        Life::TooEarly { percentage_used } => {
            format!("too early to project from {percentage_used}% wear")
        }
        Life::UsedUp { percentage_used } => format!(
            "rated endurance used up ({percentage_used}%): keep backups current and plan a replacement"
        ),
        Life::Unknown => return None,
    })
}

/// The human report, one string per line.
fn render(shown: &Shown, ctx: &Context) -> Vec<String> {
    let dim = Style::new().dim();
    let bold = Style::new().bold();
    let green = Style::new().green().bold();
    let yellow = Style::new().yellow();
    let red = Style::new().red().bold();
    let mut out = vec![
        String::new(),
        format!(
            "  {}",
            ctx.style(&output::rule("health  ·  internal drives", 60), &dim)
        ),
        String::new(),
    ];
    if shown.drives.is_empty() {
        out.push(format!(
            "  {}  no internal NVMe or SATA drive found",
            ctx.style("○", &dim)
        ));
        out.push(String::new());
    }
    for health in &shown.drives {
        let drive = health.drive;
        out.push(format!(
            "  {}  {}",
            ctx.style(&drive.device, &bold),
            ctx.style(drive.model.as_deref().unwrap_or("unknown model"), &bold)
        ));
        let mut identity = Vec::new();
        identity.extend(drive.capacity_bytes.map(decimal_size));
        identity.extend(drive.protocol.clone());
        identity.extend(drive.firmware.as_ref().map(|f| format!("firmware {f}")));
        identity.push(
            match drive.source {
                Source::Smartctl => "read with smartctl",
                Source::Diskutil => "read from macOS's SMART counters",
                Source::SystemProfiler => "verdict from system_profiler",
            }
            .to_owned(),
        );
        out.push(format!(
            "  {:5}  {}",
            "",
            ctx.style(&identity.join(" · "), &dim)
        ));
        out.push(match health.status {
            Status::Fail => format!("  {}", ctx.style("✗ FAILING: back up now", &red)),
            Status::Warn => format!("  {}", ctx.style("⚠ needs attention", &yellow)),
            Status::Ok if drive.source == Source::Smartctl => format!(
                "  {} healthy: SMART passed, no critical warnings",
                ctx.style("✓", &green)
            ),
            Status::Ok => format!("  {} healthy: SMART verified", ctx.style("✓", &green)),
            Status::Unknown => format!("  {}  SMART status unreadable", ctx.style("○", &dim)),
        });
        for problem in &health.problems {
            let style = match problem.severity {
                Severity::Fail => &red,
                Severity::Warn => &yellow,
            };
            out.push(format!("    {} {}", ctx.style("•", style), problem.text));
        }
        out.push(String::new());

        let mut rows: Vec<(&str, String)> = Vec::new();
        if let Some(pct) = drive.percentage_used {
            rows.push(("wear", format!("{pct}% of rated endurance used")));
        }
        if let Some(spare) = drive.available_spare {
            rows.push((
                "spare",
                match drive.available_spare_threshold {
                    Some(threshold) => format!("{spare}% (the drive's threshold is {threshold}%)"),
                    None => format!("{spare}%"),
                },
            ));
        }
        let errors: Vec<String> = [
            drive.media_errors.map(|n| format!("{n} media")),
            drive
                .error_log_entries
                .map(|n| format!("{n} in the error log")),
            drive
                .unsafe_shutdowns
                .map(|n| format!("{n} unsafe shutdowns")),
        ]
        .into_iter()
        .flatten()
        .collect();
        if !errors.is_empty() {
            rows.push(("errors", errors.join(" · ")));
        }
        if let Some(hours) = drive.power_on_hours {
            let mut on = format!(
                "{hours} h ({})",
                crate::core::vm::day_count((hours + 12) / 24)
            );
            if let Some(cycles) = drive.power_cycles {
                on.push_str(&format!(" · {cycles} power cycles"));
            }
            rows.push(("power-on", on));
        }
        if let Some(celsius) = drive.temperature_c {
            rows.push(("temperature", format!("{celsius} °C")));
        }
        if let Some(written) = drive.data_written_bytes {
            rows.push((
                "written",
                match health.write_rate {
                    Some(rate) => format!(
                        "{} · {:.2} TB per power-on day · {:.1} GB/h",
                        decimal_size(written),
                        rate.tb_per_power_on_day,
                        rate.gb_per_hour
                    ),
                    None => decimal_size(written),
                },
            ));
        }
        if let Some(line) = life_line(&health.projected_life) {
            rows.push(("projected life", line));
        }
        for (label, value) in &rows {
            out.push(format!("    {:<16}{}", ctx.style(label, &dim), value));
        }
        if !rows.is_empty() {
            out.push(String::new());
        }
    }

    if let Some(heavy) = &shown.heavy_writes {
        let causes = HEAVY_WRITE_CAUSES
            .iter()
            .map(|cause| match (*cause, heavy.swap_used_bytes) {
                ("swap", Some(bytes)) if bytes > 0 => {
                    format!("swap ({} in use now)", format_bytes(bytes))
                }
                _ => (*cause).to_owned(),
            })
            .collect::<Vec<_>>()
            .join(", ");
        out.push(format!(
            "  {} Heavy writes on {}: {:.1} GB per power-on hour, where everyday use is a few GB.",
            ctx.style("→", &yellow),
            heavy.device,
            heavy.gb_per_hour
        ));
        out.push(format!(
            "    Usual causes: {causes}. `diskspace advise` and `diskspace trend` show what is growing."
        ));
        out.push(String::new());
    }
    if let Some(hint) = shown.install_hint {
        out.push(format!("  {} {hint}", ctx.style("→", &dim)));
        out.push(String::new());
    }
    if !shown.warranty.is_empty() {
        out.push(format!(
            "  {}",
            ctx.style(&output::rule("warranty", 60), &dim)
        ));
        out.push(String::new());
        for line in &shown.warranty {
            out.push(format!("    {line}"));
        }
        out.push(String::new());
    }
    for note in &shown.notes {
        out.push(format!("  {}", ctx.style(&format!("note: {note}"), &dim)));
    }
    out.push(format!(
        "  {}",
        ctx.style(
            "Read-only: no sudo, no network. Agents: `diskspace --json health`",
            &dim
        )
    ));
    out.push(String::new());
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::drive::{apply_diskutil, apply_smartctl, parse_system_profiler, Mac};

    const SERIAL: &str = "FIXTURE-SERIAL-MUST-NOT-PRINT";

    fn ctx() -> Context {
        Context {
            json: false,
            yes: false,
            no_color: true,
            verbose: false,
            quiet: false,
        }
    }

    /// The fixture Mac, set up 3,504 h before `now()`, its drive filled by
    /// `fill`.
    fn report(smartctl: bool, fill: impl FnOnce(&mut drive::Drive)) -> Report {
        let (mac, mut drives) =
            parse_system_profiler(include_bytes!("../../tests/fixtures/sysprof.json")).unwrap();
        fill(&mut drives[0]);
        Report {
            drives,
            mac: Some(Mac {
                first_setup: Some(now() - chrono::Duration::hours(3_504)),
                ..mac.unwrap()
            }),
            smartctl_installed: smartctl,
            notes: Vec::new(),
        }
    }

    fn now() -> DateTime<Utc> {
        "2026-12-16T12:00:00Z".parse().unwrap()
    }

    fn real() -> Report {
        report(true, |drive| {
            apply_smartctl(
                drive,
                include_bytes!("../../tests/fixtures/smartctl-disk0.json"),
            )
            .unwrap()
        })
    }

    fn text(report: &Report, swap: u64) -> (String, String) {
        let shown = build(report, now(), || Ok(swap));
        (
            render(&shown, &ctx()).join("\n"),
            serde_json::to_string(&shown).unwrap(),
        )
    }

    #[test]
    fn the_real_drive_reads_healthy_with_wear_writes_and_a_labelled_estimate() {
        let (human, json) = text(&real(), 3 << 30);
        for expected in [
            "disk0  APPLE SSD AP2048Z",
            "2.0 TB · NVMe · firmware 2973.120 · read with smartctl",
            "✓ healthy: SMART passed, no critical warnings",
            "3% of rated endurance used",
            "100% (the drive's threshold is 99%)",
            "0 media · 0 in the error log · 8 unsafe shutdowns",
            "1314 h (55 days) · 134 power cycles",
            "44 °C",
            "71.8 TB · 1.31 TB per power-on day · 54.6 GB/h",
            "at this Mac's 9.0 h a day so far",
            "an estimate",
        ] {
            assert!(human.contains(expected), "missing {expected:?} in\n{human}");
        }
        assert!(!human.contains(SERIAL) && !json.contains(SERIAL));
        assert!(!human.contains("brew install"), "smartctl is installed");
    }

    #[test]
    fn heavy_writes_point_at_the_causes_diskspace_finds() {
        let (human, json) = text(&real(), 3 << 30);
        assert!(human.contains("Heavy writes on disk0: 54.6 GB per power-on hour"));
        assert!(human.contains(
            "Usual causes: swap (3.0 GB in use now), runaway logs and temp files, build caches, agent worktrees."
        ));
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["heavy_writes"]["swap_used_bytes"], 3u64 << 30);
        assert_eq!(value["drives"][0]["write_rate"]["heavy"], true);

        let light = report(true, |drive| {
            apply_smartctl(
                drive,
                include_bytes!("../../tests/fixtures/smartctl-new-drive.json"),
            )
            .unwrap()
        });
        let shown = build(&light, now(), || {
            panic!("swap is read only for heavy writes")
        });
        assert!(shown.heavy_writes.is_none());
    }

    #[test]
    fn a_failing_drive_leads_with_back_up_now_and_its_problems() {
        let failing = report(true, |drive| {
            apply_smartctl(
                drive,
                include_bytes!("../../tests/fixtures/smartctl-failing.json"),
            )
            .unwrap()
        });
        let (human, json) = text(&failing, 0);
        assert!(human.contains("✗ FAILING: back up now"), "{human}");
        assert!(human.contains("• SMART reports the drive is failing"));
        assert!(human.contains("• reliability is degraded by media or internal errors"));
        assert!(
            !json.contains(SERIAL),
            "smartctl's serial never reaches output"
        );
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["drives"][0]["status"], "fail");
        assert_eq!(
            value["drives"][0]["critical_warnings"][0],
            "reliability is degraded by media or internal errors"
        );
    }

    #[test]
    fn zero_wear_says_too_early_instead_of_a_projection() {
        let new = report(true, |drive| {
            apply_smartctl(
                drive,
                include_bytes!("../../tests/fixtures/smartctl-new-drive.json"),
            )
            .unwrap()
        });
        let (human, json) = text(&new, 0);
        assert!(human.contains("too early to project: no measurable wear yet"));
        assert!(!human.contains("inf") && !human.contains("NaN"), "{human}");
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["drives"][0]["projected_life"]["kind"], "too_early");
    }

    #[test]
    fn without_smartctl_the_report_still_answers_and_names_the_install() {
        let counters = report(false, |drive| {
            apply_diskutil(
                drive,
                include_bytes!("../../tests/fixtures/diskutil-disk0.plist"),
            )
            .unwrap()
        });
        let (human, _) = text(&counters, 0);
        assert!(human.contains("read from macOS's SMART counters"));
        assert!(human.contains("✓ healthy: SMART verified"));
        assert!(human.contains("3% of rated endurance used"));
        assert!(
            human.contains("For the drive's critical-warning flags: `brew install smartmontools`")
        );

        let bare = report(false, |drive| {
            apply_diskutil(
                drive,
                include_bytes!("../../tests/fixtures/diskutil-no-smart.plist"),
            )
            .unwrap()
        });
        let (human, _) = text(&bare, 0);
        assert!(human.contains("verdict from system_profiler"));
        assert!(human.contains("✓ healthy: SMART verified"));
        assert!(!human.contains("projected life"));
        assert!(human.contains("For wear and lifetime data: `brew install smartmontools`"));
    }

    #[test]
    fn the_warranty_section_hints_without_claiming_coverage() {
        let (human, json) = text(&real(), 0);
        assert!(human.contains(
            "MacBook Pro (Mac17,7), Apple M5 Max · part Z1MN0017VLL/A: a US model, built to order"
        ));
        assert!(human.contains("If you bought it then"));
        assert!(human.contains("System Settings → General → AppleCare & Warranty"));
        assert!(human.contains("checkcoverage.apple.com"));
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["mac"]["model_number"], "Z1MN0017VLL/A");
        assert!(value["mac"].get("serial_number").is_none());
    }

    #[test]
    fn several_internal_drives_skip_the_calendar_conversion() {
        let mut two = real();
        let mut second = two.drives[0].clone();
        second.device = "disk2".into();
        two.drives.push(second);
        let shown = build(&two, now(), || Ok(0));
        assert!(shown.drives.iter().all(|health| matches!(
            health.projected_life,
            Life::Projected {
                calendar_years: None,
                ..
            }
        )));
    }
}
