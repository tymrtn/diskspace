//! System health that costs disk or makes the Mac crawl: a bloated
//! `fseventsd` and the swap it forces.

use std::process::Command;
use std::time::Duration;

use anyhow::{bail, Context as _, Result};
use serde::Serialize;

use crate::core::finding::{Action, Finding, Safety};
use crate::core::process::output_within;
use crate::output::format_bytes;

/// `fseventsd` past this resident size is leaking, not working.
pub const FSEVENTSD_RSS_LIMIT: u64 = 8 << 30;
/// `ps` reports a decaying average, so one reading above this is sustained.
pub const FSEVENTSD_CPU_LIMIT: f64 = 80.0;

#[derive(Debug, Clone, Serialize)]
pub struct ProcessStat {
    pub pid: u32,
    pub rss_bytes: u64,
    pub cpu_percent: f64,
    /// Seconds since it started.
    pub elapsed_secs: u64,
}

/// `fseventsd` as `ps` sees it, or `None` when it is not running.
pub fn fseventsd() -> Result<Option<ProcessStat>> {
    let output = output_within(
        Command::new("/bin/ps").args(["-axo", "pid=,rss=,pcpu=,etime=,comm="]),
        Duration::from_secs(10),
    )?;
    if !output.status.success() {
        bail!(
            "ps failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    parse_ps(&String::from_utf8_lossy(&output.stdout), "fseventsd")
}

fn parse_ps(text: &str, name: &str) -> Result<Option<ProcessStat>> {
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        let (Some(pid), Some(rss), Some(cpu), Some(etime)) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        let command = fields.collect::<Vec<_>>().join(" ");
        if command.rsplit('/').next() != Some(name) {
            continue;
        }
        return Ok(Some(ProcessStat {
            pid: pid.parse().with_context(|| format!("ps pid {pid:?}"))?,
            rss_bytes: rss
                .parse::<u64>()
                .with_context(|| format!("ps rss {rss:?}"))?
                * 1024,
            cpu_percent: cpu.parse().with_context(|| format!("ps cpu {cpu:?}"))?,
            elapsed_secs: parse_etime(etime).with_context(|| format!("ps etime {etime:?}"))?,
        }));
    }
    Ok(None)
}

/// `[[dd-]hh:]mm:ss` to seconds.
fn parse_etime(text: &str) -> Option<u64> {
    let (days, clock) = match text.split_once('-') {
        Some((days, clock)) => (days.parse::<u64>().ok()?, clock),
        None => (0, text),
    };
    let mut secs = 0;
    for part in clock.split(':') {
        secs = secs * 60 + part.parse::<u64>().ok()?;
    }
    Some(days * 86_400 + secs)
}

/// Swap in use, from `sysctl vm.swapusage`. Swap files live on the boot
/// volume, so this is disk the user cannot otherwise reclaim.
pub fn swap_used() -> Result<u64> {
    let output = output_within(
        Command::new("/usr/sbin/sysctl").args(["-n", "vm.swapusage"]),
        Duration::from_secs(5),
    )?;
    if !output.status.success() {
        bail!(
            "sysctl failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    parse_swap(&String::from_utf8_lossy(&output.stdout))
        .context("reading `used = ...M` from vm.swapusage")
}

fn parse_swap(text: &str) -> Option<u64> {
    let used = text.split("used = ").nth(1)?.split_whitespace().next()?;
    let megabytes: f64 = used.strip_suffix('M')?.parse().ok()?;
    Some((megabytes * 1_048_576.0) as u64)
}

/// A finding when `fseventsd` is bloated or spinning. Ranked by its
/// memory, since that is what pushes the Mac into swap.
pub fn fseventsd_finding(stat: &ProcessStat, swap: Option<u64>) -> Option<Finding> {
    let bloated = stat.rss_bytes > FSEVENTSD_RSS_LIMIT;
    let spinning = stat.cpu_percent > FSEVENTSD_CPU_LIMIT;
    if !bloated && !spinning {
        return None;
    }
    let days = stat.elapsed_secs / 86_400;
    let mut why = format!(
        "fseventsd (the file-change journal every app and Spotlight reads) holds {} of memory at {:.0}% CPU after {}.",
        format_bytes(stat.rss_bytes),
        stat.cpu_percent,
        crate::core::vm::day_count(days),
    );
    if let Some(swap) = swap.filter(|swap| *swap > 0) {
        why.push_str(&format!(" Swap is using {} of disk.", format_bytes(swap)));
    }
    why.push_str(
        " launchd restarts it at once when it is killed, though Time Machine and sync apps may rescan once afterwards.",
    );
    Some(Finding {
        id: "health:fseventsd".into(),
        title: if bloated {
            format!("fseventsd is bloated ({})", format_bytes(stat.rss_bytes))
        } else {
            format!("fseventsd is spinning ({:.0}% CPU)", stat.cpu_percent)
        },
        bytes: 0,
        safety: Safety::Review,
        why,
        actions: vec![
            Action::new(
                "Restart fseventsd",
                "sudo killall fseventsd",
                Safety::Review,
            ),
            Action::new("Or restart the Mac", "sudo shutdown -r now", Safety::Review),
        ],
        items: Vec::new(),
        score: stat.rss_bytes.max(FSEVENTSD_RSS_LIMIT) as f64 * 0.8,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ps_lines_parse_and_match_by_executable_name() {
        let text = "  101 31457280  99.5 31-02:03:04 /System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/FSEvents.framework/Versions/A/Support/fseventsd\n  202 1024 0.0 01:02 /usr/bin/not-fseventsd\n";
        let stat = parse_ps(text, "fseventsd").unwrap().unwrap();
        assert_eq!(stat.pid, 101);
        assert_eq!(stat.rss_bytes, 30 << 30);
        assert_eq!(stat.elapsed_secs, 31 * 86_400 + 2 * 3_600 + 3 * 60 + 4);
        assert!(parse_ps("  9 1 0.0 00:01 /bin/zsh\n", "fseventsd")
            .unwrap()
            .is_none());
    }

    #[test]
    fn swap_usage_parses() {
        let text = "total = 4096.00M  used = 2973.50M  free = 1122.50M  (encrypted)";
        assert_eq!(parse_swap(text), Some((2973.5 * 1_048_576.0) as u64));
    }

    #[test]
    fn only_a_bloated_or_spinning_fseventsd_is_a_finding() {
        let stat = |rss_gb: u64, cpu: f64| ProcessStat {
            pid: 1,
            rss_bytes: rss_gb << 30,
            cpu_percent: cpu,
            elapsed_secs: 86_400 * 31,
        };
        assert!(fseventsd_finding(&stat(1, 5.0), None).is_none());
        let bloated = fseventsd_finding(&stat(26, 5.0), Some(3 << 30)).unwrap();
        assert_eq!(bloated.actions[0].command, "sudo killall fseventsd");
        assert!(bloated.why.contains("31 days"), "{}", bloated.why);
        assert!(bloated.actions.iter().all(|a| a.safety != Safety::Safe));
        assert!(fseventsd_finding(&stat(1, 99.0), None).is_some());
    }

    #[test]
    fn this_mac_reports_fseventsd_and_swap() {
        assert!(
            fseventsd().unwrap().is_some(),
            "fseventsd always runs on macOS"
        );
        swap_used().unwrap();
    }
}
