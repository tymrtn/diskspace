//! `diskspace sweep` end to end: the NDJSON stream, cache reuse, honest budget
//! stops, and cleanup that never removes anything unsafe.
#![cfg(unix)]

use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

struct Sandbox(PathBuf);

impl Sandbox {
    fn new() -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("diskspace-sweep-it-{}-{nonce}", std::process::id()));
        fs::create_dir(&path).unwrap();
        Self(path.canonicalize().unwrap())
    }

    fn file(&self, rel: &str, bytes: &[u8]) -> PathBuf {
        let path = self.0.join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, bytes).unwrap();
        path
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Run `diskspace sweep <args> --json`; every stdout line must be JSON.
fn sweep(home: &Path, args: &[&str]) -> Vec<Value> {
    let out = Command::new(env!("CARGO_BIN_EXE_diskspace"))
        .arg("sweep")
        .args(args)
        .arg("--json")
        .env("HOME", home)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap_or_else(|e| panic!("{e}: {line}")))
        .collect()
}

fn summary(lines: &[Value]) -> &Value {
    let last = lines.last().unwrap();
    assert_eq!(last["type"], "summary", "summary must be the last line");
    last
}

fn finding<'a>(lines: &'a [Value], root: &Path, name: &str) -> &'a Value {
    let path = root.join(name);
    lines
        .iter()
        .find(|l| l["type"] == "finding" && l["path"] == path.to_str().unwrap())
        .unwrap_or_else(|| panic!("no finding for {name}"))
}

#[test]
fn sweep_streams_findings_reuses_its_cache_and_stops_honestly() {
    let sb = Sandbox::new();
    let home = sb.0.join("home");
    fs::create_dir(&home).unwrap();
    let root = sb.0.join("scratch");
    sb.file("scratch/build/obj/a.o", &[1; 20_000]);
    sb.file("scratch/build/obj/b.o", &[1; 20_000]);
    sb.file("scratch/claude-501/transcript.jsonl", b"{}");
    sb.file("scratch/state.sqlite", b"x");
    sb.file("scratch/notes/todo.txt", b"x");
    let root_arg = root.to_str().unwrap();

    let first = sweep(&home, &[root_arg]);
    let s = summary(&first);
    assert_eq!(s["schema"], 1);
    assert_eq!(s["complete"], true);
    assert_eq!(s["stopped_by"], Value::Null);
    assert_eq!(s["change_feed"], "none");
    assert_eq!(s["findings"], 4);
    assert_eq!(first.len(), 5, "one line per item, then the summary");
    for line in &first[..4] {
        assert_eq!(line["type"], "finding");
        for key in [
            "path",
            "bytes",
            "kind",
            "age_seconds",
            "safety",
            "safe",
            "reason",
            "complete",
        ] {
            assert!(line.get(key).is_some(), "{key} missing: {line}");
        }
        assert_eq!(line["kind"], "tmp");
    }
    let build = finding(&first, &root, "build");
    assert!(
        build["bytes"].as_u64().unwrap() >= 40_000,
        "allocated bytes"
    );
    assert_eq!(build["safety"], "review", "just written, so maybe in use");
    assert_eq!(build["safe"], false);
    assert_eq!(finding(&first, &root, "claude-501")["safety"], "keep");
    assert_eq!(finding(&first, &root, "state.sqlite")["safety"], "keep");

    // Same tree again: every directory is either reused or, when the change
    // feed still reports the fixture writes, read again. Nothing is lost.
    let second = sweep(&home, &[root_arg]);
    let s2 = summary(&second);
    assert_eq!(
        s2["dirs_read"].as_u64().unwrap() + s2["dirs_reused"].as_u64().unwrap(),
        s["dirs_read"].as_u64().unwrap()
    );
    assert_eq!(s2["bytes"], s["bytes"]);
    assert!(["fsevents", "mtime"].contains(&s2["change_feed"].as_str().unwrap()));

    // A budget stop is reported, never silent, and nothing cut short is safe.
    let cut = sweep(&home, &[root_arg, "--fresh", "--max-entries", "3"]);
    let s3 = summary(&cut);
    assert_eq!(s3["complete"], false);
    assert_eq!(s3["stopped_by"], "entries");
    assert!(s3["unfinished_count"].as_u64().unwrap() > 0);
    assert!(s3["reason"].as_str().unwrap().contains("--max-entries"));
    assert!(cut
        .iter()
        .filter(|l| l["type"] == "finding" && l["complete"] == false)
        .all(|l| l["safe"] == false));

    // Cleanup previews by default and, even with --yes, removes nothing that
    // is not safe.
    let preview = sweep(&home, &[root_arg, "--clean"]);
    assert_eq!(summary(&preview)["clean"]["applied"], false);
    let applied = sweep(&home, &[root_arg, "--clean", "--yes"]);
    let clean = &summary(&applied)["clean"];
    assert_eq!(clean["applied"], true);
    assert_eq!(clean["removed"], 0);
    for kept in [
        "build/obj/a.o",
        "claude-501/transcript.jsonl",
        "state.sqlite",
        "notes/todo.txt",
    ] {
        assert!(root.join(kept).exists(), "{kept} was removed");
    }
}
