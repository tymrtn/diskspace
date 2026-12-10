#![cfg(target_os = "macos")]

use serde_json::Value;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

struct Sandbox(PathBuf);

impl Sandbox {
    fn new() -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("diskspace-watch-it-{}-{nonce}", std::process::id()));
        fs::create_dir(&path).unwrap();
        Self(path.canonicalize().unwrap())
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn read_json(path: &Path) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

fn home_measurements<'a>(output: &'a Value, home: &Path) -> Vec<&'a str> {
    output["growth"]["measured"]
        .as_array()
        .unwrap()
        .iter()
        .map(|path| path.as_str().unwrap())
        .filter(|path| Path::new(path).starts_with(home))
        .collect()
}

#[test]
fn watch_runs_a_baseline_replays_changes_and_recovers_a_stale_cursor() {
    let sandbox = Sandbox::new();
    let home = sandbox.0.join("home");
    let changed = home.join(".hermes/cache");
    let untouched = home.join(".hermes/sessions");
    fs::create_dir_all(&changed).unwrap();
    fs::create_dir_all(&untouched).unwrap();
    fs::write(changed.join("cache.bin"), vec![3; 4096]).unwrap();
    fs::write(untouched.join("session.log"), b"initial session").unwrap();
    // Let fixture-creation events settle before recording the initial cursor.
    // SAFETY: this parameterless call reads the journal counter.
    if unsafe { fsevent_sys::FSEventsGetCurrentEventId() } != 0 {
        std::thread::sleep(Duration::from_secs(2));
    }

    // Keep host disk pressure and notifications out of the test; filesystem
    // traversal, FSEvents and persistence still use the shipped binary.
    let df = sandbox.0.join("df");
    fs::write(&df, "#!/bin/sh\nprintf 'Filesystem 1024-blocks Used Available Capacity Mounted on\\nlocal 10000 100 9900 1%% /\\n'\n").unwrap();
    fs::set_permissions(&df, fs::Permissions::from_mode(0o700)).unwrap();
    let path = std::env::join_paths([
        sandbox.0.as_path(),
        Path::new("/usr/bin"),
        Path::new("/bin"),
    ])
    .unwrap();
    // A first tick lists every root; keep that to the sandbox.
    let shared_tmp = sandbox.0.join("tmp");
    fs::create_dir(&shared_tmp).unwrap();
    let run = || {
        let output = Command::new(env!("CARGO_BIN_EXE_diskspace"))
            .args(["watch", "run", "--json"])
            .env("HOME", &home)
            .env("DISKSPACE_SHARED_TMP", &shared_tmp)
            .env("PATH", &path)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let parsed: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert!(
            parsed["growth"].is_object(),
            "{parsed}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        parsed
    };

    // Run until a rescan has listed and measured everything, however many
    // ticks the budget needs. Returns the home folders measured on the way.
    let run_until_whole = |first: &mut Option<Value>| {
        let mut measured: Vec<String> = Vec::new();
        for _ in 0..20 {
            let out = run();
            measured.extend(home_measurements(&out, &home).into_iter().map(String::from));
            let partial = out["growth"]["partial"] == true;
            first.get_or_insert(out);
            if !partial {
                measured.sort_unstable();
                measured.dedup();
                return measured;
            }
        }
        panic!("the rescan never finished");
    };

    let data = home.join(".diskspace");
    let growth_file = data.join("growth.json");
    let mut first = None;
    run_until_whole(&mut first);
    assert_eq!(first.unwrap()["growth"]["started"], true);
    assert!(
        !data.join("tick_state.json").exists(),
        "the full-walk recorder is gone"
    );
    let initial_bytes = fs::metadata(changed.join("cache.bin")).unwrap().blocks() * 512;
    let changed_key = changed.to_str().unwrap();
    let untouched_key = untouched.to_str().unwrap();
    let mut baseline = read_json(&growth_file);
    assert!(baseline["last_event_id"].is_u64());
    assert!(baseline["rescan_finished_at"].is_i64(), "{baseline}");
    assert_eq!(baseline["samples"][changed_key][0]["bytes"], initial_bytes);
    assert_eq!(
        baseline["samples"][untouched_key].as_array().unwrap().len(),
        1
    );

    if baseline["last_event_id"] == 0 {
        eprintln!("skipping live replay: host FSEvents journal is unavailable");
    } else {
        // Age just the existing samples to exercise the daily rate without waiting
        // for the production one-hour minimum span. Leave the journal cursor intact.
        let samples = baseline["samples"].as_object_mut().unwrap();
        for history in samples.values_mut() {
            let at = &mut history[0]["at_unix"];
            *at = Value::from(at.as_i64().unwrap() - 3_601);
        }
        fs::write(&growth_file, serde_json::to_vec(&baseline).unwrap()).unwrap();
        let grown = changed.join("cache.bin");
        fs::write(&grown, vec![7; 128 * 1024]).unwrap();
        let expected = fs::metadata(&grown).unwrap().blocks() * 512;
        // fseventsd can take minutes to journal a write on a loaded host.
        let deadline = Instant::now() + Duration::from_secs(180);
        let mut unfinished = 0;
        loop {
            let growth_before = fs::read(&growth_file).unwrap();
            let later = run();
            assert_eq!(later["growth"]["started"], false);
            if later["growth"]["replay_complete"] != true {
                // A busy fseventsd missed the replay timeout, so this run
                // rescanned by design. Undo it, as if it had been killed
                // before saving, and wait for a replay that finishes.
                fs::write(&growth_file, growth_before).unwrap();
                unfinished += 1;
                assert!(
                    Instant::now() < deadline,
                    "no replay finished ({unfinished} timed out)"
                );
                std::thread::sleep(Duration::from_millis(250));
                continue;
            }
            let measured = home_measurements(&later, &home);
            if !measured.is_empty() {
                assert_eq!(measured, [changed_key]);
                assert!(
                    later["growth"]["top"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|entry| {
                            entry["path"] == changed_key && entry["bytes_now"] == expected
                        }),
                    "{later}"
                );
                break;
            }
            assert!(
                Instant::now() < deadline,
                "FSEvents did not replay {changed_key}"
            );
            std::thread::sleep(Duration::from_millis(250));
        }
        let saved = read_json(&growth_file);
        assert_eq!(
            saved["samples"][untouched_key],
            baseline["samples"][untouched_key]
        );
        assert_eq!(saved["samples"][changed_key][1]["bytes"], expected);
    }

    // A cursor the journal no longer has: the next ticks list everything
    // again and re-measure both folders, resuming across ticks if they must.
    let mut saved = read_json(&growth_file);
    saved["last_event_id"] = Value::from(u64::MAX);
    saved["rescan_finished_at"] = Value::Null;
    fs::write(&growth_file, serde_json::to_vec(&saved).unwrap()).unwrap();
    let mut recovered = None;
    let measured = run_until_whole(&mut recovered);
    let recovered = recovered.unwrap();
    assert_eq!(recovered["growth"]["replay_complete"], false);
    assert_eq!(measured, [changed_key, untouched_key]);
    // Each folder is measured once per rescan, never again by its listing.
    assert_eq!(home_measurements(&recovered, &home).len(), 2, "{recovered}");
    let after = read_json(&growth_file);
    assert!(after["last_event_id"].as_u64().unwrap() < u64::MAX);
    assert!(after["rescan_started_at"].is_null(), "{after}");
    assert!(
        after["rescan_finished_at"].is_i64(),
        "the rescan finished: {after}"
    );
}
