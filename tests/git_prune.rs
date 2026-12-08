use serde_json::Value;
use std::fs::{self, File, FileTimes};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, SystemTime};

struct Fixture {
    root: PathBuf,
    home: PathBuf,
    code: PathBuf,
    primary: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let root = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "diskspace-git-prune-test-{:016x}",
            rand::random::<u64>()
        ));
        let home = root.join("home");
        let code = root.join("Code");
        let primary = code.join("primary");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&primary).unwrap();
        let fixture = Self {
            root,
            home,
            code,
            primary,
        };
        fixture.git(&fixture.primary, &["init", "-qb", "main"]);
        fixture.git(&fixture.primary, &["config", "user.name", "Fixture"]);
        fixture.git(
            &fixture.primary,
            &["config", "user.email", "fixture@example.test"],
        );
        fixture.git(
            &fixture.primary,
            &["config", "core.logAllRefUpdates", "true"],
        );
        fs::write(fixture.primary.join("file"), b"starting content\n").unwrap();
        fs::write(fixture.primary.join("Cargo.toml"), b"# fixture manifest\n").unwrap();
        fs::write(fixture.primary.join(".gitignore"), b"/target/\n/.env\n").unwrap();
        fixture.git(&fixture.primary, &["add", "."]);
        fixture.git(&fixture.primary, &["commit", "-qm", "start"]);
        fixture
    }

    fn git_output(&self, path: &Path, args: &[&str]) -> Output {
        Command::new("git")
            .env("HOME", &self.home)
            .env("XDG_CONFIG_HOME", self.home.join(".config"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_DATE", "2000-01-01T00:00:00Z")
            .env("GIT_COMMITTER_DATE", "2000-01-01T00:00:00Z")
            .args(["-c", "core.hooksPath=/dev/null", "-C"])
            .arg(path)
            .args(args)
            .output()
            .unwrap()
    }

    fn git(&self, path: &Path, args: &[&str]) -> String {
        let output = self.git_output(path, args);
        assert!(
            output.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout)
            .unwrap()
            .trim_end_matches('\n')
            .to_owned()
    }

    fn branch(&self, name: &str) -> Value {
        let plan = self.command("scan", false);
        self.repo(&plan)["branches"]
            .as_array()
            .unwrap()
            .iter()
            .find(|branch| branch["name"] == name)
            .unwrap()
            .clone()
    }

    fn repo<'a>(&self, scan: &'a Value) -> &'a Value {
        scan["inventory"]["repos"]
            .as_array()
            .unwrap()
            .iter()
            .find(|repo| repo["path"] == self.primary.to_str().unwrap())
            .unwrap()
    }

    /// The last JSON record a command printed: the summary for scans.
    fn command(&self, action: &str, yes: bool) -> Value {
        self.records(action, yes).pop().expect("no JSON output")
    }

    fn records(&self, action: &str, yes: bool) -> Vec<Value> {
        let mut command = Command::new(env!("CARGO_BIN_EXE_diskspace"));
        command
            .env("HOME", &self.home)
            .env("XDG_CONFIG_HOME", self.home.join(".config"))
            .current_dir(&self.root)
            .args(["--json", "git", action]);
        if action != "prune" {
            command.arg("--root").arg(&self.code);
        }
        if yes {
            command.arg("--yes");
        }
        let output = command.output().unwrap();
        assert!(
            output.status.success(),
            "{action}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        records(&output.stdout)
    }

    /// A linked checkout under an agent scratch root named in this fixture's
    /// profile, at main's tip so main already holds every commit.
    fn scratch_worktree(&self, name: &str) -> PathBuf {
        let data = self.home.join(".diskspace");
        fs::create_dir_all(&data).unwrap();
        let root = format!("{}/agent-*/**/scratchpad", self.root.display());
        fs::write(
            data.join("profile.toml"),
            format!("[paths]\nagent_scratch_roots = [{root:?}]\n"),
        )
        .unwrap();
        let path = self
            .root
            .join("agent-501/project/session/scratchpad")
            .join(name);
        self.git(
            &self.primary,
            &["worktree", "add", "-qb", name, path.to_str().unwrap()],
        );
        path
    }

    /// Backdate every entry in a checkout, its `.git` file and its HEAD log.
    fn idle(&self, worktree: &Path, by: Duration) {
        let mut pending = vec![worktree.to_owned()];
        while let Some(path) = pending.pop() {
            if path.is_dir() {
                for entry in fs::read_dir(&path).unwrap() {
                    pending.push(entry.unwrap().path());
                }
            }
            set_modified(&path, by);
        }
        set_modified(&self.head_log(worktree), by);
    }

    fn worktree_item(&self, path: &Path) -> Value {
        let scan = self.command("scan", false);
        self.repo(&scan)["worktrees"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["path"] == path.to_str().unwrap())
            .unwrap()
            .clone()
    }

    fn worktree(&self, name: &str, path: &str) -> PathBuf {
        let path = self.code.join(path);
        self.git(
            &self.primary,
            &["worktree", "add", "-qb", name, path.to_str().unwrap()],
        );
        path
    }

    fn commit_change(&self, path: &Path) {
        fs::write(path.join("file"), b"feature content\n").unwrap();
        self.git(path, &["commit", "-qam", "feature"]);
    }

    fn age_branch(&self, name: &str) {
        for base in [".git/refs/heads", ".git/logs/refs/heads"] {
            age(&self.primary.join(base).join(name));
        }
    }

    fn head_log(&self, worktree: &Path) -> PathBuf {
        PathBuf::from(self.git(
            worktree,
            &[
                "rev-parse",
                "--path-format=absolute",
                "--git-path",
                "logs/HEAD",
            ],
        ))
    }

    fn age_worktree(&self, worktree: &Path) {
        age(&worktree.join(".git"));
        age(&self.head_log(worktree));
    }

    fn reasons(&self, path: &Path) -> Value {
        let scan = self.command("scan", false);
        self.repo(&scan)["worktrees"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["path"] == path.to_str().unwrap())
            .unwrap()["reasons"]
            .clone()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

const HOUR: Duration = Duration::from_secs(60 * 60);
const TWO_DAYS: Duration = Duration::from_secs(2 * 24 * 60 * 60);

fn age(path: &Path) {
    set_modified(path, Duration::from_secs(8 * 24 * 60 * 60));
}

fn set_modified(path: &Path, ago: Duration) {
    File::open(path)
        .unwrap()
        .set_times(FileTimes::new().set_modified(SystemTime::now() - ago))
        .unwrap();
}

fn records(stdout: &[u8]) -> Vec<Value> {
    std::str::from_utf8(stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

/// Ends the child when the test ends, even on a failed assertion.
struct Holder(std::process::Child);

impl Drop for Holder {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn assert_reason(reasons: &Value, reason: &str) {
    assert!(
        reasons
            .as_array()
            .unwrap()
            .iter()
            .any(|value| value == reason),
        "{reasons} lacks {reason}"
    );
}

#[test]
fn clean_merged_worktree_and_branch_are_removable_after_explicit_yes() {
    let fixture = Fixture::new();
    let tree = fixture.worktree("merged", "worktree with space\nand newline");
    fixture.commit_change(&tree);
    fixture.git(&fixture.primary, &["merge", "--ff-only", "merged"]);
    fixture.age_worktree(&tree);
    fixture.age_branch("merged");

    // Repositories are deduplicated when both primary and linked checkouts are found.
    let scan = fixture.command("scan", true);
    assert_eq!(scan["totals"]["repositories"], 1);
    assert_eq!(scan["totals"]["worktrees_removable"], 1);
    assert_eq!(scan["totals"]["branches_removable"], 1);
    assert!(!fixture.home.join(".diskspace").exists());
    let index = PathBuf::from(fixture.git(
        &tree,
        &["rev-parse", "--path-format=absolute", "--git-path", "index"],
    ));
    let before = fs::read(&index).unwrap();
    let mtime = fs::metadata(&index).unwrap().modified().unwrap();
    fixture.command("plan", false);
    assert_eq!(fixture.command("prune", false)["totals"], scan["totals"]);
    assert_eq!(fs::read(&index).unwrap(), before);
    assert_eq!(fs::metadata(&index).unwrap().modified().unwrap(), mtime);
    assert!(tree.exists());
    let applied = fixture.command("prune", true);
    assert_eq!(applied["removed_worktrees"], 1, "{applied}");
    assert_eq!(applied["removed_branches"], 1, "{applied}");
    assert!(!tree.exists());
    assert!(fixture.primary.exists());
    assert_eq!(
        fixture.git(&fixture.primary, &["branch", "--list", "merged"]),
        ""
    );
    assert_eq!(fixture.command("prune", true)["removed_worktrees"], 0);
}

#[test]
fn dirty_and_untracked_worktrees_are_kept() {
    let fixture = Fixture::new();
    let tree = fixture.worktree("dirty", "dirty");
    fixture.age_worktree(&tree);
    fs::write(tree.join("file"), b"unstaged").unwrap();
    fixture.git(
        &fixture.primary,
        &["config", "status.showUntrackedFiles", "no"],
    );
    fs::write(tree.join("notes"), b"untracked").unwrap();
    let reasons = fixture.reasons(&tree);
    assert_reason(&reasons, "tracked_changes");
    assert_reason(&reasons, "untracked_files");
    assert_reason(&fixture.branch("dirty")["reasons"], "checked_out");
    fixture.command("plan", false);
    assert_eq!(fixture.command("prune", true)["removed_worktrees"], 0);
    assert!(tree.join("notes").exists());
}

#[test]
fn unpushed_commit_is_kept_even_if_origin_branch_contains_it() {
    let fixture = Fixture::new();
    let tree = fixture.worktree("ahead", "ahead");
    fixture.git(&fixture.primary, &["remote", "add", "origin", "unused"]);
    fixture.git(
        &fixture.primary,
        &["update-ref", "refs/remotes/origin/upstream", "main"],
    );
    fixture.git(&tree, &["branch", "--set-upstream-to", "origin/upstream"]);
    fixture.commit_change(&tree);
    fixture.git(
        &fixture.primary,
        &["update-ref", "refs/remotes/origin/ahead", "ahead"],
    );
    fixture.age_worktree(&tree);
    assert_reason(&fixture.reasons(&tree), "unpushed_commits");
    fixture.command("plan", false);
    assert_eq!(fixture.command("prune", true)["removed_worktrees"], 0);
    assert!(tree.is_dir());
}

#[test]
fn pushed_worktree_can_be_removed_while_unmerged_branch_is_kept() {
    let fixture = Fixture::new();
    let tree = fixture.worktree("pushed", "pushed");
    fixture.commit_change(&tree);
    fixture.git(&fixture.primary, &["remote", "add", "origin", "unused"]);
    fixture.git(
        &fixture.primary,
        &["update-ref", "refs/remotes/origin/pushed", "pushed"],
    );
    fixture.git(&tree, &["branch", "--set-upstream-to", "origin/pushed"]);
    fixture.age_worktree(&tree);
    assert_eq!(fixture.reasons(&tree), serde_json::json!([]));
    fixture.command("plan", false);
    let result = fixture.command("prune", true);
    assert_eq!(result["removed_worktrees"], 1, "{result}");
    assert_eq!(result["removed_branches"], 0);
    assert!(!tree.exists());
}

#[test]
fn locked_worktree_is_kept() {
    let fixture = Fixture::new();
    let tree = fixture.worktree("locked", "locked");
    fixture.age_worktree(&tree);
    fixture.git(
        &fixture.primary,
        &["worktree", "lock", tree.to_str().unwrap()],
    );
    assert_reason(&fixture.reasons(&tree), "locked");
    fixture.command("plan", false);
    assert_eq!(fixture.command("prune", true)["removed_worktrees"], 0);
    assert!(tree.is_dir());
}

#[test]
fn recent_git_marker_or_head_reflog_keeps_worktree() {
    let fixture = Fixture::new();
    let tree = fixture.worktree("recent", "recent");
    age(&tree.join(".git"));
    assert_reason(&fixture.reasons(&tree), "recent");
    let other = fixture.worktree("new_marker", "new-marker");
    age(&fixture.head_log(&other));
    assert_reason(&fixture.reasons(&other), "recent");
    fixture.command("plan", false);
    assert_eq!(fixture.command("prune", true)["removed_worktrees"], 0);
    assert!(tree.is_dir() && other.is_dir());
}

#[test]
fn git_branch_d_refuses_an_unmerged_tip() {
    let fixture = Fixture::new();
    fixture.git(&fixture.primary, &["switch", "-qc", "unmerged"]);
    fixture.commit_change(&fixture.primary);
    fixture.git(&fixture.primary, &["switch", "-q", "main"]);
    fixture.age_branch("unmerged");
    assert_reason(&fixture.branch("unmerged")["reasons"], "unmerged");
    let output = fixture.git_output(&fixture.primary, &["branch", "-d", "--", "unmerged"]);
    assert!(!output.status.success());
    fixture.command("plan", false);
    assert_eq!(fixture.command("prune", true)["removed_branches"], 0);
    assert_eq!(
        fixture
            .git(&fixture.primary, &["branch", "--list", "unmerged"])
            .trim(),
        "unmerged"
    );
}

#[test]
fn squash_requires_gone_upstream_and_equal_tree_and_still_obeys_git_d() {
    let fixture = Fixture::new();
    fixture.git(&fixture.primary, &["switch", "-qc", "squashed"]);
    fixture.commit_change(&fixture.primary);
    fixture.git(&fixture.primary, &["remote", "add", "origin", "unused"]);
    fixture.git(
        &fixture.primary,
        &["update-ref", "refs/remotes/origin/squashed", "squashed"],
    );
    fixture.git(
        &fixture.primary,
        &["branch", "--set-upstream-to", "origin/squashed"],
    );
    fixture.git(&fixture.primary, &["switch", "-q", "main"]);
    fs::write(fixture.primary.join("file"), b"feature content\n").unwrap();
    fixture.git(&fixture.primary, &["commit", "-qam", "squash on main"]);
    fixture.age_branch("squashed");
    assert_eq!(fixture.branch("squashed")["squash_tree_match"], false);
    fixture.git(
        &fixture.primary,
        &["update-ref", "-d", "refs/remotes/origin/squashed"],
    );
    let branch = fixture.branch("squashed");
    assert_eq!(branch["upstream_gone"], true, "{branch}");
    assert_eq!(branch["squash_tree_match"], true, "{branch}");
    assert_reason(&branch["reasons"], "git_delete_would_refuse");
    fs::write(fixture.primary.join("file"), b"later main content\n").unwrap();
    fixture.git(&fixture.primary, &["commit", "-qam", "diverge"]);
    let branch = fixture.branch("squashed");
    assert_eq!(branch["squash_tree_match"], false);
    assert_reason(&branch["reasons"], "unmerged");
}

#[test]
fn only_recognized_ignored_build_output_is_removable() {
    let fixture = Fixture::new();
    let build = fixture.worktree("build", "build");
    let secret = fixture.worktree("secret", "secret");
    let nested = fixture.worktree("nested", "nested");
    for tree in [&build, &secret, &nested] {
        fixture.age_worktree(tree);
        fs::create_dir(tree.join("target")).unwrap();
        fs::write(tree.join("target/output"), b"compiled").unwrap();
    }
    fs::write(secret.join(".env"), b"ignored configuration").unwrap();
    let checkout = nested.join("target/independent");
    fs::create_dir(&checkout).unwrap();
    fixture.git(&checkout, &["init", "-qb", "main"]);
    assert_reason(&fixture.reasons(&secret), "unknown_ignored_files");
    assert_reason(&fixture.reasons(&nested), "unknown_ignored_files");
    fixture.command("plan", false);
    let result = fixture.command("prune", true);
    assert_eq!(result["removed_worktrees"], 1, "{result}");
    assert!(!build.exists());
    assert!(secret.join(".env").exists() && checkout.join(".git").exists());
}

#[test]
fn apply_rechecks_dirt_and_branch_tips_from_saved_plan() {
    let fixture = Fixture::new();
    let tree = fixture.worktree("changes", "changes");
    fixture.age_worktree(&tree);
    fixture.age_branch("changes");
    fixture.git(&fixture.primary, &["branch", "moving"]);
    fixture.age_branch("moving");
    let plan = fixture.command("plan", false);
    assert_eq!(plan["totals"]["branches_removable"], 2);
    assert_eq!(plan["totals"]["worktrees_removable"], 1);
    fs::write(tree.join("file"), b"became dirty").unwrap();
    fixture.commit_change(&fixture.primary);
    fixture.git(&fixture.primary, &["branch", "-f", "moving", "main"]);
    fixture.age_branch("moving");
    let result = fixture.command("prune", true);
    assert_eq!(result["removed_worktrees"], 0);
    assert_eq!(result["removed_branches"], 0);
    let skipped = result["skipped"].as_array().unwrap();
    assert_reason(&skipped[0]["reasons"], "tracked_changes");
    assert_reason(&skipped[1]["reasons"], "checked_out");
    assert_reason(&skipped[2]["reasons"], "changed_since_plan");
}

#[test]
fn scan_keeps_worktrees_that_would_run_a_git_filter() {
    let fixture = Fixture::new();
    fs::write(
        fixture.primary.join(".gitattributes"),
        b"file filter=probe\n",
    )
    .unwrap();
    fixture.git(&fixture.primary, &["add", ".gitattributes"]);
    fixture.git(&fixture.primary, &["commit", "-qm", "attributes"]);
    let tree = fixture.worktree("filtered", "filtered");
    fixture.git(
        &fixture.primary,
        &["config", "filter.probe.clean", "touch filter-ran; cat"],
    );
    fs::write(tree.join("file"), b"changed and subject to the filter").unwrap();
    fixture.age_worktree(&tree);

    assert_reason(&fixture.reasons(&tree), "tracked_filter");
    fixture.command("plan", false);
    assert_eq!(fixture.command("prune", true)["removed_worktrees"], 0);
    assert!(!tree.join("filter-ran").exists());
}

#[test]
fn default_scan_uses_configured_code_roots() {
    let fixture = Fixture::new();
    fs::create_dir(fixture.home.join(".diskspace")).unwrap();
    fs::write(
        fixture.home.join(".diskspace/profile.toml"),
        format!("[paths]\ncode_roots = [{:?}]\n", fixture.code),
    )
    .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_diskspace"))
        .env("HOME", &fixture.home)
        .args(["git", "scan", "--json"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let result = records(&output.stdout).pop().unwrap();
    assert_eq!(
        result["inventory"]["roots"][0],
        fixture.code.to_str().unwrap()
    );
    assert_eq!(result["totals"]["repositories"], 1);
}

#[test]
fn json_streams_each_repository_before_the_summary() {
    let fixture = Fixture::new();
    let tree = fixture.worktree("feature", "feature");
    let records = fixture.records("plan", false);
    let events: Vec<_> = records.iter().map(|record| &record["event"]).collect();
    assert_eq!(events, ["discovered", "repo", "summary"], "{records:?}");
    assert_eq!(records[0]["repositories"], 1);
    assert_eq!(records[0]["worktrees"], 2);
    let repo = &records[1]["repo"];
    assert_eq!(repo["path"], fixture.primary.to_str().unwrap());
    let listed = repo["worktrees"].as_array().unwrap();
    let path = tree.to_str().unwrap();
    assert!(listed.iter().any(|item| item["path"] == path));
    assert_eq!(records[1]["totals"]["repositories"], 1);
    let summary = &records[2];
    assert_eq!(&summary["inventory"]["repos"][0], repo);
    assert!(summary["elapsed_seconds"].as_f64().unwrap() >= 0.0);
    assert!(summary["saved_plan"].is_string());
}

#[test]
fn idle_clean_scratch_worktree_is_removable_before_seven_days() {
    let fixture = Fixture::new();
    let tree = fixture.scratch_worktree("scratch");
    fixture.idle(&tree, TWO_DAYS);
    // The same idleness outside a scratch root still falls under the seven-day rule.
    let ordinary = fixture.worktree("ordinary", "ordinary");
    fixture.idle(&ordinary, TWO_DAYS);
    assert_reason(&fixture.reasons(&ordinary), "recent");

    let item = fixture.worktree_item(&tree);
    assert_eq!(item["reasons"], serde_json::json!([]), "{item}");
    assert_eq!(item["scratch"], true);
    assert_eq!(item["age_days"], 2);
    assert!(item["bytes"].as_u64().unwrap() > 0, "{item}");
    let plan = fixture.command("plan", false);
    assert_eq!(plan["totals"]["scratch_worktrees_removable"], 1, "{plan}");
    assert_eq!(plan["totals"]["scratch_bytes_removable"], item["bytes"]);
    let result = fixture.command("prune", true);
    assert_eq!(result["removed_worktrees"], 1, "{result}");
    assert!(!tree.exists() && ordinary.is_dir());
}

#[test]
fn scratch_worktree_with_a_recent_file_is_kept() {
    let fixture = Fixture::new();
    let tree = fixture.scratch_worktree("scratch");
    fixture.idle(&tree, TWO_DAYS);
    set_modified(&tree.join("file"), HOUR);
    let item = fixture.worktree_item(&tree);
    assert_reason(&item["reasons"], "scratch_active");
    assert!(item["detail"].as_str().unwrap().contains("file"), "{item}");
    fixture.command("plan", false);
    assert_eq!(fixture.command("prune", true)["removed_worktrees"], 0);
    assert!(tree.join("file").exists());
}

#[test]
fn idle_scratch_worktree_with_an_unpushed_commit_is_kept() {
    let fixture = Fixture::new();
    let tree = fixture.scratch_worktree("ahead");
    fixture.git(&fixture.primary, &["remote", "add", "origin", "unused"]);
    fixture.git(
        &fixture.primary,
        &["update-ref", "refs/remotes/origin/upstream", "main"],
    );
    fixture.git(&tree, &["branch", "--set-upstream-to", "origin/upstream"]);
    fixture.commit_change(&tree);
    fixture.idle(&tree, TWO_DAYS);
    let reasons = fixture.reasons(&tree);
    assert_reason(&reasons, "unpushed_commits");
    assert_reason(&reasons, "no_reachable_copy");
    fixture.command("plan", false);
    assert_eq!(fixture.command("prune", true)["removed_worktrees"], 0);
    assert!(tree.is_dir());
}

/// Ignore in every checkout the build output a web app leaves behind.
fn ignore_web_output(fixture: &Fixture) {
    fs::write(
        fixture.primary.join(".git/info/exclude"),
        b"/.astro/\n/dist/\n/output/\n/.plus-ultra-data/\nnode_modules\n",
    )
    .unwrap();
}

/// Ignored files a dev server and build leave, none of them recognized as
/// build output of a tracked manifest.
fn leave_web_output(tree: &Path) {
    for dir in [".astro", "dist", "output", ".plus-ultra-data"] {
        fs::create_dir(tree.join(dir)).unwrap();
    }
    fs::write(tree.join(".astro/types.d.ts"), b"generated").unwrap();
    fs::write(tree.join("dist/index.html"), b"built").unwrap();
    fs::write(tree.join("output/report.json"), b"{}").unwrap();
    fs::write(tree.join(".plus-ultra-data/platform.json"), b"{}").unwrap();
    fs::write(tree.join(".env"), b"LOCAL=1").unwrap();
}

#[test]
fn idle_scratch_worktree_with_only_ignored_output_is_removed() {
    let fixture = Fixture::new();
    ignore_web_output(&fixture);
    let tree = fixture.scratch_worktree("built");
    leave_web_output(&tree);
    // An ignored folder may still hold another repository's unpushed work.
    let nested = fixture.scratch_worktree("nested");
    leave_web_output(&nested);
    fixture.git(&nested.join("dist"), &["init", "-qb", "main"]);
    fixture.idle(&tree, TWO_DAYS);
    fixture.idle(&nested, TWO_DAYS);

    let item = fixture.worktree_item(&tree);
    assert_eq!(item["reasons"], serde_json::json!([]), "{item}");
    let item = fixture.worktree_item(&nested);
    assert_reason(&item["reasons"], "unknown_ignored_files");
    assert!(item["detail"].as_str().unwrap().contains("dist"), "{item}");
    fixture.command("plan", false);
    let result = fixture.command("prune", true);
    assert_eq!(result["removed_worktrees"], 1, "{result}");
    assert_eq!(result["skipped"], serde_json::json!([]), "{result}");
    assert!(!tree.exists());
    assert!(nested.join("dist/.git").is_dir());
    let listed = fixture.git(&fixture.primary, &["worktree", "list", "--porcelain"]);
    assert!(!listed.contains(tree.to_str().unwrap()), "{listed}");
}

#[test]
fn ignored_output_still_keeps_a_worktree_outside_scratch_roots() {
    let fixture = Fixture::new();
    ignore_web_output(&fixture);
    // A scratch root is configured, but this checkout sits outside it.
    fixture.scratch_worktree("unrelated");
    let tree = fixture.worktree("built", "built");
    leave_web_output(&tree);
    fixture.idle(&tree, Duration::from_secs(8 * 24 * 60 * 60));
    let item = fixture.worktree_item(&tree);
    assert_eq!(item["scratch"], false);
    assert_eq!(
        item["reasons"],
        serde_json::json!(["unknown_ignored_files"]),
        "{item}"
    );
    fixture.command("plan", false);
    assert_eq!(fixture.command("prune", true)["removed_worktrees"], 0);
    assert!(tree.join("dist/index.html").exists());
}

#[test]
fn idle_scratch_worktree_another_checkout_links_into_is_kept() {
    let fixture = Fixture::new();
    ignore_web_output(&fixture);
    let offering = fixture.scratch_worktree("offering");
    fs::create_dir_all(offering.join("node_modules/astro")).unwrap();
    fs::write(offering.join("node_modules/astro/index.js"), b"module").unwrap();
    fixture.idle(&offering, TWO_DAYS);
    // An active session reuses the idle checkout's dependencies.
    let parity = fixture.scratch_worktree("parity");
    std::os::unix::fs::symlink("../offering/node_modules", parity.join("node_modules")).unwrap();

    assert_reason(&fixture.reasons(&parity), "scratch_active");
    let item = fixture.worktree_item(&offering);
    assert_eq!(
        item["reasons"],
        serde_json::json!(["symlink_target"]),
        "{item}"
    );
    assert!(
        item["detail"].as_str().unwrap().contains("parity"),
        "{item}"
    );
    fixture.command("plan", false);
    assert_eq!(fixture.command("prune", true)["removed_worktrees"], 0);
    assert!(parity.join("node_modules/astro/index.js").exists());
}

#[test]
fn idle_scratch_worktree_with_an_untracked_file_is_kept() {
    let fixture = Fixture::new();
    ignore_web_output(&fixture);
    let tree = fixture.scratch_worktree("notes");
    leave_web_output(&tree);
    fs::write(tree.join("notes.md"), b"findings nobody committed").unwrap();
    fixture.idle(&tree, TWO_DAYS);
    assert_eq!(
        fixture.reasons(&tree),
        serde_json::json!(["untracked_files"])
    );
    fixture.command("plan", false);
    assert_eq!(fixture.command("prune", true)["removed_worktrees"], 0);
    assert!(tree.join("notes.md").exists());
}

#[test]
fn idle_scratch_worktree_a_process_works_in_is_kept() {
    let fixture = Fixture::new();
    let tree = fixture.scratch_worktree("busy");
    fixture.idle(&tree, TWO_DAYS);
    // spawn returns once the child has exec'd, so its working directory is set.
    let mut sleep = Command::new("sleep");
    let _holder = Holder(sleep.arg("600").current_dir(&tree).spawn().unwrap());
    let item = fixture.worktree_item(&tree);
    assert_reason(&item["reasons"], "open_files");
    fixture.command("plan", false);
    assert_eq!(fixture.command("prune", true)["removed_worktrees"], 0);
    assert!(tree.is_dir());
}
