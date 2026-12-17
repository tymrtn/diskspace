# diskspace

**Find the dead weight in your cargo hold.**

A personalized disk-cleanup CLI for macOS that finds *your* low-hanging fruit, pressure-tests each candidate against live disk state, and reclaims space safely — with a reversible airlock so nothing is permanently deleted until you say so.

```
   ·      ·    ✦    ·       ·  ✦   ·    ·   ·     ·
        ___ ___ ___ _  _____ ___  _   ___ ___
       |   \_ _/ __| |/ / __| _ \/_\ / __| __|
       | |) | |\__ \ ' <\__ \  _/ _ \ (__| _|
       |___/___|___/_|\_\___/_|/_/ \_\___|___|
   ·    ·  ✦   ·   ·       ·  ·   ✦    ·     ·
```

Spiritual peers: `ripgrep`, `fd`, `dust`, `bat` — tools that do one thing with care.

One binary. No GUI. No cloud. No telemetry. Code-signed and notarized. PolyForm Noncommercial 1.0.0.

---

## The problem

Every dev Mac accumulates hundreds of GB in DerivedData, node_modules, Docker volumes, Homebrew caches, browser caches, and on-device AI models that silently re-download themselves. Coding agents make it worse: every Claude Code or Codex run can leave a full worktree, scratch directory and build cache behind. Existing tools are either too blunt (nuke everything), too manual (scroll through a list), or too dumb (no awareness of what you actually use).

`diskspace` finds *your* candidates — informed by your profile, usage patterns, and pressure-test results — and only acts on them reversibly. Bytes that come back automatically (caches, build artifacts) get treated differently from bytes that don't (downloads, project state).

## Install

```bash
brew install tymrtn/tap/diskspace
```

> On Homebrew 6.0.9+, third-party taps require a one-time trust. If you see *"Refusing to load formula … from untrusted tap,"* run `brew trust tymrtn/tap` and re-run the install.

Or with cargo:

```bash
cargo install diskspace-cli
```

(`diskspace` was squatted on crates.io, so the package name is `diskspace-cli`. The installed binary is still `diskspace`.)

Or download the universal Mac binary from the [latest release](https://github.com/tymrtn/diskspace/releases/latest). The binary is code-signed (Developer ID Application: Xoder PR LLC) and notarized.

## Quick start

```bash
diskspace                         # crew briefing on first run, then welcome
diskspace survey                  # survey your cargo hold (the broad categorized walk)
diskspace detect                  # rank candidates by yield × confidence
diskspace inspect <path>          # rule match + consequences + recommended command (was `explain`)
diskspace check <id>              # pressure-test before venting
diskspace airlock <id>            # stage cargo for safe disposal (reversible)
diskspace restore <id>            # bring it back
diskspace undo                    # reverse the last reversible action
diskspace receipt                 # show the actions ledger
diskspace doctor --need 20G       # emergency one-shot recovery
diskspace scan                    # sweep for big directories no rule covers (was `hunt`)
diskspace sweep --json            # stream cache and temp items as NDJSON, safety verdict on each
diskspace reclaim                 # jettison high-confidence weight NOW (no airlock)
diskspace purge                   # permanently delete airlock contents
diskspace status                  # show what's in the airlock
diskspace trend                   # burn rate, days-to-full projection, top-growing paths
diskspace top                     # live TUI dashboard of the same (q to quit)
diskspace health                  # drive health: SMART, wear, write rate, projected life, warranty hint
diskspace watch install           # background disk-pressure monitor (see below)
```

> `hunt` and `explain` still work as aliases for `scan` and `inspect`.

## How it works

### 1. Survey

`diskspace survey` walks your filesystem in parallel, annotates entries by category, and caches the result. iCloud Drive evicted files and Dropbox Smart Sync online-only files are skipped — only locally-stored bytes count. Sparse files (VM disks like OrbStack's `data.img`) report actual on-disk allocation, not logical size.

Categories: `dev-artifact`, `app-cache`, `download-entropy`, `vm-disk`.

### 2. Detect

`diskspace detect` applies a declarative rule library (91 rules covering the highest-value targets) and ranks candidates by `yield × confidence`. The rule library is YAML — adding new coverage is a 10-line PR, no Rust required.

| Category | Examples |
|---|---|
| `dev-artifact` | `node_modules`, `.venv`, DerivedData, `target/`, Cargo registry, Homebrew cache, Docker volumes, JetBrains caches |
| `app-cache` | `~/Library/Caches`, Slack/Chrome/Spotify caches, Chrome on-device AI models, Hermes/Codex caches |
| `download-entropy` | old DMGs, unzipped installers, files untouched > 12 months, `~/Downloads` screenshots |
| `vm-disk` | Parallels `.pvm`, Android AVDs |

### 3. Inspect

`diskspace inspect <path>` (was `explain`) is the trust front-door. Given any path, it shows:

- The matching rule (or "no rule matches")
- The consequences block: how recovery works, what you lose if you delete, the recovery command if any
- A live pressure-test against the four validators below
- The recommended command (`airlock` vs `reclaim` vs `--immediate`)

Use it to audit individual paths before acting.

### 4. Check (pressure-test)

`diskspace check <id>` runs a candidate through four validators:

1. **Re-stat** — size hasn't changed since detect
2. **Liveness** — no open file handles, no writes in last 24h, owning process not running
3. **Profile policy** — not in your `never_touch` list, domain marked inactive
4. **Project recency** — no recent git activity in the enclosing project

Outputs a human-readable reasoning trace. Fails loudly if any validator rejects. This is the safety boundary — confidence is just a sort key.

### 5. Airlock + restore + purge

`diskspace airlock <id>` moves the candidate to `~/.diskspace/airlock/` with a manifest. Restore is always available; default retention is 7 days. Auto-purge runs after the retention window.

Airlock is **honest about space**: a same-volume move reports "staged for purge — run `diskspace purge` to actually free"; a cross-volume copy+remove reports "freed and held in airlock for restore." No fictional accounting.

`diskspace undo` is a friendlier `restore` — it reads the receipts ledger and reverses the most recent reversible action.

### 6. Reclaim (permanent delete)

`diskspace reclaim` is the **"I need space NOW"** path. Picks the top high-confidence candidates (≥ 0.85), pressure-tests each, and permanently deletes the survivors with one confirmation. Reports actual `df` free-space delta before/after.

For candidates below the 0.85 floor, `airlock --immediate` plus `--unsafe-confidence` plus retyping the candidate id is required. **No global `--force` flag.** The friction is the point — it forces a deliberate per-item decision.

### 7. Doctor (emergency one-shot)

```bash
diskspace doctor --need 20G --yes
```

End-to-end emergency recovery: refreshes the scan, picks the smallest safe set of candidates to hit the target, pressure-tests them, executes, reports `df` delta. Prefers reversible-then-purge when you have headroom; immediate-delete when space is critical.

On macOS, doctor opens with one line per internal drive from [`diskspace health`](#14-drive-health-macos), so a failing drive shows up before any cleanup runs.

### 8. Watch (background monitor)

```bash
diskspace watch install      # registers a launchd agent
diskspace watch status       # last check, level, threshold
diskspace watch uninstall    # remove it
```

Checks `df` every 5 minutes. Below **10% free** it clears idle agent scratch and old agent tmp on its own, then sends a notification with buttons for the rest (see [Smart notifications & auto-clean](#13-smart-notifications--auto-clean)). **5% free** flips to urgent and re-nags every 15 minutes. The agent ships as a Developer-ID-signed `.app` bundle (`DiskspaceWatch.app`) so System Settings → Login Items shows a real icon and identity, not a blank tile.

Notifications are deduped via a state file — you don't get pinged every 5 minutes once you've already been told.

The watch also fits a trailing-week burn rate from its own tick history. When the projection says the disk fills within **30 days** — even with free space still comfortably above the thresholds — it sends a once-a-day forecast alert naming the top-growing path. Threshold alerts catch the cliff; the forecast catches the slow slide that arrives at the cliff. `diskspace trend` shows the full picture on demand: a free-space sparkline, burn rate, days-to-full, and which paths grew most over the window. `diskspace top` is the same view as a live TUI dashboard. All of it is advisory — trend signals never trigger a deletion.

Free space that a logged cleanup gave back (auto-clean, `reclaim`, `purge`) is taken out of the burn rate, so a 13 GB clean-up never reads as the disk suddenly emptying. Per-folder growth comes from the watch's recorder: FSEvents says which folders changed, so only those are re-measured. When there is no usable FSEvents history, as on the first run, the recorder re-lists every folder a slice at a time. Whatever the 2-minute budget doesn't cover is saved and picked up on the next tick. `diskspace watch record` runs just that measurement step and reports how long it took.

**Menu bar:** [`contrib/swiftbar/diskspace.5m.sh`](contrib/swiftbar/diskspace.5m.sh) is a [SwiftBar](https://github.com/swiftbar/SwiftBar)/xbar plugin that puts the free %, trend, days-to-full, and top growers in the macOS menu bar — it reads `diskspace --json trend`, so it needs no extra daemon.

### 9. Receipts ledger

Every action writes a JSON line to `~/.diskspace/history.jsonl`:

```json
{"ts":"...","command":"airlock","rule_id":"chrome-cache","path":"...","size_bytes":114765824,
 "df_before":68115202048,"df_after":68229967872,"actually_freed":114765824,
 "reversible":true,"undo_cmd":"diskspace restore chrome-cache-b9782a5b"}
```

`diskspace receipt` renders this human-readably. Full audit trail of what was done, when, by which rule, with what actual disk impact.

### 10. Temporary files on macOS

```bash
diskspace tmp list
diskspace tmp dump --dry-run
diskspace tmp dump --yes
```

`tmp list` shows allocated size and age for eligible regular files and empty directories under `/private/tmp` and the `tmp` directories in `~/.codex`, `~/.claude`, `~/.hermes`, and `~/.openclaw`. An entry must be untouched for more than three days by all three timestamps (access, modification, and status change). The scan skips active handles and working directories, Claude session trees, IPC files, and recognizable model weights, databases, and credentials.

`tmp dump` saves the preview by default. `--yes` applies the last saved preview after checking that each entry still qualifies and matches what was shown. Removals bypass the airlock.

### 11. Stale Git worktrees and branches

```bash
diskspace git scan --quiet
diskspace git plan
diskspace git prune
diskspace git prune --yes
```

`git scan` inventories repositories recursively using local Git refs. `git plan` runs the same checks and saves the latest plan to `~/.diskspace/git-prune-plan.json`. Both accept repeatable `--root PATH` arguments and otherwise use `paths.code_roots` in `profile.toml`, falling back to existing `~/Code` and `~/Dropbox/Code` folders. Use `--quiet` for totals. With `--json`, each run prints NDJSON: a `discovered` record with the repository, worktree and branch counts, one `repo` record with item-level decisions as each repository finishes, then a `summary` record with the full inventory and totals. Every record carries `elapsed_seconds`.

`git prune` previews the saved plan. With `--yes`, it rechecks the planned worktrees and branch tips, then uses Git's regular worktree removal and `git branch -d`. A worktree needs seven days of inactivity, a reachable HEAD, and a clean checkout. Agent scratch worktrees, which live under `paths.agent_scratch_roots` (by default `/private/tmp/claude-*/**/scratchpad` and `~/.codex/worktrees`), need only `preferences.agent_scratch_idle_hours` (default 24) without a modified file, and no process may have files open inside them. Every other check still applies. Recognized ignored output directories must have a corresponding tracked project manifest. A squash match requires a gone upstream and the same tree as `main` or `origin/main`. Git's branch deletion check still applies to squash matches.

### 12. Streaming sweep for agents

```bash
diskspace sweep --json                         # ~/Library/Caches and /private/tmp
diskspace sweep ~/.cache /var/tmp --json       # any roots you name
diskspace sweep --json --clean                 # preview removing the safe items
diskspace sweep --json --clean --yes           # recheck each one, then remove it
```

`sweep` measures each item directly under its roots and prints it the moment it is measured, largest known first, so an agent can act on early results while the walk continues. With `--json`, every line is one JSON object with a `type`:

```json
{"type":"finding","path":"/private/tmp/build-cache","bytes":618119168,"kind":"tmp","age_seconds":864000,"safety":"safe","safe":true,"reason":"temporary item unused for 10 days","complete":true,"files":4210}
{"type":"summary","schema":1,"complete":true,"stopped_by":null,"reason":"measured all 1575 item(s)","change_feed":"fsevents","findings":1575,"dirs_read":1783,"dirs_reused":190785,"elapsed_ms":9557}
```

- `bytes` counts allocated blocks, not apparent size.
- `kind` is `cache`, `tmp`, `worktree` (a Git checkout found under a root) or `other`. Git branches stay with `diskspace git scan`.
- `safety` is `safe`, `review` or `keep`, and `reason` says why. `keep` covers active agent sessions (`claude-*`), databases, model weights, credentials, sockets, items owned by another user, and anything that is or contains a mounted volume (the walk never enters one). Anything used or changed in the last three days is `review`.
- The `summary` line is always last. When the time or entry budget (`--max-seconds`, `--max-entries`) stops the walk, it says `"complete": false`, names the budget in `stopped_by` and `reason`, and lists the unfinished items. An item cut short is never `safe`.

Each run stores per-directory results in `~/.diskspace/sweep-cache.json`. The next run reads only directories whose modification time changed or that FSEvents reported (on macOS), and rereads everything at least once a day. `--fresh` ignores the cache.

`--clean` previews by default. With `--yes`, each safe item is checked again just before removal: same inode, a fresh walk that ignores the cache and reads the first 8 KiB of every file (a private key or a SQLite or GGUF header means `keep`), still `safe`, and no open handles or working directories inside (via `lsof`). Removals bypass the airlock and are written to the receipts ledger. Removal is macOS-only for now.

### 13. Smart notifications & auto-clean

```bash
diskspace advise                  # every finding, ranked: size, how safe, the exact command
diskspace advise --json --top 20
diskspace vm                      # container and VM disks: size, running or not, last use
diskspace vm delete orbstack      # stopped engines only; you type the name to confirm
diskspace autoclean               # preview the two cleanups the watch runs on its own
diskspace autoclean --yes         # recheck each item, then remove it
```

`advise` is read-only. It ranks everything it can find by size, weighted by how safe the fix is, and gives each finding a safety level (`safe`, `review`, `destructive` or `info`), the reason, and one to three commands:

- **Idle agent scratch** (Claude Code and Codex worktrees untouched for a day) and **old agent tmp** files. These are `safe`.
- **Container and VM disks** for OrbStack, Docker Desktop, Colima, Podman and Claude's VM. A running engine gets its own tools (`docker system df`, `docker builder prune`, `docker system prune`, `podman system prune`), and diskspace never touches its disk image. A stopped engine unused for `preferences.vm_idle_days` (default 14) gets "delete the image" as a `destructive` action. That runs only from `diskspace vm delete`, which checks twice that the engine is stopped and asks you to type its name. `--yes` does not skip it. Colima and Podman are pointed at `colima delete` and `podman machine rm`.
- **Model weights** in the Hugging Face, Ollama and LM Studio stores that nothing read for `preferences.model_idle_days` (default 30). These are only suggested, with `ollama rm` or `huggingface-cli delete-cache` where those exist.
- **fseventsd** using more than 8 GB of memory or sustained CPU above 80%. The finding offers `sudo killall fseventsd` (launchd restarts it) or a reboot.
- The week's **growth trend**, and interactively the saved **git plan**, regenerable caches from the last survey, old files in `/private/tmp`, and any **drive problem** from `diskspace health` (macOS), which ranks above every byte count.

**Notifications with buttons.** `watch install` builds a small helper app inside `DiskspaceWatch.app` (compiled with the Xcode Command Line Tools, signed ad hoc) and asks macOS for notification permission once. Each notice then says what is wrong and carries buttons:

- **Clear 12.3 GB idle agent scratch** runs that one safe cleanup and confirms with a notification.
- **Review** opens Terminal on `diskspace advise`.
- **Snooze 24h** holds notices for a day.
- **Hand to agent** writes `~/.diskspace/handoff.json` (the findings plus the rules an agent must follow) and copies a prompt for your coding agent.

A button can only run what its notice offered: the click is checked against the record saved when the notice went out. Destructive findings never get a button that runs them, so their route is always Review. Notices respect snooze and wait at least 10 minutes after the last one, unless free space is under 2%. When the helper can't post (no Command Line Tools, or permission denied), the notice goes out as plain `osascript` text that names `diskspace advise`.

**Auto-clean.** Below the soft threshold, at most every 30 minutes, the watch clears the classes switched on in `profile.toml` before it notifies, and the notice starts with "Cleared X GB". Each removal goes to the receipts ledger with `auto: true`. Only these two classes ever run unattended:

```toml
[preferences]
auto_clean_agent_scratch = true   # default
auto_clean_agent_tmp = true       # default
vm_idle_days = 14
model_idle_days = 30
```

To see a real notification without installing anything, `diskspace watch preview --bundle-dir ~/diskspace-preview` builds a throwaway bundle there and posts one notice with this Mac's findings. Its buttons only log to that folder. Keep the folder out of `/tmp`, because macOS denies notification permission to apps there.

### 14. Drive health (macOS)

```bash
diskspace health                  # every internal drive, plus a warranty hint for this Mac
diskspace --json health           # the same for agents
```

`health` is read-only. It runs no sudo, makes no network calls and installs nothing. For each internal drive it shows:

- **Identity**: model, capacity, protocol and firmware. The serial number is never printed, in JSON either.
- **Verdict**: SMART passed or failed, with the NVMe critical-warning bits in plain words (spare below threshold, temperature, degraded reliability, read-only media, failed cache backup, unreliable persistent memory).
- **Wear**: share of rated endurance used, available spare against the drive's threshold, media errors, error-log entries, unsafe shutdowns, power-on hours and power cycles, and temperature.
- **Writes**: total data written, TB per power-on day and GB per power-on hour.
- **Projected life**, labelled as an estimate: the wear rate so far extended to 100%, in power-on years and, when the setup date allows it, in calendar years at this Mac's hours a day. Below 2% wear the drive reports too coarsely to extrapolate, so it says "too early to project".

Writes above **20 GB per power-on hour** get a note: a 600 TBW drive at that rate uses its rated endurance in about 30,000 hours, well inside a Mac's life. The note names the usual causes, which are swap (with the amount in use now), runaway logs and temp files, build caches, and agent worktrees.

The warranty hint reads only local facts: the model, the part number (`LL/A` means a US model), and the date this Mac was first set up (from `/var/db/.AppleSetupDone`). It never states coverage as fact. It gives the date a 1-year limited warranty would run to if the Mac was bought on its setup day, notes that consumer law can add more, and points to System Settings → General → AppleCare & Warranty or [checkcoverage.apple.com](https://checkcoverage.apple.com).

**Sources.** With [smartmontools](https://www.smartmontools.org) installed (`brew install smartmontools`), `health` reads `smartctl -j -a`, including its JSON when smartctl exits non-zero because one log page failed. Without it, macOS's own `diskutil info -plist` still supplies wear, spare, errors, hours, temperature and data written, but no critical-warning byte, and `system_profiler` supplies identity and the SMART verdict. `health` says which source each drive came from and how to get the rest.

**Watch.** The watch reads the drives at most once a day and caches the result in `~/.diskspace/drive_health.json`. It notifies only on a real problem: SMART failed, a critical warning, spare below threshold, a rise in media errors, or wear at 80% or more. A failing drive re-notifies daily and any other problem weekly, while it lasts. A healthy drive never sends a notification.

## Personalization

`diskspace` gets smarter when it knows what you do. On first run, the **crew briefing** asks about your work — pick from a menu. The result lands in `~/.diskspace/profile.toml`:

```toml
[focus]
current = "web development, infra"

[domains]
ios_development = { active = false, last_active = "2024-11" }
music_production = { active = false, never_did = true }
docker = { active = true }

[paths]
never_touch = ["~/Documents/**", "~/Clients/**"]
```

Inactive domains boost candidate confidence. `never_touch` paths are hard-blocked from ever being suggested.

```bash
diskspace profile edit
diskspace profile get
diskspace profile set domains.ios_development.active=false
```

## Agent usage

Every command supports `--json` output and `--yes` to skip confirmations. **The same binary humans use is what agents use** — no special mode. First-run wizard auto-skips in non-TTY contexts.

`detect --json` returns an object envelope — `{"meta": {...}, "candidates": [...]}` — where `meta` carries `schema_version`, `immediate_threshold`, and the full-set `total_reclaimable_bytes`/`total_candidates`. Iterate `.candidates[]` (each candidate adds `recommended_command` + `recovery_class`); the bare-array form from earlier builds is gone (see the CHANGELOG schema note).

```bash
# survey and get top candidates as JSON (iterate .candidates[])
diskspace survey && diskspace detect --json --top 10

# pressure-test the top candidate
diskspace check xcode-derived-data-001 --json

# airlock if safe
diskspace airlock xcode-derived-data-001 --yes --json

# or one-shot emergency
diskspace doctor --need 30G --yes --json

# inspect a path
diskspace inspect ~/Library/Caches/Google/Chrome --json

# update profile
diskspace profile set domains.ios_development.active=false
```

Exit codes: `0` success · `1` no candidates · `2` pressure-test failed · `3` profile policy blocked · `127` unknown error.

## Claude Code plugin

This repo doubles as a [Claude Code](https://docs.claude.com/en/docs/claude-code) plugin marketplace. Install the skill so an agent reaches for `diskspace` the moment a build dies with *"No space left on device"* — safely, because the airlock + pressure-test make it the rare cleanup tool that's safe to auto-invoke:

```
/plugin marketplace add tymrtn/diskspace
/plugin install diskspace@diskspace
```

The plugin ships one skill (a deterministic `doctor`/exit-code runbook over this CLI); it expects the `diskspace` binary on `PATH` (see [Install](#install)). Manifests live in [`.claude-plugin/`](.claude-plugin/marketplace.json) and [`plugins/diskspace/`](plugins/diskspace).

## Trust model

Diskspace's whole pitch is that you can trust it without watching it. The structural pieces:

- **Pressure tests are the safety boundary, not confidence.** Confidence is a sort key. Pressure-test failure blocks the action regardless of score.
- **Data-safety floor.** A hard built-in guard the actuation gate cannot override: diskspace never autonomously deletes a database, secret store, or `recreate`-class path — even when a broader directory rule matches something nested beneath it. Cleanup removes build caches, never application state.
- **Reversibility by default.** `airlock` is the recommended path for everything below 0.85 confidence. Reclaim and `--immediate` require typed consent above their thresholds.
- **No global `--force` flag.** Bypassing safety must be per-target, requires retyping the candidate id verbatim.
- **Honest accounting.** Same-volume moves don't pretend to free space.
- **Receipts ledger.** Every action is recorded with full provenance and actual `df` deltas.
- **Consequence metadata.** Each rule declares what happens when you delete: how recovery works, what breaks, what command brings it back. Many rules also warn about gotchas — e.g., deleting Chrome's on-device AI model store re-downloads unless you first disable on-device AI in Settings.

No telemetry. No network calls except the optional notarization-stapling check on first launch. Everything is `$HOME`-scoped — never asks for sudo.

## Contributing

The rule library is the main contribution surface. Adding a rule is a 10-line YAML PR.

```yaml
- id: jetbrains-caches
  category: app-cache
  path_pattern: "~/Library/Caches/JetBrains"
  base_confidence: 0.85
  reason: "JetBrains IDE caches — rebuilt on next IDE launch"
  consequences:
    recovery: rebuild
    rebuild_seconds: 30
    impact: "First indexer pass per project will take a bit longer"
```

Rules live in [`rules/builtin.yaml`](rules/builtin.yaml). Currently **78 of 91** rules have consequence metadata — backfilling the remaining 13 is a great first PR. See [CONTRIBUTING.md](CONTRIBUTING.md) for confidence guidelines and review criteria.

## Roadmap

- **M1–M5** — scan, detect, rule library, profile, pressure-test, airlock, reclaim, first-run wizard ✓
- **M6** — consequence metadata per rule ✓
- **M7** — distribution (crates.io, Homebrew tap, notarization) ✓
- **M8** — scan.json cache fix, sparse-file accounting, expanded rule library ✓
- **M9** — typed-consent override, honest accounting, `explain`, `doctor`, receipts ledger ✓
- **M10** — `undo`, `watch` daemon with launchd + `.app` bundle, consequence backfill (32 rules), Chromium on-device AI model rules ✓
- **Velocity layer** — `diskspace trend` (burn rate, days-to-full, top growers) + slow-slide forecast alerts in `watch` ✓
- **v0.12.0** — `diskspace top` live TUI, SwiftBar menu-bar plugin, built-in data-safety floor, recon-pipeline rename (survey/scan/inspect), notarized universal binary ✓
- **v0.12.1–0.12.2** — `watch` no longer trips macOS Sequoia's "access data from other apps" prompt: **both** of its scan paths (the 5-minute churn walk *and* the urgent-threshold auto-reclaim scan) now prune other apps' sandbox containers (`~/Library/Containers`, `~/Library/Group Containers`), which it never reclaims from anyway. Interactive `detect`/`reclaim` still descend. ✓
- **v0.13.0** — clears agentic dev bloat: idle agent worktrees, scratch dirs and build caches ✓
- **v0.14.0–0.14.2** — `advise`, smart notifications with action buttons, auto-clean with receipts, growth tracking and burn rate on busy Macs ✓
- **v0.15.0** — `diskspace health`: drive wear, write rate, projected life and a warranty hint ✓
- **Next** — catch a single runaway file (e.g. a log growing hundreds of GB) and name the process writing it
- **M11** — Time Machine local snapshots, per-version Xcode, Dropbox/iCloud advisor (suggestion-only), domain-specialized profiles

See the [latest release](https://github.com/tymrtn/diskspace/releases/latest) for what's new, and [CHANGELOG.md](CHANGELOG.md) for full history.

## License

Free for personal and non-commercial use under the [PolyForm Noncommercial License 1.0.0](LICENSE).

For commercial use, contact [ty@tmrtn.com](mailto:ty@tmrtn.com) to purchase a license.
