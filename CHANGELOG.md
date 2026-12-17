# Changelog

All notable changes to `diskspace` are recorded here. Dates are `YYYY-MM-DD`.

## [Unreleased]

## [0.15.0] - 2026-12-17

### Added
- **`diskspace health` (macOS)**: each internal drive's model, capacity, protocol and firmware; the SMART verdict
  with NVMe critical-warning bits in plain words; wear, spare against threshold, media and error-log counts, unsafe
  shutdowns, power-on hours, temperature; data written with TB per power-on day and GB per hour; and a projected
  life, labelled as an estimate, that says "too early" below 2% wear. Writes above 20 GB per power-on hour get a
  note naming the likely causes (swap with its size now, logs and temp files, build caches, agent worktrees). A
  warranty hint built from local facts gives the part number, a US-model flag for `LL/A`, the first-setup date and
  where to check exact coverage. It never states coverage as fact. Read-only: no sudo, no network, and the serial
  number appears nowhere, JSON included. `--json` supported.
- Sources: `smartctl -j -a` when smartmontools is installed, valid JSON on a non-zero exit included. Without it,
  macOS's `diskutil info -plist` still gives wear, spare, errors, hours, temperature and data written, and
  `system_profiler` gives identity and the verdict. Nothing is ever installed for you.
- `doctor` opens with one drive line per internal drive. `advise` lists a drive problem as a finding ranked above
  everything else, with `diskspace health` and, for a failing drive, `tmutil startbackup`.
- The watch checks the drives at most once a day (cached in `~/.diskspace/drive_health.json`) and notifies only
  on SMART failure, a critical warning, spare below threshold, rising media errors, or wear at 80% or more. A
  failing drive re-notifies daily, any other problem weekly. A healthy drive never notifies.
- New macOS dependency: `plist`, to read `diskutil info -plist`.

## [0.14.2] - 2026-12-11

### Fixed
- **`trend` gives a burn rate on busy Macs.** A fixed 2 GB step floor treated ordinary swap, build and sync swings as
  one-time events, so the fit kept restarting and never spanned the half day it needs. The floor now scales with the
  volume (0.5% of its size, never under 2 GB), so churn stays in the fit as noise and real jumps still reset it.

## [0.14.1] - 2026-12-10

### Fixed
- **Growth tracking works again.** The watch's growth recorder had failed every tick since late July with
  "scan budget exhausted", so `trend` showed no growing folders and no burn rate. It now re-measures only the
  folders FSEvents says changed, resumes an interrupted rescan on the next tick instead of starting over, and
  saves partial progress when it runs out of time. On a large real home folder, ticks take 20–30 s.
- `trend` lists top growing folders again and leaves known cleanups (receipts) out of the burn rate.
- Old oversized state files are set aside as `.bak` on first run instead of being reloaded every tick.
- The old auto-reclaim path no longer logs a failure every tick when a full scan cannot finish.

## [0.14.0] - 2026-12-10

### Added (smart notifications & auto-clean)

- **`diskspace advise [--json] [--top N]`**: one read-only, ranked list of
  findings. Each has a size, a safety level (`safe`, `review`, `destructive`,
  `info`), the reason, and one to three exact commands. Sources: idle agent
  scratch, old agent tmp, container and VM disks, idle model weights
  (Hugging Face, Ollama, LM Studio; suggested only), fseventsd memory or CPU
  runaway, the growth trend, and interactively the saved git plan, survey
  caches and old `/private/tmp` files. A source that takes over 5 seconds is
  named on stderr and in the notes.
- **`diskspace vm` / `vm delete <engine>`**: OrbStack, Docker Desktop,
  Colima, Podman and Claude's VM disks, with allocated size, running state and
  last use. Running engines get their own prune commands; their images are
  never touched. Deleting a stopped engine's image is `destructive`: it
  rechecks that the engine is stopped and asks you to type its name, and
  `--yes` does not skip that.
- **`diskspace autoclean [--class …]`**: previews, or with `--yes` runs, the
  two cleanups the watch may do on its own: idle agent scratch worktrees and
  old agent tmp files. Each removal writes a receipt.
- **Notifications with buttons**: `watch install` builds a native helper
  inside `DiskspaceWatch.app` (ad-hoc signed) and asks for notification
  permission. Notices offer "Clear X GB idle agent scratch", Review (opens
  `diskspace advise` in Terminal), Snooze 24h, and Hand to agent (writes
  `~/.diskspace/handoff.json` and copies a prompt). A click can only run what
  its notice offered. Destructive findings have no button that runs them.
  The notice falls back to `osascript` text when the helper can't post.
- **Auto-clean in the watch**: below 10% free, at most every 30 minutes, the
  watch clears the safe classes switched on by
  `preferences.auto_clean_agent_scratch` and `auto_clean_agent_tmp` (both on
  by default), then notifies "Cleared X GB". Notices respect snooze and a
  10-minute gap, unless free space is under 2%.
- **`diskspace watch preview --bundle-dir DIR`**: builds a throwaway bundle
  and posts one real notice whose buttons only log.
- New preferences: `vm_idle_days` (14), `model_idle_days` (30).
- **`diskspace watch install --adhoc`** signs the watch bundle locally and
  never looks in the keychain, so installing does not raise a Developer ID
  signing prompt.

### Fixed

- `detect`, `doctor`, `reclaim`, `check` and `airlock` re-read the whole
  growth history once per candidate. On a long-lived install that took tens
  of minutes. They now read it once per run.
- A watch that was off or asleep for days asked fseventsd to replay days of
  journal on its next tick. A cursor over an hour old now jumps to the
  journal head, and the tick re-measures tracked folders within its budget.

## [0.13.0] - 2026-12-08

### Added (agentic dev bloat)

- **`diskspace git scan | plan | prune`**: finds stale Git worktrees and
  branches across your code folders. `plan` is read-only and saves a plan;
  `prune` previews it, and `prune --yes` rechecks every item right before
  removal. Branches are only deleted with `git branch -d`, never `-D`.
  Anything with uncommitted, untracked, unpushed, locked, or unreachable work
  is kept, with the reason shown.
- **Idle agent scratch worktrees** under Claude Code / Codex scratch folders are
  removable once nothing in them changed for 24 hours and no process has files
  open there, even if they still hold ignored build output. A worktree another
  checkout links into (e.g. a shared `node_modules`) is always kept.
- **`git plan` is parallel and streams**: one JSON line per repository as it
  finishes, then a summary with elapsed time. On a 6-repo, ~230-worktree tree it
  went from 734s to under 60s.
- **`diskspace tmp list | dump`**: preview-first cleanup of old agent temp files
  in `/private/tmp` and agent `tmp` folders. Active sessions are skipped.
- **FSEvents growth watcher**: `watch` follows a persisted FSEvents cursor and
  reports per-folder growth velocity, so you can catch what is filling the disk.

### Changed (agent-facing — `detect --json` schema)

- **`diskspace detect --json` now emits an OBJECT envelope, not a bare array.**
  The root is `{"meta": {...}, "candidates": [...]}` where `meta` carries
  `schema_version` (currently `2`), `immediate_threshold`, and the FULL-set
  `total_reclaimable_bytes` / `total_candidates`. The pre-P2 form was a bare
  JSON array of candidates. **Migration:** a consumer that did `jq '.[]'` or
  deserialized the root as `Vec<Candidate>` must switch to `jq '.candidates[]'`
  (or read `.meta` first and branch on `meta.schema_version`). The PER-CANDIDATE
  keys remain additive — every legacy candidate field is untouched, and each
  candidate gains `recommended_command` and `recovery_class`.
- **`recommended_command` (in both `detect --json` and `explain --json`) now
  honors a candidate's EFFECTIVE confidence.** A recency-touched regenerable
  candidate whose confidence was decayed below the 0.85 immediate threshold is
  recommended via the reversible airlock, never `--immediate` — so the
  serialized `confidence` and `recommended_command` can no longer contradict
  each other.

### Added

- **`diskspace sweep`**: a streaming, incremental scan of `~/Library/Caches`
  and `/private/tmp` (or any roots given) for agents. With `--json` it prints
  one NDJSON `finding` per item as soon as that item is measured, then a final
  `summary` line (`schema: 1`). Each finding carries `path`, allocated
  `bytes`, `kind`, `age_seconds`, `safety` (`safe|review|keep`), `safe` and a
  `reason`. Per-directory results persist in `~/.diskspace/sweep-cache.json`,
  so later runs reread only directories that FSEvents reported or whose mtime
  changed. A time or entry budget stop is reported as `complete: false` with
  `stopped_by` and the unfinished items, and nothing cut short is ever `safe`.
  `--clean` previews; `--clean --yes` rechecks each item from disk (inode, a
  fresh walk that reads file headers, open handles) right before removing it.
- **`diskspace grant keygen | issue | show`** — ed25519-signed capability tokens
  that bound an autonomous actor. These subcommands ship in **every** build (they
  are NOT gated behind the `actuation` feature): security comes from WHERE the
  private key lives (off-box, with the user), not from a build flag. `keygen`/
  `issue` use the PRIVATE key and run off-box; `show` only verifies the public
  grant and is safe on the actor box.
  - A grant carries a category, a recovery-class ceiling, a `max_bytes` budget, a
    `min_confidence` floor, an optional `path_scope` glob, and an expiry.
  - `--min-confidence` is rejected at issue time unless it is finite and in
    `0.0..=1.0` (a NaN floor would otherwise silently void the floor).
  - The audit log (`~/.diskspace/grants.jsonl`) records a per-action fingerprint
    derived from the grant signature — binding, never leaking the signature.

### Fixed

- **`diskspace watch` catches folder growth that FSEvents reports late or not
  at all.** fseventsd can deliver a change minutes late, and a file growing in
  place leaves its directory's mtime unchanged. Each tick now directly
  re-measures tracked folders not checked in the last 15 minutes, oldest
  first, capped at 20,000 entries per tick. An unchanged size adds no sample.

### Changed (behavior change — actuation builds only)

- In a build with the **`actuation`** feature, a non-interactive (`--json`/`--yes`)
  `doctor` or `apply` that will MUTATE the filesystem now **REFUSES without a valid
  signed grant**, emitting `{"error":"no_grant"}` and exiting `4` before doing any
  work. `guard` is inherently headless, so it requires a grant **unconditionally**
  (its trace carries `"error":"no_grant"` and it mutates nothing without one).
  - The grant is consulted ONLY AFTER the pressure-test passes. It can relax the
    confidence floor / substitute for typed-id consent, but it can NEVER make an
    unsafe candidate actionable and NEVER overrides `never_touch`.
  - **The default build (actuation OFF) is unchanged**: there is no grant gate and
    the existing human-consent flow applies. This is the configuration shipped by
    `cargo install diskspace-cli`, `cargo binstall`, and the Homebrew tap.

### Exit codes (agent-facing)

- `2` — pressure-test failed (the boundary) OR a present-but-invalid grant
  (`{"error":"invalid_grant"}`).
- `3` — profile policy blocked OR grant denied this item
  (`{"error":"grant_denied"}` on `airlock`/`reclaim`).
- `4` — no grant under `actuation` (`{"error":"no_grant"}`).
