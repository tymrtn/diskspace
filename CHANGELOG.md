# Changelog

All notable changes to `diskspace` are recorded here. Dates are `YYYY-MM-DD`.

## [Unreleased]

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
