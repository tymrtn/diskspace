pub mod advise;
pub mod airlock_store;
pub mod autoclean;
pub mod bundle;
pub mod candidate;
pub mod classify;
pub mod cloud;
#[cfg(target_os = "macos")]
pub mod drive;
pub mod finding;
#[cfg(target_os = "macos")]
pub mod fsevents;
pub mod fsutil;
pub mod git_prune;
pub mod grant;
#[cfg(target_os = "macos")]
pub mod growth;
#[cfg(target_os = "macos")]
pub mod health;
pub mod history;
pub mod metrics;
pub mod models;
pub mod notify;
pub mod process;
pub mod repack;
pub mod rules;
pub mod safety;
pub mod scanner;
pub mod series;
pub mod sweep;
// The growth arithmetic is fed by FSEvents, which only macOS has.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub mod velocity;
pub mod vm;

/// Crate-wide, test-only `$HOME` serialization lock.
///
/// `$HOME` is process-global and several test modules (`commands::doctor`,
/// `commands::watch`, `commands::selfcheck`) override it so that
/// `profile::data_dir()` resolves under a tempdir. Cargo runs tests in parallel
/// THREADS within ONE process, so independent per-module `Mutex`es do NOT
/// serialize against each other — two modules could flip `$HOME` concurrently
/// and corrupt each other's stores. Every test that mutates `$HOME` MUST hold
/// THIS single shared lock for the duration of the override.
#[cfg(test)]
pub(crate) static HOME_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
