//! Preview and remove old regular files and empty dirs in macOS temporary roots.

use anyhow::{bail, Context as _, Result};
use rustix::fs::{self, AtFlags, Dir, FileType, Mode, OFlags, Stat};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::ffi::{c_int, OsStr};
use std::fs::{self as stdfs, OpenOptions};
use std::io::{BufReader, BufWriter, Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use crate::output::{format_bytes, Context};

const DAY: i64 = 86_400;
const MIN_AGE: i64 = 3 * DAY;
const LSOF: &str = "/usr/sbin/lsof";
const MANIFEST: &str = "tmp-preview.json";
const SF_DATALESS: u32 = 0x4000_0000;

// Darwin's sys/resource.h. Avoid refreshing atime while checking file headers.
const IOPOL_TYPE_VFS_ATIME_UPDATES: c_int = 2;
const IOPOL_SCOPE_THREAD: c_int = 1;
const IOPOL_ATIME_UPDATES_OFF: c_int = 1;

extern "C" {
    fn getiopolicy_np(iotype: c_int, scope: c_int) -> c_int;
    fn setiopolicy_np(iotype: c_int, scope: c_int, policy: c_int) -> c_int;
}

struct NoAtime(c_int);

impl NoAtime {
    fn enter() -> Result<Self> {
        // SAFETY: these documented constants select only the calling thread.
        let prior = unsafe { getiopolicy_np(IOPOL_TYPE_VFS_ATIME_UPDATES, IOPOL_SCOPE_THREAD) };
        if prior == -1
            || unsafe {
                setiopolicy_np(
                    IOPOL_TYPE_VFS_ATIME_UPDATES,
                    IOPOL_SCOPE_THREAD,
                    IOPOL_ATIME_UPDATES_OFF,
                )
            } == -1
        {
            return Err(std::io::Error::last_os_error())
                .context("disabling access-time updates for tmp inspection");
        }
        Ok(Self(prior))
    }
}

impl Drop for NoAtime {
    fn drop(&mut self) {
        // SAFETY: restore the policy read on this thread by enter().
        unsafe { setiopolicy_np(IOPOL_TYPE_VFS_ATIME_UPDATES, IOPOL_SCOPE_THREAD, self.0) };
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Deserialize, Serialize)]
struct Identity {
    device: u32,
    inode: u64,
}

impl From<&Stat> for Identity {
    fn from(stat: &Stat) -> Self {
        Self {
            device: stat.st_dev as u32,
            inode: stat.st_ino,
        }
    }
}

#[derive(Debug, Eq, PartialEq, Deserialize, Serialize)]
enum EntryKind {
    File,
    EmptyDirectory,
}

#[derive(Debug, Eq, PartialEq, Deserialize, Serialize)]
struct FileState {
    id: Identity,
    kind: EntryKind,
    // atime, mtime, ctime, with nanoseconds for the apply-time comparison.
    times: [(i64, i64); 3],
    allocated_bytes: u64,
}

impl FileState {
    fn eligible(stat: &Stat, root: Identity, uid: u32, now: i64) -> Option<Self> {
        let id = Identity::from(stat);
        // A directory still has to be proved empty by the caller.
        let kind = match FileType::from_raw_mode(stat.st_mode) {
            FileType::RegularFile if stat.st_nlink == 1 => EntryKind::File,
            FileType::Directory => EntryKind::EmptyDirectory,
            _ => return None,
        };
        let times = [
            (stat.st_atime, stat.st_atime_nsec),
            (stat.st_mtime, stat.st_mtime_nsec),
            (stat.st_ctime, stat.st_ctime_nsec),
        ];
        if id.device != root.device
            || stat.st_uid != uid
            || stat.st_flags & SF_DATALESS != 0
            || times.iter().any(|time| time.0 >= now - MIN_AGE)
        {
            return None;
        }
        Some(Self {
            id,
            kind,
            times,
            allocated_bytes: stat.st_blocks.max(0) as u64 * 512,
        })
    }

    fn age(&self, now: i64) -> i64 {
        now - self.times.iter().map(|time| time.0).max().unwrap_or(now)
    }
}

#[derive(Debug, Deserialize, Serialize)]
struct Candidate {
    root: PathBuf,
    root_id: Identity,
    relative: PathBuf,
    parent_id: Identity,
    file: FileState,
}

impl Candidate {
    fn path(&self) -> PathBuf {
        self.root.join(&self.relative)
    }
}

fn configured_roots() -> Result<Vec<PathBuf>> {
    let home = PathBuf::from(std::env::var_os("HOME").context("HOME not set")?)
        .canonicalize()
        .context("resolving HOME")?;
    let mut roots = vec![PathBuf::from("/private/tmp")];
    roots.extend(
        [".codex/tmp", ".claude/tmp", ".hermes/tmp", ".openclaw/tmp"].map(|p| home.join(p)),
    );
    Ok(roots)
}

fn is_claude_session(name: &str) -> bool {
    name.get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("claude-"))
}

fn protected(name: &OsStr) -> bool {
    let Some(name) = name.to_str() else {
        return true;
    };
    let name = name.to_ascii_lowercase();
    if is_claude_session(&name)
        || matches!(
            name.as_str(),
            ".env"
                | ".ssh"
                | ".gnupg"
                | ".aws"
                | ".kube"
                | ".netrc"
                | ".npmrc"
                | ".pypirc"
                | "auth.json"
                | "kubeconfig"
                | "id_rsa"
                | "id_dsa"
                | "id_ecdsa"
                | "current"
        )
        || name.starts_with(".env.")
        || name.starts_with("manifest-")
        || crate::core::safety::is_database_file(Path::new(&name))
    {
        return true;
    }
    name.split(|ch: char| !ch.is_ascii_alphanumeric())
        .any(|part| {
            matches!(
                part,
                "model"
                    | "models"
                    | "weights"
                    | "checkpoints"
                    | "safetensors"
                    | "gguf"
                    | "ggml"
                    | "onnx"
                    | "pt"
                    | "pth"
                    | "ckpt"
                    | "tflite"
                    | "mlmodel"
                    | "mlmodelc"
                    | "mlpackage"
                    | "h5"
                    | "hdf5"
                    | "huggingface"
                    | "ollama"
                    | "blobs"
                    | "db"
                    | "database"
                    | "databases"
                    | "sqlite"
                    | "sqlite3"
                    | "db3"
                    | "duckdb"
                    | "mdb"
                    | "lmdb"
                    | "leveldb"
                    | "rocksdb"
                    | "ldb"
                    | "wal"
                    | "shm"
                    | "rdb"
                    | "aof"
                    | "indexeddb"
                    | "credentials"
                    | "credential"
                    | "secrets"
                    | "secret"
                    | "token"
                    | "tokens"
                    | "password"
                    | "passwd"
                    | "keychain"
                    | "keychain2"
                    | "pem"
                    | "key"
                    | "p12"
                    | "pfx"
                    | "keystore"
                    | "kdbx"
                    | "ed25519"
                    | "pid"
                    | "lock"
                    | "lockfile"
                    | "sock"
                    | "socket"
                    | "fifo"
                    | "ipc"
                    | "sem"
            )
        })
}

fn open_dir(parent: impl std::os::fd::AsFd, name: &OsStr) -> rustix::io::Result<OwnedFd> {
    fs::openat(
        parent,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
}

fn open_root(path: &Path) -> rustix::io::Result<OwnedFd> {
    let mut dir = open_dir(fs::CWD, OsStr::new("/"))?;
    for component in path.components() {
        match component {
            Component::RootDir => {}
            Component::Normal(name) if !name.to_str().is_some_and(is_claude_session) => {
                dir = open_dir(&dir, name)?;
            }
            _ => return Err(rustix::io::Errno::INVAL),
        }
    }
    Ok(dir)
}

fn protected_content(parent: &OwnedFd, name: &OsStr, id: Identity) -> bool {
    let Ok(fd) = fs::openat(
        parent,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    ) else {
        return true;
    };
    let Ok(stat) = fs::fstat(&fd) else {
        return true;
    };
    if Identity::from(&stat) != id || FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile
    {
        return true;
    }
    let mut prefix = Vec::new();
    if stdfs::File::from(fd)
        .take(8192)
        .read_to_end(&mut prefix)
        .is_err()
    {
        return true;
    }
    if prefix.starts_with(b"SQLite format 3\0") || prefix.starts_with(b"GGUF") {
        return true;
    }
    // Content signatures cover the common cases where temporary filenames
    // conceal a database, model, or credential export.
    let text = String::from_utf8_lossy(&prefix).to_ascii_lowercase();
    [
        "private key-----",
        "\"api_key\"",
        "\"access_token\"",
        "\"refresh_token\"",
        "\"client_secret\"",
        "\"password\"",
        "\"data_offsets\"",
        "archive/data.pkl",
        "aws_secret_access_key",
        "openai_api_key=",
        "anthropic_api_key=",
    ]
    .iter()
    .any(|marker| text.contains(marker))
}

fn handles() -> Result<HashSet<Identity>> {
    let output = Command::new(LSOF)
        .args(["-nP", "-S2", "-F0fDi"])
        .output()
        .context("checking open files and working directories with lsof")?;
    if !output.status.success() || !output.stderr.is_empty() || output.stdout.is_empty() {
        bail!(
            "could not verify open files with lsof: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    let mut live = HashSet::new();
    let mut device = None;
    for field in output.stdout.split(|byte| *byte == 0) {
        let field = field.strip_prefix(b"\n").unwrap_or(field);
        match field {
            [b'f', ..] => device = None,
            [b'D', b'0', b'x', hex @ ..] => {
                device = std::str::from_utf8(hex)
                    .ok()
                    .and_then(|hex| u32::from_str_radix(hex, 16).ok());
            }
            [b'i', decimal @ ..] => {
                if let (Some(device), Some(inode)) = (
                    device,
                    std::str::from_utf8(decimal)
                        .ok()
                        .and_then(|s| s.parse().ok()),
                ) {
                    live.insert(Identity { device, inode });
                }
            }
            _ => {}
        }
    }
    if live.is_empty() {
        bail!("lsof did not return verifiable file identities");
    }
    Ok(live)
}

fn collect(roots: &[PathBuf], now: i64, live: &HashSet<Identity>) -> Vec<Candidate> {
    let uid = rustix::process::geteuid().as_raw();
    let mut found = Vec::new();
    for root in roots {
        let Ok(start) = open_root(root) else { continue };
        let Ok(stat) = fs::fstat(&start) else {
            continue;
        };
        let root_id = Identity::from(&stat);
        let mut pending = vec![(PathBuf::new(), None)];
        while let Some((relative, containing_dir)) = pending.pop() {
            let Some((dir, dir_id)) = open_parent(&start, root_id, &relative, uid, live) else {
                continue;
            };
            let Ok(entries) = Dir::read_from(&dir) else {
                continue;
            };
            let mut entries = entries
                .filter(|entry| {
                    entry.as_ref().map_or(true, |entry| {
                        !matches!(entry.file_name().to_bytes(), b"." | b"..")
                    })
                })
                .peekable();
            if let Some(parent_id) = containing_dir {
                if entries.peek().is_none() {
                    if let Ok(stat) = fs::fstat(&dir) {
                        if let Some(file) = FileState::eligible(&stat, root_id, uid, now) {
                            found.push(Candidate {
                                root: root.clone(),
                                root_id,
                                relative,
                                parent_id,
                                file,
                            });
                        }
                    }
                    continue;
                }
            }
            for entry in entries.map_while(Result::ok) {
                let name = OsStr::from_bytes(entry.file_name().to_bytes());
                if protected(name) {
                    continue;
                }
                let Ok(stat) = fs::statat(&dir, name, AtFlags::SYMLINK_NOFOLLOW) else {
                    continue;
                };
                if stat.st_uid != uid || stat.st_dev as u32 != root_id.device {
                    continue;
                }
                let relative = relative.join(name);
                if FileType::from_raw_mode(stat.st_mode) == FileType::Directory {
                    if !live.contains(&Identity::from(&stat)) {
                        pending.push((relative, Some(dir_id)));
                    }
                } else if let Some(file) = FileState::eligible(&stat, root_id, uid, now)
                    .filter(|f| !live.contains(&f.id) && !protected_content(&dir, name, f.id))
                {
                    found.push(Candidate {
                        root: root.clone(),
                        root_id,
                        relative,
                        parent_id: dir_id,
                        file,
                    });
                }
            }
        }
    }
    found.sort_unstable_by(|a, b| {
        b.file
            .allocated_bytes
            .cmp(&a.file.allocated_bytes)
            .then_with(|| a.root.cmp(&b.root))
            .then_with(|| a.relative.cmp(&b.relative))
    });
    found
}

fn open_parent(
    root: &OwnedFd,
    root_id: Identity,
    path: &Path,
    uid: u32,
    live: &HashSet<Identity>,
) -> Option<(OwnedFd, Identity)> {
    let mut dir = root.try_clone().ok()?;
    let mut id = root_id;
    for component in path.components() {
        let Component::Normal(name) = component else {
            return None;
        };
        if protected(name) {
            return None;
        }
        dir = open_dir(dir, name).ok()?;
        let stat = fs::fstat(&dir).ok()?;
        id = Identity::from(&stat);
        if id.device != root_id.device || stat.st_uid != uid || live.contains(&id) {
            return None;
        }
    }
    // LevelDB/RocksDB use CURRENT to identify their active manifest. Keep the
    // directory together, even when its numbered journal has a .log suffix.
    if fs::statat(&dir, "CURRENT", AtFlags::SYMLINK_NOFOLLOW).is_ok() {
        return None;
    }
    Some((dir, id))
}

fn resolve_candidate_parent(
    candidate: &Candidate,
    relative_parent: &Path,
    uid: u32,
    live: &HashSet<Identity>,
) -> Option<OwnedFd> {
    let root = open_root(&candidate.root).ok()?;
    if Identity::from(&fs::fstat(&root).ok()?) != candidate.root_id {
        return None;
    }
    let (parent, id) = open_parent(&root, candidate.root_id, relative_parent, uid, live)?;
    (id == candidate.parent_id).then_some(parent)
}

fn recheck_and_remove(
    candidate: &Candidate,
    roots: &[PathBuf],
    now: i64,
    live: &HashSet<Identity>,
) -> Result<bool> {
    if !roots.contains(&candidate.root) || live.contains(&candidate.file.id) {
        return Ok(false);
    }
    let Some(parent) = candidate.relative.parent() else {
        return Ok(false);
    };
    let Some(name) = candidate
        .relative
        .file_name()
        .filter(|name| !protected(name))
    else {
        return Ok(false);
    };
    let uid = rustix::process::geteuid().as_raw();
    let root_id = candidate.root_id;
    let Some(dir) = resolve_candidate_parent(candidate, parent, uid, live) else {
        return Ok(false);
    };
    let Ok(stat) = fs::statat(&dir, name, AtFlags::SYMLINK_NOFOLLOW) else {
        return Ok(false);
    };
    if FileState::eligible(&stat, root_id, uid, now).as_ref() != Some(&candidate.file)
        || (candidate.file.kind == EntryKind::File
            && protected_content(&dir, name, candidate.file.id))
    {
        return Ok(false);
    }
    drop(dir);
    if !clear_of_handles(candidate)? {
        return Ok(false);
    }
    // Reopen the parent after lsof. An fd alone could still refer to the old
    // directory if it was moved out of the allowed root during the query.
    let Some(dir) = resolve_candidate_parent(candidate, parent, uid, live) else {
        return Ok(false);
    };
    let Ok(stat) = fs::statat(&dir, name, AtFlags::SYMLINK_NOFOLLOW) else {
        return Ok(false);
    };
    if FileState::eligible(&stat, root_id, uid, now).as_ref() != Some(&candidate.file) {
        return Ok(false);
    }
    let flags = match candidate.file.kind {
        EntryKind::File => AtFlags::empty(),
        EntryKind::EmptyDirectory => AtFlags::REMOVEDIR,
    };
    match fs::unlinkat(&dir, name, flags) {
        Ok(()) => Ok(true),
        Err(rustix::io::Errno::NOTEMPTY | rustix::io::Errno::NOENT) => Ok(false),
        Err(error) => Err(error.into()),
    }
}

// A fresh targeted query also checks ancestors for an open directory or cwd.
// lsof exits 1 with no output when none of the paths match an open handle.
fn clear_of_handles(candidate: &Candidate) -> Result<bool> {
    let path = candidate.path();
    let output = Command::new(LSOF)
        .args(["-nP", "-S2", "-F0p", "--"])
        .args(path.ancestors().take_while(|path| *path != candidate.root))
        .output()
        .context("rechecking open files and working directories with lsof")?;
    if !output.stderr.is_empty() || !matches!(output.status.code(), Some(0 | 1)) {
        bail!(
            "lsof could not recheck candidate: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(output.status.code() == Some(1) && output.stdout.is_empty())
}

fn save_preview(path: &Path, candidates: &[Candidate]) -> Result<()> {
    if let Some(parent) = path.parent() {
        stdfs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension(format!("{:016x}.tmp", rand::random::<u64>()));
    let file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&tmp)?;
    let result = (|| {
        let mut writer = BufWriter::new(file);
        serde_json::to_writer(&mut writer, candidates)?;
        writer.flush()?;
        stdfs::rename(&tmp, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = stdfs::remove_file(&tmp);
    }
    result
}

fn preview(candidates: &[Candidate], now: i64, saved: bool, ctx: &Context) -> Result<()> {
    let total: u64 = candidates
        .iter()
        .map(|candidate| candidate.file.allocated_bytes)
        .sum();
    if ctx.json {
        let files = candidates
            .iter()
            .map(|candidate| {
                serde_json::json!({
                    "path": candidate.path(), "allocated_bytes": candidate.file.allocated_bytes,
                    "age_seconds": candidate.file.age(now),
                })
            })
            .collect::<Vec<_>>();
        println!(
            "{}",
            serde_json::json!({"candidates": files, "total_allocated_bytes": total, "preview_saved": saved})
        );
    } else {
        for candidate in candidates {
            println!(
                "  {:>10}  {:>5.1} days  {}",
                format_bytes(candidate.file.allocated_bytes),
                candidate.file.age(now) as f64 / DAY as f64,
                candidate.path().to_string_lossy().escape_default()
            );
        }
        println!(
            "{} across {} candidate(s)",
            format_bytes(total),
            candidates.len()
        );
        if saved {
            println!("Preview saved. Run `diskspace tmp dump --yes` to apply it.");
        }
    }
    Ok(())
}

pub fn list(ctx: &Context) -> Result<()> {
    let _no_atime = NoAtime::enter()?;
    let now = chrono::Utc::now().timestamp();
    preview(
        &collect(&configured_roots()?, now, &handles()?),
        now,
        false,
        ctx,
    )
}

pub fn dump(dry_run: bool, ctx: &Context) -> Result<()> {
    dump_in(
        &configured_roots()?,
        &crate::profile::data_dir().join(MANIFEST),
        chrono::Utc::now().timestamp(),
        dry_run,
        ctx,
    )
}

fn dump_in(
    roots: &[PathBuf],
    manifest: &Path,
    now: i64,
    dry_run: bool,
    ctx: &Context,
) -> Result<()> {
    let _no_atime = NoAtime::enter()?;
    if dry_run || !ctx.yes {
        let candidates = collect(roots, now, &handles()?);
        save_preview(manifest, &candidates)?;
        return preview(&candidates, now, true, ctx);
    }
    let candidates: Vec<Candidate> = serde_json::from_reader(BufReader::new(
        stdfs::File::open(manifest)
            .context("opening tmp preview; run `diskspace tmp dump --dry-run` first")?,
    ))
    .context("reading tmp preview")?;
    let live = handles()?;
    let mut removed = 0;
    let mut bytes = 0;
    let mut errors = 0;
    for candidate in &candidates {
        match recheck_and_remove(candidate, roots, now, &live) {
            Ok(true) => {
                removed += 1;
                bytes += candidate.file.allocated_bytes;
            }
            Ok(false) => {}
            Err(error) => {
                errors += 1;
                eprintln!(
                    "could not remove {}: {error:#}",
                    candidate.path().to_string_lossy().escape_default()
                );
            }
        }
    }
    let skipped = candidates.len() - removed - errors;
    if ctx.json {
        println!(
            "{}",
            serde_json::json!({"removed": removed, "removed_allocated_bytes": bytes, "skipped": skipped, "errors": errors})
        );
    } else {
        println!(
            "Removed {removed} item(s) occupying {}. Skipped {skipped}. Failed {errors}.",
            format_bytes(bytes)
        );
    }
    if errors > 0 {
        bail!("{errors} temporary file removal(s) failed");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::FileTimes;
    use std::os::unix::fs::{symlink, MetadataExt};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::process::Child;
    use std::time::{Duration, SystemTime};

    struct Scratch(PathBuf);

    impl Scratch {
        fn new() -> Self {
            let path = PathBuf::from(format!(
                "/private/tmp/ds-test-{:016x}",
                rand::random::<u64>()
            ));
            stdfs::create_dir(&path).unwrap();
            Self(path)
        }

        fn file(&self, name: &str, content: &[u8]) -> PathBuf {
            let path = self.0.join(name);
            stdfs::create_dir_all(path.parent().unwrap()).unwrap();
            stdfs::write(&path, content).unwrap();
            path
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = stdfs::remove_dir_all(&self.0);
        }
    }

    struct Sleeper(Child);

    impl Sleeper {
        fn in_dir(path: &Path) -> Self {
            Self(
                Command::new("/bin/sleep")
                    .arg("120")
                    .current_dir(path)
                    .spawn()
                    .unwrap(),
            )
        }
    }

    impl Drop for Sleeper {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    // ctime cannot be backdated by an ordinary file operation. Evaluate the
    // real fixture a few days later, then move the timestamps we need forward.
    fn after_three_days() -> i64 {
        chrono::Utc::now().timestamp() + 4 * DAY
    }

    #[test]
    fn atime_mtime_and_ctime_must_each_be_strictly_older_than_three_days() {
        let scratch = Scratch::new();
        let file = scratch.file("test.tmp", b"reclaimable");
        let now = after_three_days();
        let old = fs::statat(fs::CWD, &file, AtFlags::SYMLINK_NOFOLLOW).unwrap();
        let uid = rustix::process::geteuid().as_raw();
        let id = Identity::from(&old);
        assert!(FileState::eligible(&old, id, uid, now).is_some());

        let mut recent = old;
        recent.st_atime = now - MIN_AGE;
        assert!(FileState::eligible(&recent, id, uid, now).is_none());
        recent = old;
        recent.st_mtime = now - DAY;
        assert!(FileState::eligible(&recent, id, uid, now).is_none());
        recent = old;
        recent.st_ctime = now;
        assert!(FileState::eligible(&recent, id, uid, now).is_none());
    }

    #[test]
    fn list_reports_allocated_bytes_and_skips_recent_live_and_protected_entries() {
        let fixture = Scratch::new();
        let sparse = fixture.file("sparse.tmp", b"disk blocks");
        let old_atime = SystemTime::now() - Duration::from_secs(8 * DAY as u64);
        let file = OpenOptions::new().write(true).open(&sparse).unwrap();
        file.set_len(1 << 30).unwrap();
        file.set_times(FileTimes::new().set_accessed(old_atime))
            .unwrap();
        drop(file);

        let now = after_three_days();
        let recent = fixture.file("new.tmp", b"recent");
        OpenOptions::new()
            .write(true)
            .open(recent)
            .unwrap()
            .set_times(
                FileTimes::new()
                    .set_modified(SystemTime::now() + Duration::from_secs(3 * DAY as u64)),
            )
            .unwrap();
        let held = fixture.file("open.tmp", b"held open");
        let _handle = stdfs::File::open(held).unwrap();
        let cwd_file = fixture.file("running/nested.tmp", b"cwd ancestor");
        let _process = Sleeper::in_dir(cwd_file.parent().unwrap());
        let socket = fixture.0.join("listener.tmp");
        match UnixListener::bind(&socket) {
            Ok(listener) => drop(listener), // Keep the stale socket on disk.
            Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
                eprintln!("sandbox denied a named socket; checking a real unnamed socket");
                let (socket, _peer) = UnixStream::pair().unwrap();
                let stat = fs::fstat(&socket).unwrap();
                assert_eq!(FileType::from_raw_mode(stat.st_mode), FileType::Socket);
                assert!(
                    FileState::eligible(&stat, Identity::from(&stat), stat.st_uid, now).is_none()
                );
            }
            Err(error) => panic!("binding fixture socket: {error}"),
        }
        let fifo = fixture.0.join("pipe.tmp");
        assert!(Command::new("/usr/bin/mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success());
        for (name, data) in [
            ("claude-501/keep.tmp", b"session".as_slice()),
            ("models/blobs/a.tmp", b"weights"),
            ("any.safetensors", b"weights"),
            ("state.sqlite3-wal", b"database"),
            ("credentials.json", b"secret"),
            ("process.pid", b"1234"),
            ("service.lock", b"lock"),
            ("cache-a.tmp", b"SQLite format 3\0database"),
            ("cache-b.tmp", b"GGUFhidden model"),
            ("cache-c.tmp", br#"{"access_token":"secret"}"#),
            ("store/CURRENT", b"MANIFEST-000042"),
            ("store/000012.log", b"database journal"),
        ] {
            fixture.file(name, data);
        }
        let hard = fixture.file("hard.tmp", b"shared inode");
        stdfs::hard_link(&hard, fixture.0.join("hard-alias.tmp")).unwrap();
        symlink(&sparse, fixture.0.join("link.tmp")).unwrap();

        let before = stdfs::metadata(&sparse).unwrap();
        let _no_atime = NoAtime::enter().unwrap();
        let found = collect(std::slice::from_ref(&fixture.0), now, &handles().unwrap());
        assert_eq!(
            found.iter().map(Candidate::path).collect::<Vec<_>>(),
            [sparse.clone()]
        );
        assert_eq!(found[0].file.allocated_bytes, before.blocks() * 512);
        assert!(found[0].file.allocated_bytes < before.len());
        assert_eq!(
            stdfs::metadata(sparse).unwrap().accessed().unwrap(),
            before.accessed().unwrap()
        );
    }

    #[test]
    fn dump_uses_saved_preview_and_rechecks_late_changes_before_unlinking() {
        let fixture = Scratch::new();
        let root = fixture.0.join("agent-temp");
        let roots = [root.clone()];
        let manifest = fixture.0.join("home/.diskspace/tmp-preview.json");
        let approved = fixture.file("agent-temp/old.tmp", b"reclaimable");
        let modified = fixture.file("agent-temp/modified.tmp", b"old content");
        let replaced = fixture.file("agent-temp/replaced.tmp", b"original inode");
        let opened = fixture.file("agent-temp/open-late.tmp", b"later held open");
        let cwd = fixture.file("agent-temp/working/old.tmp", b"later cwd");
        let redirected = fixture.file("agent-temp/dir/old.tmp", b"original parent");
        let empty = root.join("empty");
        let populated_late = root.join("populated-late");
        stdfs::create_dir(&empty).unwrap();
        stdfs::create_dir(&populated_late).unwrap();
        let now = after_three_days();
        let mut ctx = Context {
            json: true,
            yes: true,
            no_color: true,
            verbose: false,
            quiet: false,
        };

        let error = dump_in(&roots, &manifest, now, false, &ctx).unwrap_err();
        assert!(error
            .to_string()
            .contains("run `diskspace tmp dump --dry-run` first"));
        assert!(approved.exists());
        // An explicit dry run wins over the global --yes flag.
        dump_in(&roots, &manifest, now, true, &ctx).unwrap();
        let initial: Vec<Candidate> =
            serde_json::from_slice(&stdfs::read(&manifest).unwrap()).unwrap();
        assert_eq!(initial.len(), 8);
        ctx.yes = false;
        dump_in(&roots, &manifest, now, false, &ctx).unwrap();
        assert!(approved.exists());

        stdfs::write(&modified, b"new content").unwrap();
        let replacement = fixture.file("replacement.tmp", b"new inode");
        stdfs::rename(replacement, &replaced).unwrap();
        let _handle = stdfs::File::open(&opened).unwrap();
        let _process = Sleeper::in_dir(cwd.parent().unwrap());
        let cwd_candidate = initial
            .iter()
            .find(|candidate| candidate.path() == cwd)
            .unwrap();
        assert!(!clear_of_handles(cwd_candidate).unwrap());
        stdfs::rename(root.join("dir"), fixture.0.join("moved")).unwrap();
        symlink(fixture.0.join("moved"), root.join("dir")).unwrap();
        let unlisted = fixture.file("agent-temp/unlisted.tmp", b"never previewed");
        let new_child = fixture.file("agent-temp/populated-late/new.tmp", b"must not be removed");

        ctx.yes = true;
        dump_in(&roots, &manifest, now, false, &ctx).unwrap();
        assert!(!approved.exists());
        assert!(!empty.exists());
        for kept in [
            modified, replaced, opened, cwd, redirected, unlisted, new_child,
        ] {
            assert!(kept.exists(), "{} must survive", kept.display());
        }
    }
}
