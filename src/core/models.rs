//! Local model weights (Hugging Face hub cache, Ollama, LM Studio) and how
//! long since each was last opened. Advice only: diskspace never removes
//! these on its own.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::core::finding::{Action, Finding, Item, Safety};
use crate::output::format_bytes;

/// Smaller entries are configs and tokenizers, not weights.
const MIN_MODEL_BYTES: u64 = 100 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Store {
    HuggingFace,
    Ollama,
    LmStudio,
}

impl Store {
    fn label(self) -> &'static str {
        match self {
            Store::HuggingFace => "Hugging Face cache",
            Store::Ollama => "Ollama",
            Store::LmStudio => "LM Studio",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Model {
    pub store: Store,
    pub name: String,
    pub path: PathBuf,
    pub bytes: u64,
    /// Newest access time of the model's files.
    pub last_opened: Option<DateTime<Utc>>,
    /// Ollama layer digests and their bytes; a layer shared between models
    /// counts once in a total.
    #[serde(skip)]
    layers: Vec<(String, u64)>,
}

/// Every model at least [`MIN_MODEL_BYTES`] in the known stores.
pub fn find(home: &Path) -> Vec<Model> {
    let env = |key: &str| std::env::var_os(key).map(PathBuf::from);
    let hub = env("HF_HUB_CACHE")
        .or_else(|| env("HF_HOME").map(|home| home.join("hub")))
        .unwrap_or_else(|| home.join(".cache/huggingface/hub"));
    let ollama = env("OLLAMA_MODELS").unwrap_or_else(|| home.join(".ollama/models"));
    let mut models = hugging_face(&hub);
    models.extend(ollama_models(&ollama));
    for base in [
        home.join(".lmstudio/models"),
        home.join(".cache/lm-studio/models"),
    ] {
        models.extend(lm_studio(&base));
    }
    models.retain(|model| model.bytes >= MIN_MODEL_BYTES);
    models.sort_by_key(|model| std::cmp::Reverse(model.bytes));
    models
}

fn subdirs(path: &Path) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(path) else {
        return Vec::new();
    };
    let mut dirs: Vec<_> = entries
        .flatten()
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
        .map(|entry| entry.path())
        .collect();
    dirs.sort();
    dirs
}

/// The newest access time of any regular file within `depth` levels.
fn newest_atime(path: &Path, depth: usize) -> Option<DateTime<Utc>> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.is_file() {
        return DateTime::from_timestamp(meta.atime(), 0);
    }
    if !meta.is_dir() || depth == 0 {
        return None;
    }
    fs::read_dir(path)
        .ok()?
        .flatten()
        .filter_map(|entry| newest_atime(&entry.path(), depth - 1))
        .max()
}

fn hugging_face(hub: &Path) -> Vec<Model> {
    subdirs(hub)
        .into_iter()
        .filter_map(|dir| {
            let name = dir.file_name()?.to_str()?.strip_prefix("models--")?;
            Some(Model {
                store: Store::HuggingFace,
                name: name.replace("--", "/"),
                bytes: crate::core::classify::dir_size_on_disk(&dir),
                last_opened: newest_atime(&dir.join("blobs"), 1),
                path: dir,
                layers: Vec::new(),
            })
        })
        .collect()
}

#[derive(Deserialize)]
struct Manifest {
    #[serde(default)]
    layers: Vec<Layer>,
}

#[derive(Deserialize)]
struct Layer {
    digest: String,
}

/// Ollama keeps `manifests/<registry>/<namespace>/<model>/<tag>` pointing
/// at shared blobs, so a model's size is the sum of its layer blobs.
fn ollama_models(base: &Path) -> Vec<Model> {
    let mut models = Vec::new();
    for registry in subdirs(&base.join("manifests")) {
        for namespace in subdirs(&registry) {
            for model in subdirs(&namespace) {
                let Ok(tags) = fs::read_dir(&model) else {
                    continue;
                };
                for tag in tags.flatten() {
                    let Ok(text) = fs::read(tag.path()) else {
                        continue;
                    };
                    let Ok(manifest) = serde_json::from_slice::<Manifest>(&text) else {
                        continue;
                    };
                    let blobs: Vec<PathBuf> = manifest
                        .layers
                        .iter()
                        .map(|layer| base.join("blobs").join(layer.digest.replace(':', "-")))
                        .collect();
                    let layers: Vec<(String, u64)> = manifest
                        .layers
                        .into_iter()
                        .zip(&blobs)
                        .map(|(layer, blob)| {
                            (layer.digest, crate::core::classify::dir_size_on_disk(blob))
                        })
                        .collect();
                    let short =
                        |part: &Path| part.file_name().map(|n| n.to_string_lossy().into_owned());
                    let mut name = short(&model).unwrap_or_default();
                    let namespace_name = short(&namespace).unwrap_or_default();
                    let registry_name = short(&registry).unwrap_or_default();
                    if namespace_name != "library" || registry_name != "registry.ollama.ai" {
                        name = format!("{namespace_name}/{name}");
                    }
                    if registry_name != "registry.ollama.ai" {
                        name = format!("{registry_name}/{name}");
                    }
                    let tag_name = tag.file_name().to_string_lossy().into_owned();
                    models.push(Model {
                        store: Store::Ollama,
                        name: format!("{name}:{tag_name}"),
                        path: tag.path(),
                        bytes: layers.iter().map(|(_, bytes)| bytes).sum(),
                        last_opened: blobs.iter().filter_map(|blob| newest_atime(blob, 0)).max(),
                        layers,
                    });
                }
            }
        }
    }
    models
}

fn lm_studio(base: &Path) -> Vec<Model> {
    subdirs(base)
        .into_iter()
        .flat_map(|publisher| subdirs(&publisher))
        .map(|dir| Model {
            store: Store::LmStudio,
            name: dir
                .strip_prefix(base)
                .unwrap_or(&dir)
                .to_string_lossy()
                .into_owned(),
            bytes: crate::core::classify::dir_size_on_disk(&dir),
            last_opened: newest_atime(&dir, 3),
            path: dir,
            layers: Vec::new(),
        })
        .collect()
}

/// One destructive finding per store holding models not opened in
/// `idle_days`. Models with no readable access time are left out.
pub fn findings(
    models: &[Model],
    now: DateTime<Utc>,
    idle_days: u64,
    has: &dyn Fn(&str, &[&str]) -> bool,
) -> Vec<Finding> {
    let mut by_store: BTreeMap<Store, Vec<(&Model, u64)>> = BTreeMap::new();
    for model in models {
        let Some(opened) = model.last_opened else {
            continue;
        };
        let days = (now - opened).num_days().max(0) as u64;
        if days >= idle_days {
            by_store.entry(model.store).or_default().push((model, days));
        }
    }
    by_store
        .into_iter()
        .map(|(store, idle)| store_finding(store, &idle, idle_days, has))
        .collect()
}

fn store_finding(
    store: Store,
    idle: &[(&Model, u64)],
    idle_days: u64,
    has: &dyn Fn(&str, &[&str]) -> bool,
) -> Finding {
    let bytes = if store == Store::Ollama {
        // Shared layers are counted once.
        let mut seen = std::collections::HashSet::new();
        idle.iter()
            .flat_map(|(model, _)| &model.layers)
            .filter(|(digest, _)| seen.insert(digest.as_str()))
            .map(|(_, bytes)| bytes)
            .sum()
    } else {
        idle.iter().map(|(model, _)| model.bytes).sum()
    };
    let names: Vec<&str> = idle
        .iter()
        .take(3)
        .map(|(model, _)| model.name.as_str())
        .collect();
    let more = idle.len().saturating_sub(names.len());
    let mut why = format!(
        "{} model(s) not opened in {idle_days}+ days: {}",
        idle.len(),
        names.join(", ")
    );
    if more > 0 {
        why.push_str(&format!(" and {more} more"));
    }
    why.push_str(". Deleting one means downloading it again before its next use.");
    let quote = |path: &Path| shell_words::quote(&path.to_string_lossy()).into_owned();
    let mut actions = Vec::new();
    match store {
        Store::Ollama if has("ollama", &["rm"]) => {
            for (model, _) in idle.iter().take(3) {
                actions.push(Action::new(
                    format!("Remove {} ({})", model.name, format_bytes(model.bytes)),
                    format!("ollama rm {}", shell_words::quote(&model.name)),
                    Safety::Destructive,
                ));
            }
        }
        Store::Ollama => {
            actions.push(Action::new(
                "List every idle model",
                "diskspace advise --json",
                Safety::Info,
            ));
        }
        _ => {
            if store == Store::HuggingFace && has("huggingface-cli", &["delete-cache"]) {
                actions.push(Action::new(
                    "Pick cached models to delete",
                    "huggingface-cli delete-cache",
                    Safety::Destructive,
                ));
            }
            for (model, _) in idle.iter().take(3 - actions.len()) {
                actions.push(Action::new(
                    format!("Delete {} ({})", model.name, format_bytes(model.bytes)),
                    format!("rm -rf {}", quote(&model.path)),
                    Safety::Destructive,
                ));
            }
        }
    }
    Finding {
        id: format!(
            "models:{}",
            serde_json::to_value(store)
                .ok()
                .and_then(|value| value.as_str().map(str::to_owned))
                .unwrap_or_default()
        ),
        title: format!(
            "{}: {} of idle model weights",
            store.label(),
            format_bytes(bytes)
        ),
        bytes,
        safety: Safety::Destructive,
        why,
        actions,
        items: idle
            .iter()
            .map(|(model, days)| Item {
                path: model.path.clone(),
                bytes: model.bytes,
                note: Some(format!(
                    "{}, last opened {}",
                    model.name,
                    crate::core::vm::ago(*days)
                )),
            })
            .collect(),
        score: 0.0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_home(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("diskspace-models-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir.canonicalize().unwrap()
    }

    fn write_file(path: &Path, bytes: usize) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, vec![7u8; bytes]).unwrap();
    }

    fn set_atime(path: &Path, days_ago: i64) {
        let when = std::time::SystemTime::now()
            - std::time::Duration::from_secs((days_ago * 86_400) as u64);
        let file = fs::File::options().write(true).open(path).unwrap();
        file.set_times(fs::FileTimes::new().set_accessed(when))
            .unwrap();
    }

    #[test]
    fn idle_models_are_found_per_store_and_never_safe() {
        let home = temp_home("find");
        let hub = home.join(".cache/huggingface/hub/models--org--big/blobs/abc");
        write_file(&hub, 101 << 20);
        set_atime(&hub, 60);
        let fresh = home.join(".cache/huggingface/hub/models--org--fresh/blobs/def");
        write_file(&fresh, 101 << 20);
        let ollama = home.join(".ollama/models");
        let blob = ollama.join("blobs/sha256-111");
        write_file(&blob, 101 << 20);
        set_atime(&blob, 45);
        let manifest = ollama.join("manifests/registry.ollama.ai/library/llama3/latest");
        fs::create_dir_all(manifest.parent().unwrap()).unwrap();
        fs::write(
            &manifest,
            r#"{"layers":[{"digest":"sha256:111","size":1}]}"#,
        )
        .unwrap();
        let tiny = home.join(".lmstudio/models/pub/tiny/model.gguf");
        write_file(&tiny, 1 << 20);

        let models = find(&home);
        let names: Vec<_> = models.iter().map(|model| model.name.as_str()).collect();
        assert_eq!(names.len(), 3, "{names:?}");
        assert!(names.contains(&"llama3:latest"));

        let all = |_: &str, _: &[&str]| true;
        let findings = findings(&models, Utc::now(), 30, &all);
        assert_eq!(findings.len(), 2, "{findings:?}");
        for finding in &findings {
            assert_eq!(finding.safety, Safety::Destructive);
            assert!(finding
                .actions
                .iter()
                .all(|action| action.safety != Safety::Safe));
            assert!(!finding.why.contains("fresh"));
        }
        let ollama = findings.iter().find(|f| f.id == "models:ollama").unwrap();
        assert_eq!(ollama.actions[0].command, "ollama rm llama3:latest");
        let hf = findings
            .iter()
            .find(|f| f.id == "models:hugging-face")
            .unwrap();
        assert_eq!(hf.items.len(), 1);
        assert!(hf
            .actions
            .iter()
            .any(|action| action.command.starts_with("rm -rf ")));
        fs::remove_dir_all(&home).unwrap();
    }
}
