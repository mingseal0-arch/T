use t_core::config::{
    AppPaths, NodeItem, ProfileMeta, ProfileSource, StagedProfileYaml, new_profile_id,
    now_epoch_secs,
};
use t_core::engine::{FetchedSubscription, ProxyEngine};
use t_core::parser::{is_info_placeholder_node, pick_default_node, subscription_nodes};
use t_core::providers::{self, LocalFiles, ResolveMode};
use std::collections::HashMap;
use std::sync::Arc;

#[derive(Debug, Clone)]
pub struct LoadedProfile {
    pub raw: Arc<String>,
    pub nodes: Arc<Vec<NodeItem>>,
    pub selected: Option<String>,
    pub next_refresh: Option<u64>,
}

impl LoadedProfile {
    pub fn read(paths: &AppPaths, id: &str) -> Result<Self, String> {
        Self::restore(paths, id, None)
    }

    pub fn restore(paths: &AppPaths, id: &str, saved: Option<String>) -> Result<Self, String> {
        let raw = paths.load_profile_yaml(id)?;
        let (raw, nodes, next_refresh) = if raw.contains("proxy-providers") {
            let (parsed, next) = providers::restore(&raw)?;
            (parsed.normalized_yaml, parsed.nodes, next)
        } else {
            let nodes = subscription_nodes(&raw).map_err(|e| format!("配置解析失败: {e}"))?;
            (raw, nodes, None)
        };
        let selected = saved
            .filter(|name| !is_info_placeholder_node(name) && nodes.iter().any(|n| n.name == *name))
            .or_else(|| pick_default_node(&nodes));
        Ok(Self {
            raw: Arc::new(raw),
            nodes: Arc::new(nodes),
            selected,
            next_refresh,
        })
    }
}

#[derive(Debug, Clone)]
pub struct PreparedImport {
    pub meta: ProfileMeta,
    pub profile: LoadedProfile,
    pub staged: Arc<StagedProfileYaml>,
    pub refresh: bool,
    pub unavailable: usize,
}

pub enum ImportInput {
    Text(String),
    Remote(FetchedSubscription),
    Scheduled(FetchedSubscription),
    File(std::path::PathBuf),
    #[cfg(target_os = "android")]
    Picked(String, Vec<(String, String)>),
    Due,
}

// This worker can parse a large subscription without blocking the GUI or a Tokio
// reactor thread. Only the fetches wait asynchronously on the shared runtime.
pub fn prepare(
    paths: AppPaths,
    input: ImportInput,
    previous: Option<String>,
    id: Option<String>,
    title: Option<String>,
    source: ProfileSource,
) -> Result<PreparedImport, String> {
    let old = id
        .as_deref()
        .and_then(|id| paths.load_profile_yaml(id).ok());
    let mode = match input {
        ImportInput::Scheduled(_) => ResolveMode::Subscription,
        ImportInput::Due => ResolveMode::Providers,
        _ => ResolveMode::Import,
    };
    let local;
    let (raw, files) = match &input {
        ImportInput::Text(raw) => (raw.as_str(), LocalFiles::None),
        ImportInput::Remote(fetched) | ImportInput::Scheduled(fetched) => {
            (fetched.content.as_str(), LocalFiles::None)
        }
        ImportInput::File(path) => {
            local = std::fs::read_to_string(path).map_err(|e| format!("读取本地文件失败: {e}"))?;
            let files = path.parent().map(LocalFiles::Directory).unwrap_or_default();
            (local.as_str(), files)
        }
        #[cfg(target_os = "android")]
        ImportInput::Picked(raw, files) => (raw.as_str(), LocalFiles::Picked(files)),
        ImportInput::Due => {
            let files = match &source {
                #[cfg(not(target_os = "android"))]
                ProfileSource::LocalFile { original_path }
                    if std::path::Path::new(original_path).is_absolute() =>
                {
                    std::path::Path::new(original_path)
                        .parent()
                        .map(LocalFiles::Directory)
                        .unwrap_or_default()
                }
                _ => LocalFiles::None,
            };
            (old.as_deref().ok_or("已保存的配置不存在")?, files)
        }
    };
    let snapshot = tokio::runtime::Handle::current().block_on(providers::resolve(
        raw,
        old.as_deref().filter(|_| mode != ResolveMode::Providers),
        files,
        mode,
        now_epoch_secs(),
    ))?;
    let parsed = snapshot.parsed;
    let subscription = match input {
        ImportInput::Remote(fetched) | ImportInput::Scheduled(fetched) => Some(fetched.info),
        _ => None,
    };
    // A malformed response must never replace a usable ordinary subscription.
    if snapshot.validate_nodes || (subscription.is_some() && old.as_ref() != Some(&snapshot.saved))
    {
        t_core::engine::validate_provider_nodes(&paths, &parsed.normalized_yaml)?;
    }
    let name = title.unwrap_or_else(|| match parsed.nodes.as_slice() {
        [node] => node.name.clone(),
        _ => "粘贴节点组".into(),
    });
    let selected = previous
        .filter(|n| !is_info_placeholder_node(n) && parsed.nodes.iter().any(|item| &item.name == n))
        .or_else(|| pick_default_node(&parsed.nodes));
    let refresh = id.is_some();
    let meta = ProfileMeta {
        id: id.unwrap_or_else(new_profile_id),
        name,
        custom_name: false,
        source,
        node_count: parsed.nodes.len(),
        primary_group: parsed.primary_group,
        updated_at_secs: now_epoch_secs(),
        subscription,
    };
    let staged = Arc::new(paths.stage_profile_yaml(&meta.id, &snapshot.saved)?);
    Ok(PreparedImport {
        meta,
        staged,
        refresh,
        profile: LoadedProfile {
            raw: Arc::new(parsed.normalized_yaml),
            nodes: Arc::new(parsed.nodes),
            selected,
            next_refresh: snapshot.next_refresh,
        },
        unavailable: snapshot.unavailable,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefreshKind {
    Subscription,
    Providers,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refresh {
    pub id: String,
    pub at: u64,
    pub kind: RefreshKind,
}

/// Only one wake-up for all saved URLs and the current profile's nested sources.
/// A failing URL must not block another subscription or its own cached providers.
pub fn earliest_refresh(
    profiles: &[ProfileMeta],
    active: Option<&str>,
    providers_due: Option<u64>,
    retry: &HashMap<String, u64>,
    auto_refresh_hours: Option<u64>,
) -> Option<Refresh> {
    let url = profiles
        .iter()
        .filter_map(|p| {
            let due = match auto_refresh_hours {
                Some(0) => None,
                Some(hours) if matches!(p.source, t_core::config::ProfileSource::Url { .. }) => {
                    Some(p.updated_at_secs.saturating_add(hours * 3600))
                }
                _ => p.subscription_due(),
            }?;
            let deadline = due.max(retry.get(&p.id).copied().unwrap_or(0));
            Some((deadline, &p.id))
        })
        .min_by_key(|(deadline, _)| *deadline);
    if let (Some(id), Some(at)) = (active, providers_due)
        && url.is_none_or(|(url_at, _)| at < url_at)
    {
        return Some(Refresh {
            id: id.to_owned(),
            at,
            kind: RefreshKind::Providers,
        });
    }
    url.map(|(at, id)| Refresh {
        id: id.clone(),
        at,
        kind: RefreshKind::Subscription,
    })
}

pub async fn refresh(
    engine: ProxyEngine,
    meta: ProfileMeta,
    kind: RefreshKind,
    selected: Option<String>,
) -> Result<PreparedImport, String> {
    let paths = engine.paths().clone();
    let (input, title) = match kind {
        RefreshKind::Subscription => {
            let ProfileSource::Url { url } = &meta.source else {
                return Err("订阅已变更".into());
            };
            let fetched = engine.fetch_subscription_url(url).await?;
            let title = fetched.suggested_name.clone().unwrap_or(meta.name);
            (ImportInput::Scheduled(fetched), title)
        }
        RefreshKind::Providers => (ImportInput::Due, meta.name),
    };
    tokio::task::spawn_blocking(move || {
        let mut import = prepare(
            paths,
            input,
            selected,
            Some(meta.id),
            Some(title),
            meta.source,
        )?;
        if kind == RefreshKind::Providers {
            // Child refreshes must not postpone the parent or erase its usage.
            import.meta.updated_at_secs = meta.updated_at_secs;
            import.meta.subscription = meta.subscription;
        }
        Ok(import)
    })
    .await
    .map_err(|_| "订阅更新任务未完成".to_owned())?
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Sandbox(AppPaths);
    impl Sandbox {
        fn new() -> Self {
            Self(AppPaths::from_root(std::env::temp_dir().join(new_profile_id())).unwrap())
        }
    }
    impl Drop for Sandbox {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0.root);
        }
    }

    #[test]
    fn schedule_includes_inactive_urls_and_retries_failures_independently() {
        let make = |id: &str, hours| ProfileMeta {
            id: id.into(),
            name: id.into(),
            custom_name: false,
            node_count: 1,
            primary_group: "G".into(),
            source: ProfileSource::Url {
                url: format!("https://example.org/{id}"),
            },
            updated_at_secs: 10,
            subscription: Some(t_core::config::SubscriptionInfo {
                interval_hours: Some(hours),
                ..Default::default()
            }),
        };
        let profiles = [make("main", 2), make("other", 1), make("manual", 0)];
        let mut retry = HashMap::new();
        let next = |at, retry: &HashMap<_, _>| {
            earliest_refresh(&profiles, Some("main"), at, retry, None).unwrap()
        };
        assert_eq!(
            next(None, &retry),
            Refresh {
                id: "other".into(),
                at: 3610,
                kind: RefreshKind::Subscription
            }
        );
        retry.insert("other".into(), 8000);
        assert_eq!(
            next(Some(4000), &retry),
            Refresh {
                id: "main".into(),
                at: 4000,
                kind: RefreshKind::Providers
            }
        );
        assert_eq!(next(None, &retry).id, "main");
        assert_eq!(earliest_refresh(&profiles[2..], None, None, &retry, None), None);
    }

    #[test]
    fn incomplete_refresh_never_replaces_saved_profile() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let _entered = runtime.enter();
        let sandbox = Sandbox::new();
        let paths = sandbox.0.clone();
        let old = "proxies:\n  - {name: original, type: socks5, server: 127.0.0.1, port: 8080}\n";
        paths.save_profile_yaml("fixture", old).unwrap();
        let source = ProfileSource::LocalFile {
            original_path: "sandbox.yaml".into(),
        };
        let prep = |raw: &str| {
            prepare(
                paths.clone(),
                ImportInput::Text(raw.into()),
                None,
                Some("fixture".into()),
                None,
                source.clone(),
            )
        };
        assert!(prep("proxies: []").is_err());
        let replacement = old.replace("original", "replacement");
        let prepared = prep(&replacement).unwrap();
        assert_eq!(prepared.meta.name, "replacement");
        assert_eq!(paths.load_profile_yaml("fixture").unwrap(), old);
        drop(prepared);
        assert_eq!(std::fs::read_dir(&paths.profiles_dir).unwrap().count(), 1);
        let imported = prep(&replacement).unwrap();
        imported.staged.publish().unwrap();
        let loaded = LoadedProfile::read(&paths, "fixture").unwrap();
        assert_eq!(loaded.selected.as_deref(), Some("replacement"));
        assert_eq!(loaded.raw, imported.profile.raw);
    }

    #[test]
    fn importing_file_preserves_existing_selected_node_and_title() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let _entered = runtime.enter();
        let sandbox = Sandbox::new();
        let paths = sandbox.0.clone();
        let path = paths.root.join("input.yaml");
        std::fs::write(&path, "proxies:\n  - {name: first, type: socks5, server: 127.0.0.1, port: 8080}\n  - {name: second, type: socks5, server: 127.0.0.1, port: 8081}\n").unwrap();
        let imported = prepare(
            paths,
            ImportInput::File(path),
            Some("second".into()),
            None,
            Some("local file".into()),
            ProfileSource::LocalFile {
                original_path: "input.yaml".into(),
            },
        )
        .unwrap();
        assert_eq!(imported.meta.node_count, 2);
        assert_eq!(imported.meta.name, "local file");
        assert_eq!(imported.profile.selected.as_deref(), Some("second"));
        imported.staged.publish().unwrap();
        for (saved, expected) in [("second", "second"), ("removed", "first")] {
            let restored =
                LoadedProfile::restore(&sandbox.0, &imported.meta.id, Some(saved.into())).unwrap();
            assert_eq!(restored.selected.as_deref(), Some(expected));
        }
        assert!(!imported.refresh);
    }
}
