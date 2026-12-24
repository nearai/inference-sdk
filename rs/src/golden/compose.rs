//! Resolve signed Compose file selections and validate service image references.
use super::{
    error,
    policy::{timestamp, Decision, Window},
    source::download,
    GoldenMeasurementsCatalog,
};
use crate::{
    ComposeManagerAction, VerificationError, VerifiedGatewayAttestation, VerifiedModelAttestation,
};
use chrono::{DateTime, Utc};
use futures_util::{
    future::{BoxFuture, WeakShared},
    FutureExt,
};
use regex::Regex;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    future::Future,
    sync::{Arc, LazyLock},
};

type ImageRefs = HashSet<(String, String)>;
pub(super) static COMMENT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(^|[ \t\r\n])#[^\r\n]*").unwrap());

/// Visits all image references and reports whether a service runs Compose Manager.
pub(super) fn visit_compose_images(
    text: &str,
    managed: bool,
    mut visit: impl FnMut(&str, &str) -> Result<(), VerificationError>,
) -> Result<bool, VerificationError> {
    let mut compose: yaml_serde::Value = yaml_serde::from_str(text).map_err(|_| error("image"))?;
    compose.apply_merge().map_err(|_| error("image"))?;
    static PINNED: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"(?i)^(?:\$\{[a-z_][a-z0-9_]*:?-)?[a-z0-9][a-z0-9._:/-]*@sha256:[0-9a-f]{64}\}?$",
        )
        .unwrap()
    });
    let mut has_manager = false;
    let mut check_image = |service: &yaml_serde::Value| {
        if !service.is_mapping() {
            return Err(error("image"));
        }
        if let Some(image) = service.get("image") {
            let image = image.as_str().ok_or_else(|| error("image"))?;
            if managed
                && service.get("build").is_some_and(|v| !v.is_null())
                && service["pull_policy"].as_str() == Some("build")
                && !image.contains('@')
            {
                return Ok(());
            }
            if image.starts_with('$') != image.ends_with('}') || !PINNED.is_match(image) {
                return Err(error("image"));
            }
            visit_images(image, false, |name, digest| {
                has_manager |= matches!(
                    name,
                    "nearaidev/compose-manager" | "nearaidev/compose-manager-launcher"
                );
                visit(name, digest)
            })?;
        }
        Ok(())
    };
    if let Some(services) = compose.get("services") {
        for service in services
            .as_mapping()
            .ok_or_else(|| error("image"))?
            .values()
        {
            check_image(service)?;
        }
    } else {
        check_image(&compose)?;
    }
    if managed {
        visit_images(&COMMENT.replace_all(text, " "), true, visit)?;
    } else {
        visit_images(text, false, visit)?;
    }
    Ok(has_manager)
}

pub(super) fn visit_images(
    text: &str,
    managed: bool,
    mut visit: impl FnMut(&str, &str) -> Result<(), VerificationError>,
) -> Result<(), VerificationError> {
    let text = text.to_ascii_lowercase();
    static IMAGE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?:\$\{[a-z_][a-z0-9_]*:?-)?([a-z0-9][a-z0-9._:/-]*)@(sha256:[0-9a-f]{64})\b")
            .unwrap()
    });
    static HUB: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^(?:index\.|registry-1\.)?docker\.io/(?:library/)?").unwrap()
    });
    let mut count = 0;
    for caps in IMAGE.captures_iter(&text) {
        let name = HUB.replace(&caps[1], "");
        let name = name
            .rsplit_once(':')
            .filter(|(_, tag)| !tag.contains('/'))
            .map_or(name.as_ref(), |(n, _)| n);
        visit(name, &caps[2])?;
        count += 1;
    }
    let markers = if managed {
        static DIGEST: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"@sha256:[0-9a-f]{64}").unwrap());
        DIGEST.find_iter(&text).count()
    } else {
        text.matches("@sha256:").count()
    };
    if (!managed && count == 0) || count != markers {
        return Err(error("image"));
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
pub(super) struct ComposeFile {
    #[serde(flatten)]
    window: Window,
    pub(super) repo: String,
    pub(super) path: String,
    pub(super) commit: String,
}

impl ComposeFile {
    pub(super) fn download_url(&self) -> Result<String, VerificationError> {
        static REPO: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"^https://github\.com/([A-Za-z0-9._-]+/[A-Za-z0-9._-]+)$").unwrap()
        });
        let captures = REPO
            .captures(&self.repo)
            .ok_or_else(|| error("compose_file"))?;
        let repo = &captures[1];
        if repo.split('/').any(|s| matches!(s, "." | ".."))
            || self.commit.len() != 40
            || !self
                .commit
                .bytes()
                .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
            || self.path.is_empty()
            || !self
                .path
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"-_/.".contains(&c))
            || self.path.split('/').any(|s| s == "..")
        {
            return Err(error("compose_file"));
        }
        Ok(format!(
            "https://raw.githubusercontent.com/{repo}/{}/{}",
            self.commit, self.path
        ))
    }
}

#[derive(Clone, Copy)]
pub(super) enum ComposeSource {
    Fixed,
    Online,
}

type ComposeDownload = BoxFuture<'static, Result<Arc<ImageRefs>, VerificationError>>;

pub(super) enum ComposeEntry {
    Pending(WeakShared<ComposeDownload>),
    Ready(Arc<ImageRefs>),
}

impl std::fmt::Debug for ComposeEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Pending(_) => "pending",
            Self::Ready(_) => "indexed",
        })
    }
}

pub(super) fn index_compose(bytes: &[u8]) -> Result<Arc<ImageRefs>, VerificationError> {
    let text = std::str::from_utf8(bytes).map_err(|_| error("image"))?;
    let mut refs = ImageRefs::new();
    visit_compose_images(text, true, |name, digest| {
        refs.insert((name.to_owned(), digest.to_owned()));
        Ok(())
    })?;
    Ok(Arc::new(refs))
}

pub(super) fn verify_download(digest: &str, bytes: &[u8]) -> Result<(), VerificationError> {
    if hex::encode(Sha256::digest(bytes)) != digest {
        return Err(error("compose_digest"));
    }
    Ok(())
}

impl GoldenMeasurementsCatalog {
    pub(super) async fn fetch_compose_files<
        F: Future<Output = Result<bytes::Bytes, VerificationError>>,
    >(
        mut self,
        gateway: &VerifiedGatewayAttestation,
        models: &[VerifiedModelAttestation],
        mut fetch: impl FnMut(String) -> F,
    ) -> Result<Self, VerificationError> {
        let reports = std::iter::once(&gateway.evidence).chain(models.iter().map(|m| &m.evidence));
        let mut downloads = Vec::new();
        for manager in reports.filter_map(|report| report.deployment.compose_manager.as_ref()) {
            for (hash, file) in self.active_files(&manager.actions)? {
                downloads.push((hash.to_owned(), file.download_url()?));
            }
        }
        for (hash, url) in downloads {
            if self.file_indices.contains_key(&hash) {
                continue;
            }
            let bytes = fetch(url).await?;
            verify_download(&hash, &bytes)?;
            self.add_compose_file(hash, bytes.into());
        }
        Ok(self)
    }

    async fn compose(
        &self,
        digest: &str,
        file: &ComposeFile,
        source: ComposeSource,
    ) -> Result<Arc<ImageRefs>, VerificationError> {
        let pending = {
            let mut cache = self.indexed.lock().await;
            let pending = match cache.get(digest) {
                Some(ComposeEntry::Ready(images)) => return Ok(images.clone()),
                Some(ComposeEntry::Pending(slot)) => slot.upgrade(),
                None => None,
            };
            if let Some(pending) = pending {
                pending
            } else {
                let url = match source {
                    ComposeSource::Fixed => None,
                    ComposeSource::Online => Some(file.download_url()?),
                };
                let file_indices = self.file_indices.clone();
                let materials = self.materials.clone();
                let hash = digest.to_owned();
                let pending = async move {
                    match url {
                        Some(url) => {
                            let bytes = download(url).await?;
                            verify_download(&hash, &bytes)?;
                            index_compose(&bytes)
                        }
                        None => {
                            let index = file_indices
                                .get(&hash)
                                .ok_or_else(|| error("missing_compose_file"))?;
                            index_compose(&materials.compose_files[*index])
                        }
                    }
                }
                .boxed()
                .shared();
                cache.insert(
                    digest.into(),
                    ComposeEntry::Pending(pending.downgrade().expect("live download")),
                );
                pending
            }
        };
        // Keep the shared future alive until the result replaces it in this generation.
        let result = pending.clone().await;
        let mut cache = self.indexed.lock().await;
        if let Some(ComposeEntry::Pending(slot)) = cache.get(digest) {
            if slot.upgrade().is_some_and(|active| active.ptr_eq(&pending)) {
                if let Ok(refs) = &result {
                    // Image references are stable. Approval depends on this decision's time.
                    cache.insert(digest.into(), ComposeEntry::Ready(refs.clone()));
                } else {
                    cache.remove(digest);
                }
            }
        }
        result
    }

    pub(super) async fn check_compose(
        &self,
        decision: &mut Decision,
        digest: &str,
        file: &ComposeFile,
        source: ComposeSource,
    ) -> Result<(), VerificationError> {
        let refs = self.compose(digest, file, source).await?;
        for (name, digest) in refs.iter() {
            self.check_image(decision, name, digest)?;
        }
        Ok(())
    }

    pub(super) fn check_active_files<'a>(
        &'a self,
        actions: &'a [ComposeManagerAction],
        decision: &mut Decision,
    ) -> Result<Vec<(&'a str, &'a ComposeFile)>, VerificationError> {
        for action in actions {
            if action.action == "compose_manager_started" {
                visit_images(
                    action.image.as_deref().unwrap_or_default(),
                    false,
                    |name, digest| self.check_image(decision, name, digest),
                )?;
            }
        }
        let selected = self.active_files(actions)?;
        if selected.is_empty()
            || selected
                .iter()
                .any(|(_, file)| !decision.active(&file.window, "compose_file"))
        {
            return Err(error("compose_file"));
        }
        Ok(selected)
    }

    // Resolve every active path against the signed catalog before reading any file.
    fn active_files<'a>(
        &'a self,
        actions: &'a [ComposeManagerAction],
    ) -> Result<Vec<(&'a str, &'a ComposeFile)>, VerificationError> {
        let mut current = HashMap::new();
        let mut paths = Vec::new();
        for a in actions {
            let when: DateTime<Utc> =
                timestamp(&a.timestamp).ok_or_else(|| error("invalid_evidence"))?;
            if matches!(a.action.as_str(), "compose_up" | "compose_down") {
                let path = a
                    .file
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| error("invalid_evidence"))?;
                let existing = current.entry(path).or_insert_with(|| {
                    paths.push(path);
                    (when, a)
                });
                if when >= existing.0 {
                    *existing = (when, a);
                }
            }
        }
        let mut selected = Vec::new();
        for path in paths {
            let (_, a) = current[path];
            if a.action != "compose_up" {
                continue;
            }
            let hash = a
                .file_sha256
                .as_deref()
                .filter(|hash| {
                    hash.len() == 64 && hash.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
                })
                .ok_or_else(|| error("compose_file"))?;
            let file = self
                .snapshot
                .compose_files
                .get(hash)
                .filter(|f| f.path == path)
                .ok_or_else(|| error("compose_file"))?;
            selected.push((hash, file));
        }
        Ok(selected)
    }
}
