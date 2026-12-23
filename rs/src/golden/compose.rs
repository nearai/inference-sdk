//! Resolve signed Compose file selections and validate service image references.
use super::{
    error,
    policy::{timestamp, Decision, Window},
    source::download,
    GoldenMeasurementsCatalog,
};
use crate::VerificationError;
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

pub(super) enum ComposeSource<'a> {
    Fixed,
    Online,
    Collect(&'a mut Vec<Vec<u8>>),
}

type ComposeDownload =
    BoxFuture<'static, Result<(Arc<ImageRefs>, bytes::Bytes), VerificationError>>;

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

pub(super) fn verify_download(
    digest: &str,
    bytes: bytes::Bytes,
) -> Result<(Arc<ImageRefs>, bytes::Bytes), VerificationError> {
    if hex::encode(Sha256::digest(&bytes)) != digest {
        return Err(error("compose_digest"));
    }
    Ok((index_compose(&bytes)?, bytes))
}

impl GoldenMeasurementsCatalog {
    async fn compose(
        &self,
        digest: &str,
        file: &ComposeFile,
        source: &mut ComposeSource<'_>,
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
                    _ => Some(file.download_url()?),
                };
                let files = self.files.clone();
                let hash = digest.to_owned();
                let pending = async move {
                    match url {
                        Some(url) => verify_download(&hash, download(url).await?),
                        None => {
                            let bytes = files
                                .get(&hash)
                                .ok_or_else(|| error("missing_compose_file"))?;
                            Ok((index_compose(bytes)?, bytes::Bytes::new()))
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
                if let Ok((refs, _)) = &result {
                    // Image references are stable. Approval depends on this decision's time.
                    cache.insert(digest.into(), ComposeEntry::Ready(refs.clone()));
                } else {
                    cache.remove(digest);
                }
            }
        }
        drop(cache);
        let (refs, bytes) = result?;
        if let ComposeSource::Collect(files) = source {
            files.push(bytes.into());
        }
        Ok(refs)
    }

    pub(super) async fn check_compose(
        &self,
        decision: &mut Decision,
        digest: &str,
        file: &ComposeFile,
        source: &mut ComposeSource<'_>,
    ) -> Result<(), VerificationError> {
        let refs = self.compose(digest, file, source).await?;
        for (name, digest) in refs.iter() {
            self.check_image(decision, name, digest)?;
        }
        Ok(())
    }

    // Resolve and validate the entire action log before requesting any selected file.
    pub(super) fn active_files<'a>(
        &'a self,
        actions: &'a [crate::ComposeManagerAction],
        decision: &mut Decision,
    ) -> Result<Vec<(&'a str, &'a ComposeFile)>, VerificationError> {
        let mut current = HashMap::new();
        let mut paths = Vec::new();
        for a in actions {
            let when: DateTime<Utc> =
                timestamp(&a.timestamp).ok_or_else(|| error("invalid_evidence"))?;
            match a.action.as_str() {
                "compose_manager_started" => visit_images(
                    a.image.as_deref().unwrap_or_default(),
                    false,
                    |name, digest| self.check_image(decision, name, digest),
                )?,
                "compose_up" | "compose_down" => {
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
                _ => {}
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
                .ok_or_else(|| error("compose_file"))?;
            let file = self
                .snapshot
                .compose_files
                .get(hash)
                .filter(|f| f.path == path && decision.active(&f.window, "compose_file"))
                .ok_or_else(|| error("compose_file"))?;
            selected.push((hash, file));
        }
        if selected.is_empty() {
            return Err(error("compose_file"));
        }
        Ok(selected)
    }
}
