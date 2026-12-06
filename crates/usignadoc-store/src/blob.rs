#![forbid(unsafe_code)]

use std::future::Future;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;

use thiserror::Error;
use tokio::io::AsyncWriteExt;
use uuid::Uuid;

use crate::SqliteStore;

/// Boxed future type enabling `dyn BlobStore` without external proc-macro crates.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Result alias for blob storage operations.
pub type BlobResult<T> = std::result::Result<T, BlobError>;

/// Errors returned by [`BlobStore`] implementations.
#[derive(Debug, Error)]
pub enum BlobError {
    #[error("invalid blob key: {0}")]
    InvalidKey(String),

    #[error("blob not found: {0}")]
    NotFound(String),

    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),

    #[error("store error: {0}")]
    Store(#[from] crate::StoreError),
}

/// Pluggable async PDF blob storage interface.
///
/// Implementations can store PDFs on the local filesystem ([`LocalFsBlobStore`]),
/// inline inside SQLite ([`InlineSqliteBlobStore`]), or in an object store such as S3/R2.
pub trait BlobStore: Send + Sync + std::fmt::Debug {
    fn put_pdf<'a>(&'a self, key: &'a str, bytes: &'a [u8]) -> BoxFuture<'a, BlobResult<()>>;
    fn get_pdf<'a>(&'a self, key: &'a str) -> BoxFuture<'a, BlobResult<Vec<u8>>>;
    fn exists<'a>(&'a self, key: &'a str) -> BoxFuture<'a, bool>;
}

/// Build the canonical blob key for an envelope's original or sealed PDF.
pub fn pdf_blob_key(envelope_id: Uuid, sealed: bool) -> String {
    if sealed {
        format!("{envelope_id}/sealed.pdf")
    } else {
        format!("{envelope_id}/original.pdf")
    }
}

/// Validate a blob key and return a safe relative [`PathBuf`] free of path traversal.
fn validate_and_resolve_relative(key: &str) -> BlobResult<PathBuf> {
    if key.is_empty() || key.len() > 256 {
        return Err(BlobError::InvalidKey("key length out of bounds".to_string()));
    }
    if key.starts_with('/') || key.starts_with('\\') || key.contains('\\') || key.contains('\0') {
        return Err(BlobError::InvalidKey(format!(
            "forbidden path separator or null byte in key: {key}"
        )));
    }
    if !key
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '/'))
    {
        return Err(BlobError::InvalidKey(format!(
            "unsupported character in key: {key}"
        )));
    }

    let mut rel = PathBuf::new();
    let mut component_count = 0usize;
    for segment in key.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(BlobError::InvalidKey(format!(
                "disallowed path segment in key: {key}"
            )));
        }
    }
    for comp in Path::new(key).components() {
        match comp {
            Component::Normal(part) => {
                if part == "." || part == ".." {
                    return Err(BlobError::InvalidKey(format!(
                        "path traversal segment in key: {key}"
                    )));
                }
                rel.push(part);
                component_count += 1;
            }
            Component::ParentDir
            | Component::RootDir
            | Component::Prefix(_)
            | Component::CurDir => {
                return Err(BlobError::InvalidKey(format!(
                    "disallowed path component in key: {key}"
                )));
            }
        }
    }

    if component_count == 0 {
        return Err(BlobError::InvalidKey("empty path".to_string()));
    }

    Ok(rel)
}

/// Local filesystem [`BlobStore`] backed by a configured root directory (e.g. `USIGNADOC_BLOB_DIR`).
///
/// Uses atomic write-then-rename semantics and strict path-traversal validation.
#[derive(Debug, Clone)]
pub struct LocalFsBlobStore {
    root: PathBuf,
}

impl LocalFsBlobStore {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn resolve_path(&self, key: &str) -> BlobResult<PathBuf> {
        let rel = validate_and_resolve_relative(key)?;
        Ok(self.root.join(rel))
    }
}

impl BlobStore for LocalFsBlobStore {
    fn put_pdf<'a>(&'a self, key: &'a str, bytes: &'a [u8]) -> BoxFuture<'a, BlobResult<()>> {
        Box::pin(async move {
            let target = self.resolve_path(key)?;
            let parent = target.parent().ok_or_else(|| {
                BlobError::InvalidKey(format!("key has no parent directory: {key}"))
            })?;
            tokio::fs::create_dir_all(parent).await?;

            let file_name = target
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(|| BlobError::InvalidKey(format!("invalid file name in key: {key}")))?;
            let tmp_name = format!(".{file_name}.{}.tmp", Uuid::new_v4());
            let tmp_path = parent.join(tmp_name);

            let write_result = async {
                let mut file = tokio::fs::File::create(&tmp_path).await?;
                file.write_all(bytes).await?;
                file.sync_all().await?;
                drop(file);
                tokio::fs::rename(&tmp_path, &target).await?;
                Ok::<(), std::io::Error>(())
            }
            .await;

            if let Err(err) = write_result {
                let _ = tokio::fs::remove_file(&tmp_path).await;
                return Err(BlobError::Io(err));
            }

            Ok(())
        })
    }

    fn get_pdf<'a>(&'a self, key: &'a str) -> BoxFuture<'a, BlobResult<Vec<u8>>> {
        Box::pin(async move {
            let target = self.resolve_path(key)?;
            match tokio::fs::read(&target).await {
                Ok(bytes) => Ok(bytes),
                Err(err) if err.kind() == ErrorKind::NotFound => {
                    Err(BlobError::NotFound(key.to_string()))
                }
                Err(err) => Err(BlobError::Io(err)),
            }
        })
    }

    fn exists<'a>(&'a self, key: &'a str) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            let Ok(target) = self.resolve_path(key) else {
                return false;
            };
            tokio::fs::try_exists(&target).await.unwrap_or(false)
        })
    }
}

/// Default zero-config [`BlobStore`] that stores PDFs inline inside SQLite.
#[derive(Debug, Clone)]
pub struct InlineSqliteBlobStore {
    store: Arc<SqliteStore>,
}

impl InlineSqliteBlobStore {
    pub fn new(store: Arc<SqliteStore>) -> Self {
        Self { store }
    }

    fn parse_envelope_key(key: &str) -> BlobResult<(Uuid, bool)> {
        let (id_str, file_part) = key
            .split_once('/')
            .ok_or_else(|| BlobError::InvalidKey(format!("expected '<uuid>/<file>', got: {key}")))?;
        let id = Uuid::parse_str(id_str)
            .map_err(|_| BlobError::InvalidKey(format!("invalid envelope uuid in key: {key}")))?;
        let sealed = match file_part {
            "original.pdf" => false,
            "sealed.pdf" => true,
            _ => {
                return Err(BlobError::InvalidKey(format!(
                    "unexpected blob file name in key: {key}"
                )));
            }
        };
        Ok((id, sealed))
    }
}

impl BlobStore for InlineSqliteBlobStore {
    fn put_pdf<'a>(&'a self, key: &'a str, bytes: &'a [u8]) -> BoxFuture<'a, BlobResult<()>> {
        Box::pin(async move {
            let (id, sealed) = Self::parse_envelope_key(key)?;
            self.store.set_envelope_pdf(id, sealed, bytes)?;
            Ok(())
        })
    }

    fn get_pdf<'a>(&'a self, key: &'a str) -> BoxFuture<'a, BlobResult<Vec<u8>>> {
        Box::pin(async move {
            let (id, sealed) = Self::parse_envelope_key(key)?;
            match self.store.get_envelope_pdf(id, sealed) {
                Ok(bytes) if !bytes.is_empty() => Ok(bytes),
                Ok(_) | Err(crate::StoreError::NotFound(_)) => {
                    Err(BlobError::NotFound(key.to_string()))
                }
                Err(err) => Err(BlobError::Store(err)),
            }
        })
    }

    fn exists<'a>(&'a self, key: &'a str) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            let Ok((id, sealed)) = Self::parse_envelope_key(key) else {
                return false;
            };
            matches!(self.store.get_envelope_pdf(id, sealed), Ok(b) if !b.is_empty())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use usignadoc_core::{Envelope, EnvelopeStatus, sha256_hex};

    #[tokio::test]
    async fn local_fs_blob_store_put_get_exists_roundtrip() {
        let dir = std::env::temp_dir().join(format!("usignadoc-blob-test-{}", Uuid::new_v4()));
        let blobs = LocalFsBlobStore::new(&dir);
        let key = pdf_blob_key(Uuid::new_v4(), false);
        let pdf = b"%PDF-1.5\nhello blob store\n%%EOF";

        assert!(!blobs.exists(&key).await);
        blobs.put_pdf(&key, pdf).await.unwrap();
        assert!(blobs.exists(&key).await);

        let loaded = blobs.get_pdf(&key).await.unwrap();
        assert_eq!(loaded, pdf);

        // Overwrite atomically with updated content.
        let pdf2 = b"%PDF-1.5\nupdated sealed pdf\n%%EOF";
        blobs.put_pdf(&key, pdf2).await.unwrap();
        let loaded2 = blobs.get_pdf(&key).await.unwrap();
        assert_eq!(loaded2, pdf2);

        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    #[tokio::test]
    async fn local_fs_blob_store_rejects_path_traversal() {
        let dir = std::env::temp_dir().join(format!("usignadoc-blob-trav-{}", Uuid::new_v4()));
        let blobs = LocalFsBlobStore::new(&dir);

        let bad_keys = [
            "../escape.pdf",
            "a/../../escape.pdf",
            "/etc/passwd",
            "\\windows\\system32\\cmd.exe",
            "a\\b.pdf",
            "",
            ".",
            "..",
            "foo/./bar.pdf",
        ];

        for key in bad_keys {
            assert!(
                matches!(blobs.put_pdf(key, b"x").await, Err(BlobError::InvalidKey(_))),
                "expected InvalidKey for put_pdf({key:?})"
            );
            assert!(
                matches!(blobs.get_pdf(key).await, Err(BlobError::InvalidKey(_))),
                "expected InvalidKey for get_pdf({key:?})"
            );
            assert!(!blobs.exists(key).await, "expected exists({key:?}) == false");
        }
    }

    #[tokio::test]
    async fn inline_sqlite_blob_store_roundtrip() {
        let store = Arc::new(SqliteStore::open_in_memory().unwrap());
        let blobs = InlineSqliteBlobStore::new(Arc::clone(&store));
        let pdf = b"%PDF-1.5 inline";
        let env = Envelope {
            id: Uuid::new_v4(),
            title: "Inline Test".to_string(),
            owner_email: "ops@acme.com".to_string(),
            status: EnvelopeStatus::Draft,
            original_pdf_sha256: sha256_hex(pdf),
            sealed_pdf_sha256: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        store.create_envelope(&env, &[]).unwrap();

        let key = pdf_blob_key(env.id, false);
        assert!(!blobs.exists(&key).await);
        blobs.put_pdf(&key, pdf).await.unwrap();
        assert!(blobs.exists(&key).await);
        assert_eq!(blobs.get_pdf(&key).await.unwrap(), pdf);
    }
}
