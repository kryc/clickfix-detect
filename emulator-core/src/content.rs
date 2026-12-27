//! Content-addressed, chunk-compressed storage.
//!
//! This store is independent of the virtual filesystem. Quotas and evidence
//! retention are managed by its caller and use uncompressed byte counts.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};
use thiserror::Error;

/// Logical size of a complete content chunk.
pub const CHUNK_SIZE: usize = 64 * 1024;
const MIN_COMPRESSIBLE_SIZE: usize = 256;

/// SHA-256 identity of complete content or an individual chunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ContentId([u8; 32]);

impl ContentId {
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub fn of(bytes: &[u8]) -> Self {
        Self(Sha256::digest(bytes).into())
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    #[must_use]
    pub fn to_hex(self) -> String {
        hex::encode(self.0)
    }
}

/// Compression and decompressed-cache settings.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(default)]
pub struct ContentStoreConfig {
    pub compress: bool,
    pub cached_chunks: usize,
}

impl Default for ContentStoreConfig {
    fn default() -> Self {
        Self {
            compress: true,
            cached_chunks: 16,
        }
    }
}

#[derive(Debug, Error)]
pub enum ContentStoreError {
    #[error("unable to allocate content buffer")]
    Allocation,
    #[error("stored content chunk is missing or invalid")]
    InvalidChunk,
    #[error("content builder uses a different compression setting")]
    IncompatibleBuilder,
}

#[derive(Debug)]
enum Chunk {
    Raw(Arc<[u8]>),
    Compressed { bytes: Box<[u8]>, len: usize },
}

impl Chunk {
    fn new(bytes: &[u8], compress: bool) -> Self {
        if compress && bytes.len() >= MIN_COMPRESSIBLE_SIZE {
            let compressed = lz4_flex::block::compress(bytes);
            if compressed.len() < bytes.len() {
                return Self::Compressed {
                    bytes: compressed.into_boxed_slice(),
                    len: bytes.len(),
                };
            }
        }
        Self::Raw(Arc::from(bytes))
    }

    fn stored_len(&self) -> usize {
        match self {
            Self::Raw(bytes) => bytes.len(),
            Self::Compressed { bytes, .. } => bytes.len(),
        }
    }

    fn decompress(&self) -> Result<Arc<[u8]>, ContentStoreError> {
        match self {
            Self::Raw(bytes) => Ok(Arc::clone(bytes)),
            Self::Compressed { bytes, len } => {
                let mut output = Vec::new();
                output
                    .try_reserve_exact(*len)
                    .map_err(|_| ContentStoreError::Allocation)?;
                output.resize(*len, 0);
                let written = lz4_flex::block::decompress_into(bytes, &mut output)
                    .map_err(|_| ContentStoreError::InvalidChunk)?;
                if written != *len {
                    return Err(ContentStoreError::InvalidChunk);
                }
                Ok(Arc::from(output.into_boxed_slice()))
            }
        }
    }
}

#[derive(Debug, Clone)]
struct Blob {
    len: usize,
    chunks: Vec<ContentId>,
}

/// Incrementally builds complete content without rehashing earlier bytes.
///
/// The incomplete final chunk remains in a staging buffer until finalized.
#[derive(Debug, Clone)]
pub struct ContentBuilder {
    compress: bool,
    digest: Sha256,
    len: usize,
    chunks: Vec<(ContentId, Arc<Chunk>)>,
    tail: Vec<u8>,
}

impl ContentBuilder {
    fn new(compress: bool) -> Self {
        Self {
            compress,
            digest: Sha256::new(),
            len: 0,
            chunks: Vec::new(),
            tail: Vec::new(),
        }
    }

    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Identity of the complete content appended so far.
    #[must_use]
    pub fn id(&self) -> ContentId {
        ContentId(self.digest.clone().finalize().into())
    }

    /// Appends bytes, compressing each full chunk as it is completed.
    pub fn append(&mut self, mut bytes: &[u8]) {
        self.digest.update(bytes);
        self.len += bytes.len();
        while !bytes.is_empty() {
            let take = bytes.len().min(CHUNK_SIZE - self.tail.len());
            self.tail.extend_from_slice(&bytes[..take]);
            bytes = &bytes[take..];
            if self.tail.len() == CHUNK_SIZE {
                let id = ContentId::of(&self.tail);
                self.chunks
                    .push((id, Arc::new(Chunk::new(&self.tail, self.compress))));
                self.tail.clear();
            }
        }
    }

    /// Reads the complete content currently in the builder.
    ///
    /// # Errors
    ///
    /// Returns an allocation or invalid-chunk error.
    pub fn read(&self) -> Result<Vec<u8>, ContentStoreError> {
        self.read_range(0, usize::MAX)
    }

    /// Reads up to `length` bytes from `offset`, clamping to the content end.
    ///
    /// # Errors
    ///
    /// Returns an allocation or invalid-chunk error.
    pub fn read_range(&self, offset: usize, length: usize) -> Result<Vec<u8>, ContentStoreError> {
        let start = offset.min(self.len);
        let end = offset.saturating_add(length).min(self.len);
        let mut output = Vec::new();
        output
            .try_reserve_exact(end - start)
            .map_err(|_| ContentStoreError::Allocation)?;
        if start == end {
            return Ok(output);
        }
        for index in start / CHUNK_SIZE..=(end - 1) / CHUNK_SIZE {
            let chunk_start = index * CHUNK_SIZE;
            let from = start.saturating_sub(chunk_start);
            let to = end - chunk_start;
            if let Some((_, chunk)) = self.chunks.get(index) {
                let bytes = chunk.decompress()?;
                output.extend_from_slice(
                    bytes
                        .get(from..to.min(bytes.len()))
                        .ok_or(ContentStoreError::InvalidChunk)?,
                );
            } else if index == self.chunks.len() {
                output.extend_from_slice(
                    self.tail
                        .get(from..to.min(self.tail.len()))
                        .ok_or(ContentStoreError::InvalidChunk)?,
                );
            } else {
                return Err(ContentStoreError::InvalidChunk);
            }
        }
        Ok(output)
    }
}

#[derive(Debug, Default)]
struct Cache {
    entries: BTreeMap<ContentId, Arc<[u8]>>,
    order: VecDeque<ContentId>,
}

impl Cache {
    fn get(&mut self, id: ContentId) -> Option<Arc<[u8]>> {
        let value = self.entries.get(&id).cloned()?;
        self.order.retain(|entry| *entry != id);
        self.order.push_back(id);
        Some(value)
    }

    fn insert(&mut self, id: ContentId, bytes: Arc<[u8]>, limit: usize) {
        if limit == 0 {
            return;
        }
        self.order.retain(|entry| *entry != id);
        self.entries.insert(id, bytes);
        self.order.push_back(id);
        while self.order.len() > limit {
            if let Some(oldest) = self.order.pop_front() {
                self.entries.remove(&oldest);
            }
        }
    }
}

/// Stores complete blobs and deduplicates independently addressed chunks.
///
/// Inserted content remains available for the lifetime of the store.
#[derive(Debug)]
pub struct ContentStore {
    config: ContentStoreConfig,
    blobs: BTreeMap<ContentId, Blob>,
    chunks: BTreeMap<ContentId, Arc<Chunk>>,
    stored_bytes: usize,
    cache: Mutex<Cache>,
}

impl Default for ContentStore {
    fn default() -> Self {
        Self::new(ContentStoreConfig::default())
    }
}

impl Clone for ContentStore {
    fn clone(&self) -> Self {
        Self {
            config: self.config,
            blobs: self.blobs.clone(),
            chunks: self.chunks.clone(),
            stored_bytes: self.stored_bytes,
            cache: Mutex::new(Cache::default()),
        }
    }
}

impl ContentStore {
    #[must_use]
    pub fn new(config: ContentStoreConfig) -> Self {
        Self {
            config,
            blobs: BTreeMap::new(),
            chunks: BTreeMap::new(),
            stored_bytes: 0,
            cache: Mutex::new(Cache::default()),
        }
    }

    /// Creates an incremental builder using this store's compression setting.
    #[must_use]
    pub fn builder(&self) -> ContentBuilder {
        ContentBuilder::new(self.config.compress)
    }

    /// Stores completed content from a builder and returns its identity.
    ///
    /// # Errors
    ///
    /// Returns an error if the builder and store use different compression settings.
    pub fn finish(&mut self, builder: &ContentBuilder) -> Result<ContentId, ContentStoreError> {
        if self.config.compress != builder.compress {
            return Err(ContentStoreError::IncompatibleBuilder);
        }
        let id = builder.id();
        if self.blobs.contains_key(&id) {
            return Ok(id);
        }
        let mut chunks =
            Vec::with_capacity(builder.chunks.len() + usize::from(!builder.tail.is_empty()));
        for (chunk_id, chunk) in &builder.chunks {
            self.insert_chunk(*chunk_id, Arc::clone(chunk));
            chunks.push(*chunk_id);
        }
        if !builder.tail.is_empty() {
            let chunk_id = ContentId::of(&builder.tail);
            self.insert_chunk(
                chunk_id,
                Arc::new(Chunk::new(&builder.tail, builder.compress)),
            );
            chunks.push(chunk_id);
        }
        self.blobs.insert(
            id,
            Blob {
                len: builder.len,
                chunks,
            },
        );
        Ok(id)
    }

    fn insert_chunk(&mut self, id: ContentId, chunk: Arc<Chunk>) {
        self.chunks.entry(id).or_insert_with(|| {
            self.stored_bytes += chunk.stored_len();
            chunk
        });
    }

    /// Stores the complete content, returning its SHA-256 identity.
    pub fn insert(&mut self, bytes: &[u8]) -> ContentId {
        let id = ContentId::of(bytes);
        if self.blobs.contains_key(&id) {
            return id;
        }
        let chunks = bytes
            .chunks(CHUNK_SIZE)
            .map(|bytes| {
                let chunk_id = ContentId::of(bytes);
                self.chunks.entry(chunk_id).or_insert_with(|| {
                    let chunk = Chunk::new(bytes, self.config.compress);
                    self.stored_bytes += chunk.stored_len();
                    Arc::new(chunk)
                });
                chunk_id
            })
            .collect();
        self.blobs.insert(
            id,
            Blob {
                len: bytes.len(),
                chunks,
            },
        );
        id
    }

    #[must_use]
    pub fn contains(&self, id: ContentId) -> bool {
        self.blobs.contains_key(&id)
    }

    #[must_use]
    pub fn len(&self, id: ContentId) -> Option<usize> {
        self.blobs.get(&id).map(|blob| blob.len)
    }

    /// Number of unique stored chunks.
    #[must_use]
    pub fn chunk_count(&self) -> usize {
        self.chunks.len()
    }

    /// Stored chunk payload bytes, excluding metadata and cache.
    #[must_use]
    pub const fn stored_bytes(&self) -> usize {
        self.stored_bytes
    }

    /// Reads the complete content, or returns `None` for an unknown identity.
    ///
    /// # Errors
    ///
    /// Returns an allocation or invalid-chunk error.
    pub fn read(&self, id: ContentId) -> Result<Option<Vec<u8>>, ContentStoreError> {
        self.read_range(id, 0, usize::MAX)
    }

    /// Reads up to `length` bytes from `offset`, clamping to the content end.
    ///
    /// # Errors
    ///
    /// Returns an allocation or invalid-chunk error.
    pub fn read_range(
        &self,
        id: ContentId,
        offset: usize,
        length: usize,
    ) -> Result<Option<Vec<u8>>, ContentStoreError> {
        let Some(blob) = self.blobs.get(&id) else {
            return Ok(None);
        };
        let start = offset.min(blob.len);
        let end = offset.saturating_add(length).min(blob.len);
        let mut output = Vec::new();
        output
            .try_reserve_exact(end - start)
            .map_err(|_| ContentStoreError::Allocation)?;
        if start == end {
            return Ok(Some(output));
        }
        let first = start / CHUNK_SIZE;
        let last = (end - 1) / CHUNK_SIZE;
        for index in first..=last {
            let chunk_id = *blob
                .chunks
                .get(index)
                .ok_or(ContentStoreError::InvalidChunk)?;
            let chunk = self.read_chunk(chunk_id)?;
            let chunk_start = index * CHUNK_SIZE;
            let from = start.saturating_sub(chunk_start);
            let to = (end - chunk_start).min(chunk.len());
            output.extend_from_slice(chunk.get(from..to).ok_or(ContentStoreError::InvalidChunk)?);
        }
        Ok(Some(output))
    }

    fn read_chunk(&self, id: ContentId) -> Result<Arc<[u8]>, ContentStoreError> {
        let chunk = self
            .chunks
            .get(&id)
            .ok_or(ContentStoreError::InvalidChunk)?;
        if let Chunk::Raw(bytes) = chunk.as_ref() {
            return Ok(Arc::clone(bytes));
        }
        let mut cache = self
            .cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(bytes) = cache.get(id) {
            return Ok(bytes);
        }
        drop(cache);
        let bytes = chunk.decompress()?;
        self.cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(id, Arc::clone(&bytes), self.config.cached_chunks);
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn incremental_builder_preserves_bytes_and_identity_across_chunk_boundaries() {
        let mut store = ContentStore::default();
        let mut builder = store.builder();
        assert!(builder.is_empty());
        let mut expected = Vec::new();
        for index in 0..1_024 {
            let block = vec![u8::try_from(index % 251).unwrap(); 256];
            builder.append(&block);
            expected.extend_from_slice(&block);
        }
        assert_eq!(builder.len(), expected.len());
        assert_eq!(builder.id(), ContentId::of(&expected));
        assert_eq!(builder.read().unwrap(), expected);
        assert_eq!(
            builder.read_range(CHUNK_SIZE - 3, 10).unwrap(),
            expected[CHUNK_SIZE - 3..CHUNK_SIZE + 7]
        );
        assert_eq!(builder.read_range(usize::MAX, 1).unwrap(), Vec::<u8>::new());
        let id = store.finish(&builder).unwrap();
        assert_eq!(store.read(id).unwrap(), Some(expected));
        assert_eq!(store.finish(&builder).unwrap(), id);
    }

    #[test]
    fn builder_clones_and_incompatible_stores_do_not_lose_content() {
        let mut store = ContentStore::default();
        let mut builder = store.builder();
        builder.append(&vec![b'a'; CHUNK_SIZE + 2]);
        let original_id = builder.id();
        let mut cloned = builder.clone();
        cloned.append(b"extra");
        assert_eq!(builder.id(), original_id);
        assert_ne!(cloned.id(), original_id);
        let mut raw = ContentStore::new(ContentStoreConfig {
            compress: false,
            cached_chunks: 0,
        });
        assert!(matches!(
            raw.finish(&builder),
            Err(ContentStoreError::IncompatibleBuilder)
        ));
        let id = store.finish(&builder).unwrap();
        assert_eq!(store.read(id).unwrap(), Some(builder.read().unwrap()));
        assert!(cloned.read().unwrap().ends_with(b"extra"));
    }

    #[test]
    fn compresses_and_deduplicates_chunks_across_distinct_blobs() {
        let mut store = ContentStore::default();
        let mut first = vec![b'a'; CHUNK_SIZE];
        first.extend_from_slice(b"first tail");
        let mut second = vec![b'a'; CHUNK_SIZE];
        second.extend_from_slice(b"second tail");
        let first_id = store.insert(&first);
        let second_id = store.insert(&second);

        assert_ne!(first_id, second_id);
        assert_eq!(store.chunk_count(), 3);
        assert!(store.stored_bytes() < CHUNK_SIZE);
        let stored_bytes = store.stored_bytes();
        assert_eq!(store.insert(&first), first_id);
        assert_eq!(store.stored_bytes(), stored_bytes);
        assert_eq!(store.read(first_id).unwrap(), Some(first));
        assert_eq!(store.read(second_id).unwrap(), Some(second));
    }

    #[test]
    fn supports_partial_reads_empty_content_and_missing_ids() {
        let mut store = ContentStore::default();
        let mut bytes = vec![b'a'; CHUNK_SIZE];
        bytes.extend_from_slice(b"tail");
        let id = store.insert(&bytes);
        let empty = store.insert(b"");
        let missing = ContentId::of(b"not stored");

        assert_eq!(store.len(id), Some(bytes.len()));
        assert_eq!(
            store.read_range(id, CHUNK_SIZE - 2, 5).unwrap(),
            Some(b"aatai".to_vec())
        );
        assert_eq!(store.read_range(id, usize::MAX, 10).unwrap(), Some(vec![]));
        assert_eq!(
            store.read_range(id, CHUNK_SIZE, usize::MAX).unwrap(),
            Some(b"tail".to_vec())
        );
        assert_eq!(store.read(empty).unwrap(), Some(vec![]));
        assert_eq!(store.read(missing).unwrap(), None);
        assert!(!store.contains(missing));
    }

    #[test]
    fn raw_and_compressed_modes_preserve_all_bytes() {
        let bytes = vec![b'x'; CHUNK_SIZE + 31];
        let mut raw = ContentStore::new(ContentStoreConfig {
            compress: false,
            cached_chunks: 0,
        });
        let raw_id = raw.insert(&bytes);
        assert_eq!(raw.stored_bytes(), bytes.len());
        assert_eq!(raw.read(raw_id).unwrap(), Some(bytes.clone()));

        let mut compressed = ContentStore::default();
        let compressed_id = compressed.insert(&bytes);
        assert_eq!(raw_id, compressed_id);
        assert!(compressed.stored_bytes() < bytes.len());
        assert_eq!(compressed.read(compressed_id).unwrap(), Some(bytes));

        let small_id = compressed.insert(&[7; MIN_COMPRESSIBLE_SIZE - 1]);
        assert!(matches!(
            compressed.chunks[&small_id].as_ref(),
            Chunk::Raw(_)
        ));

        let mut state = 0x1234_5678_u32;
        let incompressible = (0..CHUNK_SIZE)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                state.to_le_bytes()[0]
            })
            .collect::<Vec<_>>();
        let incompressible_id = compressed.insert(&incompressible);
        assert!(matches!(
            compressed.chunks[&incompressible_id].as_ref(),
            Chunk::Raw(_)
        ));
        assert_eq!(
            compressed.read(incompressible_id).unwrap(),
            Some(incompressible)
        );
    }

    #[test]
    fn cache_is_bounded_and_store_clones_are_independent() {
        let mut store = ContentStore::new(ContentStoreConfig {
            compress: true,
            cached_chunks: 1,
        });
        let mut bytes = vec![b'a'; CHUNK_SIZE];
        bytes.extend(vec![b'b'; CHUNK_SIZE]);
        let id = store.insert(&bytes);
        assert_eq!(store.read(id).unwrap(), Some(bytes.clone()));
        assert_eq!(store.cache.lock().unwrap().entries.len(), 1);
        let mut cloned = store.clone();
        assert!(cloned.cache.lock().unwrap().entries.is_empty());
        let extra = cloned.insert(b"clone-only");
        assert!(!store.contains(extra));
        assert_eq!(cloned.read(id).unwrap(), Some(bytes));
    }

    #[test]
    fn cache_evicts_the_least_recently_used_chunk() {
        let mut store = ContentStore::new(ContentStoreConfig {
            compress: true,
            cached_chunks: 2,
        });
        let first = store.insert(&vec![b'a'; CHUNK_SIZE]);
        let second = store.insert(&vec![b'b'; CHUNK_SIZE]);
        let third = store.insert(&vec![b'c'; CHUNK_SIZE]);
        store.read(first).unwrap();
        store.read(second).unwrap();
        store.read(first).unwrap();
        store.read(third).unwrap();
        let cache = store.cache.lock().unwrap();
        assert!(cache.entries.contains_key(&first));
        assert!(!cache.entries.contains_key(&second));
        assert!(cache.entries.contains_key(&third));
    }

    #[test]
    fn store_is_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<ContentStore>();
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn concurrent_reads_share_the_bounded_cache() {
        let mut store = ContentStore::default();
        let bytes = vec![b'x'; CHUNK_SIZE * 2 + 5];
        let id = store.insert(&bytes);
        std::thread::scope(|scope| {
            for _ in 0..4 {
                let store = &store;
                let bytes = &bytes;
                scope.spawn(move || {
                    for _ in 0..4 {
                        assert_eq!(store.read(id).unwrap().as_ref(), Some(bytes));
                    }
                });
            }
        });
        assert!(store.cache.lock().unwrap().entries.len() <= store.config.cached_chunks);
    }
}
