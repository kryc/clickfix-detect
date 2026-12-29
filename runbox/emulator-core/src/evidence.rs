//! Compressed evidence storage with a logical-byte budget.

use crate::content::{ContentId, ContentStore, ContentStoreConfig, ContentStoreError};
use crate::memory::MemoryBudget;
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
#[error("evidence budget exhausted")]
pub struct EvidenceBudgetExhausted;

/// Retains complete evidence items until their logical-byte budget is full.
///
/// The item that fills or exceeds the budget is retained in full. Callers must
/// stop collecting evidence when [`Self::is_exhausted`] becomes true. Each
/// retained item counts independently, even when its chunks are deduplicated.
#[derive(Debug, Clone)]
pub struct EvidenceStore {
    content: ContentStore,
    budget: usize,
    logical_bytes: usize,
}

impl EvidenceStore {
    #[must_use]
    pub fn new(budget: usize, config: ContentStoreConfig) -> Self {
        Self {
            content: ContentStore::new(config),
            budget,
            logical_bytes: 0,
        }
    }

    #[must_use]
    pub const fn budget(&self) -> usize {
        self.budget
    }

    #[must_use]
    pub const fn logical_bytes(&self) -> usize {
        self.logical_bytes
    }

    /// Stored chunk payload bytes, excluding metadata and cache.
    #[must_use]
    pub const fn stored_bytes(&self) -> usize {
        self.content.stored_bytes()
    }

    #[must_use]
    pub const fn is_exhausted(&self) -> bool {
        self.logical_bytes >= self.budget
    }

    /// Retains one complete item and returns its content identity.
    ///
    /// # Errors
    ///
    /// Returns [`EvidenceBudgetExhausted`] if the budget was already full.
    pub fn retain(&mut self, bytes: &[u8]) -> Result<ContentId, EvidenceBudgetExhausted> {
        if self.is_exhausted() {
            return Err(EvidenceBudgetExhausted);
        }
        let id = self.content.insert(bytes);
        self.logical_bytes = self.logical_bytes.saturating_add(bytes.len());
        Ok(id)
    }

    /// Reads a complete retained item, or `None` for an unknown identity.
    ///
    /// # Errors
    ///
    /// Returns an allocation or invalid-chunk error.
    pub fn read(&self, id: ContentId) -> Result<Option<Vec<u8>>, ContentStoreError> {
        self.content.read(id)
    }

    /// Reads a range of a retained item, or `None` for an unknown identity.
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
        self.content.read_range(id, offset, length)
    }

    pub(crate) fn read_range_with_budget(
        &self,
        id: ContentId,
        offset: usize,
        length: usize,
        budget: &MemoryBudget,
    ) -> Result<Option<Vec<u8>>, ContentStoreError> {
        self.content
            .read_range_with_budget(id, offset, length, Some(budget))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::content::CHUNK_SIZE;

    #[test]
    fn retains_the_complete_item_that_exceeds_the_budget() {
        let mut store = EvidenceStore::new(4, ContentStoreConfig::default());
        let first = store.retain(b"abc").unwrap();
        let second = store.retain(b"defgh").unwrap();

        assert_eq!(store.budget(), 4);
        assert_eq!(store.logical_bytes(), 8);
        assert!(store.is_exhausted());
        assert_eq!(store.read(first).unwrap(), Some(b"abc".to_vec()));
        assert_eq!(store.read(second).unwrap(), Some(b"defgh".to_vec()));
        assert_eq!(
            store.read_range(second, 1, 3).unwrap(),
            Some(b"efg".to_vec())
        );
        assert_eq!(store.retain(b"later"), Err(EvidenceBudgetExhausted));
    }

    #[test]
    fn exact_and_zero_budgets_are_exhausted() {
        let mut exact = EvidenceStore::new(3, ContentStoreConfig::default());
        let id = exact.retain(b"abc").unwrap();
        assert!(exact.is_exhausted());
        assert_eq!(exact.retain(b""), Err(EvidenceBudgetExhausted));
        assert_eq!(exact.read(id).unwrap(), Some(b"abc".to_vec()));

        let mut zero = EvidenceStore::new(0, ContentStoreConfig::default());
        assert!(zero.is_exhausted());
        assert_eq!(zero.retain(b"x"), Err(EvidenceBudgetExhausted));
    }

    #[test]
    fn logical_budget_counts_each_item_despite_compressed_deduplication() {
        let bytes = vec![b'x'; CHUNK_SIZE];
        let mut store = EvidenceStore::new(CHUNK_SIZE * 2, ContentStoreConfig::default());
        let first = store.retain(&bytes).unwrap();
        let stored_bytes = store.content.stored_bytes();
        let second = store.retain(&bytes).unwrap();

        assert_eq!(first, second);
        assert!(stored_bytes < CHUNK_SIZE);
        assert_eq!(store.content.stored_bytes(), stored_bytes);
        assert_eq!(store.logical_bytes(), CHUNK_SIZE * 2);
        assert!(store.is_exhausted());
        assert_eq!(store.read(first).unwrap(), Some(bytes));
    }

    #[test]
    fn clones_and_unknown_reads_are_independent() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<EvidenceStore>();

        let mut original = EvidenceStore::new(10, ContentStoreConfig::default());
        let mut cloned = original.clone();
        let id = cloned.retain(b"abc").unwrap();
        assert_eq!(original.read(id).unwrap(), None);
        assert_eq!(original.logical_bytes(), 0);
        assert_eq!(cloned.read(id).unwrap(), Some(b"abc".to_vec()));
        assert_eq!(original.retain(b"abcd").unwrap(), ContentId::of(b"abcd"));
        assert_eq!(cloned.logical_bytes(), 3);
    }
}
