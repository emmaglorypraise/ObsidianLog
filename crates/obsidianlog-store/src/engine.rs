//! The archive engine: the end-to-end pipeline over any [`StorageBackend`].
//!
//! [`ArchiveEngine::ingest_batch`] takes a batch of parsed records and runs it
//! through the full pipeline — chunk by time window, compress, encrypt, hash-
//! chain, index, and persist — acknowledging only once every write is durable.
//!
//! ## Serialization
//!
//! Each chunk's `prev_hash` and nonce derive from its service's current chain
//! head and sequence number, so two writers for the *same* service must not
//! interleave (that would fork the chain). Each chunk is also sealed under its
//! own random-salt subkey (ADR-0016), so even when a sequence number *is*
//! repeated — a failed manifest write, a restored backup — no `(key, nonce)`
//! pair is reused. A batch
//! therefore holds the **per-service async lock** of every service it touches for
//! its whole duration. Each window's chunk+index archive is built serially (so
//! the hash chain links in order), but the archives are **uploaded concurrently**
//! (bounded fan-out); the shared `manifest.json` is advanced **once per batch**
//! (ADR-0008): under a separate **global lock** the engine re-reads the manifest,
//! overlays the batch's per-service deltas, and writes it once — so concurrent
//! batches for *different* services can't clobber each other. Different services
//! run in parallel; a single service is strictly serialized (ADR-0003).

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex as StdMutex};

use chrono::{DateTime, Utc};
use futures_util::stream::{self, StreamExt};
use tokio::sync::Mutex as AsyncMutex;

use obsidianlog_core::backend::StorageBackend;
use obsidianlog_core::chunk::{Chunk, ChunkHeader, ChunkRef};
use obsidianlog_core::error::{Error, Result};
use obsidianlog_core::index::ServiceWindowIndex;
use obsidianlog_core::manifest::{Manifest, ManifestServiceChain};
use obsidianlog_core::record::{LogBatch, LogRecord};
use obsidianlog_core::types::GENESIS;

use obsidianlog_core::checkpoint::{Checkpoint, CheckpointHead};

use crate::chain::{
    ArchiveMismatch, ChainBreak, ChainBreakKind, NonceKey, VerifiedChain, VerifyFailure,
    check_against_checkpoint, compute_chunk_hash, find_nonce_reuse, reconcile_listing,
    verify_chain,
};
use crate::chunking::{DEFAULT_WINDOW_SECS, chunk_batch, window_bounds};
use crate::compress::{DEFAULT_LEVEL, compress, decompress};
use crate::encrypt::{EncryptionKey, decrypt_chunk, derive_nonce, encrypt_chunk, generate_salt};
use crate::index::{IndexQuery, build_index, might_match, record_matches};

/// Max archives uploaded concurrently per batch (bounds fan-out to the backend).
const MAX_CONCURRENT_UPLOADS: usize = 8;

/// Ties the storage pipeline together over a [`StorageBackend`].
pub struct ArchiveEngine<B: StorageBackend> {
    backend: B,
    key: EncryptionKey,
    bucket: String,
    window_secs: u64,
    compression_level: i32,
    /// One async lock per service, serializing that service's writers.
    service_locks: StdMutex<HashMap<String, Arc<AsyncMutex<()>>>>,
    /// Serializes the manifest read-modify-write across all services.
    manifest_lock: AsyncMutex<()>,
}

impl<B: StorageBackend> ArchiveEngine<B> {
    /// Create an engine over `backend`, encrypting with `key`, writing under
    /// `bucket`. Uses the default time window and compression level.
    pub fn new(backend: B, key: EncryptionKey, bucket: impl Into<String>) -> Self {
        Self {
            backend,
            key,
            bucket: bucket.into(),
            window_secs: DEFAULT_WINDOW_SECS,
            compression_level: DEFAULT_LEVEL,
            service_locks: StdMutex::new(HashMap::new()),
            manifest_lock: AsyncMutex::new(()),
        }
    }

    /// Override the chunk time-window length (seconds).
    pub fn with_window_secs(mut self, window_secs: u64) -> Self {
        self.window_secs = window_secs;
        self
    }

    /// Override the zstd compression level.
    pub fn with_compression_level(mut self, level: i32) -> Self {
        self.compression_level = level;
        self
    }

    /// Borrow the underlying backend.
    pub fn backend(&self) -> &B {
        &self.backend
    }

    /// Ingest a batch: group into `(service, window)` buckets, archive each, and
    /// advance the manifest **once** for the whole batch. Per-service serialized;
    /// returns only after every write (including the manifest) is durable.
    pub async fn ingest_batch(&self, batch: LogBatch) -> Result<()> {
        let buckets = chunk_batch(&batch, self.window_secs);
        if buckets.is_empty() {
            return Ok(());
        }

        // Hold each touched service's lock for the whole batch so its chain can't
        // fork and its nonces can't be reused (ADR-0003). Sorted acquisition
        // order avoids deadlock between batches with overlapping services.
        let services: BTreeSet<String> = buckets.iter().map(|b| b.service.clone()).collect();
        let mut _guards = Vec::with_capacity(services.len());
        for service in &services {
            _guards.push(self.service_lock(service).lock_owned().await);
        }

        // Every touched service must have a durably-assigned, globally-unique
        // service_id *before* any nonce is derived below (ADR-0009) — this is
        // what makes cross-service nonce uniqueness unconditional rather than a
        // hash collision away. Reuses this same read as the chain-head/sequence
        // seed, so the common case (no new services) costs nothing extra.
        let seed = self.ensure_service_ids(&services).await?;
        let mut heads: HashMap<String, ([u8; 32], u64)> = HashMap::new();
        let mut new_refs: HashMap<String, Vec<ChunkRef>> = HashMap::new();
        let mut archives: Vec<(Chunk, ServiceWindowIndex)> = Vec::with_capacity(buckets.len());

        for bucket in buckets {
            // `ensure_service_ids` guarantees every touched service is already
            // present in `seed`, with its permanent service_id.
            let service_id = seed.services[&bucket.service].service_id;
            let (prev_hash, sequence) = match heads.get(&bucket.service) {
                Some(&head) => head,
                None => match seed.services.get(&bucket.service) {
                    Some(chain) => (chain.head_hash, chain.next_sequence),
                    None => (GENESIS, 0),
                },
            };

            // Serialize + compress, derive the nonce and this chunk's own
            // subkey, and encrypt. The fresh salt makes the effective
            // (key, nonce) pair unique even if `sequence` has been rolled back
            // by a failed manifest write or a restore (ADR-0016).
            let plaintext = serde_json::to_vec(&bucket.records)?;
            let uncompressed_len = plaintext.len() as u64;
            let compressed = compress(&plaintext, self.compression_level)?;
            let nonce = derive_nonce(service_id, sequence);
            let key_salt = generate_salt()?;
            let chunk_key = self.key.derive_chunk_key(&key_salt)?;
            let ciphertext = encrypt_chunk(&chunk_key, nonce, &compressed)?;

            // Assemble + hash the chunk (prev_hash = this service's current head).
            let created_at = bucket
                .records
                .iter()
                .map(|r| r.timestamp)
                .max()
                .expect("chunk_batch never yields an empty bucket");
            let chunk = Chunk {
                header: ChunkHeader {
                    service: bucket.service.clone(),
                    time_window: bucket.window.clone(),
                    sequence,
                    prev_hash,
                    nonce,
                    key_salt: Some(key_salt),
                    created_at,
                    record_count: bucket.records.len() as u32,
                    uncompressed_len,
                },
                ciphertext,
            };
            let hash = compute_chunk_hash(&chunk);
            let chunk_ref = chunk.chunk_ref();
            let index = build_index(chunk_ref.clone(), &bucket.records);

            heads.insert(bucket.service.clone(), (hash, sequence + 1));
            new_refs.entry(bucket.service).or_default().push(chunk_ref);
            archives.push((chunk, index));
        }

        // Upload the batch's archives concurrently (bounded fan-out). Each
        // archive's chain links are already baked in, so upload order doesn't
        // matter; the manifest is advanced only after every upload is durable.
        // Each future *owns* its (chunk, index), so it borrows nothing from the
        // collection — only `self.backend` — which avoids a higher-ranked
        // lifetime bound the combinator can't satisfy for borrowed items.
        let uploads: Vec<Result<()>> =
            stream::iter(archives.into_iter().map(|(chunk, index)| async move {
                self.backend.put_archive(&chunk, &index).await
            }))
            .buffer_unordered(MAX_CONCURRENT_UPLOADS)
            .collect()
            .await;
        for upload in uploads {
            upload?;
        }

        // One manifest write for the whole batch: under the global lock, re-read
        // (so concurrent batches for other services aren't lost), overlay this
        // batch's per-service deltas, and write once. Ack follows durability.
        let _manifest_guard = self.manifest_lock.lock().await;
        let mut manifest = self.read_manifest_or_default().await?;
        for (service, (head, next_sequence)) in heads {
            let refs = new_refs.remove(&service).unwrap_or_default();
            // `ensure_service_ids` already durably registered every touched
            // service earlier in this call, so this normally just finds the
            // existing entry; the fallback keeps its already-assigned id.
            let service_id = seed.services[&service].service_id;
            let chain = manifest
                .services
                .entry(service.clone())
                .or_insert_with(|| ManifestServiceChain::new(&service, service_id));
            chain.head_hash = head;
            chain.next_sequence = next_sequence;
            chain.chunks.extend(refs);
        }
        self.backend.write_manifest(&manifest).await?;
        Ok(())
    }

    /// Read, decrypt, and decompress the records of one `(service, window,
    /// sequence)` chunk.
    pub async fn read_records(
        &self,
        service: &str,
        window: &str,
        sequence: u64,
    ) -> Result<Vec<LogRecord>> {
        let chunk = self.backend.get_chunk(service, window, sequence).await?;
        // Chunks written before ADR-0016 carry no salt and were sealed
        // directly under the master key.
        let compressed = match &chunk.header.key_salt {
            Some(salt) => decrypt_chunk(
                &self.key.derive_chunk_key(salt)?,
                chunk.header.nonce,
                &chunk.ciphertext,
            )?,
            None => decrypt_chunk(&self.key, chunk.header.nonce, &chunk.ciphertext)?,
        };
        let plaintext = decompress(&compressed)?;
        Ok(serde_json::from_slice(&plaintext)?)
    }

    /// Fetch all of a service's chunks in chain (sequence) order.
    pub async fn service_chunks(&self, service: &str) -> Result<Vec<Chunk>> {
        let refs = self.backend.list_chunks(service, None).await?;
        let mut chunks = Vec::with_capacity(refs.len());
        for chunk_ref in refs {
            chunks.push(
                self.backend
                    .get_chunk(service, &chunk_ref.window, chunk_ref.sequence)
                    .await?,
            );
        }
        Ok(chunks)
    }

    /// Run an index-first query: from the manifest, select `(service, window)`
    /// candidates by time range and service; load only their
    /// [`ServiceWindowIndex`]es and prefilter with [`might_match`]; fetch and
    /// decrypt only the surviving chunks; then apply the exact per-record
    /// filter. Returns matching records in chunk-fetch order (not globally
    /// time-sorted).
    pub async fn query(&self, query: &IndexQuery) -> Result<Vec<LogRecord>> {
        let manifest = self.read_manifest_or_default().await?;

        // 1 & 2: candidate windows from the manifest, by service + time overlap.
        let mut candidates = Vec::new();
        for (service, chain) in &manifest.services {
            if query.service.as_deref().is_some_and(|s| s != service) {
                continue;
            }
            for chunk_ref in &chain.chunks {
                if self.window_might_overlap(&chunk_ref.window, query.since, query.until) {
                    candidates.push(chunk_ref.clone());
                }
            }
        }

        // 3. Load only the candidates' indexes; prefilter.
        let mut surviving = Vec::with_capacity(candidates.len());
        for chunk_ref in candidates {
            let index = self
                .backend
                .get_index(&chunk_ref.service, &chunk_ref.window, chunk_ref.sequence)
                .await?;
            if might_match(&index, query) {
                surviving.push(chunk_ref);
            }
        }

        // 4. Fetch and decrypt only the surviving chunks.
        let mut records = Vec::new();
        for chunk_ref in &surviving {
            records.extend(
                self.read_records(&chunk_ref.service, &chunk_ref.window, chunk_ref.sequence)
                    .await?,
            );
        }

        // 5. Exact per-record filter.
        records.retain(|r| record_matches(r, query));
        Ok(records)
    }

    /// Conservative time-overlap check for candidate selection: `false` only
    /// when the window's `[start, start + window_secs)` span provably can't
    /// overlap `[since, until]`. An unparseable window label is never excluded.
    fn window_might_overlap(
        &self,
        window: &str,
        since: Option<DateTime<Utc>>,
        until: Option<DateTime<Utc>>,
    ) -> bool {
        let Some((start, end)) = window_bounds(window, self.window_secs) else {
            return true;
        };
        if since.is_some_and(|s| end <= s) {
            return false;
        }
        if until.is_some_and(|u| start > u) {
            return false;
        }
        true
    }

    /// Verify one service's hash chain against the manifest: fetch every chunk
    /// the manifest records for `service` (in chain order, from genesis),
    /// structurally verify it (sequence monotonicity + `prev_hash` links, via
    /// [`verify_chain`]), then confirm the computed head matches the
    /// manifest's recorded head hash — the one thing nothing within the chain
    /// itself commits to.
    ///
    /// It then reconciles the backend's own listing with the manifest
    /// (ADR-0017): a sequence claimed by more than one stored chunk, a stored
    /// chunk the manifest doesn't list, or chunks stored for a service the
    /// manifest doesn't know all fail, as does a (key, nonce) pair reused
    /// within the service.
    ///
    /// The chain is defined entirely over encrypted bytes, so this never
    /// decrypts and doesn't need the archive's encryption key. Returns the
    /// number of chunks verified. A chunk the manifest references but storage
    /// can't produce is reported as [`ChainBreakKind::Missing`] at its
    /// manifest position — the first break found is returned.
    pub async fn verify_service(&self, service: &str) -> Result<usize> {
        Ok(self.verify_service_detailed(service).await?.chunks)
    }

    /// [`Self::verify_service`], keeping the failure's structured detail
    /// (break kind, position, sequence) and the verified head hash.
    pub async fn verify_service_detailed(
        &self,
        service: &str,
    ) -> std::result::Result<VerifiedChain, VerifyFailure> {
        self.verify_service_with(service, None).await
    }

    /// [`Self::verify_service_detailed`], then also check the service against
    /// the head `checkpoint` recorded for it, if any (ADR-0018). Fails with
    /// [`ArchiveMismatch::BehindCheckpoint`] if the chain got shorter, or
    /// [`ArchiveMismatch::DivergesFromCheckpoint`] if it was rewritten.
    ///
    /// The caller is responsible for checking that `checkpoint.bucket` is
    /// this archive's bucket.
    pub async fn verify_service_against(
        &self,
        service: &str,
        checkpoint: &Checkpoint,
    ) -> std::result::Result<VerifiedChain, VerifyFailure> {
        self.verify_service_with(service, Some(checkpoint)).await
    }

    async fn verify_service_with(
        &self,
        service: &str,
        checkpoint: Option<&Checkpoint>,
    ) -> std::result::Result<VerifiedChain, VerifyFailure> {
        let manifest = self.read_manifest_or_default().await?;
        let recorded = checkpoint.and_then(|c| c.services.get(service));
        let (verified, keys) = self.verify_service_in(&manifest, service, recorded).await?;
        if let Some(((_, sequence), (other_service, other_sequence))) = find_nonce_reuse(&keys) {
            return Err(ArchiveMismatch::NonceReuse {
                sequence,
                other_service,
                other_sequence,
            }
            .into());
        }
        Ok(verified)
    }

    /// Every per-service check of [`Self::verify_service`] against an
    /// already-read `manifest`, returning the verified chain and each
    /// verified chunk's `(service, sequence, (key, nonce))` for the nonce
    /// check, which [`Self::verify_all`] runs across the whole archive.
    /// `recorded` is the service's head in a saved checkpoint, if any.
    #[allow(clippy::type_complexity)]
    async fn verify_service_in(
        &self,
        manifest: &Manifest,
        service: &str,
        recorded: Option<&CheckpointHead>,
    ) -> std::result::Result<(VerifiedChain, Vec<(String, u64, NonceKey)>), VerifyFailure> {
        let stored = self.backend.list_chunks(service, None).await?;
        let Some(chain) = manifest.services.get(service) else {
            if stored.is_empty() {
                if let Some(recorded) = recorded {
                    check_against_checkpoint(&[], recorded)?;
                }
                let empty = VerifiedChain {
                    chunks: 0,
                    head_hash: None,
                };
                return Ok((empty, Vec::new()));
            }
            return Err(ArchiveMismatch::UnknownService {
                count: stored.len(),
            }
            .into());
        };

        let mut chunks = Vec::with_capacity(chain.chunks.len());
        for (position, chunk_ref) in chain.chunks.iter().enumerate() {
            let chunk = match self
                .backend
                .get_chunk(service, &chunk_ref.window, chunk_ref.sequence)
                .await
            {
                Ok(chunk) => chunk,
                Err(Error::NotFound(_)) => {
                    return Err(ChainBreak {
                        position,
                        sequence: chunk_ref.sequence,
                        kind: ChainBreakKind::Missing,
                    }
                    .into());
                }
                Err(e) => return Err(e.into()),
            };
            chunks.push(chunk);
        }

        verify_chain(&chunks)?;

        let mut head_hash = None;
        if let Some(last) = chunks.last() {
            let hash = compute_chunk_hash(last);
            if hash != chain.head_hash {
                return Err(ChainBreak {
                    position: chunks.len() - 1,
                    sequence: last.header.sequence,
                    kind: ChainBreakKind::HeadMismatch,
                }
                .into());
            }
            head_hash = Some(hash);
        }

        reconcile_listing(&chain.chunks, &stored)?;

        if let Some(recorded) = recorded {
            check_against_checkpoint(&chunks, recorded)?;
        }

        let keys = chunks
            .iter()
            .map(|c| {
                (
                    service.to_string(),
                    c.header.sequence,
                    (c.header.key_salt, c.header.nonce),
                )
            })
            .collect();
        let verified = VerifiedChain {
            chunks: chunks.len(),
            head_hash,
        };
        Ok((verified, keys))
    }

    /// Verify every service in the manifest, plus any service the backend
    /// stores chunks for that the manifest has lost (ADR-0017). Returns
    /// `(service, result)` pairs sorted by service name; every service is
    /// checked even if an earlier one fails, so a single run surfaces every
    /// broken chain.
    ///
    /// Also checks the whole archive for a reused (key, nonce) pair. The first
    /// reuse found fails both services involved (or the one service, if both
    /// chunks belong to it), unless they already failed for another reason.
    pub async fn verify_all(&self) -> Result<Vec<(String, Result<usize>)>> {
        Ok(self
            .verify_all_detailed()
            .await?
            .into_iter()
            .map(|(service, result)| (service, result.map(|v| v.chunks).map_err(Error::from)))
            .collect())
    }

    /// [`Self::verify_all`], keeping each failure's structured detail and
    /// each verified chain's head hash. The outer `Err` means verification
    /// couldn't start (the manifest or the backend's service list couldn't
    /// be read).
    #[allow(clippy::type_complexity)]
    pub async fn verify_all_detailed(
        &self,
    ) -> Result<Vec<(String, std::result::Result<VerifiedChain, VerifyFailure>)>> {
        self.verify_all_with(None).await
    }

    /// [`Self::verify_all_detailed`], then also check every service against
    /// the head `checkpoint` recorded for it (ADR-0018). A service in the
    /// checkpoint that has since disappeared entirely is reported as
    /// [`ArchiveMismatch::BehindCheckpoint`]; services the checkpoint doesn't
    /// mention are verified as usual.
    ///
    /// The caller is responsible for checking that `checkpoint.bucket` is
    /// this archive's bucket.
    #[allow(clippy::type_complexity)]
    pub async fn verify_all_against(
        &self,
        checkpoint: &Checkpoint,
    ) -> Result<Vec<(String, std::result::Result<VerifiedChain, VerifyFailure>)>> {
        self.verify_all_with(Some(checkpoint)).await
    }

    #[allow(clippy::type_complexity)]
    async fn verify_all_with(
        &self,
        checkpoint: Option<&Checkpoint>,
    ) -> Result<Vec<(String, std::result::Result<VerifiedChain, VerifyFailure>)>> {
        let manifest = self.read_manifest_or_default().await?;
        let mut services: BTreeSet<String> = manifest.services.keys().cloned().collect();
        services.extend(self.backend.list_services().await?);
        if let Some(checkpoint) = checkpoint {
            services.extend(checkpoint.services.keys().cloned());
        }

        let mut results = Vec::with_capacity(services.len());
        let mut seen = Vec::new();
        for service in services {
            let recorded = checkpoint.and_then(|c| c.services.get(&service));
            let result = match self.verify_service_in(&manifest, &service, recorded).await {
                Ok((verified, keys)) => {
                    seen.extend(keys);
                    Ok(verified)
                }
                Err(e) => Err(e),
            };
            results.push((service, result));
        }

        if let Some(((service, sequence), (other_service, other_sequence))) =
            find_nonce_reuse(&seen)
        {
            for (name, result) in &mut results {
                if result.is_err() {
                    continue;
                }
                let mismatch = if *name == service {
                    ArchiveMismatch::NonceReuse {
                        sequence,
                        other_service: other_service.clone(),
                        other_sequence,
                    }
                } else if *name == other_service {
                    ArchiveMismatch::NonceReuse {
                        sequence: other_sequence,
                        other_service: service.clone(),
                        other_sequence: sequence,
                    }
                } else {
                    continue;
                };
                *result = Err(mismatch.into());
            }
        }
        Ok(results)
    }

    async fn read_manifest_or_default(&self) -> Result<Manifest> {
        match self.backend.read_manifest().await {
            Ok(manifest) => Ok(manifest),
            Err(Error::NotFound(_)) => Ok(Manifest::new(&self.bucket)),
            Err(e) => Err(e),
        }
    }

    /// Ensure every service in `services` has a durably-assigned, permanent
    /// `service_id` in the manifest, then return that manifest (also usable as
    /// the chain-head/sequence seed for the caller — avoids a second read).
    ///
    /// The common case (every service already known) costs a single unlocked
    /// read, exactly like before ADR-0009. Only when a service is genuinely new
    /// does this take the `manifest_lock` to read-modify-write: the id must
    /// come from an authoritative, monotonic `next_service_id` counter, so two
    /// batches that concurrently introduce *different* new services (an
    /// interleaving the per-service locks above don't prevent) can't be
    /// assigned the same id.
    ///
    /// Before registering a service as new, checks the backend for chunk
    /// files that already exist for it and refuses if any are found (ADR-0009
    /// Consequences): a service with existing chunks but no manifest entry
    /// means the manifest was lost or restored stale, and assigning a fresh
    /// `service_id`/`next_sequence = 0` here would reuse a nonce already used
    /// under this key for that service.
    async fn ensure_service_ids(&self, services: &BTreeSet<String>) -> Result<Manifest> {
        let unlocked = self.read_manifest_or_default().await?;
        if services.iter().all(|s| unlocked.services.contains_key(s)) {
            return Ok(unlocked);
        }

        let _manifest_guard = self.manifest_lock.lock().await;
        let mut manifest = self.read_manifest_or_default().await?;
        for service in services {
            if !manifest.services.contains_key(service) {
                let existing_chunks = self.backend.list_chunks(service, None).await?;
                if !existing_chunks.is_empty() {
                    return Err(Error::Backend(format!(
                        "refusing to treat service '{service}' as new: {} chunk(s) already \
                         exist on the backend but it has no manifest entry — the manifest may \
                         be lost or restored from a stale backup; assigning a fresh service_id \
                         here would reset its nonce counter to 0 and reuse a nonce already used \
                         under this key for this service (see ADR-0009's Consequences)",
                        existing_chunks.len()
                    )));
                }

                let id = manifest.next_service_id;
                manifest.next_service_id = manifest
                    .next_service_id
                    .checked_add(1)
                    .ok_or_else(|| Error::Backend("service id space exhausted (u32)".into()))?;
                manifest
                    .services
                    .insert(service.clone(), ManifestServiceChain::new(service, id));
            }
        }
        self.backend.write_manifest(&manifest).await?;
        Ok(manifest)
    }

    fn service_lock(&self, service: &str) -> Arc<AsyncMutex<()>> {
        let mut locks = self
            .service_locks
            .lock()
            .expect("service-lock map poisoned");
        Arc::clone(
            locks
                .entry(service.to_string())
                .or_insert_with(|| Arc::new(AsyncMutex::new(()))),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::LocalBackend;
    use crate::chain::verify_chain;
    use chrono::{DateTime, Utc};
    use obsidianlog_core::backend::TimeRange;
    use obsidianlog_core::index::ServiceWindowIndex;
    use std::collections::BTreeSet;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn engine(dir: &tempfile::TempDir) -> ArchiveEngine<LocalBackend> {
        let backend = LocalBackend::new(dir.path(), "obsidianlog");
        ArchiveEngine::new(backend, EncryptionKey::new([0x24; 32]), "obsidianlog")
    }

    fn record(service: &str, id: i64, epoch_secs: i64) -> LogRecord {
        LogRecord {
            raw: serde_json::json!({ "id": id, "msg": "event" }),
            timestamp: DateTime::<Utc>::from_timestamp(epoch_secs, 0).unwrap(),
            service: service.to_string(),
            level: Some("info".to_string()),
            host: Some("host-1".to_string()),
            trace_id: None,
        }
    }

    /// A batch of `count` records for `service`, all within hour `hour` so they
    /// land in a single window (a distinct window per batch avoids overwrites).
    fn batch(service: &str, hour: i64, first_id: i64, count: i64) -> LogBatch {
        let base = hour * 3600;
        LogBatch(
            (0..count)
                .map(|i| record(service, first_id + i, base + i))
                .collect(),
        )
    }

    fn ids(records: &[LogRecord]) -> BTreeSet<i64> {
        records
            .iter()
            .map(|r| r.raw.get("id").and_then(|v| v.as_i64()).unwrap())
            .collect()
    }

    #[tokio::test]
    async fn end_to_end_round_trips_two_services() {
        let dir = tempfile::tempdir().unwrap();
        let engine = engine(&dir);

        // Several batches per service, each in a distinct window.
        let mut expected: HashMap<&str, BTreeSet<i64>> = HashMap::new();
        let mut id = 0;
        for (service, hours) in [("api", [0, 1, 2]), ("web", [0, 1, 2])] {
            for hour in hours {
                let b = batch(service, hour, id, 5);
                expected.entry(service).or_default().extend(ids(&b.0));
                id += 5;
                engine.ingest_batch(b).await.unwrap();
            }
        }

        for service in ["api", "web"] {
            // Read every chunk back, decrypt, and collect the record ids.
            let refs = engine.backend().list_chunks(service, None).await.unwrap();
            assert_eq!(refs.len(), 3, "one chunk per window");
            let mut got = BTreeSet::new();
            for r in &refs {
                got.extend(ids(&engine
                    .read_records(service, &r.window, r.sequence)
                    .await
                    .unwrap()));
            }
            assert_eq!(&got, &expected[service], "records must round-trip exactly");

            // The chain verifies.
            let chunks = engine.service_chunks(service).await.unwrap();
            assert!(verify_chain(&chunks).is_ok(), "chain must be intact");

            // Nonces never repeat within the service.
            let nonces: BTreeSet<[u8; 12]> = chunks.iter().map(|c| c.header.nonce).collect();
            assert_eq!(
                nonces.len(),
                chunks.len(),
                "nonces must be unique per service"
            );

            // Sequences are 0..n in order.
            for (i, c) in chunks.iter().enumerate() {
                assert_eq!(c.header.sequence, i as u64);
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_ingest_for_one_service_stays_consistent() {
        let dir = tempfile::tempdir().unwrap();
        let engine = Arc::new(engine(&dir));

        // 12 concurrent batches for one service, each in its own window.
        let mut handles = Vec::new();
        for hour in 0..12i64 {
            let engine = Arc::clone(&engine);
            handles.push(tokio::spawn(async move {
                engine
                    .ingest_batch(batch("api", hour, hour * 100, 3))
                    .await
                    .unwrap();
            }));
        }
        for h in handles {
            h.await.unwrap();
        }

        let chunks = engine.service_chunks("api").await.unwrap();
        assert_eq!(chunks.len(), 12);
        // Per-service serialization held: intact chain, unique nonces, all records.
        assert!(verify_chain(&chunks).is_ok());
        let nonces: BTreeSet<[u8; 12]> = chunks.iter().map(|c| c.header.nonce).collect();
        assert_eq!(nonces.len(), 12);
        let total: u32 = chunks.iter().map(|c| c.header.record_count).sum();
        assert_eq!(total, 12 * 3);
    }

    /// A backend that counts calls over a real `LocalBackend`, so tests can
    /// assert how much I/O an operation actually performed.
    struct CountingBackend {
        inner: LocalBackend,
        manifest_writes: AtomicUsize,
        index_reads: AtomicUsize,
        chunk_reads: AtomicUsize,
    }

    impl CountingBackend {
        fn new(dir: &tempfile::TempDir) -> Self {
            Self {
                inner: LocalBackend::new(dir.path(), "obsidianlog"),
                manifest_writes: AtomicUsize::new(0),
                index_reads: AtomicUsize::new(0),
                chunk_reads: AtomicUsize::new(0),
            }
        }
    }

    #[async_trait::async_trait]
    impl StorageBackend for CountingBackend {
        async fn put_archive(&self, chunk: &Chunk, index: &ServiceWindowIndex) -> Result<()> {
            self.inner.put_archive(chunk, index).await
        }
        async fn get_chunk(&self, service: &str, window: &str, sequence: u64) -> Result<Chunk> {
            self.chunk_reads.fetch_add(1, Ordering::SeqCst);
            self.inner.get_chunk(service, window, sequence).await
        }
        async fn get_index(
            &self,
            service: &str,
            window: &str,
            sequence: u64,
        ) -> Result<ServiceWindowIndex> {
            self.index_reads.fetch_add(1, Ordering::SeqCst);
            self.inner.get_index(service, window, sequence).await
        }
        async fn list_chunks(
            &self,
            service: &str,
            range: Option<TimeRange>,
        ) -> Result<Vec<ChunkRef>> {
            self.inner.list_chunks(service, range).await
        }
        async fn read_manifest(&self) -> Result<Manifest> {
            self.inner.read_manifest().await
        }
        async fn write_manifest(&self, manifest: &Manifest) -> Result<()> {
            self.manifest_writes.fetch_add(1, Ordering::SeqCst);
            self.inner.write_manifest(manifest).await
        }
    }

    #[tokio::test]
    async fn multi_window_batch_writes_manifest_once() {
        let dir = tempfile::tempdir().unwrap();
        let backend = CountingBackend::new(&dir);
        let engine = ArchiveEngine::new(backend, EncryptionKey::new([0x24; 32]), "obsidianlog");

        // Register both services first, in a window far from the one used
        // below (so it can't collide with it). Assigning a service its
        // manifest id costs a one-time extra write (ADR-0009); this test is
        // specifically about coalescing writes across a *single* batch's
        // multiple windows, not about first-time service registration.
        engine
            .ingest_batch(LogBatch(vec![
                record("api", -2, 1_000 * 3600),
                record("web", -1, 1_000 * 3600),
            ]))
            .await
            .unwrap();
        let writes_before_test_batch = engine.backend().manifest_writes.load(Ordering::SeqCst);

        // One batch whose records span three windows across two services.
        let mut records = Vec::new();
        let mut id = 0;
        for service in ["api", "web"] {
            for hour in 0..3i64 {
                for _ in 0..4 {
                    records.push(record(service, id, hour * 3600));
                    id += 1;
                }
            }
        }
        engine.ingest_batch(LogBatch(records)).await.unwrap();

        // Coalesced: exactly one manifest write for the whole batch, not per window.
        assert_eq!(
            engine.backend().manifest_writes.load(Ordering::SeqCst) - writes_before_test_batch,
            1,
            "the manifest must be written once per batch"
        );

        // Everything still round-trips with intact chains.
        for service in ["api", "web"] {
            let refs = engine.backend().list_chunks(service, None).await.unwrap();
            assert_eq!(
                refs.len(),
                4,
                "one chunk per window: 3 from the test batch, 1 from warm-up registration"
            );
            let chunks = engine.service_chunks(service).await.unwrap();
            assert!(verify_chain(&chunks).is_ok(), "chain must be intact");
        }
    }

    /// A record with an explicit level/host and a window-identifying keyword in
    /// its message, for query tests (the plain `record` helper above hardcodes
    /// level/host so it can't exercise those filters).
    fn tagged_record(
        service: &str,
        epoch_secs: i64,
        level: &str,
        host: &str,
        msg: &str,
    ) -> LogRecord {
        LogRecord {
            raw: serde_json::json!({ "msg": msg }),
            timestamp: DateTime::<Utc>::from_timestamp(epoch_secs, 0).unwrap(),
            service: service.to_string(),
            level: Some(level.to_string()),
            host: Some(host.to_string()),
            trace_id: None,
        }
    }

    /// Seeds 2 services × 3 hourly windows, each window holding one info/host-1
    /// record and one error/host-2 record, tagged with a window-unique keyword
    /// ("alpha"/"bravo"/"charlie" for hour 0/1/2) so keyword and time-range
    /// filters each narrow to a known, distinct subset.
    async fn seed_query_fixture(dir: &tempfile::TempDir) {
        let backend = LocalBackend::new(dir.path(), "obsidianlog");
        let engine = ArchiveEngine::new(backend, EncryptionKey::new([0x24; 32]), "obsidianlog");

        for service in ["api", "web"] {
            for (hour, keyword) in [(0i64, "alpha"), (1i64, "bravo"), (2i64, "charlie")] {
                let base = hour * 3600;
                let records = vec![
                    tagged_record(
                        service,
                        base,
                        "info",
                        "host-1",
                        &format!("{keyword} starting"),
                    ),
                    tagged_record(
                        service,
                        base + 1,
                        "error",
                        "host-2",
                        &format!("{keyword} failed"),
                    ),
                ];
                engine.ingest_batch(LogBatch(records)).await.unwrap();
            }
        }
    }

    #[tokio::test]
    async fn query_narrows_results_by_every_filter() {
        let dir = tempfile::tempdir().unwrap();
        seed_query_fixture(&dir).await;
        let backend = LocalBackend::new(dir.path(), "obsidianlog");
        let engine = ArchiveEngine::new(backend, EncryptionKey::new([0x24; 32]), "obsidianlog");

        // No filters: everything (2 services * 3 windows * 2 records).
        let all = engine.query(&IndexQuery::default()).await.unwrap();
        assert_eq!(all.len(), 12);

        // Service.
        let api_only = engine
            .query(&IndexQuery {
                service: Some("api".into()),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(api_only.len(), 6);
        assert!(api_only.iter().all(|r| r.service == "api"));

        // Level, scoped within a service.
        let api_errors = engine
            .query(&IndexQuery {
                service: Some("api".into()),
                level: Some("error".into()),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(api_errors.len(), 3);
        assert!(
            api_errors
                .iter()
                .all(|r| r.level.as_deref() == Some("error"))
        );

        // Host.
        let host1 = engine
            .query(&IndexQuery {
                host: Some("host-1".into()),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(host1.len(), 6);
        assert!(host1.iter().all(|r| r.host.as_deref() == Some("host-1")));

        // Keyword: both services' "bravo" (hour 1) window, both records each.
        let bravo = engine
            .query(&IndexQuery {
                keyword: Some("bravo".into()),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(bravo.len(), 4);
        assert!(
            bravo
                .iter()
                .all(|r| r.raw["msg"].as_str().unwrap().contains("bravo"))
        );

        // Time range covering exactly the hour-1 window.
        let hour1 = engine
            .query(&IndexQuery {
                since: Some(DateTime::<Utc>::from_timestamp(3600, 0).unwrap()),
                until: Some(DateTime::<Utc>::from_timestamp(3600 * 2 - 1, 0).unwrap()),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(hour1.len(), 4);

        // Filters compose (AND semantics) down to a single record.
        let combo = engine
            .query(&IndexQuery {
                service: Some("web".into()),
                level: Some("error".into()),
                keyword: Some("charlie".into()),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(combo.len(), 1);
        assert_eq!(combo[0].service, "web");
        assert_eq!(combo[0].level.as_deref(), Some("error"));
    }

    #[tokio::test]
    async fn query_fetches_only_the_necessary_indexes_and_chunks() {
        let dir = tempfile::tempdir().unwrap();
        seed_query_fixture(&dir).await;

        // Service filter: candidate selection must skip "web" entirely — only
        // "api"'s 3 windows should ever be index-loaded, and since none of them
        // carry a level/host/keyword filter to fail, all 3 chunks are fetched.
        let backend = CountingBackend::new(&dir);
        let engine = ArchiveEngine::new(backend, EncryptionKey::new([0x24; 32]), "obsidianlog");
        let results = engine
            .query(&IndexQuery {
                service: Some("api".into()),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(results.len(), 6);
        assert_eq!(
            engine.backend().index_reads.load(Ordering::SeqCst),
            3,
            "only api's 3 windows should be index-loaded, never web's"
        );
        assert_eq!(
            engine.backend().chunk_reads.load(Ordering::SeqCst),
            3,
            "every surviving candidate's chunk is fetched"
        );

        // Keyword filter with no service/time restriction: all 6 windows are
        // index-load candidates, but only the 2 containing "bravo" should have
        // their chunks fetched.
        let backend = CountingBackend::new(&dir);
        let engine = ArchiveEngine::new(backend, EncryptionKey::new([0x24; 32]), "obsidianlog");
        let results = engine
            .query(&IndexQuery {
                keyword: Some("bravo".into()),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(results.len(), 4);
        assert_eq!(engine.backend().index_reads.load(Ordering::SeqCst), 6);
        assert_eq!(
            engine.backend().chunk_reads.load(Ordering::SeqCst),
            2,
            "the keyword prefilter must drop the 4 non-matching windows before fetching"
        );

        // Time range: candidate selection from the manifest alone must exclude
        // hour-0 and hour-2 windows before ever loading their indexes.
        let backend = CountingBackend::new(&dir);
        let engine = ArchiveEngine::new(backend, EncryptionKey::new([0x24; 32]), "obsidianlog");
        let results = engine
            .query(&IndexQuery {
                since: Some(DateTime::<Utc>::from_timestamp(3600, 0).unwrap()),
                until: Some(DateTime::<Utc>::from_timestamp(3600 * 2 - 1, 0).unwrap()),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(results.len(), 4);
        assert_eq!(
            engine.backend().index_reads.load(Ordering::SeqCst),
            2,
            "time-range candidate selection must exclude hour-0/2 windows before loading any index"
        );
        assert_eq!(engine.backend().chunk_reads.load(Ordering::SeqCst), 2);
    }

    fn chunk_file_path(
        dir: &tempfile::TempDir,
        service: &str,
        window: &str,
        sequence: u64,
    ) -> std::path::PathBuf {
        dir.path()
            .join("obsidianlog")
            .join("chunks")
            .join(service)
            .join(format!("{window}-{sequence}.bin"))
    }

    /// Flip the last byte of a chunk file on disk — corrupting its ciphertext,
    /// simulating storage-level tampering rather than an in-memory mutation.
    fn corrupt_chunk_file(dir: &tempfile::TempDir, service: &str, window: &str, sequence: u64) {
        let path = chunk_file_path(dir, service, window, sequence);
        let mut bytes = std::fs::read(&path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0xFF;
        std::fs::write(&path, bytes).unwrap();
    }

    #[tokio::test]
    async fn verify_confirms_an_intact_chain() {
        let dir = tempfile::tempdir().unwrap();
        seed_query_fixture(&dir).await;
        let backend = LocalBackend::new(dir.path(), "obsidianlog");
        let engine = ArchiveEngine::new(backend, EncryptionKey::new([0x24; 32]), "obsidianlog");

        assert_eq!(
            engine.verify_service("api").await.unwrap(),
            3,
            "3 windows == 3 chunks for api"
        );

        let results = engine.verify_all().await.unwrap();
        assert_eq!(results.len(), 2);
        for (service, result) in &results {
            assert!(result.is_ok(), "{service} should verify intact: {result:?}");
        }
    }

    #[tokio::test]
    async fn verify_service_is_vacuously_ok_for_an_unarchived_service() {
        let dir = tempfile::tempdir().unwrap();
        seed_query_fixture(&dir).await;
        let backend = LocalBackend::new(dir.path(), "obsidianlog");
        let engine = ArchiveEngine::new(backend, EncryptionKey::new([0x24; 32]), "obsidianlog");

        assert_eq!(engine.verify_service("nonexistent").await.unwrap(), 0);
    }

    #[tokio::test]
    async fn verify_detects_a_corrupted_middle_chunk_and_points_at_it() {
        let dir = tempfile::tempdir().unwrap();
        seed_query_fixture(&dir).await;
        // Corrupt api's hour-1 chunk (sequence 1 of 3) — a middle chunk, so
        // verify_chain's own hash-link check must catch it.
        corrupt_chunk_file(&dir, "api", "1970-01-01-01", 1);

        let backend = LocalBackend::new(dir.path(), "obsidianlog");
        let engine = ArchiveEngine::new(backend, EncryptionKey::new([0x24; 32]), "obsidianlog");

        let err = engine
            .verify_service("api")
            .await
            .expect_err("corruption must be caught");
        let message = err.to_string();
        assert!(
            message.contains("position 1") && message.contains("sequence 1"),
            "must point at the tampered chunk (hour-1, sequence 1): {message}"
        );

        // The untouched service still verifies, and verify_all reports both.
        assert!(engine.verify_service("web").await.is_ok());
        let results = engine.verify_all().await.unwrap();
        assert!(results.iter().find(|(s, _)| s == "api").unwrap().1.is_err());
        assert!(results.iter().find(|(s, _)| s == "web").unwrap().1.is_ok());
    }

    #[tokio::test]
    async fn verify_detects_a_head_mismatch_when_the_last_chunk_is_tampered() {
        let dir = tempfile::tempdir().unwrap();
        seed_query_fixture(&dir).await;
        // Tamper the LAST chunk (hour-2): verify_chain alone can't catch this —
        // nothing within the chain commits to the last chunk's hash — only the
        // separate manifest-head check can.
        corrupt_chunk_file(&dir, "api", "1970-01-01-02", 2);

        let backend = LocalBackend::new(dir.path(), "obsidianlog");
        let engine = ArchiveEngine::new(backend, EncryptionKey::new([0x24; 32]), "obsidianlog");

        let err = engine
            .verify_service("api")
            .await
            .expect_err("tampering the head chunk must be caught");
        assert!(err.to_string().contains("head hash mismatch"), "{err}");
    }

    #[tokio::test]
    async fn verify_detects_a_missing_chunk_file() {
        let dir = tempfile::tempdir().unwrap();
        seed_query_fixture(&dir).await;
        std::fs::remove_file(chunk_file_path(&dir, "api", "1970-01-01-02", 2)).unwrap();

        let backend = LocalBackend::new(dir.path(), "obsidianlog");
        let engine = ArchiveEngine::new(backend, EncryptionKey::new([0x24; 32]), "obsidianlog");

        let err = engine
            .verify_service("api")
            .await
            .expect_err("a missing chunk must be caught");
        assert!(err.to_string().contains("missing chunk"), "{err}");
    }

    fn index_file_path(
        dir: &tempfile::TempDir,
        service: &str,
        window: &str,
        sequence: u64,
    ) -> std::path::PathBuf {
        dir.path()
            .join("obsidianlog")
            .join("index")
            .join(service)
            .join(format!("{window}-{sequence}.idx"))
    }

    #[tokio::test]
    async fn verify_catches_chunks_hidden_by_a_rolled_back_manifest() {
        let dir = tempfile::tempdir().unwrap();
        seed_query_fixture(&dir).await;
        let backend = LocalBackend::new(dir.path(), "obsidianlog");

        // Roll api's manifest entry back one chunk, consistently: drop the last
        // ref and point the head at the new last chunk. The remaining chain is
        // internally intact, so only reconciling with storage can notice.
        let mut manifest = backend.read_manifest().await.unwrap();
        let chain = manifest.services.get_mut("api").unwrap();
        chain.chunks.pop();
        let new_last = chain.chunks.last().unwrap().clone();
        let new_head = backend
            .get_chunk("api", &new_last.window, new_last.sequence)
            .await
            .unwrap();
        chain.head_hash = compute_chunk_hash(&new_head);
        chain.next_sequence = 2;
        backend.write_manifest(&manifest).await.unwrap();

        let engine = ArchiveEngine::new(backend, EncryptionKey::new([0x24; 32]), "obsidianlog");
        let err = engine
            .verify_service("api")
            .await
            .expect_err("a chunk the manifest forgot must be caught");
        let message = err.to_string();
        assert!(
            message.contains("missing from the manifest")
                && message.contains("1970-01-01-02")
                && message.contains("sequence 2"),
            "must name the unlisted chunk: {message}"
        );

        let results = engine.verify_all().await.unwrap();
        assert!(results.iter().find(|(s, _)| s == "api").unwrap().1.is_err());
        assert!(results.iter().find(|(s, _)| s == "web").unwrap().1.is_ok());
    }

    /// Take a checkpoint of the fixture archive, as `verify --save-checkpoint`
    /// would.
    async fn checkpoint_of(dir: &tempfile::TempDir) -> Checkpoint {
        let engine = engine_on(dir);
        let results = engine.verify_all_detailed().await.unwrap();
        let created_at = DateTime::<Utc>::from_timestamp(0, 0).unwrap();
        crate::chain::checkpoint_from_results("obsidianlog", created_at, &results)
            .expect("the fixture archive verifies")
    }

    fn engine_on(dir: &tempfile::TempDir) -> ArchiveEngine<LocalBackend> {
        let backend = LocalBackend::new(dir.path(), "obsidianlog");
        ArchiveEngine::new(backend, EncryptionKey::new([0x24; 32]), "obsidianlog")
    }

    /// Delete api's newest chunk (and its index) from storage and edit the
    /// manifest to match: the attack ADR-0017 could not catch.
    async fn drop_newest_api_chunk_and_cover_it_up(dir: &tempfile::TempDir) {
        std::fs::remove_file(chunk_file_path(dir, "api", "1970-01-01-02", 2)).unwrap();
        std::fs::remove_file(index_file_path(dir, "api", "1970-01-01-02", 2)).unwrap();

        let backend = LocalBackend::new(dir.path(), "obsidianlog");
        let mut manifest = backend.read_manifest().await.unwrap();
        let chain = manifest.services.get_mut("api").unwrap();
        chain.chunks.pop();
        let new_last = chain.chunks.last().unwrap().clone();
        let new_head = backend
            .get_chunk("api", &new_last.window, new_last.sequence)
            .await
            .unwrap();
        chain.head_hash = compute_chunk_hash(&new_head);
        chain.next_sequence = 2;
        backend.write_manifest(&manifest).await.unwrap();
    }

    #[tokio::test]
    async fn checkpoint_catches_newest_chunks_deleted_with_a_matching_manifest() {
        let dir = tempfile::tempdir().unwrap();
        seed_query_fixture(&dir).await;
        let checkpoint = checkpoint_of(&dir).await;
        assert_eq!(checkpoint.services["api"].chunks, 3);

        drop_newest_api_chunk_and_cover_it_up(&dir).await;
        let engine = engine_on(&dir);

        // Without a checkpoint, the covered-up deletion passes: that's the gap.
        let plain = engine.verify_all().await.unwrap();
        assert!(plain.iter().all(|(_, r)| r.is_ok()), "{plain:?}");

        // Against the checkpoint, api fails and web is untouched.
        let results = engine.verify_all_against(&checkpoint).await.unwrap();
        let api = &results.iter().find(|(s, _)| s == "api").unwrap().1;
        assert!(
            matches!(
                api,
                Err(VerifyFailure::Mismatch(ArchiveMismatch::BehindCheckpoint {
                    recorded: 3,
                    current: 2
                }))
            ),
            "{api:?}"
        );
        assert!(results.iter().find(|(s, _)| s == "web").unwrap().1.is_ok());

        let single = engine.verify_service_against("api", &checkpoint).await;
        assert!(single.is_err(), "{single:?}");
    }

    #[tokio::test]
    async fn checkpoint_catches_a_covered_up_deletion_after_ingest_refills_the_chain() {
        let dir = tempfile::tempdir().unwrap();
        seed_query_fixture(&dir).await;
        let checkpoint = checkpoint_of(&dir).await;

        drop_newest_api_chunk_and_cover_it_up(&dir).await;
        let engine = engine_on(&dir);
        // Ingest keeps running and writes a new sequence 2, so api is back to
        // three chunks. The count alone can't tell; the head hash can.
        engine
            .ingest_batch(LogBatch(vec![record("api", 7, 5 * 3600)]))
            .await
            .unwrap();

        let results = engine.verify_all_against(&checkpoint).await.unwrap();
        let api = &results.iter().find(|(s, _)| s == "api").unwrap().1;
        assert!(
            matches!(
                api,
                Err(VerifyFailure::Mismatch(
                    ArchiveMismatch::DivergesFromCheckpoint { sequence: 2 }
                ))
            ),
            "{api:?}"
        );
    }

    #[tokio::test]
    async fn checkpoint_catches_a_service_deleted_entirely() {
        let dir = tempfile::tempdir().unwrap();
        seed_query_fixture(&dir).await;
        let checkpoint = checkpoint_of(&dir).await;

        // Remove every trace of web: its chunks, its indexes, its manifest entry.
        let root = dir.path().join("obsidianlog");
        std::fs::remove_dir_all(root.join("chunks").join("web")).unwrap();
        std::fs::remove_dir_all(root.join("index").join("web")).unwrap();
        let backend = LocalBackend::new(dir.path(), "obsidianlog");
        let mut manifest = backend.read_manifest().await.unwrap();
        manifest.services.remove("web");
        backend.write_manifest(&manifest).await.unwrap();

        let engine = engine_on(&dir);
        let plain = engine.verify_all().await.unwrap();
        assert!(
            plain.iter().all(|(s, _)| s != "web"),
            "without a checkpoint nothing remembers web: {plain:?}"
        );

        let results = engine.verify_all_against(&checkpoint).await.unwrap();
        let web = &results.iter().find(|(s, _)| s == "web").unwrap().1;
        assert!(
            matches!(
                web,
                Err(VerifyFailure::Mismatch(ArchiveMismatch::BehindCheckpoint {
                    recorded: 3,
                    current: 0
                }))
            ),
            "{web:?}"
        );
        assert!(results.iter().find(|(s, _)| s == "api").unwrap().1.is_ok());
    }

    #[tokio::test]
    async fn checkpoint_accepts_chains_that_grew_and_services_that_are_new() {
        let dir = tempfile::tempdir().unwrap();
        seed_query_fixture(&dir).await;
        let checkpoint = checkpoint_of(&dir).await;

        let engine = engine_on(&dir);
        engine
            .ingest_batch(LogBatch(vec![record("api", 99, 3 * 3600)]))
            .await
            .unwrap();
        engine
            .ingest_batch(LogBatch(vec![record("billing", 100, 0)]))
            .await
            .unwrap();

        let results = engine.verify_all_against(&checkpoint).await.unwrap();
        assert_eq!(results.len(), 3, "{results:?}");
        assert!(results.iter().all(|(_, r)| r.is_ok()), "{results:?}");
        let api = results.iter().find(|(s, _)| s == "api").unwrap();
        assert_eq!(api.1.as_ref().unwrap().chunks, 4);
    }

    #[tokio::test]
    async fn verify_catches_two_stored_chunks_claiming_one_sequence() {
        let dir = tempfile::tempdir().unwrap();
        seed_query_fixture(&dir).await;

        // A forked chain: a second stored chunk for api claims sequence 2, in
        // a different window. The manifest still lists only the original.
        let original = index_file_path(&dir, "api", "1970-01-01-02", 2);
        let mut index: ServiceWindowIndex =
            serde_json::from_slice(&std::fs::read(&original).unwrap()).unwrap();
        index.chunk.window = "1970-01-01-03".to_string();
        std::fs::write(
            index_file_path(&dir, "api", "1970-01-01-03", 2),
            serde_json::to_vec(&index).unwrap(),
        )
        .unwrap();
        std::fs::copy(
            chunk_file_path(&dir, "api", "1970-01-01-02", 2),
            chunk_file_path(&dir, "api", "1970-01-01-03", 2),
        )
        .unwrap();

        let backend = LocalBackend::new(dir.path(), "obsidianlog");
        let engine = ArchiveEngine::new(backend, EncryptionKey::new([0x24; 32]), "obsidianlog");
        let err = engine
            .verify_service("api")
            .await
            .expect_err("a forked sequence must be caught");
        assert!(
            err.to_string().contains("2 stored chunks claim sequence 2"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn verify_reports_a_service_the_manifest_lost() {
        let dir = tempfile::tempdir().unwrap();
        seed_query_fixture(&dir).await;
        let backend = LocalBackend::new(dir.path(), "obsidianlog");
        assert_eq!(
            backend.list_services().await.unwrap(),
            vec!["api".to_string(), "web".to_string()]
        );

        let mut manifest = backend.read_manifest().await.unwrap();
        manifest.services.remove("web");
        backend.write_manifest(&manifest).await.unwrap();

        let engine = ArchiveEngine::new(backend, EncryptionKey::new([0x24; 32]), "obsidianlog");
        let err = engine
            .verify_service("web")
            .await
            .expect_err("chunks for an unknown service must not verify as empty");
        assert!(
            err.to_string()
                .contains("3 chunk(s) stored for this service, but the manifest has no record"),
            "{err}"
        );

        // verify_all finds it from the backend's own listing, not the manifest.
        let results = engine.verify_all().await.unwrap();
        assert_eq!(results.len(), 2, "web must still be reported: {results:?}");
        assert!(results.iter().find(|(s, _)| s == "api").unwrap().1.is_ok());
        assert!(results.iter().find(|(s, _)| s == "web").unwrap().1.is_err());
    }

    #[tokio::test]
    async fn verify_all_catches_a_key_and_nonce_reused_across_services() {
        let dir = tempfile::tempdir().unwrap();
        seed_query_fixture(&dir).await;

        // Copy api's stored chunks and its manifest entry under a second name.
        // Each chain is intact on its own, but every chunk now shares its
        // (key, nonce) pair with one in the other service.
        let bucket = dir.path().join("obsidianlog");
        for kind in ["chunks", "index"] {
            let to = bucket.join(kind).join("api-copy");
            std::fs::create_dir_all(&to).unwrap();
            for entry in std::fs::read_dir(bucket.join(kind).join("api")).unwrap() {
                let from = entry.unwrap().path();
                std::fs::copy(&from, to.join(from.file_name().unwrap())).unwrap();
            }
        }
        let backend = LocalBackend::new(dir.path(), "obsidianlog");
        let mut manifest = backend.read_manifest().await.unwrap();
        let copy = manifest.services["api"].clone();
        manifest.services.insert("api-copy".to_string(), copy);
        backend.write_manifest(&manifest).await.unwrap();

        let engine = ArchiveEngine::new(backend, EncryptionKey::new([0x24; 32]), "obsidianlog");
        // Within one service there's no reuse, so each passes on its own...
        assert!(engine.verify_service("api").await.is_ok());
        assert!(engine.verify_service("api-copy").await.is_ok());

        // ...but across the archive both are reported.
        let results = engine.verify_all().await.unwrap();
        for service in ["api", "api-copy"] {
            let err = results
                .iter()
                .find(|(s, _)| s == service)
                .unwrap()
                .1
                .as_ref()
                .expect_err("nonce reuse must fail both services");
            assert!(
                err.to_string().contains("reuses the key and nonce"),
                "{service}: {err}"
            );
        }
        assert!(results.iter().find(|(s, _)| s == "web").unwrap().1.is_ok());
    }

    #[tokio::test]
    async fn new_chunks_get_distinct_salts_and_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let engine = engine(&dir);
        engine.ingest_batch(batch("api", 0, 0, 3)).await.unwrap();
        engine.ingest_batch(batch("api", 1, 3, 3)).await.unwrap();

        let chunks = engine.service_chunks("api").await.unwrap();
        let salts: BTreeSet<_> = chunks.iter().map(|c| c.header.key_salt).collect();
        assert_eq!(salts.len(), 2, "each chunk gets its own salt");
        assert!(salts.iter().all(Option::is_some));

        let records = engine.query(&IndexQuery::default()).await.unwrap();
        assert_eq!(ids(&records), (0..6).collect());
    }

    #[tokio::test]
    async fn chunks_written_before_adr_0016_still_decrypt_under_the_master_key() {
        let dir = tempfile::tempdir().unwrap();
        let engine = engine(&dir);

        // Hand-build a chunk exactly as pre-ADR-0016 code wrote it: no salt,
        // sealed directly under the master key.
        let records = batch("api", 0, 0, 2).0;
        let compressed = compress(&serde_json::to_vec(&records).unwrap(), DEFAULT_LEVEL).unwrap();
        let nonce = derive_nonce(0, 0);
        let chunk = Chunk {
            header: ChunkHeader {
                service: "api".to_string(),
                time_window: "1970-01-01-00".to_string(),
                sequence: 0,
                prev_hash: GENESIS,
                nonce,
                key_salt: None,
                created_at: records[1].timestamp,
                record_count: 2,
                uncompressed_len: 0,
            },
            ciphertext: encrypt_chunk(&engine.key, nonce, &compressed).unwrap(),
        };
        let index = build_index(chunk.chunk_ref(), &records);
        engine.backend().put_archive(&chunk, &index).await.unwrap();

        let read = engine
            .read_records("api", "1970-01-01-00", 0)
            .await
            .unwrap();
        assert_eq!(ids(&read), BTreeSet::from([0, 1]));
    }
}
