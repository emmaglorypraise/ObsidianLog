//! Saved chain heads that `verify` checks a later run against (ADR-0018).
//!
//! A [`Checkpoint`] records, for each service, how many chunks its chain had
//! and the hash of the newest one. Kept outside the archive, it lets `verify`
//! catch what nothing inside the archive can: a service's newest chunks
//! deleted together with a manifest edited to match. See ADR-0018.
//!
//! The file is versioned JSON with hex-encoded hashes, so it reads well and
//! diffs cleanly when kept in a repository:
//!
//! ```json
//! {
//!   "version": 1,
//!   "bucket": "obsidianlog",
//!   "created_at": "2026-12-25T12:00:00Z",
//!   "services": {
//!     "api": { "chunks": 42, "head_hash": "3f9a…" }
//!   }
//! }
//! ```

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::types::ChunkHash;

/// Schema version written into new [`Checkpoint`]s. A checkpoint with any
/// other version is refused rather than reinterpreted.
pub const CHECKPOINT_VERSION: u32 = 1;

/// One service's chain head as of a checkpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct CheckpointHead {
    /// Number of chunks in the chain. The head is the chunk at position
    /// `chunks - 1`, since chains start at genesis with no gaps.
    pub chunks: u64,
    /// SHA-256 of the head chunk.
    #[serde(with = "hex_hash")]
    pub head_hash: ChunkHash,
}

impl CheckpointHead {
    /// A head of `chunks` chunks, the newest hashing to `head_hash`.
    pub fn new(chunks: u64, head_hash: ChunkHash) -> Self {
        Self { chunks, head_hash }
    }
}

/// Chain heads for every service in one archive, as of `created_at`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Checkpoint {
    /// Schema version (see [`CHECKPOINT_VERSION`]).
    pub version: u32,
    /// Bucket of the archive these heads belong to.
    pub bucket: String,
    /// When the checkpoint was taken.
    pub created_at: DateTime<Utc>,
    /// Heads keyed by service name. Services with no chunks are left out.
    pub services: BTreeMap<String, CheckpointHead>,
}

impl Checkpoint {
    /// An empty checkpoint for `bucket`, at the current schema version.
    pub fn new(bucket: impl Into<String>, created_at: DateTime<Utc>) -> Self {
        Self {
            version: CHECKPOINT_VERSION,
            bucket: bucket.into(),
            created_at,
            services: BTreeMap::new(),
        }
    }

    /// Parse a checkpoint from JSON, refusing a schema version this build
    /// doesn't know.
    pub fn from_json(json: &str) -> Result<Self> {
        let checkpoint: Self = serde_json::from_str(json)?;
        if checkpoint.version != CHECKPOINT_VERSION {
            return Err(Error::Serialization(format!(
                "unsupported checkpoint version {} (this build reads version {CHECKPOINT_VERSION})",
                checkpoint.version
            )));
        }
        Ok(checkpoint)
    }

    /// Serialize to pretty-printed JSON.
    pub fn to_json(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }
}

/// Serde helpers storing a [`ChunkHash`] as 64 lowercase hex characters.
mod hex_hash {
    use serde::de::Error as _;
    use serde::{Deserialize, Deserializer, Serializer};

    use crate::types::ChunkHash;

    pub fn serialize<S: Serializer>(hash: &ChunkHash, serializer: S) -> Result<S::Ok, S::Error> {
        let hex: String = hash.iter().map(|b| format!("{b:02x}")).collect();
        serializer.serialize_str(&hex)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<ChunkHash, D::Error> {
        let hex = String::deserialize(deserializer)?;
        let bytes = hex.as_bytes();
        if bytes.len() != 64 {
            return Err(D::Error::custom(format!(
                "head_hash must be 64 hex characters, got {}",
                bytes.len()
            )));
        }
        let mut hash = [0u8; 32];
        for (i, pair) in bytes.chunks_exact(2).enumerate() {
            let pair = std::str::from_utf8(pair).map_err(D::Error::custom)?;
            hash[i] = u8::from_str_radix(pair, 16).map_err(|_| {
                D::Error::custom(format!("head_hash has a non-hex character: {pair:?}"))
            })?;
        }
        Ok(hash)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Checkpoint {
        let created_at = DateTime::<Utc>::from_timestamp(1_766_664_000, 0).unwrap();
        let mut checkpoint = Checkpoint::new("obsidianlog", created_at);
        let mut hash = [0u8; 32];
        hash[0] = 0xab;
        hash[31] = 0x01;
        checkpoint
            .services
            .insert("api".to_string(), CheckpointHead::new(3, hash));
        checkpoint
    }

    #[test]
    fn round_trips_through_json_with_hex_hashes() {
        let checkpoint = sample();
        let json = checkpoint.to_json().unwrap();
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["version"], 1);
        assert_eq!(value["bucket"], "obsidianlog");
        assert_eq!(value["created_at"], "2025-12-25T12:00:00Z");
        assert_eq!(value["services"]["api"]["chunks"], 3);
        assert_eq!(
            value["services"]["api"]["head_hash"],
            format!("ab{}01", "00".repeat(30))
        );
        assert_eq!(Checkpoint::from_json(&json).unwrap(), checkpoint);
    }

    #[test]
    fn refuses_an_unknown_version() {
        let json = sample()
            .to_json()
            .unwrap()
            .replace("\"version\": 1", "\"version\": 2");
        let err = Checkpoint::from_json(&json).unwrap_err();
        assert!(
            err.to_string().contains("unsupported checkpoint version 2"),
            "{err}"
        );
    }

    #[test]
    fn refuses_a_malformed_head_hash() {
        let good = sample().to_json().unwrap();
        let hex = format!("ab{}01", "00".repeat(30));

        let short = good.replace(&hex, "abcd");
        assert!(Checkpoint::from_json(&short).is_err());

        let not_hex = good.replace(&hex, &"zz".repeat(32));
        assert!(Checkpoint::from_json(&not_hex).is_err());

        // 64 bytes, but a multi-byte character splits a hex pair.
        let unicode = good.replace(&hex, &format!("é{}", "0".repeat(62)));
        assert!(Checkpoint::from_json(&unicode).is_err());
    }
}
