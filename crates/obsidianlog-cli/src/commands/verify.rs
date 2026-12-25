//! `obsidianlog verify` — hash-chain integrity check.
//!
//! Thin wrapper: resolves the config, then hands off to
//! [`obsidianlog_store::ArchiveEngine::verify_service`] /
//! [`obsidianlog_store::ArchiveEngine::verify_all`], which walk each service's
//! chain from genesis, and prints a clear OK/FAIL summary per service.
//!
//! Verification is defined entirely over encrypted bytes (chunk hashes cover
//! the ciphertext, not the plaintext), so this never decrypts and doesn't need
//! the archive's encryption key or OS-keychain access — a placeholder key is
//! used purely because [`ArchiveEngine`] always carries one.
//!
//! `--format json` prints one JSON object instead, keeping each failure's
//! structured detail (kind, position, sequence) for CI scripts. The exit code
//! is the same in both formats.
//!
//! `--checkpoint FILE` also checks each service against chain heads saved by
//! an earlier `--save-checkpoint FILE` run (ADR-0018). The checkpoint is only
//! saved when every service passed, and is written atomically. In JSON mode,
//! notes about checkpoints go to stderr so stdout stays one JSON object.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use obsidianlog_core::checkpoint::Checkpoint;
use obsidianlog_store::ArchiveEngine;
use obsidianlog_store::chain::{
    ArchiveMismatch, ChainBreakKind, VerifiedChain, VerifyFailure, checkpoint_from_results,
};
use obsidianlog_store::encrypt::EncryptionKey;
use serde_json::{Value, json};

use crate::backend::resolve_backend;
use crate::cli::{VerifyArgs, VerifyFormat};
use crate::config::Config;

/// Verify the hash chain and report any integrity violations.
///
/// Returns `Err` if any service's chain fails verification, so the caller
/// (via `main`'s exit-code mapping) exits non-zero — CI/cron can gate on it.
pub fn run(args: VerifyArgs, config_path: Option<PathBuf>) -> Result<()> {
    let config = Config::load(config_path.as_deref())?;
    let checkpoint = args
        .checkpoint
        .as_deref()
        .map(|path| load_checkpoint(path, &config.bucket))
        .transpose()?;

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("starting the verify runtime")?;

    let backend = runtime.block_on(resolve_backend(&config))?;
    let engine = ArchiveEngine::new(
        backend,
        EncryptionKey::new([0u8; 32]),
        config.bucket.clone(),
    );

    let results = match (&args.service, &checkpoint) {
        (Some(service), None) => {
            let result = runtime.block_on(engine.verify_service_detailed(service));
            vec![(service.clone(), result)]
        }
        (Some(service), Some(checkpoint)) => {
            let result = runtime.block_on(engine.verify_service_against(service, checkpoint));
            vec![(service.clone(), result)]
        }
        (None, None) => runtime
            .block_on(engine.verify_all_detailed())
            .context("reading the manifest")?,
        (None, Some(checkpoint)) => runtime
            .block_on(engine.verify_all_against(checkpoint))
            .context("reading the manifest")?,
    };

    let failed = results.iter().any(|(_, result)| result.is_err());
    match args.format {
        VerifyFormat::Human => print_human(&results),
        VerifyFormat::Json => println!(
            "{}",
            serde_json::to_string_pretty(&json_report(&results))
                .context("serializing the verify report")?
        ),
    }

    if let (Some(path), Some(checkpoint)) = (&args.checkpoint, &checkpoint) {
        note(
            args.format,
            &format!(
                "checked against checkpoint {} from {}",
                path.display(),
                checkpoint.created_at.format("%Y-%m-%d %H:%M:%S UTC")
            ),
        );
    }

    if let Some(path) = &args.save_checkpoint {
        match checkpoint_from_results(config.bucket.clone(), chrono::Utc::now(), &results) {
            Some(new) => {
                save_checkpoint(path, &new)?;
                note(
                    args.format,
                    &format!(
                        "saved checkpoint of {} service(s) to {}",
                        new.services.len(),
                        path.display()
                    ),
                );
            }
            None => note(
                args.format,
                &format!(
                    "checkpoint not saved to {}: verification failed",
                    path.display()
                ),
            ),
        }
    }

    if failed {
        anyhow::bail!("hash-chain verification failed");
    }
    Ok(())
}

/// Read and validate a checkpoint file: it must exist, parse, and belong to
/// the archive being verified. A missing file is an error, never a pass.
fn load_checkpoint(path: &Path, bucket: &str) -> Result<Checkpoint> {
    let json = std::fs::read_to_string(path)
        .with_context(|| format!("reading checkpoint {}", path.display()))?;
    let checkpoint = Checkpoint::from_json(&json)
        .with_context(|| format!("parsing checkpoint {}", path.display()))?;
    if checkpoint.bucket != bucket {
        anyhow::bail!(
            "checkpoint {} is for bucket '{}', but this archive is bucket '{bucket}'",
            path.display(),
            checkpoint.bucket
        );
    }
    Ok(checkpoint)
}

/// Write `checkpoint` to `path` atomically: a temporary file in the same
/// directory, then a rename, so a crash never leaves a half-written file.
fn save_checkpoint(path: &Path, checkpoint: &Checkpoint) -> Result<()> {
    let json = checkpoint.to_json().context("serializing the checkpoint")?;
    let file_name = path
        .file_name()
        .with_context(|| format!("checkpoint path {} has no file name", path.display()))?;
    let tmp = path.with_file_name(format!(".{}.tmp", file_name.to_string_lossy()));
    std::fs::write(&tmp, json + "\n")
        .with_context(|| format!("writing checkpoint {}", tmp.display()))?;
    std::fs::rename(&tmp, path)
        .with_context(|| format!("saving checkpoint to {}", path.display()))?;
    Ok(())
}

/// Print a note about checkpoints: on stdout for humans, on stderr in JSON
/// mode so stdout stays a single JSON object.
fn note(format: VerifyFormat, message: &str) {
    match format {
        VerifyFormat::Human => println!("{message}"),
        VerifyFormat::Json => eprintln!("{message}"),
    }
}

type ServiceResult = (String, std::result::Result<VerifiedChain, VerifyFailure>);

fn print_human(results: &[ServiceResult]) {
    if results.is_empty() {
        println!("no services archived yet — nothing to verify");
        return;
    }
    for (service, result) in results {
        match result {
            Ok(verified) => println!(
                "OK   {service}: {} chunk(s) verified, chain intact",
                verified.chunks
            ),
            Err(err) => println!("FAIL {service}: {err}"),
        }
    }
}

/// The `--format json` report: `{"ok": bool, "services": [...]}`, one entry
/// per service in the order verified.
fn json_report(results: &[ServiceResult]) -> Value {
    let services: Vec<Value> = results
        .iter()
        .map(|(service, result)| match result {
            Ok(verified) => json!({
                "service": service,
                "ok": true,
                "chunks": verified.chunks,
                "head_hash": verified.head_hash.map(|h| hex(&h)),
            }),
            Err(failure) => json!({
                "service": service,
                "ok": false,
                "error": failure_json(failure),
            }),
        })
        .collect();
    json!({
        "ok": results.iter().all(|(_, result)| result.is_ok()),
        "services": services,
    })
}

/// A failure as `{"kind": ..., "message": ..., <kind-specific fields>}`.
fn failure_json(failure: &VerifyFailure) -> Value {
    let mut value = match failure {
        VerifyFailure::Break(b) => {
            let kind = match b.kind {
                ChainBreakKind::Modified => "modified",
                ChainBreakKind::Reordered => "reordered",
                ChainBreakKind::Missing => "missing",
                ChainBreakKind::HeadMismatch => "head_mismatch",
            };
            json!({ "kind": kind, "position": b.position, "sequence": b.sequence })
        }
        VerifyFailure::Mismatch(m) => match m {
            ArchiveMismatch::Unlisted {
                window,
                sequence,
                count,
            } => json!({
                "kind": "unlisted",
                "window": window,
                "sequence": sequence,
                "count": count,
            }),
            ArchiveMismatch::DuplicateSequence { sequence, count } => json!({
                "kind": "duplicate_sequence",
                "sequence": sequence,
                "count": count,
            }),
            ArchiveMismatch::UnknownService { count } => {
                json!({ "kind": "unknown_service", "count": count })
            }
            ArchiveMismatch::NonceReuse {
                sequence,
                other_service,
                other_sequence,
            } => json!({
                "kind": "nonce_reuse",
                "sequence": sequence,
                "other_service": other_service,
                "other_sequence": other_sequence,
            }),
            ArchiveMismatch::BehindCheckpoint { recorded, current } => json!({
                "kind": "behind_checkpoint",
                "recorded_chunks": recorded,
                "current_chunks": current,
            }),
            ArchiveMismatch::DivergesFromCheckpoint { sequence } => json!({
                "kind": "diverges_from_checkpoint",
                "sequence": sequence,
            }),
            _ => json!({ "kind": "mismatch" }),
        },
        _ => json!({ "kind": "error" }),
    };
    value["message"] = Value::String(failure.to_string());
    value
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use obsidianlog_store::chain::ChainBreak;

    #[test]
    fn an_empty_archive_is_ok_with_no_services() {
        assert_eq!(json_report(&[]), json!({ "ok": true, "services": [] }));
    }

    #[test]
    fn an_intact_chain_reports_its_chunks_and_head_hash() {
        let results = vec![(
            "api".to_string(),
            Ok(VerifiedChain {
                chunks: 3,
                head_hash: Some([0xab; 32]),
            }),
        )];
        assert_eq!(
            json_report(&results),
            json!({
                "ok": true,
                "services": [{
                    "service": "api",
                    "ok": true,
                    "chunks": 3,
                    "head_hash": "ab".repeat(32),
                }],
            })
        );
    }

    #[test]
    fn a_break_reports_its_kind_position_and_sequence() {
        let results = vec![(
            "billing".to_string(),
            Err(VerifyFailure::Break(ChainBreak {
                position: 4,
                sequence: 4,
                kind: ChainBreakKind::Missing,
            })),
        )];
        let report = json_report(&results);
        assert_eq!(report["ok"], json!(false));
        let error = &report["services"][0]["error"];
        assert_eq!(error["kind"], "missing");
        assert_eq!(error["position"], 4);
        assert_eq!(error["sequence"], 4);
        assert_eq!(
            error["message"],
            "chain integrity violation: hash-chain break at position 4 (sequence 4): missing chunk"
        );
    }

    #[test]
    fn a_mismatch_reports_its_own_fields() {
        let results = vec![(
            "api".to_string(),
            Err(VerifyFailure::Mismatch(ArchiveMismatch::NonceReuse {
                sequence: 2,
                other_service: "web".to_string(),
                other_sequence: 7,
            })),
        )];
        let error = &json_report(&results)["services"][0]["error"];
        assert_eq!(error["kind"], "nonce_reuse");
        assert_eq!(error["other_service"], "web");
        assert_eq!(error["other_sequence"], 7);
    }

    #[test]
    fn checkpoint_failures_report_their_own_fields() {
        let results = vec![
            (
                "api".to_string(),
                Err(VerifyFailure::Mismatch(ArchiveMismatch::BehindCheckpoint {
                    recorded: 5,
                    current: 3,
                })),
            ),
            (
                "web".to_string(),
                Err(VerifyFailure::Mismatch(
                    ArchiveMismatch::DivergesFromCheckpoint { sequence: 2 },
                )),
            ),
        ];
        let report = json_report(&results);
        let api = &report["services"][0]["error"];
        assert_eq!(api["kind"], "behind_checkpoint");
        assert_eq!(api["recorded_chunks"], 5);
        assert_eq!(api["current_chunks"], 3);
        let web = &report["services"][1]["error"];
        assert_eq!(web["kind"], "diverges_from_checkpoint");
        assert_eq!(web["sequence"], 2);
    }
}
