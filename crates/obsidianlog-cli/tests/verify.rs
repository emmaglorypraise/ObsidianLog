//! End-to-end test for `obsidianlog verify`: seeds a fixture archive, runs the
//! actual compiled binary against it, then corrupts a chunk file on disk and
//! confirms the binary detects it, points at the right chunk, and exits
//! non-zero (so CI/cron can gate on it).

use std::path::Path;
use std::process::{Command, Output};

use chrono::{DateTime, Utc};
use obsidianlog_cli::config::{Config, LocalConfig};
use obsidianlog_core::StorageBackend;
use obsidianlog_core::checkpoint::Checkpoint;
use obsidianlog_core::record::{LogBatch, LogRecord};
use obsidianlog_store::ArchiveEngine;
use obsidianlog_store::backend::LocalBackend;
use obsidianlog_store::chain::compute_chunk_hash;
use obsidianlog_store::encrypt::EncryptionKey;

fn record(service: &str, epoch_secs: i64, msg: &str) -> LogRecord {
    LogRecord {
        raw: serde_json::json!({ "msg": msg }),
        timestamp: DateTime::<Utc>::from_timestamp(epoch_secs, 0).unwrap(),
        service: service.to_string(),
        level: Some("info".to_string()),
        host: Some("host-1".to_string()),
        trace_id: None,
    }
}

/// Seed 3 hourly chunks for the "api" service directly through the pipeline
/// (bypassing the CLI's keystore, since the fixture only needs to exist on
/// disk — verify itself never decrypts).
async fn seed(data_dir: &Path) {
    let backend = LocalBackend::new(data_dir, "obsidianlog");
    let engine = ArchiveEngine::new(backend, EncryptionKey::new([0x11; 32]), "obsidianlog");
    for hour in 0..3i64 {
        let records = vec![record("api", hour * 3600, &format!("event {hour}"))];
        engine.ingest_batch(LogBatch(records)).await.unwrap();
    }
}

fn write_config(config_path: &Path, data_dir: &Path) {
    let config = Config {
        local: LocalConfig {
            data_dir: data_dir.to_path_buf(),
        },
        ..Config::default()
    };
    config.save(Some(config_path)).unwrap();
}

fn run_verify(config_path: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_obsidianlog"))
        .arg("verify")
        .arg("--config")
        .arg(config_path)
        .output()
        .expect("failed to run `obsidianlog verify`")
}

#[tokio::test]
async fn verify_exits_zero_for_an_intact_archive_and_nonzero_after_corruption() {
    let dir = tempfile::tempdir().unwrap();
    let data_dir = dir.path().join("data");
    seed(&data_dir).await;

    let config_path = dir.path().join("config.toml");
    write_config(&config_path, &data_dir);

    // Intact archive: exits zero, reports OK for the service.
    let output = run_verify(&config_path);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "expected a zero exit for an intact archive: stdout={stdout} stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(stdout.contains("OK") && stdout.contains("api"), "{stdout}");

    // Corrupt the hour-1 chunk file directly on disk (a middle chunk, so the
    // hash-link check — not just the head check — must catch it). Sequence 1:
    // the seed loop ingests hour 0/1/2 as three separate batches for "api",
    // so hour 1 is the second chunk written.
    let chunk_path = data_dir
        .join("obsidianlog")
        .join("chunks")
        .join("api")
        .join("1970-01-01-01-1.bin");
    let mut bytes = std::fs::read(&chunk_path).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0xFF;
    std::fs::write(&chunk_path, bytes).unwrap();

    // Corrupted archive: exits non-zero, and points at the right chunk.
    let output = run_verify(&config_path);
    assert!(
        !output.status.success(),
        "expected a non-zero exit after corruption"
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("FAIL") && stdout.contains("position 1") && stdout.contains("sequence 1"),
        "must report the failure and point at the tampered chunk: {stdout}"
    );
}

#[tokio::test]
async fn verify_scopes_to_a_single_service_with_the_service_flag() {
    let dir = tempfile::tempdir().unwrap();
    let data_dir = dir.path().join("data");
    seed(&data_dir).await;

    let config_path = dir.path().join("config.toml");
    write_config(&config_path, &data_dir);

    let output = Command::new(env!("CARGO_BIN_EXE_obsidianlog"))
        .arg("verify")
        .arg("--config")
        .arg(&config_path)
        .arg("--service")
        .arg("api")
        .output()
        .expect("failed to run `obsidianlog verify --service api`");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("api"), "{stdout}");

    // A service that was never archived is vacuously OK.
    let output = Command::new(env!("CARGO_BIN_EXE_obsidianlog"))
        .arg("verify")
        .arg("--config")
        .arg(&config_path)
        .arg("--service")
        .arg("nonexistent")
        .output()
        .expect("failed to run `obsidianlog verify --service nonexistent`");
    assert!(output.status.success());
}

fn run_verify_json(config_path: &Path, extra: &[&str]) -> (Output, serde_json::Value) {
    let output = Command::new(env!("CARGO_BIN_EXE_obsidianlog"))
        .arg("verify")
        .arg("--config")
        .arg(config_path)
        .args(["--format", "json"])
        .args(extra)
        .output()
        .expect("failed to run `obsidianlog verify --format json`");
    let report = serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
        panic!(
            "stdout must be valid JSON ({e}): {}",
            String::from_utf8_lossy(&output.stdout)
        )
    });
    (output, report)
}

#[tokio::test]
async fn verify_json_reports_an_intact_chain_and_then_the_break() {
    let dir = tempfile::tempdir().unwrap();
    let data_dir = dir.path().join("data");
    let config_path = dir.path().join("config.toml");
    write_config(&config_path, &data_dir);

    // Empty archive.
    let (output, report) = run_verify_json(&config_path, &[]);
    assert!(output.status.success());
    assert_eq!(report, serde_json::json!({ "ok": true, "services": [] }));

    seed(&data_dir).await;

    // Intact, and the same with --service.
    for extra in [&[][..], &["--service", "api"][..]] {
        let (output, report) = run_verify_json(&config_path, extra);
        assert!(output.status.success(), "{report}");
        assert_eq!(report["ok"], true);
        let api = &report["services"][0];
        assert_eq!(api["service"], "api");
        assert_eq!(api["ok"], true);
        assert_eq!(api["chunks"], 3);
        assert_eq!(api["head_hash"].as_str().unwrap().len(), 64);
    }

    // Corrupt the middle chunk: non-zero exit, structured break.
    let chunk_path = data_dir
        .join("obsidianlog")
        .join("chunks")
        .join("api")
        .join("1970-01-01-01-1.bin");
    let mut bytes = std::fs::read(&chunk_path).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0xFF;
    std::fs::write(&chunk_path, bytes).unwrap();

    let (output, report) = run_verify_json(&config_path, &[]);
    assert!(!output.status.success(), "{report}");
    assert_eq!(report["ok"], false);
    let error = &report["services"][0]["error"];
    assert_eq!(error["kind"], "modified", "{report}");
    assert_eq!(error["position"], 1);
    assert_eq!(error["sequence"], 1);
}

fn run_verify_with(config_path: &Path, extra: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_obsidianlog"))
        .arg("verify")
        .arg("--config")
        .arg(config_path)
        .args(extra)
        .output()
        .expect("failed to run `obsidianlog verify`")
}

/// Delete api's newest chunk (sequence 2) and its index from disk, then edit
/// the manifest to match, so the remaining chain is internally consistent.
async fn drop_newest_chunk_and_cover_it_up(data_dir: &Path) {
    let root = data_dir.join("obsidianlog");
    std::fs::remove_file(root.join("chunks/api/1970-01-01-02-2.bin")).unwrap();
    std::fs::remove_file(root.join("index/api/1970-01-01-02-2.idx")).unwrap();

    let backend = LocalBackend::new(data_dir, "obsidianlog");
    let mut manifest = backend.read_manifest().await.unwrap();
    let chain = manifest.services.get_mut("api").unwrap();
    chain.chunks.pop();
    let last = chain.chunks.last().unwrap().clone();
    let head = backend
        .get_chunk("api", &last.window, last.sequence)
        .await
        .unwrap();
    chain.head_hash = compute_chunk_hash(&head);
    chain.next_sequence = 2;
    backend.write_manifest(&manifest).await.unwrap();
}

#[tokio::test]
async fn verify_checkpoint_catches_newest_chunks_deleted_with_a_matching_manifest() {
    let dir = tempfile::tempdir().unwrap();
    let data_dir = dir.path().join("data");
    seed(&data_dir).await;
    let config_path = dir.path().join("config.toml");
    write_config(&config_path, &data_dir);
    let checkpoint = dir.path().join("heads.json");
    let checkpoint_arg = checkpoint.to_str().unwrap();

    // Save a checkpoint of the intact archive.
    let output = run_verify_with(&config_path, &["--save-checkpoint", checkpoint_arg]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{stdout}");
    assert!(
        stdout.contains("saved checkpoint of 1 service(s)"),
        "{stdout}"
    );
    let saved: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&checkpoint).unwrap()).unwrap();
    assert_eq!(saved["version"], 1);
    assert_eq!(saved["bucket"], "obsidianlog");
    assert_eq!(saved["services"]["api"]["chunks"], 3);

    // A rolling check against the same file passes and rewrites it.
    let output = run_verify_with(
        &config_path,
        &[
            "--checkpoint",
            checkpoint_arg,
            "--save-checkpoint",
            checkpoint_arg,
        ],
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{stdout}");
    assert!(stdout.contains("checked against checkpoint"), "{stdout}");

    drop_newest_chunk_and_cover_it_up(&data_dir).await;

    // Plain verify can't see it.
    assert!(run_verify(&config_path).status.success());

    // Against the checkpoint it fails, and the checkpoint isn't overwritten.
    let before = std::fs::read_to_string(&checkpoint).unwrap();
    let output = run_verify_with(
        &config_path,
        &[
            "--checkpoint",
            checkpoint_arg,
            "--save-checkpoint",
            checkpoint_arg,
        ],
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(!output.status.success(), "{stdout}");
    assert!(
        stdout.contains("FAIL api")
            && stdout.contains("chain has 2 chunk(s), but the checkpoint recorded 3"),
        "{stdout}"
    );
    assert!(stdout.contains("checkpoint not saved"), "{stdout}");
    assert_eq!(std::fs::read_to_string(&checkpoint).unwrap(), before);

    // JSON mode: stdout stays one JSON object with a structured failure.
    let (output, report) = run_verify_json(&config_path, &["--checkpoint", checkpoint_arg]);
    assert!(!output.status.success());
    let error = &report["services"][0]["error"];
    assert_eq!(error["kind"], "behind_checkpoint", "{report}");
    assert_eq!(error["recorded_chunks"], 3);
    assert_eq!(error["current_chunks"], 2);
}

#[tokio::test]
async fn verify_checkpoint_refuses_bad_input() {
    let dir = tempfile::tempdir().unwrap();
    let data_dir = dir.path().join("data");
    seed(&data_dir).await;
    let config_path = dir.path().join("config.toml");
    write_config(&config_path, &data_dir);

    // A missing checkpoint is an error, not a pass.
    let missing = dir.path().join("missing.json");
    let output = run_verify_with(&config_path, &["--checkpoint", missing.to_str().unwrap()]);
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("reading checkpoint"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    // A checkpoint for another bucket is refused.
    let other = dir.path().join("other.json");
    let checkpoint = Checkpoint::new("someone-else", chrono::Utc::now());
    std::fs::write(&other, checkpoint.to_json().unwrap()).unwrap();
    let output = run_verify_with(&config_path, &["--checkpoint", other.to_str().unwrap()]);
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("is for bucket 'someone-else'"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    // Saving a checkpoint for one service would drop the others' heads.
    let heads = dir.path().join("heads.json");
    let output = run_verify_with(
        &config_path,
        &[
            "--service",
            "api",
            "--save-checkpoint",
            heads.to_str().unwrap(),
        ],
    );
    assert!(!output.status.success());
    assert!(!heads.exists());
}
