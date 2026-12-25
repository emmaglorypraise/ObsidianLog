//! Command-line interface definition.
//!
//! The CLI is declared as a [`clap`] derive tree. Keeping it in the library lets
//! the crate own its own argument surface and lets tests construct invocations
//! directly.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};

/// ObsidianLog: long-term, tamper-evident operational log archival on Sia.
#[derive(Debug, Parser)]
#[command(name = "obsidianlog", version, about, long_about = None)]
pub struct Cli {
    /// Path to the ObsidianLog config file (defaults to the platform config dir).
    #[arg(long, short, global = true, value_name = "FILE")]
    pub config: Option<PathBuf>,

    #[command(subcommand)]
    pub command: Command,
}

/// Top-level subcommands, mirroring the `obsidianlog <verb>` surface.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Interactive setup wizard: generate keys, configure indexd, write config.
    Init(InitArgs),

    /// Run the Vector-compatible HTTP ingest server.
    Serve(ServeArgs),

    /// Query archived logs by time range, service, level, host, or keyword.
    Query(QueryArgs),

    /// Traverse and validate the full hash chain for tamper-evidence.
    Verify(VerifyArgs),
}

/// Arguments for `obsidianlog init`.
#[derive(Debug, Args)]
pub struct InitArgs {
    /// Run non-interactively, accepting defaults where possible.
    #[arg(long)]
    pub non_interactive: bool,

    /// Overwrite an existing configuration if one is present.
    #[arg(long)]
    pub force: bool,
}

/// Arguments for `obsidianlog serve`.
#[derive(Debug, Args)]
pub struct ServeArgs {
    /// Address to bind the HTTP ingest endpoint to (overrides the config file).
    #[arg(long, value_name = "ADDR")]
    pub bind: Option<String>,
}

/// Arguments for `obsidianlog query`.
#[derive(Debug, Args)]
pub struct QueryArgs {
    /// Inclusive lower bound of the time range: RFC 3339, or relative to now
    /// (e.g. `24h`, `30m`, `7d`).
    #[arg(long, value_name = "TIME")]
    pub from: Option<String>,

    /// Inclusive upper bound of the time range: RFC 3339, or relative to now
    /// (e.g. `1h`, `30m`, `7d`).
    #[arg(long, value_name = "TIME")]
    pub to: Option<String>,

    /// Filter by service name.
    #[arg(long, value_name = "NAME")]
    pub service: Option<String>,

    /// Filter by log level (e.g. info, warn, error).
    #[arg(long, value_name = "LEVEL")]
    pub level: Option<String>,

    /// Filter by originating host.
    #[arg(long, value_name = "HOST")]
    pub host: Option<String>,

    /// Free-text keyword to match within log lines.
    #[arg(long, value_name = "TEXT")]
    pub keyword: Option<String>,

    /// Output format for matched records.
    #[arg(long, value_enum, default_value_t = OutputFormat::Human)]
    pub format: OutputFormat,
}

/// Arguments for `obsidianlog verify`.
#[derive(Debug, Args)]
pub struct VerifyArgs {
    /// Restrict verification to a single service's chain.
    #[arg(long, value_name = "NAME")]
    pub service: Option<String>,

    /// Output format for the verification results.
    #[arg(long, value_enum, default_value_t = VerifyFormat::Human)]
    pub format: VerifyFormat,

    /// Also check each service against the chain heads saved in this
    /// checkpoint file, catching newest chunks deleted together with a
    /// matching manifest edit (ADR-0018). Keep the file outside the archive.
    #[arg(long, value_name = "FILE")]
    pub checkpoint: Option<PathBuf>,

    /// After every service passes, save each service's chain head to this
    /// file, for a later `--checkpoint` run. Not written if anything fails.
    /// May be the same path as `--checkpoint`.
    #[arg(long, value_name = "FILE", conflicts_with = "service")]
    pub save_checkpoint: Option<PathBuf>,
}

/// Rendering format for verify results.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum VerifyFormat {
    /// One OK/FAIL line per service.
    Human,
    /// A single JSON object with a result per service, for CI scripts.
    Json,
}

/// Rendering format for query results.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OutputFormat {
    /// Human-readable, colorized terminal output.
    Human,
    /// A pretty-printed, structured JSON array of matched records.
    Json,
    /// Raw decrypted log bytes, one JSON object per line, for piping to `jq`.
    Raw,
}
