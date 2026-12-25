# 0018 — `verify` checks chain heads against a saved checkpoint

- Status: Accepted
- Date: 2026-12-25

## Context

ADR-0017 made `verify` reconcile storage with the manifest, so a rolled-back
manifest is caught while the newer chunks are still stored. It left one gap:
someone who can write to both storage and the manifest can delete a service's
newest chunks **and** edit the manifest to match. Every remaining chunk still
links to the one before it, the manifest's head hash matches the new newest
chunk, and nothing in storage is unlisted, so `verify` reports the chain
intact. They can't add or alter logs without the key, but they can silently
drop the most recent ones.

Nothing inside the archive can catch this, because the attacker controls
everything inside it. The only defence is a record of an earlier head kept
somewhere they can't write. The docs already told users to keep `verify`'s
output elsewhere and check that chunk counts only go up, but nothing checked
it for them.

We considered three places to publish heads:

1. **A checkpoint file** that `verify` writes and later checks against. The
   user keeps it outside the archive (a CI artifact, a separate repository).
2. **Auto-publishing from `serve`** to a second location after every chunk.
   Always current, but it needs a second storage target and new config, it
   touches the write path, and the `serve` host holds credentials for both
   locations, so compromising it often defeats both.
3. **Anchoring heads in a public log** (OpenTimestamps, a Sia transaction).
   Strongest, but it adds a network and third-party dependency to `verify`,
   anchors take minutes to hours to confirm, and the proofs still need storing
   locally.

## Decision

We will add checkpoint files to `verify` (option 1):

- `obsidianlog verify --save-checkpoint <FILE>` writes, for every service
  with at least one chunk, its chunk count and head hash. It writes only when
  every service passed, so a checkpoint never records a tampered archive. The
  file is written atomically (a temporary file, then a rename).
- `obsidianlog verify --checkpoint <FILE>` runs every existing check, then
  fails a service if:
  - it has fewer chunks than the checkpoint recorded, including none at all
    (`ArchiveMismatch::BehindCheckpoint`), or
  - the chunk at the checkpoint's position doesn't hash to the recorded head
    (`ArchiveMismatch::DivergesFromCheckpoint`): the chain was rewritten after
    the checkpoint.

  Services the checkpoint doesn't mention are verified as before, so new
  services don't fail. A missing or unreadable checkpoint file is an error,
  never a silent pass.
- Both flags can be given together, even with the same path. That checks
  against the previous checkpoint and then replaces it: the rolling setup a
  scheduled CI job wants.
- `--save-checkpoint` can't be combined with `--service`, because a
  checkpoint covering one service would drop the others' heads.

The format is versioned JSON, readable and easy to diff:

```json
{
  "version": 1,
  "bucket": "obsidianlog",
  "created_at": "2026-12-25T12:00:00Z",
  "services": {
    "api": { "chunks": 42, "head_hash": "3f9a…" }
  }
}
```

Recording the chunk count rather than a sequence number works because
`verify` already checks that a chain starts at genesis and its sequence
numbers run without gaps, so the Nth chunk is always at position N − 1.
`verify` refuses a checkpoint with an unknown `version`, or whose `bucket`
doesn't match the archive being verified.

The types (`Checkpoint`, `CheckpointHead`) live in `obsidianlog-core`. They
are `#[non_exhaustive]` so a later ADR can add fields, such as a signature or
an anchor proof, without a breaking change. The comparison is a pure function
in `obsidianlog-store`'s `chain` module, and file I/O stays in the CLI. The
two new failures are `ArchiveMismatch` variants, which ADR-0017 made
`#[non_exhaustive]` for exactly this.

The checkpoint is not signed. `verify` deliberately runs without the
encryption key, and a signature made with a key stored next to the
archive would add little. The file's protection is where it's kept.

## Consequences

- Deleting a service's newest chunks and editing the manifest to match is now
  caught for every chunk up to the last saved checkpoint.
- Chunks written after the last checkpoint can still be dropped undetected.
  Running `verify --checkpoint F --save-checkpoint F` on a schedule keeps that
  window small. The docs must say this plainly and not claim more.
- A checkpoint stored where the attacker can also write proves nothing. The
  docs must say to keep it off the archive host.
- There's no change to the storage format, the manifest, `serve` or ingest,
  so existing archives need no migration, and not using the flags behaves
  exactly as before.
- Options 2 and 3 remain possible later. Both would publish this same file
  format rather than invent a new one.
