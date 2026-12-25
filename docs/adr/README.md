# Architecture Decision Records

This directory holds Architecture Decision Records (ADRs) — short documents that
capture a significant architectural decision, its context, and its consequences.
The Month 1 deliverables include "an ADR documenting finalized storage
decisions"; this is where those live.

We follow the lightweight [Michael Nygard format](https://cognitect.com/blog/2011/11/15/documenting-architecture-decisions).

## Index

- [0001 — Record architecture decisions](0001-record-architecture-decisions.md)
- [0002 — Encryption and nonces](0002-encryption-and-nonces.md)
- [0003 — Per-service chains and serialized writes](0003-per-service-chains-and-serialized-writes.md)
- [0004 — Workspace layout and storage abstraction](0004-workspace-layout-and-storage-abstraction.md)
- [0005 — Storage data model](0005-storage-data-model.md)
- [0006 — Sia integration (feature-gated, pinned SDK)](0006-sia-integration.md)
- [0007 — Indexer topology: hosted-default, bring-your-own-indexer](0007-indexer-topology.md) _(Proposed — Month 3)_
- [0008 — Reducing Sia object overhead (coalesce manifest, fold index)](0008-sia-object-overhead.md)
- [0009 — Manifest-assigned service ids as the nonce discriminator](0009-service-id-nonce-discriminator.md)
- [0010 — Chunk sequence as part of the storage path](0010-sequence-in-storage-path.md)
- [0011 — The standalone ingest binary requires an explicit encryption key](0011-ingest-binary-requires-explicit-key.md)
- [0012 — `/ingest` relies on network isolation, not request authentication](0012-ingest-trust-boundary.md)
- [0013 — Refuse to ingest when a service has chunks but no manifest entry](0013-refuse-ingest-on-lost-manifest-with-existing-chunks.md)
- [0014 — Advisory lock enforces the single-writer assumption per data directory](0014-single-writer-advisory-lock.md)
- [0015 — One bundled credential item for single-prompt setup](0015-bundled-credential-single-prompt-setup.md)
- [0016 — Per-chunk subkeys so nonce safety doesn't depend on the manifest](0016-per-chunk-subkeys.md)
- [0017 — `verify` reconciles the backend's contents with the manifest](0017-verify-reconciles-backend-with-manifest.md)
- [0018 — `verify` checks chain heads against a saved checkpoint](0018-verify-checkpoints.md)

## Adding an ADR

Copy [`0000-template.md`](0000-template.md), increment the number, and set the
status to `Proposed`.
Once agreed, change it to `Accepted`. Superseding an old decision? Mark the old
one `Superseded by NNNN` and link both ways.
