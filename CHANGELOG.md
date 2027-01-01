# Changelog

## 0.2.0

- Security hardening: per-run token auth on every local server
  (proxy, timeline UI, OTel receiver), glued-name dangerous
  classification (`chargecard`, `deleteuser`), MCP notification
  handling, streaming capsule load with size caps, cross-host
  replay binding, method-downgrade and header-injection fixes.
- `matd resume` + progress memory, npm package `@alen1115/matd`,
  winget submission, exe icon matching the brand mark.
- 157 tests.

## 0.1.1 - 0.1.9

- Self-update (`matd update`), one-line installers, favicon and
  duplicate-download fixes, several adversarial audit rounds
  (secret-file snapshot exclusion, binary-attachment secret
  scanning, shield bypasses, typo'd `--mode` hard error).

## 0.1.0

- Vector clocks, causal DAG, deterministic scheduler gate,
  shared-resource version pinning.
- Side-effect record/replay firewall: semantic hash, breakpoint
  on mismatch, auth fingerprint binding, percent/number
  normalization.
- SQLite + zstd portable capsule with secret redaction, tamper
  rejection, atomic save.
- MCP relay (stdio) and hudsucker HTTP/HTTPS MITM proxy with
  local CA, header/binary-faithful replay.
- Content-addressed incremental snapshots, streamed hashing,
  disk blob store, permission preservation, CoW acceleration
  (Linux FICLONE, macOS clonefile, Windows ReFS block cloning).
- React + React Flow branch timeline UI; Tauri desktop shell.
- Python framework adapter (Tracer + LangGraph-style callbacks).
- Nine audit rounds: red-team, encoding bypass, identity binding,
  path escape, fuzz, performance, clippy, stranger walkthrough,
  frontend. 42 tests.
- V2: CAS snapshots, CoW, DB rewind, branch diff, Pin & Assert.
- V3: chaos branches, shareable capsule, trace-to-code, profiler.
- V4: dreaming, speculative shield, DPO export.
- Zero-code `matd run`, swimlane smart folding, virtual clock,
  PII/secret scrubber, schema-drift fingerprint, structural
  skeleton matching, MCP + OpenTelemetry receivers,
  .matdignore, ring buffer, taint tracking, agent identity
  inference, prompt patch export. 65 tests.
