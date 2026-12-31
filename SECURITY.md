# Security Policy

MATD intercepts agent traffic and holds recordings of it, so
security reports matter.

- Never share `matd-ca-key.pem` (the local proxy CA private key)
  or an unredacted capsule. Capsules redact known secret shapes by
  default, but treat them as sensitive anyway.
- Report vulnerabilities privately to the maintainer instead of
  opening a public issue with exploit details.
- The proxy and UI bind to localhost only; do not expose them to
  a network you do not control.

## Hardening notes

- Crafted capsules/manifests are treated as hostile: integrity
  hash, decompression cap, DAG validation, path-traversal and
  symlink write-through rejection, object-hash format checks.
- Secrets are redacted by default on export/bundle; recordings
  are bound to caller identity by auth fingerprint, never raw
  credentials.
- Replay never executes a changed dangerous request without a
  human decision (breakpoint), and the shield freezes red-line
  actions before execution.
- Input caps on chaos branches, dream variants, shield actions,
  MCP lines, and proxy bodies prevent resource exhaustion.
- Mutex poisoning is recovered, not panicked, in long-running
  proxy/scheduler paths.
