# Contributing

Written by Muse; maintained with the project owner.

- `cargo test` and `cargo clippy --all-targets` must pass.
- Every fix needs a regression test. Every feature needs docs in
  README (English first, Chinese summary) teaching how to use it.
- Docs must never claim more than the code does. State limits
  plainly; the coverage map exists because honesty is the product.
- Dangerous effects must never execute live during replay without
  an explicit human decision. No exceptions.
