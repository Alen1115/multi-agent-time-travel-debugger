# Multi-Agent Time-Travel Debugger

> Built by Muse.

Not a conversation log. An interception layer that sits between agents
and the outside world, so a multi-agent run can be rewound, forked, and
replayed without repeating irreversible side effects.

## Install (one line, no Rust, no Node)

npm (any OS with Node):

```sh
npx @alen1115/matd help
# or: npm install -g @alen1115/matd
```

Windows (winget — package submitted, awaiting Microsoft approval; until then use the PowerShell line below):

```powershell
winget install Alen1115.MATD
```

Windows (PowerShell):

```powershell
irm https://raw.githubusercontent.com/Alen1115/multi-agent-time-travel-debugger/main/install.ps1 | iex
```

macOS / Linux:

```sh
curl -fsSL https://raw.githubusercontent.com/Alen1115/multi-agent-time-travel-debugger/main/install.sh | sh
```

That downloads one prebuilt binary (the timeline UI is embedded
in it) and puts `matd` on your PATH. Use this one-line install
instead of downloading the `.exe` by hand: a manual download
lands in Downloads, and downloading again creates a second copy
named `matd-windows-x86_64 (1).exe` while the old one keeps
running — the classic "I updated but nothing changed" trap.
After installing, open a new terminal (so `matd` is found), verify with `matd version`, and update later
with `matd update` (never re-download by hand).

### Windows warning? That's expected (for now)

The Windows binary is not code-signed yet (free SignPath
Foundation signing is being set up), so Windows and Edge warn
about an unknown publisher. This is normal for a new open
source release, not a virus warning. To proceed:

1. In Edge, if the download is blocked, click the download and
   choose **Keep** (仍要保留).
2. When you run `matd-windows-x86_64.exe`, if SmartScreen says
   "Windows protected your PC", click **More info** (其他資訊),
   then **Run anyway** (仍要執行).

You can verify the download against the `.sha256` file next to
it on the release page.

## Why local-first, cross-model, open format

MATD runs 100% locally as a single binary. Your code,
prompts and secrets never leave your network — no cloud
platform can promise that. It debugs Claude + local Llama +
GPT collaborating in one timeline, because no single vendor's
debugger will ever optimize a competitor's model. The `.matd`
capsule is an open format (documented SQLite + zstd, Apache-2.0
tooling), meant to become what `.git` and `.har` are: a
standard no company controls.

## It remembers your progress

MATD remembers your last recording and command (in
`~/.matd/progress.json`, local only). Next time:

```sh
matd resume        # reopen your last recording's timeline
matd ui            # no --capsule needed; uses the last one
matd               # shows "Last time: ..." at the top
```

## Zero-code integration (start here)

```sh
matd run -- python my_agents.py
matd run --replay -- python my_agents.py
```

One command wraps your existing program: MATD starts its
interception proxy, injects `HTTPS_PROXY`, `OPENAI_BASE_URL`,
`ANTHROPIC_BASE_URL` and the local CA into the child
environment, and records everything. No code changes, no
framework switch — LangGraph, CrewAI, AutoGen, Claude Code,
or a hand-written script all work unchanged.

Every local server MATD starts (proxy, timeline UI, OTel
receiver) requires a fresh per-run token, printed only in the
URL/instructions for you: other local processes and websites
cannot read replayed responses, read your timeline, or poison
a recording just by connecting to 127.0.0.1. `matd run`
injects the token into the wrapped child automatically.

Agent identity is inferred automatically from each system
prompt (or an optional `X-Agent-Name` header), so parallel
agents land in separate swimlanes with zero code changes.
OpenTelemetry-instrumented frameworks can stream spans in:

```sh
matd otel --port 4318
# copy the OTEL_EXPORTER_OTLP_ENDPOINT + OTEL_EXPORTER_OTLP_HEADERS
# line matd prints (it carries a per-run token), then:
python my_agents.py
```

Fixed a prompt in the timeline? Locate it in your code and
get an applyable diff:

```sh
matd patch "old prompt text" "new prompt text"
```

Updating later is one command — it downloads the newest
release, verifies its checksum, and replaces itself:

```sh
matd update
```

## Use it with your own AI agents

MATD is a terminal tool. Connect your agents, record one run,
then rewind and replay it without repeating real side effects.
Keep the terminal open while `matd ui` is running — closing it
stops the timeline page (your recording file is already saved).

```sh
# 1. Record: start the proxy, point your agent at it, run it.
matd proxy --mode record --capsule session.matd --port 8080
#    copy the HTTPS_PROXY=http://matd:<token>@127.0.0.1:8080 line
#    matd prints (per-run token), plus SSL_CERT_FILE=matd-ca.pem

# 2. Look at what happened: causal timeline in your browser.
matd ui --capsule session.matd
#    open the http://127.0.0.1:1421/?token=... URL matd prints

# 3. Replay after changing a prompt: recorded charges/messages
#    answer from tape; a changed dangerous request breakpoints
#    for your decision instead of executing again.
matd proxy --mode replay --capsule session.matd --port 8080
```

Using MCP tools instead of HTTP? Put the relay between your
agent and its MCP server:

```sh
matd mcp-relay --mode record --capsule session.matd -- <server command>
matd mcp-relay --mode replay --capsule session.matd -- <server command>
```

Prefer building from source? `cargo build --release` works too.


## What exists today (milestones 1–10)

- **Causal ordering** — vector clocks and a causal DAG. Concurrent
  agents are never given an invented order; a deterministic scheduler
  replays the same recorded race identically every time. Shared
  resources are versioned and reads are pinned to the newest version
  that causally happens-before the reader.
- **Side-effect gateway** — record/replay proxy core. Requests are
  matched by semantic hash (volatile fields like timestamps stripped,
  amounts and recipients kept). A match is served from the recording;
  a mismatch stops at a breakpoint for a human decision instead of
  guessing. Dangerous effects never execute live during replay
  without explicit approval.
- **Workspace snapshots** — content-addressed, incremental. Capturing
  a large workspace after a small edit stores only the changed blobs.
  Copy-on-write filesystems (OverlayFS/Btrfs, APFS clonefile, ReFS
  block cloning) are an acceleration layer over this model, not a
  requirement.
- **Coverage map** — every channel labeled intercepted / mocked /
  bypassed / unknown. Replay confidence is computed from what was
  actually observed, never assumed.
- **Portable debug capsule** — a whole session (DAG, recordings,
  coverage) in one `.matd` file: SQLite in WAL mode while writing,
  checkpointed, then zstd-compressed with a SHA-256 integrity header.
  Secret-looking fields (API keys, passwords, authorization, tokens)
  are redacted before export by default, and a tampered capsule is
  rejected on load instead of replaying altered history.
- **MCP relay** — sits between an agent and a real MCP server over
  stdio (`matd mcp-relay --mode record|replay --capsule <path> -- <server>`).
  `tools/call` is intercepted, classified (unknown tools default to
  dangerous), taped in record mode, answered from tape in replay
  mode, and stopped at a breakpoint error when a changed call does
  not match the recording.
- **HTTP(S) proxy** — hudsucker MITM proxy
  (`matd proxy --mode record|replay --capsule <path> --port 8080`).
  Point the agent's `HTTP(S)_PROXY` at it; for HTTPS the client must
  trust the generated local CA certificate (`matd-ca.pem`, key stays
  on the owner's machine). Classification: dangerous words in the
  target (charge, pay, delete, …) override the method, plain GET is
  read-only, writes with an idempotency key are idempotent, and
  everything else is dangerous and breakpoint-guarded during replay. Verified end-to-end with a real
  TLS client against a local HTTPS server: record hits the server
  once, replay answers from tape (`x-matd-source: replay`), a changed
  amount returns 409, server hit count stays at one. Extra upstream
  roots can be added with `MATD_UPSTREAM_CA` (enterprise/private CA).
  Known limit: leaf certificates for raw IP hosts lack an IP SAN, so
  use hostnames. `matd inspect <capsule>` prints a capsule's events,
  recordings, and coverage.

## Copy-on-write snapshots (milestone 10)

`src/cow.rs` clones files and whole workspace trees with
filesystem copy-on-write where available — Linux `FICLONE`
(Btrfs/XFS), macOS `clonefile` (APFS), Windows ReFS block cloning
via `FSCTL_DUPLICATE_EXTENTS_TO_FILE` (Dev Drive) — and falls back
to a plain copy, reporting which happened per file so a slow copy
is never mistaken for a cheap clone. The Windows path compiles
for the windows-gnu target; real ReFS verification is pending
(see VERIFY.md).
On the build VM the filesystem refused reflinks (EPERM), so the
fallback path is the verified one here; the reflink path compiles
and is exercised wherever the filesystem allows it.

## Local-state time travel (CAS snapshots)

Workspace state rewinds without a VM: `.matd/objects/<blake3>`
holds zstd-compressed file contents by content hash,
`.matd/snapshots/<id>.json` holds each node's
`{ "path": "hash" }` manifest. BLAKE3 hashing is fast enough to
scan the workspace before every mutating tool call; only changed
files are stored. Independent of the user's `.git`, no admin
rights, identical on Windows/macOS/Linux.

```sh
matd snapshot [workspace]      # capture now
matd snapshots [workspace]     # list
matd restore <id> [workspace]  # rewind: restore + delete later files
matd mcp-relay --mode record --capsule session.matd --workspace . -- <server>
# ^ auto-snapshots before every non-read-only tool call
```

Large workspaces (>5GB) or `matd snapshot --cow` switch to
OS-native copy-on-write: macOS `clonefile()`, Linux `FICLONE`
(Btrfs/XFS), Windows ReFS block cloning (put the project on a
Dev Drive). Zero-copy where the filesystem supports it, honest
copy fallback with guidance where it does not. OverlayFS mounts
need root, so MATD does not use them; FICLONE covers the same
need without privileges.

Single-file databases (`.db` / `.sqlite` / `.sqlite3`) are
captured through the SQLite Online Backup API, so the snapshot
is consistent even while an agent holds the database open in
WAL mode; `-wal`/`-shm` sidecars are folded in, never stored
separately, and stale sidecars are removed on restore.

Standalone database services are not snapshotted; instead
`matd db-sandbox` opens a real connection and keeps agent
writes uncommitted until you say `.commit` (commands on stdin,
meta-commands `.rewind <step>` / `.recorded` / `.commit` /
`.discard` / `.quit`; EOF/drop rolls back):

```sh
matd db-sandbox app.sqlite
matd db-sandbox postgres://alice@db.example.com:5432/shop   # password via PGPASSWORD
matd db-sandbox redis://cache.example.com:6379/0            # password via REDISCLI_AUTH
matd db-sandbox rediss://cache.example.com:6380/0           # TLS
```

SQLite and Postgres run agent writes inside one uncommitted
transaction; rewind really rolls back and replays the recorded
writes up to the target step; agent `COMMIT`/multi-statement
input is blocked before it reaches the database; after a commit
or discard a fresh sandbox transaction opens, so later writes
never autocommit. Postgres speaks the wire protocol directly
(no driver dependency): cleartext/MD5/SCRAM-SHA-256 auth,
`sslmode=prefer|require|disable` in the URL (TLS certificates
verified; private CA via `MATD_UPSTREAM_CA`), simple queries
with text rows. Not supported: prepared statements, COPY,
LISTEN/NOTIFY, client certificates, GSS/SSPI auth. A statement
error aborts the Postgres transaction until `.rewind`, same as
psql. Redis queues commands in `MULTI`: nothing executes or is
visible until `.commit` (`EXEC`), `.discard` is `DISCARD`,
rewind re-queues up to the step, and queued reads cannot see
queued writes (their real replies arrive at `EXEC`) — that is
Redis `MULTI` semantics. Agent `EXEC`/`FLUSHALL`/admin/script
commands are blocked before they reach the server. For full
isolation, run the database in a Docker container per session.

## Regression diff and Pin & Assert

After changing a prompt and safely re-running, compare branches
node by node instead of eyeballing the final message:

```sh
matd diff branch-a.matd branch-b.matd --fork-at 3
# GREEN same / YELLOW payload changed (keys listed) / RED broken
```

Lock downstream behavior you are happy with, then assert it
survives every upstream change:

```sh
matd pin session.matd 7 "Agent C must call send_report"
matd assert branch-b.matd
# REGRESSION DETECTED: pinned behavior missing: Agent C:mcp:record
```

Pins live in `.matd/pins.json` (commit them; they are your
team's regression tests for agent behavior).

## V3/V4: chaos, capsule sharing, CI tests, profiling, dreaming, shield, DPO

```sh
matd chaos session.matd --at 4 --branches 20 --seed 42 -- python my_agents.py
# LIVE: each branch really runs your agent through the replay
# proxy with its fault (503/timeout/empty/malformed/prompt-
# injection/slow/duplicate/rate-limited) injected into the
# first intercepted request; outcomes (survived / breakpoint /
# loop risk / crashed) are measured from the run. The agent
# sees $MATD_CHAOS_FAULT/$MATD_CHAOS_BRANCH/$MATD_CHAOS_SEED.
# Without a command only the deterministic plan is printed —
# no outcomes are claimed. Faults fire once per branch;
# slow-response delay is capped at 3s; timeout is an immediate
# simulated 504. --timeout <secs> caps each branch (default 120).

matd bundle session.matd --out bug_report.matd
matd unbundle bug_report.matd
# one shareable file: events, packets, CAS snapshots, DB state, pins
# Secret files (.env, *.pem, *.key, id_rsa, credentials*) are
# never snapshotted or bundled. Binary attachments (CAS objects)
# are decompressed and scanned for known secret patterns
# (API keys, tokens, PEM keys, JWTs, emails, card numbers);
# bundling is refused if one is found, because rewriting those
# bytes would corrupt the CAS hash. Remove/rotate the secret
# and re-snapshot, or pass --allow-binary-secrets only after
# checking the hit is not a live secret.

matd export-test session.matd --format pytest --out test_matd_regression.py
matd export-test session.matd --format vitest --out matd.regression.test.ts
# CI regression tests that replay from tape at zero API cost

matd profile session.matd
# per-node tokens / dollars / ms / context redundancy + critical path

matd dream session.matd --at 4 --variants 50 -- python my_agents.py
# LIVE counterfactual self-improvement: each prompt variant is
# really run through the replay proxy (recorded effects answer
# from tape; a changed dangerous request breakpoints instead of
# executing), the events that run produced are scored against
# your pins + token cost, and the cheapest perfect variant
# becomes a PR draft (human reviews; never auto-merges). A
# crashed/timed-out variant can never win. Variants run
# sequentially so they cannot race in your workspace;
# --timeout <secs> caps each one (default 120).
# Your command reads the variant prompt from
# $MATD_VARIANT_PROMPT_FILE (also $MATD_VARIANT_PROMPT when
# small), plus $MATD_VARIANT_INDEX / $MATD_VARIANT_STRATEGY,
# and may write $MATD_RESULT_FILE as JSON
# {"agent":"agent","kind":"matd:result","payload":{"ok":true,"tokens":123}}
# to report its outcome/cost for pin scoring.
# Variant generation: deterministic strategy mutation by
# default, or plug in your own meta-optimizer (MATD ships no
# model and no key). Either an OpenAI-compatible LLM endpoint
# (OpenAI, local Ollama/LM Studio, a gateway):
#   MATD_OPTIMIZER_URL=https://api.openai.com/v1/chat/completions
#   MATD_OPTIMIZER_MODEL=<your model>
#   MATD_OPTIMIZER_API_KEY=<your key, sent only to that URL>
# (plain http:// is accepted only for localhost, so a key
# cannot cross the network in cleartext; --optimizer-url /
# --optimizer-model flags override the environment), or a
# local command that reads {"base_prompt","count","seed"} JSON
# on stdin and prints a JSON array of variant prompts:
#   MATD_OPTIMIZER_COMMAND="python my_optimizer.py"
# (--optimizer-command "<cmd>" flag works too; no shell is
# involved). Optimizer output is untrusted text: count, size,
# duplicates are enforced, any shortfall or failure is filled
# with fixed strategies, and the printed note says which
# source produced the variants.
# `matd dream session.matd --offline` only scores variants
# against the recording and says so — it runs nothing.

matd shield action.json
# action.json is a bare action, or {"action": ..., "downstream":
# [...next recorded actions...]} to preview downstream too
matd proxy --mode record --capsule session.matd --port 8080 --shield
# speculative execution shield: red-line actions freeze before
# they reach the real network

matd export-dpo failed.matd fixed.matd --fork-at 3 --out dpo.jsonl
# step-level DPO contrast pairs (HuggingFace TRL JSONL)
```

## Deterministic scheduler (milestone 9)

Vector clocks record causal order; the replay scheduler enforces
it. `ReplayScheduler` gates agent threads so events execute
strictly in the DAG's deterministic order — racing threads replay
identically every time (proven over 50 scrambled runs).
`ReplayScheduler::for_fork` schedules only an event's ancestor set,
so rewinding and branching replays exactly the history that caused
that point. Completion is panic-safe: one bad event cannot deadlock
the replay.

## Framework adapter (milestone 8)

External interception cannot see in-process memory, so frameworks
report it: `adapters/python/matd_adapter` provides a `Tracer`
(events, messages, state checkpoints with diffs) and a duck-typed
`LangGraphCallbackHandler` (pass it in `callbacks=[...]`, no
langchain import needed). Events are JSON lines; merge them into a
capsule with `matd import-events events.jsonl --capsule session.matd`.
Adapter events are labeled `source: adapter`, secrets are redacted
on import, and the timeline shows internal state next to
intercepted effects. The adapter records state only — stopping a
real charge from repeating stays with the proxy/MCP gateway.

## Red-team audit (milestone 7)

We attacked our own claims and fixed what broke, each with a
regression test in `tests/redteam.rs`:

- A changed request could hide inside a nested/top-level
  `timestamp` object and match the recording. Volatile fields are
  now stripped only when scalar and top-level.
- `GET /charge?amount=2000` was classified read-only by method.
  Dangerous words in the target now override the method.
- Secret redaction missed `x-api-key`, `access_key`, credentials,
  `sk-`/`ghp_`/`AKIA` keys, JWTs, and secrets in URL queries.
- A crafted capsule header could panic the loader; decompression
  was unbounded; row JSON used `unwrap`; the event graph was not
  validated. All now error cleanly with caps and DAG validation.
- Unknown MCP methods were forwarded live during replay. They now
  stop at a breakpoint.
- Snapshot restore could write through a planted symlink out of
  the workspace. It now refuses.
- The local CA private key file is now owner-only (0600 on Unix),
  and proxy bodies are capped at 64 MiB.

Second audit round (same milestone) found and fixed: recordings
silently overwritten by a later different response (first now
wins), query-parameter order changing the semantic hash, a
predictable temp DB path open to symlink pre-planting, capsule
header counts not verified against contents, proxy request/response
pairing using a single slot (now a queue), adapter import parent
indexes skewed by blank lines, and snapshot restore dropping
empty directories.

Known weaknesses were then fixed one by one: proxy recordings now
keep response headers and exact binary bytes (base64), with
cookie/authorization headers redacted on export; snapshot hashing
is streamed, blobs can live on disk (`with_blob_dir`), and Unix
permission bits are preserved; the UI server is threaded;
coverage confidence counts expected channels as unknown when
absent, so trivial channels cannot inflate it; MCP relay lines
are capped at 16 MiB; the scheduler has `wait_turn_timeout` and
`abandon_current` so a dead agent cannot deadlock replay forever.

Third audit round fixed: duplicate scheduler waiters could both
execute the same event (turns are now claimed by exactly one
waiter); capsule save was not atomic (now temp file + fsync +
rename); dangerous-word matching used substrings, so
`payload.example.com` tripped the "pay" rule (now whole segments);
JSON-RPC batch messages could hide `tools/call` (blocked in
replay, labeled unknown in record); snapshot disk blobs are
re-hashed after copy so a file changing mid-capture cannot poison
the store; the Python adapter's state diff is now atomic under
its lock; UI connections have read timeouts.

Fourth audit round fixed: percent-encoded paths (`/%63harge`)
bypassed dangerous classification and hashed differently from
`/charge` (now percent-normalized in both); `2000` vs `2000.0`
hashed differently (numbers canonicalized); recordings were not
bound to the caller's identity, so the same URL under another
account could replay the first account's response (now an
authorization/cookie hash fingerprint is part of the semantic
hash, raw credentials never stored); adapter import silently
dropped invalid parents (now a hard error).

Fifth audit round fixed: the UI static file server could be
escaped with `//etc/passwd` (absolute path discarding the dist
directory; verified live before/after); crafted recording headers
could panic the proxy during replay (now validated and skipped);
vector clock tick saturates instead of overflowing; a
deterministic mutation fuzz test (600 mutated/truncated capsules)
proves the loader errors instead of panicking.

Sixth audit round (performance): deterministic ordering
re-sorted the whole ready set every step, O(n^2 log n) — measured
166ms at 5k independent events, extrapolating to ~16s at 50k.
Replaced with a min-heap Kahn pass, identical tie-breaking:
5k in 2.5ms, 50k in 37ms, chain of 50k in 25ms
(`examples/bench.rs`).

Seventh audit round: `cargo clippy --all-targets` is now clean
and the tree is `cargo fmt`-formatted; the CLI had no `help`
command and silently ran the demo on unknown commands (now prints
usage, exit code 2); Cargo.toml declared Apache-2.0 but no
LICENSE file existed (added).

Eighth audit round (stranger walkthrough of the Run section in a
clean copy): `matd inspect x.matd | head` panicked on broken pipe
(now one buffered write), a crafted capsule with a short
recording key could panic inspect slicing (fixed), the Run
section never explained how a client uses the proxy CA (added),
and import-events had no sample input (examples/make_events.py).

Ninth audit round (frontend): malformed `/api/session` payloads
could white-screen the UI (now shape-validated, fetch abortable);
agent lane lookup was O(events × agents) (now a map); large
timelines render only visible elements; megabyte payloads are
truncated in the detail panel; the recordings list is capped.

Still open, stated plainly: the UI server is localhost-only by
design; in-memory snapshot mode still holds blobs in RAM (use
`with_blob_dir` for large workspaces); a killed agent process
needs the caller to use the scheduler timeout/abandon path.

## Honest boundaries

- No tool intercepts literally everything an arbitrary process does.
  Channels that escape interception are labeled, not hidden.
- The outside world cannot be rewound. Replay prevents repeating
  harm; it does not undo it.
- Agent-internal memory variables require framework adapters; the
  interception layer alone cannot see inside a process.
- Dream variant generation is deterministic mutation unless
  you plug in your own meta-optimizer (LLM endpoint or local
  command, your key, your cost); MATD ships no model. Live
  dream/chaos run your command
  sequentially through the replay proxy: read-only replay misses
  can still go live (same rule as `matd run --replay`), so point
  them at agents whose read-only calls are safe to repeat.
- DB sandbox has real SQLite, Postgres (wire protocol:
  simple queries, password/SCRAM auth, optional TLS) and
  Redis (RESP, MULTI queue) connection layers, tested
  against protocol mock servers in CI; prepared statements,
  COPY, LISTEN/NOTIFY and Redis scripts are not supported.

## Roadmap

1. ✅ Core engine: causal DAG, effect gateway, snapshots.
2. ✅ Portable debug capsule: SQLite (WAL) + zstd, redaction, integrity.
3. ✅ MCP relay. ✅ HTTP(S) proxy (hudsucker), HTTPS verified with a real TLS client.
4. ✅ React + React Flow branch timeline UI (`ui/`), served by
   `matd ui --capsule <path>` with `/api/session` JSON; Tauri desktop
   shell in `src-tauri/` with icons and CSP (not yet compiled —
   needs the platform webview dev libraries, first build on
   Windows/macOS; see VERIFY.md).
   Try it: `matd demo-capsule demo.matd && matd ui --capsule demo.matd`.
5. ✅ Red-team audit, framework adapter (Python + LangGraph),
   deterministic scheduler enforcement, copy-on-write snapshots.
6. Owner verification: Tauri desktop first build, ReFS on a
   real Dev Drive, macOS clonefile (see VERIFY.md).

## Run

```sh
cargo test            # 176 tests: core, capsule, MCP, proxy, red-team,
                      # scheduler, copy-on-write
cargo run             # tiny demo: causal read pinning + replayed charge

# Timeline UI over a sample capsule
cargo run -- demo-capsule demo.matd
cd ui && npm install && npm run build && cd ..
cargo run -- ui --capsule demo.matd        # open the ?token= URL it prints

# Record / replay real traffic. Point your agent's HTTP client at
# the proxy and trust the local CA it generates next to the capsule
# (matd-ca.pem; never share matd-ca-key.pem):
cargo run -- proxy --mode record --capsule session.matd --port 8080
#   HTTPS_PROXY=http://matd:<token>@127.0.0.1:8080 (token printed by matd) SSL_CERT_FILE=matd-ca.pem <your agent>
cargo run -- proxy --mode replay --capsule session.matd --port 8080
cargo run -- inspect session.matd

# MCP relay between an agent and a real MCP server
cargo run -- mcp-relay --mode record --capsule session.matd -- <server command>
cargo run -- mcp-relay --mode replay --capsule session.matd -- <server command>

# Framework adapter events into a capsule
python3 -m unittest discover -s adapters/python/tests
python3 examples/make_events.py        # writes a sample events.jsonl
cargo run -- import-events events.jsonl --capsule session.matd
```

---

# 多 Agent 時光機除錯器

> 已公開於 GitHub（最新版見 Releases 頁）。由 Muse 撰寫。安裝：PowerShell 貼一行（見上方 Install），重開終端機後打 matd help；更新打 matd update。

不是記錄對話的日誌工具，而是站在 Agent 與外部世界之間的攔截接管層：
多 Agent 執行出錯時，可以倒帶、分支、重演，而且不會重複觸發
扣款、發訊息這類不可逆的外部副作用。

目前完成十個里程碑：向量時鐘與因果圖、確定性排程閘門、
共享資源版本釘選、副作用錄製／重演防火牆與斷點、工作區增量快照
與 CoW 加速層、覆蓋地圖、SQLite＋zstd 單檔除錯包（密鑰遮罩、
竄改拒絕）、MCP 中繼、hudsucker HTTP/HTTPS 代理（真 TLS 驗證）、
React＋React Flow 分支時間軸介面、紅隊稽核全修、Python 框架
適配器（含 LangGraph 回呼）。Tauri 桌面殼與圖示已補齊，第一次
桌面編譯要在 Windows／macOS 上做；Windows ReFS 區塊克隆已實作，
待真 Dev Drive 驗證（見 VERIFY.md）。
用法見上方英文 Run 段落，指令皆已實測。

夢境（V4）是真跑：`matd dream session.matd --at 4 --variants 50 -- python my_agents.py`
會把每個提示變體真的跑過重演代理（錄好的副作用從錄影回答，改過的
危險請求停在斷點不會真的執行），用你釘住的正確行為和 token 成本
評分，選最便宜的全過變體寫成 PR 草稿給人審核，永不自動合併。
你的程式從 `$MATD_VARIANT_PROMPT_FILE` 讀變體提示，也可把結果寫到
`$MATD_RESULT_FILE`（JSON）回報。`--offline` 只是對錄影評分、不跑
任何東西，畫面會明說。變體產生預設是固定策略變化，也可以接你
自己的 meta-optimizer（MATD 不內建模型、沒有鑰匙）：設定
`MATD_OPTIMIZER_URL`（OpenAI 相容的 chat completions 網址，
本機 Ollama 也可以）＋`MATD_OPTIMIZER_MODEL`＋
`MATD_OPTIMIZER_API_KEY`（你自己的鑰匙，只送到那個網址；
http:// 只允許 localhost，避免鑰匙明文外送），或設定
`MATD_OPTIMIZER_COMMAND="python my_optimizer.py"`（從 stdin 讀
JSON、印出 JSON 陣列）。Optimizer 失敗或給太少，會用固定策略
補齊，畫面會明說變體是哪來的。

混沌（V3）也是真跑：`matd chaos session.matd --branches 20 -- python my_agents.py`
每個分支真的執行你的 Agent，把故障注入第一個被攔截的請求，結果是
量出來的；不給指令只印計畫、不宣稱結果。資料庫沙箱是真連線：
`matd db-sandbox <db.sqlite>`、`matd db-sandbox postgres://alice@主機:5432/資料庫`
（密碼放 `PGPASSWORD` 環境變數）、`matd db-sandbox redis://主機:6379/0`
（密碼放 `REDISCLI_AUTH`，`rediss://` 是 TLS）。SQLite/Postgres
寫入不提交、`.rewind` 真倒帶、只有 `.commit` 才永久生效，Agent
自己打 `COMMIT` 會被擋下；Postgres 支援 SCRAM 登入與 TLS。
Redis 是把指令排進 `MULTI`，`.commit`（EXEC）前什麼都不執行、
排隊中的讀取看不到排隊中的寫入，這是 Redis 本身的規則。

## Code signing

Free code signing provided by [SignPath.io](https://about.signpath.io/), certificate by [SignPath Foundation](https://signpath.org/).
