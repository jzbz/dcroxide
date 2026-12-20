# dcroxide

A from-scratch Rust implementation of the Decred full-node daemon, built as a
drop-in replacement for [dcrd](https://github.com/decred/dcrd).

**Status: beta** — the full `dcrd` surface is implemented end to end, running on
mainnet, and tested across Decred's consensus, P2P, staking, mixing, mining,
and RPC workflows.

- **Parity target:** **dcrd v2.2** (unreleased upstream; pinned to `dcrd` master
  **`fb1f4b70`**, version `2.2.0-pre`, wire protocol `12`, JSON-RPC API
  `8.3.0`). `dcrd`'s behavior at the pinned commit is the specification — see
  [docs/PARITY.md](docs/PARITY.md) for per-package parity status and deliberate
  divergences, and [docs/QUIRKS.md](docs/QUIRKS.md) for bug-for-bug
  reproductions.
- **Validation & testing:** full mainnet and testnet3 sync from genesis,
  per-block stored-record equality against `dcrd` on mainnet, and full
  `--assumevalid=0` script-checked sync ending with `dcrd`'s exact UTXO set and
  block files. Ecosystem compatibility is verified against `dcrctl`,
  `dcrwallet` (transfers, tickets, voting, notifications), Decrediton, and
  `dcrd`'s `dcrdtest` harness. The test gate runs **3,570 tests across 505
  suites** on Linux (unit tests, KATs, `dcrd` internal vector replays, live Go
  oracle differentials, live `dcrd` P2P interop, and crash/power-loss tests),
  backed by **30 `cargo-fuzz` targets**, nightly `sigsoak` differential soaks,
  and a CI constant-time timing workflow (`dudect`).
- **Pure-Rust cryptography & memory safety:** `#![forbid(unsafe_code)]` across
  every workspace crate except one audited Windows-only exception in
  `dcroxide-winsvc` (four unsafe blocks, documented below). Consensus and TLS
  cryptography run in pure Rust (`k256`, owned `dcroxide-secp256k1-vartime`,
  `curve25519-dalek`, `dcroxide-tlscrypto`, `dcroxide-gotls`).
- **Beta operational caveats:** `dcroxide` has not yet undergone an independent
  third-party security audit, and no formal release binary has been cut yet
  ([ADR-0014](docs/adr/0014-release-engineering.md)). Run under a supervisor
  (`Restart=on-failure`, since release builds use `panic = "abort"`), use a
  fresh data directory (`~/.dcroxide` — existing `dcrd` data directories cannot
  be reused in place), and read [SECURITY.md](SECURITY.md) and
  [docs/operating.md](docs/operating.md) before operating on mainnet.

## Quick start

### Build from source

Requires Rust `1.100.0` (pinned in [rust-toolchain.toml](rust-toolchain.toml)):

```sh
cargo build --profile dist -p dcroxide-node
```

This builds `dcroxide` and the companion tool binaries (`addblock`,
`promptsecret`, `gencerts`) under `target/dist/`. A Nix flake is also provided
in [flake.nix](flake.nix), and source/packaging templates for Arch AUR and
Homebrew live under `packaging/`.

### Run

`dcroxide` uses its own identity (`~/.dcroxide`, `dcroxide.conf`, `DCROXIDE_*`
environment variables) while keeping `dcrd`'s flags, config syntax, RPC API,
and default ports (`9108` P2P / `9109` RPC on mainnet):

```sh
# Mainnet (run under systemd or another supervisor in practice)
dcroxide

# Testnet3 or simnet
dcroxide --testnet
dcroxide --simnet --rpcuser=user --rpcpass=pass
```

See [docs/operating.md](docs/operating.md) for supervisor configuration,
storage/shutdown behavior, RPC TLS and `--authtype=clientcert` setup, and
environment tuning knobs.

## Performance

On 2026-10-25, a release build (`dfa77fe`) synced mainnet from genesis to block
1,116,035 in a mean of **4.2 minutes** over four runs at the defaults, against
**50.0 and 49.5 minutes** for `dcrd` v2.1.7 in two runs of the same session —
**11.87x faster** by mean wall time (11.74x–12.01x across pairings). With the
exists-address index disabled in both daemons (`--noexistsaddrindex`), `dcroxide`
was **5.74x faster** against one `dcrd` run. Both synced from a live `dcrd`
v2.1.7 node on the same LAN (~0.3 ms RTT):

| Daemon | Setting | Runs | Wall time | Rate | Node CPU time | Peak memory (`VmHWM`) |
|---|---|---:|---|---|---|---|
| `dcroxide` | defaults | 4 | **251.58 s** (249.6–253.1 s) | 4,436.2 blk/s | 927.48 s | 2,462–2,496 MiB |
| `dcrd` v2.1.7 | defaults | 2 | **2,997.7 s, 2,972.5 s** | 372.3, 375.5 blk/s | 5,632.4 s, 5,569.9 s | 1,854 MiB, 1,855 MiB |
| `dcroxide` | `--noexistsaddrindex` | 2 | 230.5 s, 231.0 s | 4,841.8, 4,831.3 blk/s | 809.7 s, 814.4 s | 2,276 MiB, 2,281 MiB |
| `dcrd` v2.1.7 | `--noexistsaddrindex` | 1 | 1,325.3 s | 842.1 blk/s | 2,724.9 s | 1,850 MiB |

At the defaults, `dcrd` used 6.0x `dcroxide`'s CPU time and `dcroxide`'s peak
memory was 1.33x–1.35x `dcrd`'s (`dcrd` keeps a 1.80 GiB soft limit). The
exists-address index cost `dcroxide` 20.8 s (8.3% of sync) versus 1,659.8 s
(55.6%) for `dcrd`.

Both daemons skip connect validation (including scripts) up to the assume-valid
block (`1,026,597`) and validate in full after it:

| Stretch | `dcroxide` (mean of 4) | `dcrd` v2.1.7 (each run) | Speedup (by mean) |
|---|---:|---:|---:|
| Genesis to `1,026,597` (assume-valid) | 202.71 s | 2,117.1 s, 2,100.4 s | 10.4x |
| `89,438` blocks after assume-valid | 48.86 s | 880.6 s, 872.1 s | 17.9x |

**Subsequent optimization pass (2026-12-20, `205d2a5` vs `62ac243`).** An
alternating A B B A session on the same 16-core x86_64 Linux desktop (unpinned
across all 32 hardware threads, defaults, mainnet genesis to live tip
`1,142,705`–`1,142,706` from a LAN `dcrd` v2.1.7 peer; no `dcrd` arm in this
session) cut mean full-sync wall time by **23.9% (1.31x faster)** while
reducing total CPU by 14.9%, keeping peak RSS flat, and producing byte-identical
`gettxoutsetinfo` UTXO hashes at both shared tip heights:

| Build | Runs | Wall to tip (`1,142,705`–`1,142,706`) | To block `1,116,035` | Pre-AV (`0 -> 1,026,597`) | Post-AV (to tip) | Node CPU | Peak `VmHWM` |
|---|---:|---|---|---|---|---|---|
| `62ac243` | 2 | 268.96 s (271.29 s, 266.63 s; 4,249 blk/s) | 253.72 s (4,399 blk/s) | 208.23 s | 60.73 s | 1,251.0 s | 2,660–2,670 MiB |
| `205d2a5` | 2 | **204.70 s (3.4 min; 203.73 s, 205.66 s; 5,582 blk/s)** | **193.54 s (3.2 min; 5,766 blk/s)** | **163.03 s** (-21.7%) | **41.67 s** (-31.4%) | **1,064.0 s** (-14.9%) | **2,655–2,667 MiB** |

**Full validation (`--assumevalid=0`) and end state.** Synced on 2026-10-24
from a local `dcrd` server with `--assumevalid=0` (validating every block and
script from genesis to `1,116,035`), the same binary finished in **491.7 s**
(4,702.1 s CPU time, 2,392 MiB peak memory) and produced identical block files
and an identical UTXO set (`gettxoutsetinfo`: 1,850,903 outputs, serialized
hash `eb7f88de…`). Earlier per-block comparison of `b49145e` against `dcrd`
2.2.0-pre confirmed every per-height block record and tip state matched from
genesis to `1,116,035`. On disk after sync (`88c46c3`), the data directory
measured 27.93 GiB versus 24.16–24.18 GiB for `dcrd` (17.88 GiB of block files
in each; see [ADR-0004](docs/adr/0004-storage-backend.md) and
[ADR-0009](docs/adr/0009-storage-shape.md)).

**Measurement caveats:**
- Measurements were taken on a 16-core x86_64 Linux desktop with encrypted NVMe
  (btrfs, THP `always`) syncing over a ~0.3 ms LAN link; whole syncs have not
  been timed on macOS, Windows, or high-latency links.
- Metadata commits run on a dedicated background thread (`dbcommit`, set
  `DCROXIDE_DB_SYNC_COMMIT=1` for synchronous commits — see
  [docs/operating.md](docs/operating.md)), and the default block download
  window is 128 blocks (`DCROXIDE_BLOCK_WINDOW=dcrd` restores `dcrd`'s 16).
- Full methodology, historical series, and commit-by-commit measurements live
  in [docs/bench-ledger.md](docs/bench-ledger.md).

## Workspace architecture

The Cargo workspace contains **36 crates** mirroring `dcrd`'s package graph.
Deliberate non-ports are small and documented in
[docs/PARITY.md](docs/PARITY.md) (Go GC tuning, the pprof servers, UPnP, the
Windows event log, and the wallet-side `mixclient`).

### Consensus, cryptography & primitives

| Crate | Upstream counterpart | Summary |
|---|---|---|
| `dcroxide-crypto` | `crypto/{blake256,ripemd160,rand}` | Vendored BLAKE-256 (from [dcr-rs](https://github.com/jzbz/dcr-rs)), RIPEMD-160, and `dcrd`'s userspace CSPRNG (`rand` feature). |
| `dcroxide-chainhash` | `chaincfg/chainhash` | 32-byte hash type with `dcrd`'s byte-reversed string encoding and short-string parsing quirk. |
| `dcroxide-uint256` | `math/uint256` | Fixed-precision 256-bit arithmetic for difficulty/work math, differential-tested across all 22 ops. |
| `dcroxide-base58` | `decred/base58` | Modified base58 and Decred base58check in multi-digit limbs, fuzzed against Go's per-digit reference. |
| `dcroxide-dcrec` | `dcrec/{secp256k1,edwards}` | ECDSA-secp256k1 (type 0), Ed25519 (type 1, 2017-agl verify), EC-Schnorr-DCRv0 (type 2, RFC 6979), and HD key tweak helpers. |
| `dcroxide-secp256k1-vartime` | — (ported from libsecp256k1) | `no_std` variable-time secp256k1 arithmetic for public verification/recovery/key parsing ([ADR-0016](docs/adr/0016-secp256k1-vartime-arithmetic.md), `k256` fallback). |
| `dcroxide-wire` | `wire` | Framing and all 41 P2P message types at protocol version 12 (`addrv2`, mixing messages, `PowHashV2`, `PkScriptLocs`). |
| `dcroxide-chaincfg` | `chaincfg/v3` | Mainnet, testnet3, simnet, and regnet parameters, genesis blocks, agendas, and block-one ledgers. |
| `dcroxide-txscript` | `txscript` (`stdaddr`, `stdscript`, `sign`) | Version-0 script engine (all 256 opcodes, sighash, `SigCache`), all 7 address kinds, standard script classification, and transaction signing. |
| `dcroxide-stake` | `blockchain/stake` | Ticket/vote/revocation/treasury validation (72 error kinds), `Hash256PRNG` lottery, reward math, immutable ticket treap, and ticket DB persistence. |
| `dcroxide-standalone` | `blockchain/standalone` | Merkle roots/proofs, compact-bits/PoW checks, DCP0011 ASERT difficulty, subsidy schedules, treasury windows, and tx sanity. |
| `dcroxide-gcs` | `gcs` (`blockcf2`) | Golomb-coded set filters (v1/v2) and DCP0005 v2 committed block filters. |

### Chain engine, mempool, mining & storage

| Crate | Upstream counterpart | Summary |
|---|---|---|
| `dcroxide-database` | `database` (`ffldb`) | `redb` 5.0.0 metadata store with height-first per-block keys ([ADR-0004](docs/adr/0004-storage-backend.md), [ADR-0010](docs/adr/0010-height-first-block-keys.md)), flat-file block storage, write cache, and `addblock` format. |
| `dcroxide-blockchain` | `internal/blockchain` | Complete chain engine: UTXO view/cache/assertions, difficulty/agendas, stake nodes, block connect/disconnect/reorgs, treasury account, and `fullblocktests` replay (582 instances). |
| `dcroxide-indexers` | `internal/blockchain/indexers` | Transaction index with block-ID compaction and exists-address index (layout 3 memtable/journal/runs, [ADR-0011](docs/adr/0011-exists-address-layout-3-and-the-flush-participant.md)). |
| `dcroxide-mempool` | `internal/mempool` | Stake-aware transaction pool, relay policy, orphan handling, ticket staging, votes/revocations/TSpends. |
| `dcroxide-fees` | `internal/fees` | Smart fee estimator (`estimatesmartfee`) matching `dcrd`'s floating-point bucket accounting bit for bit. |
| `dcroxide-mining` | `internal/mining` | Transaction dependency graph, priority queue, `NewBlockTemplate`, and background template regeneration. |

### Networking, mixing, RPC, TLS & daemon

| Crate | Upstream counterpart | Summary |
|---|---|---|
| `dcroxide-containers` | `container/{apbf,lru}` | Age-partitioned bloom filter and time-expiring LRU map/set. |
| `dcroxide-ratelimit` | `internal/ratelimit` | `dcrd` 2.2 token-bucket rate limiter matching Go's `f64` arithmetic. |
| `dcroxide-addrmgr` | `addrmgr` | Peer address manager, `peers.json` persistence, HTTPS seeder parsing, and Tor SOCKS DNS resolution. |
| `dcroxide-connmgr` | `internal/connmgr` | Dynamic ban scores (exact Go `math.Exp`), inbound anti-flood admission, outbound spreading, and retry policy. |
| `dcroxide-peer` | `peer` | P2P handshake/version negotiation, message push builders, ping/pong, known inventory, and stall deadlines. |
| `dcroxide-netsync` | `internal/netsync` | Headers-first sync manager, block download scheduling, announcements, and rejected/confirmed filters. |
| `dcroxide-mixing` | `mixing`, `mixing/mixpool`, `mixing/utxoproof` | StakeShuffle DC-net math, UTXO ownership proofs, mixpool acceptance/expiry, and misbehavior observer. |
| `dcroxide-dcrjson` | `dcrjson/v4` | Explicit-descriptor JSON-RPC codec reproducing Go `encoding/json` and `text/tabwriter` byte for byte. |
| `dcroxide-rpctypes` | `rpc/jsonrpc/types` | All 105 registered command, result, and notification descriptors. |
| `dcroxide-rpc` | `internal/rpcserver` | All 77 HTTP command handlers, websocket command/notification core, HMAC Basic auth, and help generator. |
| `dcroxide-certgen` | `certgen` | Self-signed TLS certificate generation (P-256, P-384, P-521, Ed25519) with Go's exact DER/X.509 encoding. |
| `dcroxide-tlscrypto` | — ([ADR-0015](docs/adr/0015-tls-crypto-provider.md)) | In-tree pure-Rust `rustls` crypto provider (AES-GCM, ChaCha20-Poly1305, X25519/P-256/P-384/P-521, ECDSA/Ed25519/ML-DSA, in-tree RSA verification). |
| `dcroxide-gotls` | — (Go `crypto/tls`) | Go-compatible TLS server handshake, per-ClientHello config selection, and `x509` client-certificate verification (shared with `dcr-purse`). |
| `dcroxide-winsvc` | Windows service wrapper | SCM lifecycle, `--service` commands, console control handler, `--piperx`/`--pipetx` handle adoption, and Windows time zone lookup. |
| `dcroxide-node` | `dcrd` package `main` & `cmd/*` | Threaded full-node daemon (`dcroxide`), CLI/INI/env config pipeline, P2P/RPC/websocket runtime, SOCKS5/Tor, IPC pipe lifecycle, `addblock`, `promptsecret`, and `gencerts`. |

### Testing, differential & benchmarking crates

| Crate | Role |
|---|---|
| `dcroxide-testutil` | Shared Go oracle JSON transport, live `dcrd` simnet harness, TLS interop harness, deterministic PRNG, and `dudect` timing harness (dev-only). |
| `dcroxide-sigdiff` | Signature differential soak (`sigsoak`), fuzz seed generator/replayer, and witness corpus emitter against `dcrd` (dev-only). |
| `dcroxide-bench` | Full-validation block replay harness (`export`/`replay`) plus `dcrec` and `base58` microbenchmarks against `dcrd` via the oracle. |

## Documentation & repository layout

### Documentation

- [docs/PARITY.md](docs/PARITY.md) — per-package parity ledger, pin-move logs, deliberate divergences, and known gaps
- [docs/QUIRKS.md](docs/QUIRKS.md) — deliberate bug-for-bug reproductions of `dcrd` quirks
- [docs/operating.md](docs/operating.md) — operator guide (supervisor, storage, RPC TLS/clientcert, tuning knobs)
- [SECURITY.md](SECURITY.md) — security policy, vulnerability reporting, scope, and standing gaps
- [docs/bench-ledger.md](docs/bench-ledger.md) — mainnet sync benchmarks, per-block comparisons, and microbenchmarks
- [docs/dependency-ledger.md](docs/dependency-ledger.md) — trust decisions for consensus- and security-critical dependencies
- [docs/dcroxide-project-brief.md](docs/dcroxide-project-brief.md) — original project plan and status against milestones
- [docs/adr/](docs/adr/README.md) — architecture decision records (ADR-0001 through ADR-0017)

### Repository directories

- `crates/` — the 36-crate Cargo workspace
- `tools/` — 14 Go/Python/C reference and vector tools:
  - `oracle/` — Go test oracle linking `dcrd`'s modules at the parity pin (`fb1f4b70`)
  - `pinbump/` — resolves `dcrd` commit deltas to `dcroxide` crates via `PARITY.md`
  - `fullblockgen/` — dumps `dcrd`'s `fullblocktests` battery
  - `helpgen/` — regenerates `go-flags` CLI help vectors from `dcrd`'s config struct
  - `mixpoolgen/`, `mempoolvectors/`, `utxoviewgen/`, `chainopsgen/`, `disapprovalgen/`, `trsyboundarygen/`, `profilergen/` — `go test -overlay` vector exporters run inside a `dcrd` checkout without modifying it
  - `dcrdstat/` — measures `dcrd` payload sizes per `ffldb` bucket
  - `dsample/` — per-thread scheduler-state sampler (Python)
  - `powerloss/` — `LD_PRELOAD` write-interception crash-consistency harness (C + Python)
- `fuzz/` — 30 `cargo-fuzz` targets (nightly toolchain)
- `packaging/` & `flake.nix` — Arch AUR `PKGBUILD`, Homebrew tap template, and Nix flake

## Development

Building and testing requires Rust **1.100.0** ([rust-toolchain.toml](rust-toolchain.toml), matching workspace `rust-version`) and a Go toolchain for the oracle-backed differential tests (without Go, oracle tests skip). **Go 1.27.3** is the reference release (`GO_VERSION` in [.github/workflows/ci.yml](.github/workflows/ci.yml), matching `dcrd`'s release Dockerfile). The oracle builds with Go 1.24+ (TLS interop commands require Go 1.26+).

Useful environment variables:

- `DCROXIDE_REQUIRE_ORACLE=1` — fail rather than skip if the Go oracle is unavailable (set in CI).
- `DCROXIDE_ORACLE_BIN=/abs/path/to/dcrd-oracle` — use a prebuilt oracle binary built from `tools/oracle`.
- `DCROXIDE_DCRD_BIN=/abs/path/to/dcrd` & `DCROXIDE_REQUIRE_DCRD=1` — run live P2P interop tests (`dcrd_interop`) against a `dcrd` built at the parity pin.
- `DCROXIDE_TEST_SEED=0x…` — replay a randomized differential failure from its printed seed.
- `DCROXIDE_REQUIRE_FAULT_INJECTION=1` — require Linux fault-injection / `tools/powerloss` prerequisites (set in CI).

Common commands:

```sh
cargo test --workspace --locked                                 # unit + KAT + differential tests
DCROXIDE_REQUIRE_ORACLE=1 cargo test --workspace --locked       # oracle mandatory
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo +nightly fuzz list                                        # 30 fuzz targets (requires cargo-fuzz)
cargo +nightly fuzz run wire_msgtx_decode
cargo build --profile dist -p dcroxide-node                     # stripped release binaries
```

The five `dcrec_diff_*` fuzz targets compare every input against `dcrd` through `tools/oracle`. Any fuzz crash replays on the pinned toolchain via `cargo run --manifest-path fuzz/Cargo.toml --bin <target> -- <crash-file>` (or `cargo run -p dcroxide-sigdiff --bin sigsoak -- fuzz-replay --target <target> <file>` for the six signature targets).

`dist` inherits `release` and strips debug info (`strip = "debuginfo"`). `release` sets `panic = "abort"` and `overflow-checks = false`; dev and test builds keep unwinding and overflow checks.

**Unsafe code policy:** every crate forbids `unsafe_code` and denies `missing_docs`, with one audited exception: `dcroxide-winsvc` denies rather than forbids `unsafe_code` for the `windows-service` entry macro FFI shim and four Windows-only `#[allow(unsafe_code)]` blocks (console control handler, `--piperx`/`--pipetx` handle duplication, and `GetTimeZoneInformation`), each carrying a `SAFETY` comment.

## License

ISC. Portions derived from `dcrd` and `dcr-rs`, both ISC; see [LICENSE](LICENSE)
and per-file attribution headers. `crates/dcroxide-secp256k1-vartime` holds
code translated from libsecp256k1, which is MIT; its
[NOTICE](crates/dcroxide-secp256k1-vartime/NOTICE) carries that license and
the upstream copyright lines.
