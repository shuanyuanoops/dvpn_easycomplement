## [Unreleased] - 2026-12-24

### Local course Lab v2
- The Anvil profiles now deploy `LabTreasury` on 31337. Two fixed, disjoint groups govern changes and sign independently checked service actions. Both thresholds are two of three. Blind issuance remains single-service.
- Independent relay processes register their own descriptors, post test credits, answer live probes and enter later signed directories. Exiting blocks new grants while preserving prior settlement deadlines.
- Added optional self-held purchase and refund keys, direct post-grace claims and a standalone RPC explorer. The local Go ledger keeps its existing rules.
- [Reproduction and limitations](docs/EVM_LOCAL_FIRST_NO_EXTERNAL_ETH_HANDOFF.md) cover the default hosted demo and external signers.

### Earlier Lab changes at f8ca2af
- **Independent Read-Only Auditor role & UI (`/auditor`, `auth.ScopeAuditor`)**:
  added zero-privilege read-only oversight (`internal/escrow/evm_audit.go`,
  `internal/lab/scenario/auditor.go`, `web/auditor/*`) that queries
  `DVPNVoucherTreasury` directly via read-only JSON-RPC (`conservationStatus()`,
  `admin()`, `vva()`, `paused()`, and `eth_getLogs`) plus an append-only admin
  action log to alert on extra credit minting, ledger pauses, conservation diffs,
  3-hop payout inequality, or relay receipt/balance mismatches without exposing
  user secrets or plaintext traffic.
- **Fair Exit Forward Payment (6th blind voucher + response-coupled dual-sign)**:
  added `PayExitForward` (`voucherSubExitFwd = 0x06`, `CmdExitFwdAck = 0x12`)
  using an independent ephemeral Ed25519 key so Entry, Middle, and Exit earn
  identical forward+reverse payouts on honest bidirectional traffic while a
  blackhole Exit earns 0 on forward traffic.
- **Real Alice ↔ Bob HTTPS (TLS 1.3) vs plain HTTP toggle & Peer Chat UI**:
  dual-stack target listener (`10.97.0.1:18981` HTTP + `:18982` TLS 1.3 with
  ephemeral local CA), live relay ciphertext inspector (`wire_observe.go`), and
  peer chat windows on `/client` (Alice) and `/dest` (Bob, with `POST /api/dest/reply`
  strictly scoped to `auth.ScopeDest`).

### Changed & Fixed
- **Non-expiring 24h interactive demo defaults**: raised default interactive demo
  Grant TTL, directory/ticket TTL, DHT `subc:` TTL, and gateway/relay idle timeouts
  to `24h` (`86400s`) and Escrow KeySet TTL to `72h` (while retaining `30s` option
  for refund demos and fast `--run-once` acceptance).
- **Minimalist UI & auto-clearing error banners**: stripped verbose prose,
  steppers, mailbox/inbox wording, and redundant confirmation modals across all
  pages; added dismissible `×` error banners and automatic error clearing on
  subsequent successful actions.
- **Transport/UI reliability fixes**: fixed Client `error: EOF`, browser HTTP/1.1
  6-connection SSE deadlock (`BroadcastChannel` + polling), DHT dead-peer
  poisoning on reconnect, and post-send button grey-out race.

## [Unreleased] - 2026-12-23

### Added
- **5-node AS-diverse relay pool (`relay-1..5`, `AS1..AS5`)**: expanded the local
  Scheme A data-plane pool from 3 to 5 isolated relays so every circuit performs
  genuine 3-of-5 AS-diverse private selection, with unselected relays verified to
  observe 0 bytes and 0 receipts across both interactive UI and `--run-once` E2E.
- **Real 3-hop exit-side multi-user inbox & selectable targets**: added selectable
  exit-side local services (`/site/inbox/send`, `/site/echo`, `/site/api`,
  `/site/news`, plus existing `/` exact byte probe) and a live Client UI Inbox so
  user Alice can send custom plaintext messages through TLS 1.3 + ECH and 3-layer
  onion encryption directly to Bob's inbox, visibly proving Src -> ciphertext -> Dest
  delivery and exit-side buyer unlinkability.
- **Multi-user local demo accounts & spendable refund account**: added Client UI
  user creation/switching (`POST /api/client/users`, `POST /api/client/users/select`,
  up to 4 Anvil dev account pairs or 20 local JSON users) and `source: "buyer" | "refund"`
  on voucher purchases so post-expiry refunds in the independent refund account can
  be spent anonymously to buy new blind vouchers. All 10 Anvil dev keys (`#0..#9`)
  are included in zero-secret-leakage audits.
- **Interactive auto-settlement & human-scale credit tiers**: added optional
  `auto_settle` on interactive `StartOptions` (default ON in Lab Web UI with
  600s TTL; default OFF in Go zero-struct so existing `--run-once` and unit tests
  stay unchanged), dual-unit `CR` / `μCR` display (`1 CR = 1,000,000 μCR`), higher
  voucher purchase cap (`1..200`), and selectable demo billing tiers (`0.10 CR` /
  `100 KB` recommended, `1.00 CR` / `1 MB` high-capacity, `0.06 CR` / `20 KB` classic).
- **Course experiment report draft**: added `docs/EXPERIMENT_REPORT_DRAFT.md` and
  updated `docs/EVM_LOCAL_FIRST_NO_EXTERNAL_ETH_HANDOFF.md` & `README.md`.

### Fixed (10 Invisible Core & Concurrency Bugs)
- **Relay restart WAL receipt wipe**: `RelayNode.InitReceiptWAL()` and
  `LoadArchivedGrants()` now hydrate historical dual-signed receipts and grants on
  relay startup so `SIGUSR1` / shutdown never overwrites `receipts.json` with `[]`;
  guarded memory archiving against lower-`Seq` regression.
- **Idle Anvil frozen `block.timestamp`**: `readBook()` now evaluates deadlines
  against `max(blockTs, wallNow)` (preserving `evm_increaseTime` while keeping idle
  refund/window expiry live) and skips not-yet-expired grants cleanly with remaining
  seconds instead of submitting doomed reverting Anvil transactions.
- **Orphan EVM batch journal & sticky browser `request_id`**: `BuyVoucherBatchEVM`
  now pre-checks account balance before writing fresh batch journals, and Client UI
  clears `sessionStorage` request IDs on deterministic HTTP 400/409 errors.
- **Auto-renew failure lock & silent exhaustion**: cleared `lastRevRenewHash` on
  hop-0 reverse renewal failure, exposed clear `LastRenewError()` diagnostics when
  spare vouchers run out, and cleared sticky client `lastErrStr` once packets succeed.
- **Lab Console per-account balance privacy leak**: stripped `AccountBalances` and
  `RelayBalances` maps from `LabStatusView` so Lab Console strictly observes aggregate
  conservation totals and keysets.
- **Forward counter inflation on meter drops**: moved `RelayNode` `FwdFrames` /
  `FwdBytes` increments after `RequireEscrowBacked` and `RecordReceived` succeed.
- **Block-tick race wiping Grant balances to `UNVERIFIED`**: added 3-attempt atomic
  snapshot retry in `readBook()` and cached last verified grant-book figures as
  `STALE` on transient RPC failure.
- **Lab Console SSE missing client purchases/refunds**: published identity-free
  `conservation_updated` events to `ScopeLab` whenever aggregate conservation changes.
- **Multi-user local buy & relay settlement aggregation**: parameterized `buyLocal`
  buyer account and aggregated confirmed grants across all demo users for manual
  and background relay settlement.
- **False disconnect crash banner race**: cleared `clientSnap.LastError` on clean
  user-initiated disconnect and user switching so background polling during shutdown
  cannot leave a stale crash notice on Client UI.

### Verified
- `node --check` on all 4 JS files; `git diff --check`; `go vet ./...`; `go build ./...`.
- `go test -race -count=1` across `internal/lab/...`, `internal/onioncircuit/...`,
  `internal/onionmeter/...`, `internal/escrow/...`, `internal/runtimeview/...`,
  `cmd/matrixlab/...` (including new regression tests for all fixes above).
- `(cd contracts && forge test)`: 11/11 passed (64 invariant runs / 2,048 calls).
- Live 5-node EVM E2E (`scheme-a-evm-local --run-once` demo 9/9 PASS & `--mode stream --double-buffer` 10/10 PASS, verifying unselected relays observed 0 traffic).
- Real browser end-to-end verification across `/`, `/lab`, `/client`, `/relay/relay-1..5`:
  0 console/page errors, 0 overflow, verified Alice -> Bob 3-hop encrypted inbox
  delivery, automatic relay settlement without manual clicks, and global conservation.

## [Unreleased] - 2026-12-19

### Added
- Role-separated loopback-only Lab Supervisor & Web UI (`cmd/dvpn-lab`, `web/`,
  `internal/lab/{auth,events,supervisor,scenario}`, `internal/runtimeview`):
  Portal (`/`), Lab Console (`/lab`), Client UI (`/client`), and per-node
  isolated Relay UIs (`/relay/relay-1..3`) with Path-scoped HttpOnly SameSite
  cookies, CSRF verification, and strict server-side role scope enforcement.
- Local Scheme A EVM Treasury + blind-voucher Buyer batch CLI (`buy-vouchers-evm`,
  `internal/escrow/evm_buyer.go`, `internal/escrow/evm_manifest.go`,
  `contracts/src/DVPNVoucherTreasury.sol`, `scripts/dev_evm_local.sh`) and
  one-click launcher `scripts/run_lab_e2e.sh` supporting profiles `component`,
  `evm-local`, `onion-local`, `scheme-a-local`, and `scheme-a-evm-local`.
- Hardened isolated E2E scripts (`scripts/run_p2p3_onion_e2e.sh`,
  `scripts/run_scheme_a_e2e.sh`) using unique `0700` run directories, explicit
  `.dvpn-lab-run-marker` / `manifest.json` / `report.json`, per-run `bin/`
  builds (never overwriting repository `bin/`), and marker-verified `--clean-run`.
- Backend observability: thread-safe route latency/size tracker
  (`internal/lab/scenario/perf.go`), `GET /api/lab/metrics` (`ScopeLab` only),
  and SSE `BusStats` (`published_total`, `dropped_slow`, `subscribers`).

### Fixed & Optimized
- **UI refresh storm & hot-path I/O elimination**:
  - `LabStatusView()`, `ClientStateView()`, and `RelayStateView()` now serve
    strictly from read-only in-memory caches (0 UDS calls, 0 wallet disk reads,
    0 Escrow/RPC calls on HTTP GET).
  - Moved `dp-agent` process sync (2s) and Escrow/Wallet/Relay balance queries
    (4s + event-driven wake on writes) to a background sampler with `(mtime, size)`
    file-signature caching for wallet/journal/funded-grants files.
  - Filtered high-frequency `relay.metrics_snapshot` out of `ScopeLab` SSE and
    deduplicated unchanged `Supervisor.MarkExternal` events.
  - Raised telemetry interval from `400ms` to `1000ms` with `MetricsOnly`
    counter-only ticks and bounded 50-item UI detail summaries.
  - Added single-flight, coalescing, visibility-aware `createRefreshScheduler`
    in `web/shared/app.js`; Client/Relay SSE high-frequency counter ticks update
    KPI text nodes in place with zero HTTP GETs and skip unchanged table rebuilds.
- **Full untruncated Relay totals (§14)**:
  - Added `runtimeview.ComputeReceiptTotals()` deduplicating cumulative receipts
    per `LinkKey()` by highest `Seq` across all raw receipts so UI 50-item
    truncation never alters aggregate confirmed bytes or pending estimate totals,
    and `MetricsOnly` ticks never zero out totals or clear cached details.
- **Consecutive RPC failure `STALE` preservation (§15)**:
  - Separated verification history (`hasVerified` / `walletRPCState`) from
    latest RPC status so 1st, 2nd, and Nth consecutive RPC outages preserve
    last-known verified Wallet balance, refund balance, active KeySet, and Relay
    balance as `STALE` until RPC recovery restores `VERIFIED`; never-verified
    entries stay `UNVERIFIED`.
- **Collision-resistant `DetailsFingerprintAt` & Grant expiry boundary (§16)**:
  - Replaced sum-based fingerprint with canonical sorted SHA-256 over all
    UI-visible Grant/Receipt fields, locked prices, and boolean `Expired` state
    so ordinary ticks stay `MetricsOnly` while crossing `ExpiresAt` triggers one
    versioned detail refresh.
- **Launcher, Preflight & UDS path safety (§17)**:
  - `scripts/run_lab_e2e.sh` executes `--clean-run` in pure bash (zero Go build)
    and builds `dvpn-lab` into a per-invocation marker-protected `mktemp -d`
    launcher directory instead of a fixed shared path.
  - Unified `PreflightCheck` before `CreateRunDir` across `-run-once`, CLI
    `-profile`, and Web UI `POST /api/lab/runs`.
  - Added explicit UTF-8 byte-length validation (`MaxUnixSocketPathBytes = 107`)
    for Linux `sockaddr_un` paths (`ipc/{tele,dp,esc}.sock`) before directory
    creation, and added 48-goroutine concurrent `CreateRunDir` `-race` coverage.

### Verified
- `node --check` on all 4 frontend JS files; `bash -n` on all 3 E2E scripts.
- `umask 0022 && go vet ./... && go build ./... && go test -p 1 -count=1 ./...`
  and `go test -race -count=1 ./internal/runtimeview ./internal/lab/... ./internal/escrow ./cmd/matrixlab`.
- Real local Anvil (ChainID `31337`, test only) + 3-hop TUN E2E:
  `scheme-a-evm-local --run-once` (9/9 PASS, `conserved=true`),
  `scripts/run_p2p3_onion_e2e.sh` (PASS), and `scripts/run_scheme_a_e2e.sh` (PASS).
- Live 5-tab browser functional & API-latency check on `127.0.0.1:17899`:
  all 5 tabs `HTTP 200` + `SSE CONNECTED`, interactive 3-hop HTTP traffic (2ms)
  and Relay-1 settlement (`+108000 VERIFIED`), `/api/lab/metrics` P95 <= `0.33ms`,
  `dropped_slow=0`.

### Known Limits (Not Yet Verified / Out of Scope)
- 3–5 minute continuous Chromium/Firefox DevTools FPS and JS heap memory
  profiling was not captured in this environment.
- Local Anvil ChainID `31337` and loopback `127.0.0.1` Web UI are strictly for
  local testing and course demonstration, not public production or mainnet use.

## [Unreleased] - 2026-12-16

### Added
- Persistent local Quota Ledger with Reserve / Commit / Release, Grant cap/expiry
  enforcement, and exclusive flock Lease to prevent concurrent double spending.
- Grant-scoped node settlement inputs: Claim, NodeReport and Settlement identity
  checks across Client / Session / Node / Link / Direction / Epoch.
- Link-aware Settlement scope and deterministic StateVersion v4 -> v5 migration.
- Coverage v2 pair-level receipt provenance; NodeReport Builder revalidates the
  exact listed dual-signed receipts, endpoint identities, ranges and time source.

### Clarified
- Half Receipt remains a receiver-only statement; it is not a dual-signed
  BatchReceipt and does not directly increase Verified or payable volume.
- Exit local TUN full-write success is a local delivery boundary, not proof that
  the public destination received the packet.
- `Held` is an accounting difference, not escrow or locked funds.

### Not yet implemented
- Stage 4B global Link identity / Direction unification.
- Stage 5 proposed sender/receiver range evidence, Half Receipt Collector,
  EvidencePackage and Cross-Hop Audit.
- Real multi-path runtime and full TUN/netns E2E validation.

## [0.70.0] - 2026-12-11

### Removed
- `internal/observer`, `internal/exitmeter`, `cmd/observer`, Auditor
  `-observer-report`/`-observer-pub`/`-exit-meter`, and the related scripts/docs.
  They are no longer part of the formal accountability architecture.

### Added
- `internal/sampling`: client-side TCP Flow candidates, Merkle commitment,
  deterministic public-seed selection, selective reveal with inclusion proofs,
  result classification and statistics.
- `internal/reputation`: basic/standard/high_assurance tiers, Wilson-bound
  window evaluation, NORMAL/WATCH/RESTRICTED transitions; SLASHED is governance
  only, never automatic.
- `cmd/matrixlab` `-audit-candidates-out`/`-audit-commitment-out` and
  `cmd/matrixlab/flowaudit.go`: real client TCP flow tracking from the TUN.
- `cmd/auditor audit-samples`; `cmd/samplinglab`; `scripts/run_sampling_demo.sh`.
- `AUDIT_ENABLED=1 bash scripts/run_matrix_dist.sh` runs the client sampling and
  auditor check as part of the E2E.
- Admission loop: `audit-samples -status-out` -> client
  `-admission-status-file`/`-required-tier` refuses RESTRICTED or below-tier
  exits; `matrixlab admit` checks the same policy; `publish` filters restricted
  or under-tier relays from the eligible pool (a relay may appear 0..reuse-cap
  times; the verifier does not require exact coverage).
- Relay metadata `tier`/`operator_id`; client runtime file carries
  `exit_tier`/`exit_operator_id`.

### Verified
- `go build ./...`, `go test ./...`.
- `run_matrix_dist.sh` still passes receipts, manifest, evidence audit and
  forward/reverse settlement.
- `AUDIT_ENABLED=1 run_matrix_dist.sh`: real client flow sampled, status NORMAL.
- `run_sampling_demo.sh`: honest NORMAL; persistent 30% drop -> WATCH/WATCH/
  RESTRICTED, never auto-slashed.
- `run_admission_demo.sh`: RESTRICTED exit refused; tier requirement enforced.

### Limits
- Sampling covers IPv4/TCP bidirectional flows only.
- Client is assumed honest; the commitment cannot prove candidate-set completeness.
- Seed is still prototype-trusted; production needs a public beacon/VRF.
- RESTRICTED is wired into client admission, not matrix-level reroute; no
  auto-slash/appeal. `operator_id` is self-declared, not chain-bound.

## [0.69.0] - 2026-12-11

### Fixed
- Open Manifest now registered before any data; open mode does not require/fabricate
  a claim hash; final manifest registers claim/ranges at close.
- Independent Observer is started in the main E2E after exit TUN and before HTTP;
  its signed JSONL is pinned/verified by Auditor (`observer=OBSERVED`).
- `audit_summary_hash` (evidence audit SHA256) is client-signed into
  forward/reverse settlements and persisted by chaind.

### Verified
- ordering log `open_before_data=true`.
- observer reports=32 observed=32, TUN forward bytes >0.
- evidence CONSISTENT, observer OBSERVED, settlement still amount from L1/audit.
- fixed/probabilistic padding and all prior tests pass.

## [0.68.0] - 2026-12-11

### Added
- Evidence Collector (`auditor serve`) with signed node requests, nonce/replay/idempotency,
  manifests, JSONL storage, evidence audit statuses.
- Session Evidence Manifest open/final producer.
- Independent `cmd/observer` at Exit: TUN/public interface sysfs counters, signed
  windowed reports, HTTP/JSONL, no payload.
- Auditor verifies `-observer-pub` pinned ObserverReports and adds advisory findings;
  settlement unchanged.
- `cmd/evidence-uploader`, `scripts/run_evidence_demo.sh`.

### Limits
- Collector is not an independent observer; Observer is interface-level sysfs, not
  packet capture/session correlation.
- Observer reports remain advisory and never change settlement.

## [0.59.0] - 2026-12-09

### Added
- `cmd/vca` + `internal/vca`: virtual P-256 root CA, leaf issuance, SHA-256
  fingerprints.
- TLS leaf pinning in `internal/transport` and matrixlab `-tls-pin`;
  matrixgate loads VCA leaf cert.
- `cmd/chaind` + `internal/chainstore`: local simulated ledger with
  /register, /settle, /state, /health and atomic JSON persistence.
- `cmd/chainclient`: keygen/register/settle/state for chaind.
- `run_matrix_dist.sh` now uses VCA pin, usage grant/claim, chaind registration
  and settlement.

### Measured
- TLS 1.3, ECH accepted, leaf pin verified.
- grant=398 B / 6 packets, claim=398 B / 6 packets, paid=398.
- chaind: node registered, settlement recorded, paid=398.

### Limits
- chaind is a single-process simulated ledger, not a consensus chain.
- VCA root distribution/pinning is out of band; no revocation/rotation.
- TLS only client↔gateway; relay links remain UDP.

## [0.58.0] - 2026-12-08

### Added
- `cmd/matrixgate`: TLS 1.3 + ECH gateway; fixed 1200 B frame bridge to UDP
  position 0.
- matrixlab client `-tls/-tls-gate/-tls-name/-tls-insecure/-ech-config`.
- Client-signed usage grants and exit-signed claims on the matrix TUN path.
- `run_matrix_dist.sh` verifies `ech_accepted=true` and settles usage.

### Measured
- TLS 1.3, ECH accepted, HTTP through TUN.
- grant=398 B / 6 packets, claim=398 B / 6 packets, paid=398.

### Limits
- TLS only client↔gateway; gateway→relay and relay↔relay are UDP.
- Self-signed cert + `-tls-insecure`; no PKI/pinning.
- Usage counts exit-bound payload only; SIGKILL may leave last grant one interval stale.

## [0.57.0] - 2026-12-08

### Added
- `internal/threshold`: real 3-AS Pedersen DKG (threshold 2), threshold hybrid
  ElGamal, Neff `SequencesShuffle` proof, and threshold submission decryption
  (kyber v4).
- `matrixlab dkg`: DKG file for participants.
- Scheme C publish path: fetch encrypted submissions, shuffle + verify, 2-of-3
  decrypt, build matrix; writes `shuffle-proofs.json`.
- `init -dkg`: encrypt the submitted temporary public key under the threshold
  key and submit under `subc:`/`subr:` random tokens.
- Tests: DKG, 1-share failure, 2-of-3 decrypt, valid/tampered Neff proof.

### Changed
- Single-layer exit payload; first/second relay forward opaque bytes.
- Runtime files use integer positions, no role string/ID.
- `scripts/run_matrix_dist.sh` now runs DKG + Scheme C + TUN.

### Limits
- DKG is in-process simulation; `dkg.json` contains all shares.
- Publish is a single combiner process, not separate AS services.
- TLS/ECH/usage/real chain not wired.

# Changelog

All important changes to `dvpn-sim` are recorded here.

## [Unreleased]

### Planned
- Adjacent-hop cross-signed receipts (currently each hop signs its own receipt).
- Random data challenge (probabilistic proof of relay), not just counter comparison.
- E+X traffic-correlation experiment and 2/3/4-hop comparison.
- Padding / batching experiment.
- Stake ledger and settlement (currently only slash counters).

## [0.55.0] - 2026-12-08

### Changed
- Moved the old fixed-path UDP/TUN/TLS transport (`client`, `relay`, `tlsgate`,
  `sink`) and old demo scripts into `legacy/`.
- Main README now lists only the TorPath/DHT/matrix path plus simulation.
- `run_matrix_dist.sh` remains the only real TUN matrix demo.

### Measured
- `go test ./...` passes; distributed setup + matrix TUN still passes.

## [0.54.0] - 2026-12-08

### Removed
- `matrixlab gen`: the offline central generator that created all participant
  files and knew the full mapping.
- `scripts/run_matrix.sh` and `scripts/run_matrix_tun.sh`: old gen-based demos.
- `matrix.Generate`.

### Changed
- The only matrix/TUN path is now `scripts/run_matrix_dist.sh`:
  participants init their own keys, publish `pub:<id>` to DHT, AS shares,
  publish matrix to DHT, tuple/resolve, TUN.

### Measured
- Distributed setup + matrix TUN still passes after removing gen.

## [0.53.0] - 2026-12-08

### Added
- `pub-*` participant submissions now go through DHT:
  - `matrixlab init -dht` publishes `pub:<id>`;
  - `matrixlab publish -ids ... -dht` fetches public keys from DHT;
  - matrix is published to DHT;
  - tuple/resolve fetch matrix from DHT.
- DHT `PutReliable`: waits for a peer acknowledgment before returning.

### Measured
- `run_matrix_dist.sh` passes end-to-end with participant pub keys, matrix,
  tuple/resolve all via DHT.

### Limits
- 3-of-3 XOR shares, not 2-of-3 DKG.
- TLS/ECH/usage not wired to matrix TUN.
- Old transport still uses fixed `-path`.

## [0.52.0] - 2026-12-08

### Changed
- Added DHT put verification/retry for `matrixlab`; matrix distribution remains
  DHT-backed.
- Participant `pub-*` submissions remain local: the DHT pub path did not verify
  reliably in the setup script, so it is not claimed as working.

### Measured
- `run_matrix_dist.sh` still passes end-to-end with matrix fetched from DHT.

## [0.51.0] - 2026-12-08

### Changed
- `run_matrix_dist.sh` now fetches the matrix from DHT for tuple/resolve, not
  only for publish.
- DHT GET queries all known peers, avoiding stale closest peers.

### Measured
- Distributed setup + matrix TUN works with matrix fetched via DHT.

### Limits
- `pub-*` submissions are still local files; only the matrix is on DHT.
- 3-of-3 XOR shares, not 2-of-3 DKG.

## [0.50.0] - 2026-12-08

### Added
- `matrixlab publish -dht`: publishes the public matrix into the UDP DHT.
- `matrixlab tuple/resolve -dht`: fetch the matrix from DHT instead of a local
  matrix file.
- `run_matrix_dist.sh` starts 3 DHT nodes and uses DHT for matrix distribution.

### Measured
- Distributed setup + matrix TUN still works; matrix is fetched via DHT.

### Limits
- DHT carries the public matrix, not the private keys or pub-* submissions yet.
- 3-of-3 XOR shares, not 2-of-3 DKG.
- TLS/usage not wired.

## [0.49.0] - 2026-12-08

### Added
- `matrixlab as-share`: three independent AS XOR shares, each in its own file.
- `matrixlab publish -shares`: combines the three shares; no single publish
  process generates the seed on its own.
- `run_matrix_dist.sh` now uses 3 independent AS share files.

### Measured
- Distributed setup + matrix TUN still returns the HTTP directory listing.

### Limits
- 3-of-3 XOR, not 2-of-3 threshold/DKG; publish still combines all shares.
- DHT not used by setup yet.

## [0.48.0] - 2026-12-08

### Added
- `matrixlab init/publish/tuple/resolve`: decentralized setup CLI.
  - Each participant keeps its own temporary private key file.
  - Publish reads only public keys; AS 2-of-3 publishes the matrix.
  - Each participant writes only its own encrypted-IP tuples.
  - Resolve returns only the participant's view (entry IP + keys, or neighbor IPs).
- `scripts/run_matrix_dist.sh`: distributed setup + matrix TUN; no central `gen`.

### Measured
- curl through distributed setup TUN returns the HTTP directory listing.

### Limits
- AS still uses 2-of-3 seed shares, not Neff permutation/threshold decryption.
- DHT is not yet used by this setup script.
- Old transport still has fixed `-path`.

## [0.47.0] - 2026-12-08

### Added
- `internal/setup`: decentralized participant setup.
  - Each participant generates its own temporary X25519 key; only the public
    key leaves the participant.
  - AS nodes publish the matrix.
  - Neighbor IPs are sealed to the neighbor's temporary public key as tuples.
  - `Resolve` returns only the participant's own view: client entry IP + keys,
    or relay key + adjacent IPs.
- Test: client/entry/middle/exit views are restricted; no full path returned.

### Limits
- Not yet wired to a CLI/script; `matrixlab gen` remains offline central.
- Real TUN matrix still uses `gen` files.

## [0.46.0] - 2026-12-08

### Added
- `matrixlab -tun`: real TUN data plane over the static matrix package; client
  TUN -> entry/middle/exit -> exit TUN -> HTTP; no controller/registry at runtime.
- `scripts/run_matrix_tun.sh`: end-to-end TUN matrix demo.

### Measured
- curl through client TUN -> exit TUN returns the HTTP directory listing.

### Limits
- Offline `matrixlab gen` still knows everything; not generated by AS quorum yet.
- No TLS/usage on the matrix TUN path.

## [0.45.0] - 2026-12-08

### Changed
- Main `cmd/client` no longer has `-controller`; it uses a fixed `-path` only.
- `internal/registry` moved to `legacy/registry`; the central controller/registry
  are no longer in the main binary path.
- `run_local` regression still passes; controller is legacy-only.

## [0.44.0] - 2026-12-08

### Changed
- `run_dht.sh` now uses one bootstrap + `Join`; no static full peer list.
- DHT put/get uses K=4 across the discovered peers.

### Measured
- bootstrap 19001, join 19002/19003, put from 19004, get from 19005:
  `10.0.0.1:9000`.

## [0.43.0] - 2026-12-08

### Added
- DHT `Join`: a node can bootstrap from one peer and learn its peers; test
  covers join-based discovery.

### Limits
- `run_dht.sh` still uses a static peer list for determinism; join exists but the
  demo does not rely on it yet.

## [0.42.0] - 2026-12-08

### Added
- `internal/dhtnet` + `cmd/dhtnode`: real UDP DHT nodes; PUT replicates to K
  closest peers, GET queries peers, no central registry.
- `scripts/run_dht.sh`: 3-node put/get demo.

### Measured
- put from node 19004, get from node 19005: `10.0.0.1:9000`.

### Limits
- Not Kademlia yet (no k-buckets/iterative lookup); peers are configured.
- Real transport still not using DHT.

## [0.41.0] - 2026-12-08

### Added
- DHT `RelayRecord`, `PutRelay`, `GetRelay`: public relay directory stored on
  the K closest nodes; no central registry.
- Test: 20 nodes, K=3, record stored on 3 nodes and fetched from another.

### Limits
- DHT is not yet a networked transport; it is an in-process simulation.
- Real UDP still uses the legacy registry/controller for the old path.

## [0.40.0] - 2026-12-08

### Added
- `internal/dht`: decentralized registry simulation (K=3 replication, XOR
  closest lookup); test proves only K replicas store a record.
- Moved central `cmd/controller` and `scripts/run_cluster.sh` to `legacy/`;
  `legacy/README.md` records obsolete designs.

### Limits
- DHT is not wired into the real transport yet.
- TorPath matrix/path lookup still not wired into real UDP.

## [0.39.0] - 2026-12-08

### Added
- `internal/matrix` + `cmd/matrixlab`: offline matrix package, real UDP echo
  client/relay. Client file has only entry address + three keys; relay file has
  only its own key and adjacent addresses; no controller/registry at runtime.
- `scripts/run_matrix.sh`: 100/100 echo replies.

### Limits
- `matrixlab gen` is an offline setup step that knows all; runtime is
  distributed.
- Echo only; TUN/TLS/usage not wired to matrix mode.

## [0.38.0] - 2026-12-08

### Added
- `Submission` + `PublishSubmissions`: anonymous temporary public keys grouped
  by role; no relay ID/address/AS/client identity in the submission.
- `CombineSeed` verifies each share's commit before Lagrange reconstruction.

### Limits
- Still not Neff shuffle/threshold decryption.
- Real UDP controller remains central.

## [0.37.0] - 2026-12-08

### Added
- `ASNode` + `PublishMatrix`: the AS quorum derives the 2-of-3 seed and
  publishes the matrix; a central board no longer combines shares.
- `cmd/torpathsim` uses the AS quorum path.

### Limits
- This is threshold randomness, not Neff shuffle/threshold decryption.
- Matrix still contains temporary public keys; real UDP still uses controller.

## [0.36.0] - 2026-12-08

### Added
- Shamir 2-of-3 seed shares for blind pairing (`NewSeedShares`, `CombineSeed`);
  any two shares reconstruct the seed, one does not.
- `cmd/torpathsim` uses a 2-of-3 quorum instead of 3-of-3 XOR.

### Limits
- Still not Neff shuffle/threshold decryption; board combines shares and sees
  temporary public keys only.
- Real UDP not wired.

## [0.35.0] - 2026-12-08

### Added
- `torpath.SeedShare` / `CombineSeed`: three AS seed shares; all three are
  required to derive the pairing seed, no single share equals it.
- `BuildBlindSeeded`: deterministic blind pairing from the combined seed.
- `cmd/torpathsim` uses the 3-AS quorum instead of a single random builder.

### Limits
- This is seed-share quorum, not Neff shuffle/threshold decryption.
- Board still combines shares and sees temporary public keys.
- Real UDP not wired.

## [0.34.0] - 2026-12-08

### Changed
- Removed duplicate `internal/assign` board/routeblob/telescope prototypes and
  their CLIs. `internal/torpath` is the only assignment prototype left.
- `torpath.Build` (central, identity-aware) is now unexported `buildTest`;
  `cmd/torpathsim` uses `BuildBlind` with temporary public keys only.
- Blind path lookup/data round-trip are wired into `torpathsim`.

### Measured
- `go run ./cmd/torpathsim -clients 1000 -relays 30` passes; matrix rows have
  no relay IDs/addresses/AS.

## [0.33.0] - 2026-12-08

### Added
- `torpath.BuildBlind`: a matrix entry point that accepts only temporary public
  keys, never relay IDs/addresses/AS/client identities.
- `BlindNetwork.RowForClient` by temporary public key.
- Tests: blind matrix contains no relay IDs/addresses/AS.

### Limits
- The normal `torpath.Build` still takes relay objects (simulation harness).
- No real AS quorum/threshold shuffle yet; board still sees tuple access order.
- Real UDP not wired.

## [0.32.0] - 2026-12-07

### Added
- `internal/torpath`: temporary public-key matrix, simulated 3-pass shuffle,
  path-lookup tuples, client-only entry IP, relay-only neighbor IPs.
- Client derives per-hop session keys from matrix temp public keys + its private
  key; onion data round-trip.
- `cmd/torpathsim`: 1000 clients / 30 relays matrix + path lookup demo.
- Tests: matrix leaks no ID/address/AS, client only entry, relay neighbors,
  data round-trip.

### Limits
- Shuffle is a simulated random permutation, not Neff; no threshold decryption.
- Single-process builder still knows the mapping.
- Not wired into real UDP.

## [0.31.0] - 2026-12-05

### Added
- Real-UDP `-single` mode: client encrypts payload once to the exit; entry/middle
  forward the opaque ciphertext using the next-hop learned during handshake.
- Frame `TypeSingle`; relay stores `routeNext[tag]` from the handshake, so
  entry/middle do not need per-hop payload keys in this mode.
- `SINGLE_FLAG=-single bash scripts/run_tun_lab.sh` demonstrates HTTP through
  the single-layer path.

### Measured
- TUN lab single mode returns the HTTP directory listing; onion mode still
  passes.

### Limits
- Client still knows the full path in both modes; route blob is still simulated.
- Single mode keeps per-hop handshake keys but only uses the exit key for payload.

## [0.30.0] - 2026-12-05

### Added
- `internal/assign/routeblob.go`: layered route blob (entry/middle/exit segments
  encrypted per hop); client only carries the outer blob.
- 2-of-3 Shamir secret sharing over GF(256); `SealThreshold`/`OpenThreshold`
  wrap the blob under a package key.
- `cmd/tunnelsim -routeblob -threshold 2` toggle; default remains telescope.
- Tests: hop-by-hop route opening, threshold reopen with any 2 shares.

### Limits
- Simulation only; not wired into real UDP transport.
- Board still stores the full ticket; route blob currently built outside board.

## [0.29.0] - 2026-12-05

### Added
- Blind pickup in `internal/assign`: `AssignAnonymous` returns a pickup secret;
  the board stores only `H(secret) -> ticket`, not the secret or client identity.
- `Pickup(secret)` returns the client view; wrong secret is denied.
- Tests: pickup works, wrong secret fails, board stores only the hash and the
  anonymous view has no middle/exit fields.

### Limits
- Board still knows each ticket's path; only the client identity is hidden.
- Route blob (encrypted per-hop next-hop) and shuffle/threshold are next.

## [0.28.0] - 2026-11-28

### Added
- `internal/assign/telescope.go`: simulated telescoping. The client only holds
  entry + token; each relay extends to its next hop; the client derives one
  session key per hop but never sees middle/exit identities.
- `cmd/tunnelsim`: assign a circuit, telescope 3 keys, seal a payload, peel it
  through entry -> middle -> exit.
- Tests: 3 keys, data round-trip, client JSON contains entry but not middle/exit.

### Measured
- `tunnelsim`: `client view: entry=entry-0 token=...`, `learned 3 hop keys`,
  `data: hello from telescope`.

### Limits
- This is a simulation in one process; the real UDP transport still uses the
  old client-built onion. Board still holds the full ticket.

## [0.27.0] - 2026-11-28

### Added
- `internal/assign`: 3 independent assignment servers, each picking one hop;
  a bulletin board assembles a ticket, retries duplicate IDs/AS conflicts, and
  exposes a restricted client view (entry + token) and relay neighbor lookup.
- `cmd/assignsim`: 100 relays / 1000 clients / 10 AS simulation with path
  diversity, relay coverage and AS distribution stats.
- Tests: client view has no middle/exit, relay sees only neighbors, duplicate
  IDs rejected, AS retries/fallback, 100/1000 scale, `-race`.

### Measured
- role mode: 1000 circuits, 987 distinct paths, 0 duplicate IDs, 100% AS-distinct.
- flat mode: 38 duplicate-ID retries, 1000/1000 distinct paths.

### Limits
- The bulletin board still holds the full ticket; this is a distributed-selection
  prototype, not full TorPath (no Neff shuffle / threshold decryption).
- Client only gets entry; telescoping data-plane construction is not wired yet.

## [0.26.0] - 2026-11-27

### Added
- Client writes periodic signed usage grants (`-usage-out`, 200 ms ticker) over TUN.
- Exit writes signed usage claims on SIGTERM (`-claim-out`), keyed by client
  inner IP.
- `cmd/settle` accepts grant + claim files and caps payment at the grant.
- `scripts/run_usage.sh`: TUN + TLS/ECH + linkaudit + usage settlement.

### Measured
- `grant_bytes=398 claim_bytes=398 paid_bytes=398 paid_packets=6 cost=398`.
- `cmd/settle` demo: grant 1000 / claim 1500 -> paid 1000.
- Fixed exit TUN writing padded onion payload instead of the real IP length.

## [0.25.0] - 2026-11-27

### Added
- `scripts/run_nat.sh`: real exit forwarding + MASQUERADE to a fake WAN
  (203.0.113.1) in user namespaces; HTTP through NAT verified.
- `internal/usage` + `cmd/settle`: client-signed grant caps the node's claim.
  Grant=1000/claim=1500 settles at 1000; tampering fails.
- Tests for overclaim cap, underclaim, tampered claim.

### Measured
- NAT: client TUN 10.99.0.2 -> exit TUN -> MASQUERADE 203.0.113.254 -> WAN
  203.0.113.1:8080; WAN log shows NAT source, not 10.99.0.2.
- Usage: `settled: bytes=1000 packets=10 cost=1000` from a 1500-byte claim.

### Limits
- Usage signing is a library + CLI demo; not yet emitted by the running client
  or consumed by the exit/transport.

## [0.24.0] - 2026-11-27

### Added
- `scripts/run_multi.sh`: two client netns, two inner IPs (10.99.0.2/.3),
  one entry/middle/exit; exit demuxes replies by destination IP.
- Verified both clients fetch HTTP through the tunnel; linkaudit sees 4 links.

### Measured
- `linkaudit links=4 ok=4 failed=0 challenges=12 ok_challenges=12`.

## [0.23.0] - 2026-11-27

### Added
- Registry relay has an optional `as` field.
- `Pool.Assign()` prefers entry/middle/exit with pairwise-distinct AS values;
  falls back to random distinct IDs when AS data is missing.
- `run_cluster.sh` relay pool now carries AS65001..AS65006.
- `docs/DESIGN.md` documents routing, handshake, sessionKey, onion, receipts,
  and the current AS/chain/metering limits.

### Measured
- Registry unit tests pass; cluster still 4000/4000 + linkaudit clean.

## [0.22.0] - 2026-11-27

### Added
- Exit handshake carries the client's inner IPv4 address.
- Exit TUN now picks the peer by destination IP instead of broadcasting every
  return packet to all circuits.
- Single-client e2e regression still passes.

### Limits
- Two-client e2e is not scripted yet; the demux path is implemented but only
  single-client lab was run.

## [0.21.0] - 2026-11-27

### Added
- `scripts/run_e2e.sh`: one user-namespace lab combining TUN, TLS 1.3 + ECH,
  and real-transport link receipts.
  - client TUN 10.99.0.2 -> TLS/ECH gate -> entry -> middle -> exit TUN 10.99.0.1
  - HTTP on the exit TUN; `curl` through the tunnel
  - `linkaudit` checks entry->middle and middle->exit

### Measured
- TLS 1.3 (`0x304`) with `ech=true`.
- `linkaudit links=2 ok=2 failed=0 challenges=6 ok_challenges=6`.
- HTTP GET returns the directory page; exit 0.

## [0.20.0] - 2026-11-26

### Added
- TLS 1.3 ingress gateway (`cmd/tlsgate`): client --TLS--> gate --UDP--> entry;
  fixed 1024-byte frames are carried over a TLS stream.
- `internal/transport`: UDP/TLS framed transport; client `-tls`, `-tls-gate`,
  `-tls-name`, `-tls-insecure`.
- `internal/ech`: X25519/HKDF-SHA256/AES-128-GCM ECHConfig generator.
- Gate `-ech -ech-out`: server ECH key + client ECHConfigList; client
  `-ech-config`.
- Scripts: `run_tls.sh` and `run_tls_ech.sh`.

### Measured
- TLS 1.3 (`version=0x304`), `ech=true`, 4000/4000 replies, audit 0.0000%.
- `run_cluster.sh`: `linkaudit links=2 ok=2 failed=0 challenges=6 ok=6`.
- `run_tun_lab.sh`: HTTP through client TUN -> onion -> exit TUN.

## [0.19.0] - 2026-11-26

### Added
- Real transport link receipts: each relay records per-link sent/recv counts
  and per-seq packet hashes, keyed by the shared link tag.
- Relay `-control-addr`: HTTP `/links` returns signed sender/receiver halves;
  `/hash?tag=&seq=` returns a signed packet hash.
- `cmd/linkaudit`: pairs halves by tag, verifies both signatures and counts,
  then challenges sampled packets.
- `run_cluster.sh` starts six control endpoints and audits the assigned circuit.

### Measured
- `linkaudit links=2 ok=2 failed=0 challenges=6 ok_challenges=6`
  (entry->middle and middle->exit, 3 challenges each).
- TUN lab still returns HTTP through the TUN data plane.

## [0.18.0] - 2026-11-26

### Added
- TUN data plane works end-to-end in a two-namespace lab:
  client TUN 10.99.0.2 -> UDP onion -> exit TUN 10.99.0.1 -> local HTTP.
- `internal/tun.Configure`: assign address/MTU/up via iproute2.
- `cmd/client` and exit relay now configure their TUN device.
- `scripts/run_tun_lab.sh`: user-namespace + veth lab, no root required.
- TUN read/write uses raw syscalls (`/dev/net/tun` is not pollable by the Go
  runtime poller).

### Measured
- `curl http://10.99.0.1:8080/` through the TUN path returns the HTTP directory
  listing; `run_cluster.sh` regression still 4000/4000 and audit clean.

## [0.17.0] - 2026-11-26

### Added
- `internal/tun`: Linux TUN device (raw IP packets), `Pump`, and an in-memory
  `Pipe` for tests.
- Client `-tun`: read IP packets from a TUN device, onion-encapsulate, and write
  decrypted replies back to TUN.
- Relay exit `-tun`: write decrypted payloads to a TUN device and return packets
  read from it through the circuit.
- `TestOpenTUN` verifies device creation inside `unshare -Urn` (user namespace).

### Limits
- Full TUN lab (two netns + veth + routes/NAT) still needs root; the sandbox has
  no root/sudo, so only TUN creation and packet code are tested here.
- Per-link receipts and TLS/ECH camouflage are next.

## [0.16.0] - 2026-11-26

### Added
- `internal/registry`: relay pool + random entry/middle/exit assignment.
- `cmd/controller`: HTTP `/assign` and `/healthz`.
- Relay `-routes` JSON: forward/handshake next hop is resolved by ID, so a relay
  can forward to any assigned next hop.
- Client `-controller`: fetch a random circuit instead of hardcoded relays.
- `scripts/run_cluster.sh`: 2 entries, 2 middles, 2 exits, random assignment,
  4000 packets, audit assertions.
- Non-exit handshake plaintext carries the next-hop ID (16 B) so dynamic routing
  works; exit keeps session+reply key+nonce.
- Link receipts now split sender/receiver signatures (each signs its own half).

### Measured
- Cluster runs: random circuits e.g. entry-1->middle-0->exit-0 and
  entry-0->middle-1->exit-0; 4000/4000 replies, audit 0.0000% both times.
- `run_local.sh` regression: 4000/4000, audit clean.

## [0.15.1] - 2026-11-26

### Fixed
- Chain transactions now require a per-account nonce (`account.Nonce+1`); replay
  or duplicate nonce is rejected.
- `Seal` is atomic: it applies txs to a deep snapshot and commits only if every
  tx succeeds. A failed block leaves balances, nonces, stakes, settlements,
  treasury and epoch unchanged; the mempool is retained for retry.
- Added tests for atomic rollback (balances/nonces/settlements) and nonce replay.

### Limits
- On failure the bad tx remains in the mempool; the caller must remove/replace it.
- Each block deep-copies chain state; fine for the simulator, not production scale.

## [0.15.0] - 2026-11-26

### Added
- Chain: `settle` cap (`Amount`), account public-key binding, optional tx nonce,
  unique per-node epoch root, `DisputeWindow`, `TxAdvanceEpoch`.
- Dispute verifies the leaf is a dual-signed `link.Receipt` before the Merkle proof.
- `docs/PRIVACY.md`: explicit scope downgrade (no TLS/ECH, no real cover/trace).
- Simulator: bursty loss (`BurstLoss`), latency jitter (`JitterMs`); bench uses
  5 seeds and reports 95% CI.
- Tests: settle cap, nonce, dispute window, dual-signed receipt dispute.

### Measured
- Bench with 5 seeds: latency CI now non-zero; hop/cell/cover trends unchanged.

## [0.14.0] - 2026-11-26

### Added
- Frame header now carries an 8-byte sequence; relay rejects duplicate/old seq.
- X25519 identity documents: Ed25519 identity signs the X25519 key; client
  verifies before sealing.
- Handshake ACK: exit returns an encrypted ACK; client retries 3x/300ms.
- Reply encryption: exit holds a reply key from the handshake; replies are
  AES-GCM encrypted instead of plaintext.
- Link receipts now carry separate `Sent*` / `Recv*` counts signed by each side.
- Tests: frame seq, identity sign/verify/tamper, payload seal/open, link receipt.

### Measured
- 4000/4000 replies, 0% loss, RTT avg ~130-140 us, audit 0.0000%.
- Handshake ACK received once per relay; encrypted replies verified by client.

## [0.13.0] - 2026-11-25

### Added
- Per-link packet loss and duplication in the simulator (`-loss`, `-dup`).
- Tolerance-based link slashing: `sent` vs `recv` with 3-sigma loss/dup bounds
  and slack; slash sender below min, receiver above max.
- Median counter audit is disabled when loss/dup > 0 to avoid false positives.
- Tests: honest 10%/10% loss/dup -> 0 link failures, 0 slash; overreport 1.5x
  under 10%/10% -> link failures + slash.

### Measured (40 clients x 20 packets, 10% loss / 10% dup)
- honest: dropped=264 duplicated=214, link_failed=0, slashed=0.
- overreport entry-0: link_failed=7, slashed=70, detected 7/17 cheat sessions.

## [0.12.0] - 2026-11-25

### Added
- `internal/merkle`: Merkle tree build, proof, verify; tests for 1/2/3/5/8 leaves.
- Chain settlement now stores the receipt Merkle root; dispute verifies
  `leaf + index + proof` before slashing.
- `internal/chain` tests updated for valid/invalid proofs.
- Tag idle timeout in `internal/circuit` (`Cleanup`), relay `-tag-ttl` with a
  one-minute cleanup goroutine; expiry test.
- `cmd/chain` demo now settles with a Merkle root and disputes with a proof.

## [0.11.0] - 2026-11-25

### Added
- `internal/chain`: simulated ledger with Ed25519-signed txs for node
  registration, stake/unstake, deposit, epoch settlement, and dispute/slash.
- Blocks with prev-hash chaining; account balances, node stake/earned, treasury.
- `cmd/chain` demo: register 3 nodes, settle epoch 1, dispute exit, print state.
- `docs/ENGINEERING.md` §7.6: on-chain vs off-chain table.
- Tests: register/stake/settle, dispute slash, bad signature, block chain.

## [0.10.0] - 2026-11-25

### Added
- Random hop range: `HopsMin` / `HopsMax` (default 3..3, max 5); each session
  picks its own length.
- `AvgHops` and `DistinctCircuits` metrics; test for random hops + diversity.
- `cmd/bench`: 4 hop counts x 3 cell sizes x 2 cover settings, writes
  `results/bench.csv` and prints a Markdown table.
- `STATUS.md`: feature/test/limit matrix.

### Measured (40 clients x 20 packets, DNS local)
- 2/3/4/5 hops at 1024 B: 60/80/100/120 ms, 6.34/5.17/4.29/3.61 MB/s.
- cell 512/1024/1500 at 3 hops: 2.20/5.17/7.93 MB/s.
- cover 0 -> 100 at 3 hops/1024: anon 18.25 -> 25.52, link 0.06 -> 0.04.

## [0.9.0] - 2026-11-25

### Added
- `internal/privacy`: E+X collusion analysis over `(start, bytes)` observations,
  with synthetic cover sessions.
- `-cover N` CLI flag; `anonymity_set` and `linkability` metrics.
- Tests for privacy analysis and sim integration.

### Measured (20 clients x 20 packets, DNS local)
- cover=0:   anonymity_set=15.50, linkability=0.07
- cover=100: anonymity_set=21.05, linkability=0.05

## [0.8.0] - 2026-11-25

### Added
- `Config.Hops` (2/3/4) and general circuit path builder.
- `-hops` and `-cell` CLI flags.
- `TestHops234`.

### Measured (20 clients x 20 packets, DNS local)
- hops: 2 -> 60 ms / 3.82 MB/s; 3 -> 80 ms / 3.02 MB/s; 4 -> 100 ms / 2.46 MB/s.
- cell: 512 -> 1.29 MB/s; 1024 -> 3.02 MB/s; 1500 -> 4.64 MB/s.

## [0.7.0] - 2026-11-25

### Added
- Cross-signed link receipts: E-M and M-X each carry Ed25519 signatures from both
  endpoints over `session|from|to|seqStart|seqEnd|bytes`.
- Audit verifies both signatures and compares the sender's bytes with the
  receiver's counter.
- Per-packet evidence hashes and random challenge: each hop stores
  `H(session|seq|bytes)`; audit samples 3 seqs per session.
- Tests for `internal/link` and integration tests in `internal/sim`.

### Measured
- honest: 120 link receipts, 0 failed; 540 challenges, 0 failed.
- overreport: 22 link receipts failed (the sessions containing entry-0).
- underreport: 0 link failures; client flagged by the counter audit.

## [0.6.0] - 2026-11-25

### Added
- Tests for relay circuit state, audit chain, and X25519 handshake.
- X25519 handshake: relay static keypair (`-pubkey-out`), client seals a fresh
  32-byte session key per hop (`-pub-*`), relays install keys by local tag.
  No more command-line pre-shared AES keys.
- Handshake frames are tag-rewritten like data frames; data looks up the
  session key by local tag.

### Measured
- 4000/4000 replies, 0% loss, RTT min 23 us / avg 124 us / max 777 us.
- Forward audit: 0.0000% mismatch at every hop.
- Each relay saw exactly 1 handshake.

## [0.5.1] - 2026-11-25

### Changed
- Reverse path now uses per-hop tag rewriting instead of one global circuit id.
  Each relay sees only its local in/out tags:
  `t0 -> t1 -> t2`, and reply rewrites `t2 -> t1 -> t0`.
- Relay state is O(active circuits): `in[tag] -> {prev, outTag}` and
  `out[outTag] -> inTag`.

### Measured
- 4000/4000 replies, 0% loss, RTT min 23 us / avg 121 us / max 798 us.
- Forward audit: 0.0000% mismatch at every hop.

### Known limitations
- No tag expiry / idle cleanup yet.
- Reply is not onion-encrypted.
- One client per circuit.

## [0.5.0] - 2026-11-25

### Added
- Reverse path: forward frames carry an 8-byte circuit id; each relay keeps a
  `circuit -> previous peer` table; reply frames are forwarded by lookup only.
- Client-side reply listener and RTT measurement.
- Reply counters separated from forward counters, so the forward byte chain
  audit stays exact.

### Measured
- 4000/4000 replies, 0% loss, RTT min 21 us / avg 132 us / max 927 us (localhost).
- Forward audit: 0.0000% mismatch at every hop.

### Known limitations
- Circuit id is visible to all relays (linkability); reverse reply is not onion-encrypted.
- One client per circuit.

## [0.4.0] - 2026-11-25

### Added
- `docs/ENGINEERING.md`: architecture, data plane, privacy, metering, failure modes,
  and the "harder but not implemented" list.
- Signed receipts on the real UDP transport: relay/client/sink write Ed25519 receipts.
- `cmd/audit` verifies signatures and checks the byte-count chain
  (client -> entry -> middle -> exit -> sink).

### Measured
- 4000 cells, 3.56 MB payload, 4.096 MB wire.
- Audit chain mismatch: 0.0000% at every hop.

## [0.3.0] - 2026-11-25

### Added
- Real local UDP 3-hop transport: `cmd/relay` (entry/middle/exit), `cmd/client`,
  `cmd/sink`.
- Fixed 1024-byte wire frame: `[2-byte length][inner cell][zero padding]`.
  Each relay peels one onion layer and re-frames, so the wire size stays 1024 B.
- `scripts/run_local.sh` end-to-end demo.
- `internal/frame` with round-trip and oversize tests.
- Measured on localhost: 4000 cells, 3.56 MB payload, 4.096 MB wire,
  avg one-way latency ~122 us, ~3784 pps (client pacing limited).

### Known limitations
- One-way only; no reverse path / RTT yet.
- Keys are pre-shared via flags; no handshake.
- Metering/audit is still in the simulator, not yet wired into the UDP transport.

## [0.2.0] - 2026-11-25

### Added
- Real onion cells: AES-256-GCM layers, 16-byte next-hop field, fixed 1024-byte cell.
  - 3-hop payload capacity: 892 bytes (`1024 - 3 * 44`).
- Per-hop peel: each hop decrypts one layer and learns only the next hop.
- DNS mode:
  - `-dns tunnel`: a DNS packet goes through the circuit; counted as `dns_packets`.
  - `-dns local`: no DNS packet; `local_dns_leaks` increments (models the client's
    local resolver leaking the domain).
- Payload vs wire accounting (`payload_mb`, `wire_mb`); cell overhead is visible.
- Onion tests: build/peel 3 hops, tamper detection.

### Changed
- `Packet` now carries `Cell`, `PayloadSize`, `Kind`.
- `PacketSize` replaced by `CellSize` (1024) and `DNSSize` (200).
- Throughput now reflects cell padding (≈14 MB/s vs 19 MB/s in v0.1.0).

### Known limitations
- Circuit keys are pre-shared by the simulator; no X25519 circuit setup yet.
- Receipts are single-signed per hop, not cross-signed by adjacent hops.
- Audit compares counters; it does not yet challenge specific data blocks.
- No E+X correlation, padding, stake ledger or settlement.

## [0.1.0] - 2026-11-25

### Added
- Go module `dvpn-sim`, standard library only.
- 3-hop event-driven simulation: `client -> entry -> middle -> exit -> destination`.
- Per-link latency, serialization delay and simple queueing (`nextFree`).
- Per-hop byte counters and Ed25519-signed receipts with a SHA-256 hash chain.
- Audit using the median of client + E/M/X counters to find a single outlier:
  - node over-report -> slash node stake;
  - client under-report -> flag client, do not slash nodes.
- Scenarios: `honest`, `overreport`, `underreport`.
- Go tests: honest no-flag, over-report detected, under-report flags client only.
- CLI prints a 3-hop knowledge matrix.
