# Changelog

## [0.10.21.0] — 2026-12-24

### Added

- `Confium::TC::Cmp20.verify` accepts secp256k1 (`"SECP256K1"` /
  `"CMP20-ECDSA-SECP256K1"`), backed by `k256`; the conformance corpus
  replays `CMP20-ECDSA-SECP256K1`.

### Changed

- Engine crates follow the v0.10.21 line (locked pins refreshed).

### Fixed

- Audit sinks take a typed `Audit::Record`; `to_json` accepts the JSON
  state; RBS signatures updated for `Record` (from #114 follow-ups).

## [0.10.11.0] — 2026-12-14

### Added

- `Confium::TC::Cmp20.verify` accepts brainpoolP512r1 (`"BP512"` /
  `"brainpoolP512r1"`), backed by the `confium-bp512` curve crate
  (RFC 5639 §3.7; cross-verified against the OpenSSL CLI).
- The conformance corpus replays `CMP20-ECDSA-BP512`.

### Changed

- Engine crates follow the v0.10.11 line.

## [0.8.0] — UNRELEASED (code on main; release on the owner's tag)

### Changed

- **BREAKING**: `Confium::TC::Cmp20::Mta` follows the upstream
  key-direction inversion (confium-tc-cmp20 0.10): the proved MtA
  exchange now runs under the INITIATOR's Paillier key end to end.
  `party_j_respond` drops its private-key argument — the responder
  needs only the initiator's public material (it can never open the
  ciphertext it operates on) — and `party_i_init` / `party_i_finish` /
  `full` take the initiator's key. The split rounds are therefore
  sound across processes: `alpha` stays with the initiator, `beta`
  with the responder, and neither share holder can recover the
  peer's secret (whoever holds both recovers it exactly). The
  api-reference trust note is replaced by the key-direction
  explanation; new spec: the responder side needs no private
  material.
- ext crates: `confium-tc` / `confium-tc-cmp20` 0.9 → 0.10.

## [0.7.2] — 2026-09-10

### Added

- `Confium::TC::Cmp20::Mta` — the proved MtA sub-protocol (GG18/GG20
  §3 + Appendix A) over confium-tc-cmp20 0.9: `full` runs the complete
  Paillier exchange returning the additive shares (`alpha − beta =
  k_i · x_j`); `party_i_init` / `party_j_respond` / `party_i_finish`
  expose the three proved passes as Hashes of hex integers that can be
  JSON-encoded onto a transport. `generate_keypair` /
  `generate_commitment_key` produce the Paillier and Strong-RSA
  commitment material (GVL released — safe-prime search takes seconds
  at production sizes). Forged transcripts raise
  `Confium::TC::Cmp20::MtaError`. Coordinator trust model documented
  (the finish step decrypts under the responder's key, matching the
  upstream crate); cross-machine split rounds await the upstream
  per-party state machine.
- The api-reference's stale "MtA is an in-clear stub" caveat is
  replaced with the real security model.

### Changed

- ext crates: `confium-tc-cmp20` 0.4 → 0.9, `confium-tc-gg18` 0.4 →
  0.9, `confium-tc` 0.3.1 → 0.9, and the session line
  (`confium-tc-core` via the `confium-tc-session` rename,
  `confium-tc-frost-ed25519`) 0.4.7 → 0.9 — one confium-tc copy in
  the link; two copies collided on their `cfm_tc_*` FFI symbols on
  Linux/Windows. The in-process driver and Session APIs are unchanged
  (suite green, 343 examples).
- Removed five unused direct deps from the 0.3 restructuring era
  (`confium-tc-core`, `confium-crypto-vss`, `confium-crypto-zk`,
  `confium-privacy`, `confium-observability`) — no code referenced
  them, and `confium-crypto-vss` 0.3.0 predates the security gating
  releases, so the shipped binaries no longer carry that code.

## [0.7.1] — 2026-09-08

### Added

- `Confium::Transparency::OTS` is now the real OpenTimestamps
  wire-protocol binding (confium-transparency 0.9): `OTS::Client#stamp`
  POSTs the 32-byte digest to the calendar pool and returns a `Proof`
  carrying the parsed partial proof; `#upgrade` polls for a confirmed
  one; `Proof#verify` replays the op tree and classifies attestations
  (pending URIs, Bitcoin/Litecoin heights, `anchored`). Module-level
  `OTS.stamp`/`verify`/`upgrade` over the default calendar pool.
  Network failures raise (`IOError`/`ParseError`) — the stub-era
  silent nil is gone.
- The calendar round trip releases the GVL (direct
  `rb_thread_call_without_gvl` trampoline — magnus 0.8 does not wrap
  it), so a slow calendar never freezes the VM.

### Fixed

- The workspace's OTS file magic was missing its final two salt bytes
  (29 vs 31; shifted every parse offset for real .ots files) — caught
  by this binding's cross-checked specs, fixed in confium-transparency
  v0.9.1.

## [0.7.0] — 2026-09-07

### Added

- `Confium::Transport::SignerClient` / `CoordinatorServer` —
  coordinator sessions over any registry transport the extension
  links, addressed by URL: `tcp://host:port` for local/trusted
  networks, `noise://host:port` for Noise_XX
  (`Noise_XX_25519_ChaChaPoly_BLAKE2s`) encrypted sessions.
  `noise://` URLs take `key=<hex>` (local static private key;
  ephemeral and trust-on-first-use when omitted) and `pinned=<hex>`
  (SHA-256 fingerprint of the expected peer static key — the
  handshake aborts on mismatch). The handshake carries a 10-second
  deadline so a non-Noise peer fails fast instead of hanging.
  `SignerClient` exposes `#register`, `#create_session`,
  `#submit_commitment`, `#submit_share` (returns the aggregated
  signature once the threshold is met, else nil);
  `CoordinatorServer.new(url)` serves any linked scheme for tests
  and single-process deployments.

### Changed

- **BREAKING**: `Confium::Net` is `Confium::Transport`. Defining
  `Confium::Net` shadowed Ruby stdlib `Net` for every constant
  lookup under the `Confium` namespace — `Confium::Audit::OtlpSink`'s
  `Net::HTTP` resolved to `Confium::Net::HTTP` and raised
  `NameError`. No prior release shipped the `Net` names.

## [0.6.3] — 2026-08-26

### Added

- `Confium::TC::Session` — per-party threshold protocol sessions
  over confium-tc-core 0.4: each signer process runs its own
  session (`"FROST-ed25519-dkg"` for distributed key generation,
  `"FROST-ed25519"` for signing with the DKG share and message) and
  exchanges only `round_step` messages — the share never leaves the
  process. `#round_step(incoming)` returns
  `{ "outgoing" => [...], "complete" => bool }`; the completed DKG
  session's `#result` is the party's share blob, the signing
  session's `#result` an RFC 8032 Ed25519 signature verifiable under
  the group public key.

## [0.6.2] — 2026-08-26

### Added

- `Confium::Store::Keystore` — Ruby surface for the store layer and
  the sign-with-handle contract: `.new(backend, options)`,
  `#sign(key_id, algorithm, message)` returning binary signature
  bytes, plus `Confium::Store.backends`. Local backends raise a
  typed `Confium::Error` for `#sign`; remote-holding backends (cloud
  KMS) come via source builds that opt into their cargo features
  (confium-store 0.5.8). `Confium::Error` now also accepts the
  positional details-Hash form every typed subclass already accepts,
  so native-constructed base errors carry `details` too.

## [0.6.1] — 2026-08-25

### Changed

- `Confium::PKI::Certificate.from_der` / `Csr.from_der` now report
  the exact byte offset where truncated DER decoding failed
  (`Confium::ParseError#offset` was always nil for certificate DER —
  the number now crosses from the `der` decoder through
  confium-pki). Requires and bumps confium-pki to 0.5.

## [0.6.0] — 2026-08-25

### Removed

- The orphaned C-ABI layer: `Confium::Lib`, `Confium::CFM`,
  `Confium::FFI`, `Confium::Digest`, `Confium::Crypto`,
  `Confium::TC::Session` (the C-ABI wrapper) and
  `Confium::TC::SessionStub`. None of these were loaded by the gem,
  none worked — they called `Confium::call_ffi`, a method that never
  existed (the RBS carried a phantom declaration only to keep the
  type checker green over them). The magnus extension is the only
  binding layer; see docs/adr/0005.

### Changed

- The native-extension ABI-window resolution moved out of
  `lib/confium.rb` into `Confium::NativeWindows.candidates` — a pure
  function now spec'd for every minor plus the cross-major edges
  (this decision produced three release incidents; it was previously
  testable only by installing eight platform gems).
- `Confium::TC` session semantics moved into a deep
  `Confium::TC::SigningSession` (state machine, per-signer dedup,
  CMP20/GG18 combine); `Coordinator` (in-process) and
  `NetworkCoordinator` (TCP) are now adapters over it. Behavior
  changes from the old inline session Hashes: duplicate
  commitments/shares from the same signer raise
  `Confium::ValidationError` instead of counting twice toward the
  threshold (a one-signer quorum spoof), and unknown session ids
  raise `Confium::NotFoundError` instead of a bare `RuntimeError`.

### Added

- `Confium::Audit::OtlpSink` retries failed deliveries with
  exponential backoff (`retries:`, `retry_base:` — 2 retries at
  100 ms base by default) before dropping a record. Telemetry
  outages still never break signing; a flaky collector now
  survives single failures.
- **Opt-in OpenPGP signature verification** — `Confium::OpenPGP.verify_detached`
  and `Confium::OpenPGP.verify` (inline/clearsigned), backed by a vendored
  librnp behind the `pgp` cargo feature. Public-key material is passed with
  the call (String or Array). Platform gems keep building default features:
  `Confium::OpenPGP::PGP_AVAILABLE` reports `false` there and the verify
  methods raise with rebuild instructions (`RB_SYS_CARGO_FEATURES=pgp
  bundle exec rake compile`). Armor stays pure Ruby and always available.
  CI gains a `pgp-verify` job that compiles the feature and exercises the
  real verification path against checked-in gpg-generated fixtures.

## [0.5.0] — 2026-08-24

### Added

- **Ruby 4.0 support** — Windows ships an exact `4.0` ABI window;
  every platform install-checks on Ruby 4.0; the test matrix gains
  4.0 legs. (There is no Ruby 3.5 — 4.0 is the successor line.)
- **Multi-host threshold signing**: `Confium::TC::NetworkCoordinator`
  (TCP service, NDJSON + hex wire protocol) + `Confium::TC::SignerClient`
  — signers on separate machines submit commitments and shares;
  aggregation runs the real CMP20/GG18 combine and returns an
  OpenSSL-verifiable signature. Plain TCP for loopback/private
  networks; the upstream noise transport replaces it later.
- **OpenTelemetry export**: `Confium::Audit::OtlpSink` ships every
  audit record to an OTLP collector over OTLP/HTTP JSON (logs
  signal, stdlib-only, failures drop-and-report).
- `Confium::Composite::Signature#to_json` — instances remember their
  source (components or a canonical JSON document) and re-serialize
  losslessly, completing the JSON transport symmetry.

### Fixed

- `Confium::TC::Coordinator` now aggregates REAL threshold-ECDSA
  signatures: once the threshold is met, it runs the CMP20 or GG18
  combine (selected per session via `scheme:`) and returns a 64-byte
  signature verifiable under the quorum public key. Previously
  `aggregate` concatenated the share bytes — a placeholder that
  returned garbage. Unknown sessions below-threshold now raise
  `Confium::ThresholdError`.
- `Confium::TC::Coordinator` and `ShareFile` were unreachable after
  `require "confium"`: the TC namespace file that registers them
  never loaded because the native extension pre-defines
  `Confium::TC` (the same orphaned-module trap PKI had). The
  namespace file is now eager-required; `TC::Session` stays lazy —
  it wraps the engine via FFI and needs the external libconfium
  dylib.

## [0.4.1] — 2026-08-24

### Fixed

- **Windows platform gems load on every supported Ruby.** A PE
  import names the version-specific ruby DLL
  (`x64-ucrt-ruby330.dll`), so the shared 3.3 window could not load
  under 3.4 (Windows error 126). Windows gems now carry an exact
  window per Ruby (3.1-3.4); the loader prefers the exact minor and
  falls back to the shared 3.3 window on other platforms. The
  mingw runtime is embedded (`-static-libgcc`).
- 0.4.0 shipped as a source gem only — its platform publish was
  correctly blocked by the failing Windows install-check; the
  platform gems first appear here.

## [0.4.0] — 2026-08-23

### Changed

- **The native extension is pure Rust — the vendored RNP stack
  (librnp + Botan + json-c, a full C/C++ build) is gone.** It was
  compiled into every install but used only for ASCII armor, which
  is now implemented in pure Ruby (RFC 9580 §6, byte-for-byte
  compatible with the previous output; differential vectors in
  spec/fixtures/openpgp_armor_vectors.json). Source builds now need
  only a Rust toolchain — no C compiler, no cmake, and no network
  fetch of C sources — and compile in ~2 minutes instead of ~15.

### Added

- **Windows (`x64-mingw-ucrt`) and musl Linux
  (`x86_64-linux-musl`, `aarch64-linux-musl`) platform gems**,
  unblocked by the dependency removal: pure Rust builds natively
  under mingw and in Alpine containers (aarch64 under QEMU). All
  are install-checked on every supported Ruby before publishing,
  and Windows joins the test matrix.
- `Confium::OpenPGP.dearmor` now verifies the CRC-24 checksum and
  raises `Confium::ParseError` on malformed blocks (previously a
  bare rnp failure).

## [0.3.4] — 2026-08-23

### Fixed

- **Typed-error sweep completed.** Crypto operation failures
  (FrostP256 sign, ElGamal encapsulate/decrypt/aggregate, composite
  sign) raise `Confium::CryptoError` with the primitive in `details`;
  `PathValidator` DER extraction failures raise `Confium::ParseError`;
  `Manifest#tier_name_at` and `SignedData#certificate_at` out-of-range
  raise the typed `Confium::IndexError` (unifying with the
  transparency proofs — they previously raised Ruby's core
  `IndexError`).
- **Zero compiler warnings.** All 80 direct
  `magnus::exception::*` constructor sites are centralized into
  `util::runtime`/`util::arg_error` (the deprecated API survives in
  exactly one module whose job is wrapping it); the remaining magnus
  deprecations (`RString::buf_new`, `RArray::each`) and dead imports
  are fixed.
- **DoS guard now covers every byte input**: the duplicate local
  `bytes_from_value` copies in tc/transparency — one of which
  skipped the 1 MiB size cap — are consolidated onto the util
  version that enforces it.

## [0.3.3] — 2026-08-23

### Added

- **Typed native errors everywhere**: PEM/DER, JSON, TOML, DSL, and
  XML parse failures raise `Confium::ParseError`; out-of-range
  sequence indexes raise `Confium::IndexError`; consistency-proof
  failures raise `Confium::VerificationError` — each with a
  structured `details` Hash (format, operation, index, ...).
  Previously these surfaced as bare `RuntimeError`.

### Added

- `Confium::Composite::Signature.components_to_json` /
  `.from_json` — JSON transport for composite signatures with the
  binary fields hex-encoded on the wire (fixes the Sinatra example's
  happy path, which called a `from_json` that did not exist).
- Steep type checking in CI: the Steepfile never loaded before
  (it used a `configure_code_diagnostics` API that does not exist in
  steep 1.10). `sig/confium.rbs` now covers every pure-Ruby
  subsystem — including the TC session machinery — and
  `bundle exec steep check` is green and enforced. Only the FFI
  layer is excluded (the ffi gem has no RBS signatures).

### Fixed

- `Confium::PKI::CMS::SignedDataBuilder#build` raised KeyError on
  the ECDSA-P256 path (`FrostP256.sign` returns `der`/`fixed`, not
  `signature`); it now uses the DER form, which is what CMS carries.
- `Confium::PKI::CertificateBuilder`, `Confium::PKI::CNML`, and
  `Confium::Transparency::OTS` were unreachable after
  `require "confium"` (missing autoload wiring); the PKI namespace
  file is now eager-required and registers them.
- All five `hello_*` quickstart examples, the Sinatra example's
  happy path, and every page under `docs/` were rewritten against
  the real APIs (see the docs audit), and CI now runs every example
  on every push.

## [0.3.2] — 2026-08-22

Native platform gems (linux x86_64/aarch64, macOS x86_64/arm64) ship
alongside the source gem — `gem install` no longer needs a Rust
toolchain on those platforms.

The 0.3.0/0.3.1 native-gem builds never actually produced platform
gems: the cross-compile task targeted a nonexistent rake task inside
a container whose shell swallowed the failure, and the fallback
`gem build` stamped platform=ruby. RubyGems blocks re-pushing a
version that ever existed, so the native gems first appear here.

### Fixed

- Platform gems now build on native-arch runners (one per target
  platform). Cross-compilation via rake-compiler-dock is impossible
  for this gem: the dock images are Ubuntu 20.04 (gcc 9.4) while the
  vendored RNP stack needs Botan 3.12, which requires gcc 11+.
- Each platform gem carries one extension per C-ABI window — exact
  minors 3.1 and 3.2, plus 3.3 (loads on 3.3+) — because Ruby 3.2
  broke the 3.1 ABI (a 3.1-built extension segfaults on 3.2) and
  rb-sys references `ruby_current_vm_ptr` when built against
  Ruby <= 3.2, which libruby stopped exporting in 3.3.
  `lib/confium.rb` picks the window for the running Ruby; source
  builds keep the flat extension path.
- The release workflow no longer builds a source gem (that burned
  the 0.3.1 version slots against test-and-release.yml's publish),
  refuses to push any gem stamped platform=ruby, and installs each
  packaged gem on Ruby 3.1 through 3.4 before publishing.
- Windows remains unsupported: the vendored RNP (json-c + botan)
  build has no MSVC/mingw story.

## [0.3.1] — 2026-08-21

Shipped as a source gem only (the intended native platform gems
failed to materialize; see 0.3.2).

### Added

- ERS archival binding (`Confium::EvidenceRecord`, RFC 4998) and the
  `CONFIUM_LIB` explicit dylib path override.
- Audit log bindings with sign-triggered autofire and an Enumerable
  `MemorySink`.
- Typed error hierarchy across all subsystems with native-error
  coercion.
- CMP20/GG18 in-process threshold ECDSA (`Confium::TC::Cmp20`,
  `Confium::TC::Gg18`) and TC share files with the documented
  envelope shape.
- Twenty worked examples plus the examples and CNML-profile guides.

### Fixed

- The PKI CSR spec no longer shells out to the openssl CLI (it
  generated its fixture with a key file that was never created).
- CI: first `.rubocop.yml`, Ruby-3.1-compatible lockfile, and a test
  matrix matching the shipped platforms.

## [0.3.0] — 2026-08-04

Synced with Confium Rust workspace v0.3.0 (product restructuring).

### Changed

- **Rust edition bumped to 2024** (was 2021). Requires Rust 1.85+.
- **All confium dependencies now from crates.io** (removed path deps for
  `confium-tc-cmp20` and `confium-tc-gg18`). `gem install confium` now works
  without a local workspace checkout.
- **Version synced to 0.3.0** (was 0.1.0) to match the workspace version.

### Added

- Dependencies on newly published shared crypto crates:
  `confium-tc-core`, `confium-crypto-vss`, `confium-crypto-zk`,
  `confium-privacy`, `confium-observability`.

### Migration from 0.1.0

- Update `Gemfile`: `gem "confium", "~> 0.3"`
- Ensure Rust 1.85+ is installed (`rustup update stable`)
- Run `bundle exec rake compile` to rebuild the native extension

## [0.1.0] — 2026-07-27

First public release of the Ruby bindings. Replaces the previous FFI-based
prototype with a Rust native extension built via `rb_sys` + `magnus`
(parsanol-ruby pattern). The extension is compiled at `gem install` time
and exposes the high-value Confium subsystems directly to Ruby.

### Added

- **Native extension scaffold** (`ext/confium_native/`). cdylib built via
  `rb_sys` and `magnus`; required by `lib/confium.rb` at load time.
  `Confium::Native.version`, `Confium::Native.loaded?`, and
  `Confium.core_version` provide a smoke-test surface.

- **`Confium::Transparency::MerkleTree`** — append-only RFC 6962 Merkle
  tree. `#append(artifact_hash)`, `#root`, `#length`, `#empty?`,
  `#inclusion_proof(seq)`. `Confium::Transparency::InclusionProof` with
  `#sequence`, `#steps`, `#verify(root)`.

- **`Confium::Composite`** — PQ-migration composite signatures.
  `.generate_ed25519_keypair`, `.sign_ed25519(private_key, message)`.
  `Confium::Composite::Signature.new(components)` + `#verify(message)` +
  `#component_count` + `#algorithms`.
  `Confium::Composite::VerificationResult#all_verified?` + `#per_component`.

- **`Confium::Attributes`** — attribute-based threshold-signing policy DSL.
  `.parse(expr)` + `Confium::Attributes::Predicate#satisfied_by?(signers)`.
  `Confium::Attributes::Signer.new` + `#add(key, value)` + `#has?(key)` +
  `#values(key)`. DSL covers `min_count`, `min_distinct`, `any`, `all`,
  `none`, `and`, `or`, `not`.

- **`Confium::PKI::Certificate`** — X.509 v3 certificate parse + inspect.
  `.from_der(binary)` / `.from_pem(string)`. `#to_der`, `#to_pem`,
  `#fingerprint_sha256`, `#serial_hex`, `#not_before`, `#not_after`,
  `#valid_at?(iso8601)`, `#public_key_bytes`.

- **`Confium::PKI::CSR`** — PKCS#10 certificate signing request.
  `.from_der` / `.from_pem` / `#to_der` / `#to_pem`.

- **`Confium::PKI::CMS::SignedData`** — JSON-backed RFC 5652 model.
  `.from_json` / `#to_json` / `#signer_count` / `#content_type` /
  `#content` / `#certificate_count` / `#certificate_at(index)`.

- **`Confium::PKI::CMS::Content`** — value object for optional content.
  `#bytes`, `#length`.

- **`Confium::PKI::XMLDSig`** — Canonical XML (RFC 3076) and Exclusive
  C14N. `.canonicalize(xml)`, `.canonicalize_exclusive(xml)`.

- **`Confium::Identity::Actor`** — actor identity from JSON.
  `.from_json` / `#to_json` / `#actor_id` / `#actor_type` / `#quorum_id` /
  `#registered_at` / `#expires_at` / `#certificate_count`.
  `Confium::Identity.actor_types` returns the six canonical role strings
  (`manufacturer`, `testing_lab`, `issuing_authority_officer`,
  `biml_director`, `quorum_coordinator`, `verifier`).

- **`Confium::Config::Manifest`** — deployment manifest parse + validate.
  `.from_toml` / `#deployment_name` / `#operator` / `#manifest_version` /
  `#tier_count` / `#tier_name_at` / `#quorum_count` / `#validate` /
  `#valid?`.

- **`Confium::TC::FrostP256`** — real P-256 Shamir + ECDSA.
  `.generate_keypair`, `.split_secret(secret, t, n)`,
  `.recover_secret([{x:, y:}, ...])`, `.sign(private_key, message)`.
  `Confium::TC::FrostP256::Share#x` / `#y_bytes`.

- **`Confium::TC::ElGamalP256`** — threshold ElGamal-P256 KEM.
  `.encapsulate(public_key)` → `{ ciphertext: { c1:, c2: }, shared_secret: }`,
  `.partial_decrypt(party_index, share_bytes, ciphertext)`,
  `.aggregate_partials(partials, threshold, ciphertext)`.

### Changed

- `confium.gemspec` switched from `ffi` (pure-Ruby FFI to C ABI) to
  `rb_sys` (Rust native extension). Required Ruby version bumped to 3.1.
- `lib/confium.rb` now requires `confium_native/confium_native` instead
  of declaring autoloads for hand-written FFI wrappers.
- All binary inputs and outputs use `Encoding::ASCII_8BIT` Strings
  (binary), the idiomatic Ruby shape for cryptographic data.

### Removed

- The `ffi`-based modules (`Confium::FFI`, `Confium::CFM`, `Confium::Lib`,
  `Confium::Crypto`, `Confium::Digest`) — replaced by the magnus-based
  classes above. Old spec files deleted.

### Known limitations

- v0.1.0 ships as a **source gem** — `gem install` requires Rust + cargo
  on the host. Cross-platform binary gems for Linux/Windows via
  `rake-compiler-dock` will follow in v0.2.0.
- The threshold-cryptography surface covers Shamir + Lagrange + ECDSA +
  threshold ElGamal. Full multi-party FROST/CMP20/GG18 session
  orchestration (the async coordinator) is not yet exposed — lands in
  v0.2.0.
- The composite-signature surface verifies Ed25519 components only.
  ML-DSA-65 / SLH-DSA verifiers will land when the underlying Rust
  crates ship.
- RBS type signatures in `sig/` are not yet provided — planned for v0.2.0
  once the API stabilizes.
