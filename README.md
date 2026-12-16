# IndependentEvidenceSourceAuthenticationAndCrossChannelProof — Repo40

## Purpose

Repo40 is an offline source-authentication and independent cross-channel confirmation layer under Repo39. It validates a signed source attestation, pins the source public-key fingerprint, checks authority scope, validates signed retrieval receipts from at least two independent publication channels, and produces a confirmation receipt that can be bound to Repo39's AUTHENTICITY_CHECKED transition and its Repo38 item ID.

Repo40 does not connect to or retrieve from real sources. It does not register real authorities or channels, establish real-world identity, or elevate the ceremony or production decision.

## Live decision — exact baseline

- Sources registered: 0.
- Channels verified: 0.
- Cross-channel confirmations: 0.
- Live retrieval receipts: 0.
- Ceremony: NO_GO unchanged.
- Production: BLOCKED_L0.

The CLI writes this fixed live evaluation and keeps synthetic results in a separate decision record.

## Architecture and contracts

### Source registry — SourceChannelRegistry/1

A source record binds:
- Opaque source ID and source reference.
- SHA-256 fingerprint of the evidence artifact.
- Explicit authority-scope list.
- Allowed signature algorithm (Ed25519 or ECDSA-P256-SHA256).
- SHA-256 fingerprint of the source public key and opaque key reference.
- Two or more bound channel IDs.
- Authority validity interval.

A channel record binds:
- Opaque channel ID.
- Operator reference and operator identity proof reference.
- Infrastructure domain and its attestation reference.
- Control domain and its attestation reference.
- Independence-verification marker.
- Authority scopes served.
- Channel signature algorithm and pinned public-key fingerprint/reference.
- ACTIVE or QUARANTINED status.

Registry validation checks these fields and scope containment. The independence marker and opaque references are assertions/metadata, not proof that a real operator or infrastructure domain was independently authenticated. Real registration remains BLOCKED until the in-person process below is completed.

### Source signature

The source attestation signs canonical, domain-specific fields: source ID, source reference, evidence fingerprint, authority scope, public-key fingerprint, algorithm, issue timestamp, nonce and synthetic marker.

The verifier checks:
- Source ID, source reference, evidence fingerprint, scope and algorithm match the registry.
- The public-key file's SHA-256 fingerprint matches the registry pin.
- The signature verifies using OpenSSL Ed25519 or ECDSA-P256-SHA256.
- The attestation timestamp is timezone-aware, not future-dated and within freshness.
- The nonce has not already been consumed by this engine instance.

OpenSSL integration follows the narrow Repo32/Repo36 provider pattern. It invokes only fixed argument arrays, has a timeout, restricts public-key paths to the configured fixture directory, and never installs or fetches a provider. Synthetic fixture keys are copied from Repo32's explicitly synthetic test fixtures; they are not real trust anchors or production credentials.

### Cross-channel retrieval

Each retrieval receipt contains:
- Source ID and channel ID.
- Retrieved source fingerprint.
- Authority scope.
- Timestamp.
- Retriever seat.
- Unique nonce and receipt reference.
- Signature algorithm and signing-key fingerprint.
- Signature and canonical receipt digest.

Each channel receipt is independently signature-verified against that channel's pinned synthetic public key. The two or more receipts must show the exact same source fingerprint and source reference. The selected channels must be bound to the source, ACTIVE, in scope, and independent across all three dimensions:
1. Distinct operator references.
2. Distinct infrastructure domains.
3. Distinct control domains.

A mismatch, duplicate channel, replayed nonce/reference, stale/future timestamp, invalid receipt digest, bad channel signature, wrong signer pin, insufficient quorum or quarantined channel aborts the confirmation.

The synthetic simulation uses two distinct test keys and two separately configured channel domains. A PASS is a synthetic protocol result only.

### Quarantine

A channel can be quarantined by an authorized role reference with an opaque reason code. Quarantined channels are rejected from confirmation and the quarantine event is recorded in the engine's audit list. The current quarantine and replay sets are in-memory only; production use requires a durable, rollback-resistant, independently anchored state store. This project does not claim that durability.

### Repo39 binding

bind_repo39_authenticity(...) requires a successful Repo40 confirmation, then compares both the confirmed source fingerprint and source reference to the pending Repo39 evidence provenance. Only after those checks does it call Repo39 Workflow.check_authenticity(...). It attaches the confirmation digest and channel IDs to the Repo39 intake record and appends a linked REPO40_CROSS_CHANNEL_CONFIRMATION_BOUND event to Repo39's hash chain. The integration test loads the actual Repo39 workflow and ledger fixture. The Repo38 source ledger remains read-only.

## Synthetic simulation

Run python3 -m cpp simulate.

Expected:
- One synthetic source registered.
- Two synthetic channels verified.
- One synthetic cross-channel confirmation.
- Ed25519 source signature PASS.
- Ed25519 and ECDSA channel receipt signatures PASS.
- Same fingerprint confirmed across both channels.
- Confirmation and audit chain valid.
- Live effect NONE; ceremony effect NONE; production BLOCKED_L0.

This simulation does not create a live source, real channel, real identity, real key, or live retrieval.

## Exact real-world registration steps (not performed)

1. In person, the source authority presents its governing authorization and the exact evidence scope. A separate verifier confirms the authority against an independently trusted issuer record.
2. In person, the source public key is presented through an approved trust ceremony. Record only the public-key fingerprint and opaque reference; verify the fingerprint through a second trusted path. Never collect or export a private key.
3. In person, each publication channel's operator authority is checked independently. Record opaque operator identity proof references, not names or identity documents.
4. Verify that each channel uses a different operator, independent infrastructure provider/domain, and separate control/administrative domain. Obtain independent attestations for each distinction.
5. Bind each channel to the source's permitted authority scope and verify the channel public-key fingerprint against its independently authenticated operator.
6. Retrieve the exact evidence independently through at least two bound channels. Each channel issues a signed receipt containing source fingerprint, timestamp, scope, retriever seat, nonce and receipt reference.
7. Compare the fingerprints and signed receipts; reject any mismatch, replay, stale record, scope mismatch or quarantined channel.
8. Have a different Repo39 authenticity checker bind the Repo40 confirmation to the pending Repo39 intake item. Preserve the confirmation receipt and audit linkage.
9. Keep the ceremony NO-GO and production BLOCKED_L0 until all separate Repo38/Repo39/Repo35/Repo36/Repo37 gates are independently satisfied and the authorized decision-maker changes the verdict.

No registration or retrieval step above was performed during this local build.

## CLI

- python3 -m cpp live-evaluate
- python3 -m cpp registry-check
- python3 -m cpp provider-inventory
- python3 -m cpp simulate
- python3 -m cpp verify-audit
- python3 -m unittest discover -s tests -v
- ./ci.sh

Python standard library for workflow logic; OpenSSL is an optional pre-existing local executable for signature tests. No package installation or network access.

## Limitations

- Current live registry has zero sources and zero channels.
- Current replay and quarantine state is process-local, not durable across restart.
- Opaque operator/infrastructure/control-domain references do not authenticate a real person or provider.
- Synthetic keys are test-only. OpenSSL signature verification does not establish trust in a production issuer.
- Retrieval receipt digests and hash chains are tamper-evident metadata, not independent proof of physical acquisition.
- No production source adapter, trusted root enrollment, hardware key custody, revocation feed, persistent replay store, or production channel attestation is implemented.

Run python3 run_disposable.py for temporary synthetic test keys. Historical evidence predates sanitization.
