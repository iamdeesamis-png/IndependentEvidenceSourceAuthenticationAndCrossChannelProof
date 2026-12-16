# Security boundary

- Python standard library workflow; optional fixed-argument OpenSSL CLI verification only. No package installs, network, signup, app connection, phone, spend or external sends.
- All 40 upstream repositories are read-only. Repo39 and Repo38 are integration inputs only; no upstream files are modified.
- No real sources, identities, operator identities, trust anchors, keys, credentials, PII or evidence are created or acquired.
- Repo32 synthetic Ed25519 and ECDSA test key fixtures are copied into this repository's synthetic fixture directory. They are public test material, not production trust anchors.
- Public-key paths must resolve inside the configured synthetic fixture root; algorithms are allowlisted to Ed25519 and ECDSA-P256-SHA256.
- Source and channel signatures are verified over canonical payloads; key fingerprints must match registry pins.
- Source scope, source reference and source fingerprint are bound together.
- Cross-channel confirmation requires at least two distinct channels with different operator, infrastructure and control-domain references.
- Each channel retrieval receipt is signature-verified, timestamp-checked, scope-checked, fingerprint-checked and digest-checked.
- Replayed nonce/reference, stale/future receipts, mismatches, forged signatures, wrong-source signatures and quarantined channels fail closed.
- Current replay/quarantine tracking is in-memory only. Durable, rollback-resistant replay and quarantine storage is a required production gate and is NOT IMPLEMENTED.
- Synthetic simulation is isolated from live evaluation; synthetic PASS cannot be promoted to live acceptance.
- Repo39 integration binds only after successful Repo40 confirmation and exact source fingerprint/reference match. Repo38 remains read-only.
- Live baseline remains 0 sources, 0 channels, 0 confirmations, NO_GO, BLOCKED_L0.
- No deployment, production execution, ceremony execution, release, commit, push, publish or GitHub.
