# Experiment passport: authenticated trust registry

## Identification

- Date: 2026-09-03.
- Scope: preserved IPsec/IKE universal-cascade prototype only.
- Workspace: `.\Testing-EVE-NG\ipsec-trust-registry-20260903`.
- Execution: local and unprivileged; no live EVE-NG, Keenetic, VPS, or external
  network was used.
- Runtime: bundled Python 3.12.13 with `cryptography` 50.0.0.

## Objective and hypothesis

Objective: close the earlier trust-directory finding without modifying
`LegacyWorkspace`.  Hypothesis: if the public-key catalog is signed by a locally
pinned Ed25519 trust root and its accepted version/digest is persisted, then an
unsigned substitution, post-signing key change, unknown signer or membership,
stale version, and corrupt update are rejected before `CascadeIdentity` or route
creation.

## Implementation under test

- Strict envelope: `signed` body plus exactly one Ed25519 signature.
- Signed fields: schema, integer version, and exact node-to-X25519-public-key map.
- Duplicate JSON keys, unknown fields, malformed encodings, non-canonical node
  keys, missing or extra nodes are rejected.
- Accepted version and full-document SHA-256 are persisted.
- Updates require a higher version and are written using same-directory temporary
  files plus atomic replacement.
- Commit order makes an interrupted pre-state update recoverable from the old
  backup; an accepted live copy refreshes the backup.
- `config.py` rejects the former unsigned environment/file source and loads only
  an authenticated registry while the cascade is enabled.
- `node_daemon.py` checks the authenticated status, exact membership, and accepted
  version before calling `CascadeIdentity.from_hex`.

## Tests and result

Command: `run_validation.py` using the bundled Python runtime.

- Trust-registry and integration cases: 15/15 passed.
- Preserved universal-cascade and daemon regression cases: 25/25 passed.
- Total: 40/40 passed.
- Historical negative case
  `remote_public_key_substitution_without_signed_registry`: rejected with
  `unsigned_registry_rejected` before identity construction.
- Valid signed configuration reached the actual
  `config.py -> node_daemon.py -> CascadeIdentity` path and returned the expected
  local public key and trust version.
- A corrupt live document was restored from the accepted last-valid copy.
- Test-generated signing and X25519 private keys existed only in process memory
  or temporary directories deleted by the test harness; result/status/error
  artifacts did not contain them.

Machine evidence: `artifacts\result.json` and `artifacts\validation.log`.

## Preserved-source proof

Post-run SHA-256 values for the three legacy files match the pre-copy values:

- `config.py`: `3b88f9ef0c7179805ff6d332d03655d752524588522da5ef5b0fabc4b9da8b78`
- `node_daemon.py`: `b67bfdde5020c183991ffd6d43a932f5b0d440a3878307477367af7fbf574eb0`
- `universal_cascade.py`: `f77d9e524e9b781267988c7e06d12c97af85c28de6645336340618d35d809b45`

## Boundaries and residual acceptance

This closes the stated finding in the isolated prototype at local integration
level.  It does not prove deployment permissions for the trust-root/state files,
multi-host distribution, crash consistency on the EVE-NG guest filesystem, or a
live strongSwan/IKE route.  Those remain separate live-lab acceptance gates.
