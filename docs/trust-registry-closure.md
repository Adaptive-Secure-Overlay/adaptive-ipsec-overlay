# IPsec/IKE cascade trust-registry closure

This directory is an isolated copy of the preserved IPsec/IKE universal-cascade
prototype.  `LegacyWorkspace` is not modified.

## Outcome

The unsigned `IKE_CASCADE_PUBLIC_KEYS_JSON/FILE` path is rejected when the
universal cascade is enabled.  The active path is now:

`config.py -> signed registry verification -> node_daemon.py -> CascadeIdentity -> UniversalCascade`

The registry uses an Ed25519 signature over canonical JSON, an exact active-node
set, a monotonically increasing version, a pinned accepted digest, atomic file
replacement, and a last-valid recovery copy.

## Environment variables

- `IKE_CASCADE_TRUST_REGISTRY_FILE`: live signed registry envelope.
- `IKE_CASCADE_TRUST_ROOT_FILE`: locally pinned signer catalog.
- `IKE_CASCADE_TRUST_STATE_FILE`: accepted version and SHA-256 digest.
- `IKE_CASCADE_TRUST_BACKUP_FILE`: last-valid copy used for recovery.

The trust root and state files must be protected by host filesystem permissions.
Changing either is an administrative trust operation, not a registry update.

## Reproduce

From `.\Testing-EVE-NG`:

```powershell
& 'python' `
  '.\Testing-EVE-NG\ipsec-trust-registry-20260903\run_validation.py'
```

Install a separately signed update with the isolated administrative entrypoint:

```powershell
& 'python' `
  '.\Testing-EVE-NG\ipsec-trust-registry-20260903\src\hybrid-overlay\trust_registry_admin.py' `
  --candidate C:\path\registry-v2.json `
  --registry C:\protected\cascade-registry.json `
  --trust-root C:\protected\cascade-root.json `
  --state C:\protected\cascade-registry.state.json `
  --backup C:\protected\cascade-registry.last-valid.json `
  --nodes User1,User2,User3
```

No private signing key is read or stored by the runtime or the test artifacts.
Signing is intentionally outside this prototype.

## Evidence

- `PASSPORT.md`: experiment passport and boundary statement.
- `artifacts/result.json`: machine-readable result.
- `artifacts/validation.log`: complete local test output.
- `SHA256SUMS.txt`: hashes of the deliverable files.
