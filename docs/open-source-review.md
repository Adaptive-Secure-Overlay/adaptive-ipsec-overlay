# Bounded make-or-buy review

Decision: reuse the installed `cryptography` Ed25519 primitive and add a small,
project-specific signed envelope plus update store.  This is not presented as a
TUF or DSSE implementation.

## Considered options

1. **python-tuf / TUF** — strong metadata roles, version and rollback model, but
   materially larger than the single local node-key catalog and not installed in
   the approved runtime.  Its version and rollback concepts informed the state
   checks.  Source: <https://github.com/theupdateframework/specification/blob/master/tuf-spec.md>
2. **DSSE / in-toto ITE-5** — a reusable signed-envelope convention that avoids
   canonicalization requirements, but would add another envelope integration and
   dependency for one local document.  Source:
   <https://github.com/in-toto/ITE/blob/master/ITE/5/README.adoc>
3. **securesystemslib** — suitable signing/key abstractions, but not installed and
   unnecessary once the approved runtime's `cryptography` package was confirmed.
   Source: <https://github.com/secure-systems-lab/securesystemslib>
4. **cryptography Ed25519** — installed (`50.0.0`), maintained, and directly
   supplies the required verification primitive.  Selected.  API reference:
   <https://cryptography.io/en/latest/hazmat/primitives/asymmetric/ed25519/>

## Project-specific gap retained locally

The retained code is limited to strict JSON schema checks, exact node membership,
version/digest state, atomic replacement, last-valid recovery, configuration
binding, and stable failure codes.  Those are specific to this prototype's
`config.py -> node_daemon.py -> universal_cascade.py` path.

Acceptance test: all negative registry cases reject before identity construction,
the valid path constructs the expected `CascadeIdentity`, atomic update/recovery
works, and the copied cascade regression suite remains green.
