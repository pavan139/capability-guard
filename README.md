# Capability Guard

<!-- at-a-glance -->
[![ci](https://github.com/pavan139/capability-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/pavan139/capability-guard/actions/workflows/ci.yml) ![license: MIT](https://img.shields.io/badge/license-MIT-blue)

| | |
| --- | --- |
| **Problem** | An LLM agent can be talked into calling tools it should not; a valid credential can still be unusable. |
| **Result** | HMAC-signed, attenuable capabilities with quotas, revocation and replay protection; 17 adversarial tests. |
| **Try it** | `pip install -e .` then `python -m capability_guard demo --output artifacts/receipt.json` |
<!-- /at-a-glance -->


An authentic credential can still be unusable: its MAC may verify after its quota is used up or its issuer key is revoked. The library's main interface keeps the authenticity check apart from the usability check:

```text
verify(token)             encoding + MAC + identity + time
execute(token, request)   live authorization + nonce + quota + local effect
```

The trusted host issues HMAC-SHA256 capabilities for three fictional note operations. An agent can propose a typed request; it cannot grant itself a scope by putting instructions in the text. Issuance, attenuation, rotation, and revocation stay outside the tool allowlist.

## Install and run

Needs Python 3.11+ and nothing outside its standard library.

```bash
python -m pip install -e .
python -m capability_guard demo --output artifacts/receipt.json
python -m capability_guard evaluate --output artifacts/contracts.json
python -m unittest discover -s adversarial -v
```

The demo appends 24 bytes, rejects a repeated nonce, and rejects an ungranted resource. Keys, bearer credentials, and the database are temporary. The saved [receipt](receipts/demo.json) contains no key or bearer token.

## Host-side use

```python
from pathlib import Path
import secrets
import tempfile
from capability_guard import Authority, Operation

with tempfile.TemporaryDirectory() as directory:
    authority = Authority(Path(directory) / "policy.db")
    authority.add_key("key-one", secrets.token_bytes(32))
    token = authority.issue(
        scopes=["note:append"], resources=["lab/public"],
        max_calls=2, max_units=32, max_bytes=16, ttl=60,
    )
    receipt = authority.execute(
        token, Operation("note:append", "lab/public", "bounded text"),
        nonce=secrets.token_hex(16),
    )
```

`attenuate()` is an issuer method that derives a child credential from a parent. Children may narrow scope, resources, lifetime, and budgets. Every call made with a child charges all of its ancestors, so splitting a grant into children cannot multiply its quota. A child also works only while every ancestor and every key in its chain stay active.

## Transaction boundary

```mermaid
flowchart LR
  C[Canonical MAC capability] --> V[Verify immutable claims]
  R[Typed request and nonce] --> V
  V --> T[BEGIN IMMEDIATE and fresh time]
  T --> A[Live ancestry and quota checks]
  A --> N[Consume nonce and charge ancestors]
  N --> E[Apply local note effect]
  E --> K[Commit]
```

The nonce, quota updates, and effect share one SQLite transaction. A request waiting behind a write lock sees a revocation committed before it proceeds. Expiry is reread after the wait. A storage failure rolls back the whole invocation. If the response is lost after COMMIT, the caller cannot tell whether the effect happened; there is no distributed guarantee that each effect happens only once.

## Code and docs

```text
src/capability_guard/authority.py   claims, MACs, policy and SQLite transaction
adversarial/test_authority.py      forgery, replay, races and rollback cases
policies/                         host-policy and request boundary notes
receipts/                         credential-free example reports
security/                         threat model, rules and check records
scripts/review_mutations.py        three targeted regressions in copies
scripts/check_authority.py         repository checker
```

Start with [credential and quota rules](security/credential-and-quota-rules.md), then the [transaction boundary](security/transaction-boundary.md). The [authorization regressions](security/authorization-regressions.md) and [replay trials](security/replay-and-quota-trials.md) record 17 passing contracts and the concurrency cases that were run.

The host process, keys, clock, SQLite store, and filesystem are trusted. HMAC uses a shared secret; the library does not use public-key signatures. The subject names a host context and is not a human login. Anyone holding a stolen bearer credential can spend its remaining rights. Arbitrary code execution or direct database edits bypass this library, and the tool limits are logical checks rather than an OS sandbox. The transaction covers only local effects in this database.

Never print or commit issuer keys, bearer credentials, or private database contents.
