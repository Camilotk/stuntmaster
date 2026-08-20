# Dependency Decisions

Audited 2026-08-20 with Moon `0.1.20260819`. The module intentionally has no dependencies. `moon add --dry-run` resolves `moonbitlang/x@0.5.1` and `moonbitlang/async@0.21.0`; the locally available registry symbols are indexed from `moonbitlang/x@0.4.48` and `moonbitlang/async@0.20.3`. Reinspect the resolved package interfaces before adding either dependency.

| STUN requirement | Selected provider | Package | Stability | Target constraints | Adapter required? |
| --- | --- | --- | --- | --- | --- |
| SHA-1 | `crypto::sha1` | `moonbitlang/x/crypto` | Registry package; pre-1.0 | Confirm after resolution | Yes, internal auth boundary |
| SHA-256 | `crypto::sha256` | `moonbitlang/x/crypto` | Registry package; pre-1.0 | Confirm after resolution | Yes, internal auth boundary |
| HMAC | `crypto::hmac` | `moonbitlang/x/crypto` | Registry package; pre-1.0 | Confirm SHA-1 and SHA-256 hasher support after resolution | Yes, internal auth boundary |
| MD5 | `crypto::md5` | `moonbitlang/x/crypto` | Registry package; pre-1.0 | Confirm after resolution | Yes, internal auth boundary |
| CRC32 | No provider selected | None | Unresolved | None established | Reassess at FINGERPRINT implementation; a narrow local checksum is permitted only if no maintained provider is suitable |
| Constant-time byte comparison | No provider selected | None | Unresolved | None established | Required before authentication verification |
| Secure random bytes | No provider selected | None | Unresolved | Native constraints not established | Required before native transaction ID generation |
| UDP | Async runtime candidate | `moonbitlang/async` | Registry package; pre-1.0 | Native constraints must be confirmed | Yes, native transport boundary |
| TCP | Async runtime candidate | `moonbitlang/async` | Registry package; pre-1.0 | Native constraints must be confirmed | Yes, native transport boundary |
| TLS | Async runtime candidate | `moonbitlang/async` | Registry package; pre-1.0 | Native constraints must be confirmed | Yes, native transport boundary |
| Timers | Async runtime candidate | `moonbitlang/async` | Registry package; pre-1.0 | Native constraints must be confirmed | Yes, native transport boundary |
| Structured concurrency | Async runtime candidate | `moonbitlang/async` | Registry package; pre-1.0 | Native constraints must be confirmed | Yes, native transport boundary |
| DNS | No provider selected | None | Deferred until required | Native constraints not established | Decide only if client scope requires DNS |

`moonbitlang/core` is available as the toolchain core library. The native symbol search found no CRC32, constant-time comparison, secure-random, UDP, TCP, TLS, timer, or DNS result under those generic queries.

Before introducing a selected dependency, run `moon add <module>`, `moon tree`, and `moon ide doc` against the locally resolved package. Keep cryptography behind a narrow internal adapter and keep async dependencies out of pure packages.
