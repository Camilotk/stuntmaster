# Dependency Decisions

Audited 2026-08-21 with Moon `0.1.20260819`. The module pins `moonbitlang/x@0.5.1` for target-neutral cryptographic primitives. Its resolved `crypto` interface provides MD5, SHA-1, SHA-256, and generic HMAC; SHA-1 is exposed only as a one-shot hash, so the internal adapter supplies the `CryptoHasher` state required by the provider's HMAC implementation. CRC-32 for FINGERPRINT is vendored in `utils/crypto/crc-32` (IEEE 802.3, poly 0xEDB88320 reflected) to avoid an extra third-party supply-chain dependency; it can be swapped for a vetted provider later without touching `protocol`. `moon add --dry-run` resolves `moonbitlang/async@0.21.0`; reinspect its package interfaces before adding it.

| STUN requirement | Selected provider | Package | Stability | Target constraints | Adapter required? |
| --- | --- | --- | --- | --- | --- |
| SHA-1 | `crypto::sha1` | `moonbitlang/x/crypto@0.5.1` | Registry package; pre-1.0 | All configured targets | Yes, internal auth boundary |
| SHA-256 | `crypto::SHA256` | `moonbitlang/x/crypto@0.5.1` | Registry package; pre-1.0 | All configured targets | Yes, internal auth boundary |
| HMAC | `crypto::hmac` | `moonbitlang/x/crypto@0.5.1` | Registry package; pre-1.0 | All configured targets | Yes; SHA-1 requires a buffering `CryptoHasher` adapter |
| MD5 | `crypto::md5` | `moonbitlang/x/crypto@0.5.1` | Registry package; pre-1.0 | All configured targets | Yes, internal auth boundary |
| CRC32 | `utils/crypto/crc-32::crc32` | `utils/crypto/crc-32` (vendored) | Local, IEEE vector-tested | Pure MoonBit, isolated module | No – removable narrow provider |
| Constant-time byte comparison | Narrow local accumulator | Internal auth boundary | Auditable local helper | All configured targets | Yes; digest length is checked before full-byte XOR accumulation |
| Secure random bytes | No provider selected | None | Unresolved | Native constraints not established | Required before native transaction ID generation |
| UDP | Async runtime candidate | `moonbitlang/async` | Registry package; pre-1.0 | Native constraints must be confirmed | Yes, native transport boundary |
| TCP | Async runtime candidate | `moonbitlang/async` | Registry package; pre-1.0 | Native constraints must be confirmed | Yes, native transport boundary |
| TLS | Async runtime candidate | `moonbitlang/async` | Registry package; pre-1.0 | Native constraints must be confirmed | Yes, native transport boundary |
| Timers | Async runtime candidate | `moonbitlang/async` | Registry package; pre-1.0 | Native constraints must be confirmed | Yes, native transport boundary |
| Structured concurrency | Async runtime candidate | `moonbitlang/async` | Registry package; pre-1.0 | Native constraints must be confirmed | Yes, native transport boundary |
| DNS | No provider selected | None | Deferred until required | Native constraints not established | Decide only if client scope requires DNS |

`moonbitlang/core` is available as the toolchain core library. `moonbitlang/x` has no constant-time comparison or secure-random API. The native symbol search found no UDP, TCP, TLS, timer, or DNS result under those generic queries.

Before introducing another dependency, run `moon add <module>`, `moon tree`, and `moon ide doc` against the locally resolved package. Keep cryptography behind a narrow internal adapter and keep async dependencies out of pure packages.
