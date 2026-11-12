# Dependency Decisions

## Dependency policy (decided 2026-11-12, `IMPLEMENTATION_ROADMAP.md` D1–D3)

**Rule: any official `moonbitlang/*` module may be used (pinned to an exact
version); nothing from any other publisher may be added.** Current state:

- `protocol` imports `moonbitlang/x/crypto@0.5.1` for MD5, SHA-1, SHA-256,
  and HMAC, and only through the `crypto_backend.mbt` adapter — no other
  package touches `@crypto` directly. (Vendoring these primitives was
  prototyped and rejected on 2026-11-12: more code with fewer reviewers.)
  `moonbitlang/core` provides no hashing, so this is the minimal choice.
- `cmd/main` (native target only) is the only package that imports
  `moonbitlang/async`, for the OS CSPRNG-backed `TransactionId` source and
  the future socket/timer drivers. No library package may import `cmd/main`,
  and the default `wasm`-target build never compiles it.
- CRC-32 stays vendored in `utils/crypto/crc-32` (no suitable `moonbitlang`
  provider).
- `mux` (RFC 7983 first-byte classification) is **frozen**: it is outside
  the RFC 8489 scope and receives no new features; bug fixes only.

Mechanical check, enforced by `.githooks/pre-commit`: every `moon.mod`
import starts with `moonbitlang/`; `moonbitlang/async` appears only in
`cmd/main/moon.pkg`, and `moonbitlang/x` only in `protocol/moon.pkg`.

```sh
grep -rl --include=moon.pkg --exclude-dir=.mooncakes --exclude-dir=_build --exclude-dir=target \
  -e 'moonbitlang/x' -e 'moonbitlang/async' .
```

## Audit history

Re-audited 2026-11-12 (same toolchain): `moonbitlang/x@0.5.1` retained;
`protocol/crypto_backend_wbtest.mbt` now pins its MD5/SHA-1/SHA-256/HMAC
behaviour with RFC 1321, FIPS 180-4, RFC 2202, and RFC 4231 vectors — run
`moon test protocol` before accepting any bump of that pin.

Audited 2026-08-21 with Moon `0.1.20260819`. The module pins `moonbitlang/x@0.5.1` for target-neutral cryptographic primitives. Its resolved `crypto` interface provides MD5, SHA-1, SHA-256, and generic HMAC; SHA-1 is exposed only as a one-shot hash, so the internal adapter supplies the `CryptoHasher` state required by the provider's HMAC implementation. CRC-32 for FINGERPRINT is vendored in `utils/crypto/crc-32` (IEEE 802.3, poly 0xEDB88320 reflected) to avoid an extra third-party supply-chain dependency; it can be swapped for a vetted provider later without touching `protocol`.

Re-audited 2026-09-02 (same toolchain) when adding `moonbitlang/async` for the native transports in Phase 11+. `moon add moonbitlang/async` with no version pin resolves the newest registry release, `0.21.2`, which uses `noraise`/`nocancel` effect-annotation syntax this toolchain's MoonC `0.10.9+6e6c44045` cannot parse (`moon check --target native` fails with parse errors inside the library's own `internal/coroutine` sources, not in this module's code). The module pins `moonbitlang/async@0.21.0` instead, which checks and tests cleanly on `--target native`; re-verify this pin against the toolchain before ever bumping it. The dependency is scoped to `cmd/main` only (`supported_targets = "+native"`) so it cannot leak into `protocol`/`engine`, and the default `wasm`-target build/test run (`moon check`/`moon test` with no `--target`) never touches it. `cmd/main/async_smoke_test.mbt` proves the runtime starts and an async function (a timed sleep, and a spawned task awaited through `with_task_group`) can be awaited.

Same re-audit resolved the "secure random bytes" row, which had been left unresolved pending native constraints. `moonbitlang/async/tls` wraps OpenSSL's `RAND_bytes` as `rand_bytes`, but it is annotated `#internal("for internal use only")`; calling it from this module trips `moon check`'s `alert_internal` warning, which `--deny-warn` turns into a build failure — so it is not actually available to consume, despite appearing in that package's public `.mbti`. `moonbitlang/x` still has no RNG of any kind. `cmd/main/secure_transaction_id.mbt` instead reads `/dev/urandom` through the public `moonbitlang/async/fs` API (`File::read_exactly_at`, which reads an exact byte count rather than `moonbitlang/x/fs::read_file_to_bytes`'s `fseek`-to-end sizing, which returns empty for a character device) — this reuses the OS's own CSPRNG rather than hand-rolling one, and avoids the internal-only surface entirely. Because `@engine.TransactionIdSource` is a synchronous `() -> TransactionId` seam and the read is inherently async, one batch of random bytes is fetched upfront into a fixed-size pool and handed out synchronously per call; the source aborts (fails loudly, per the roadmap's explicit requirement) rather than silently degrading once the pool is exhausted. A future `transport`/`net` package, already running inside the async runtime, should replace this with a source that refills the pool in the background.

| STUN requirement | Selected provider | Package | Stability | Target constraints | Adapter required? |
| --- | --- | --- | --- | --- | --- |
| SHA-1 | `crypto::sha1` | `moonbitlang/x/crypto@0.5.1` | Registry package; pre-1.0 | All configured targets | Yes, internal auth boundary |
| SHA-256 | `crypto::SHA256` | `moonbitlang/x/crypto@0.5.1` | Registry package; pre-1.0 | All configured targets | Yes, internal auth boundary |
| HMAC | `crypto::hmac` | `moonbitlang/x/crypto@0.5.1` | Registry package; pre-1.0 | All configured targets | Yes; SHA-1 requires a buffering `CryptoHasher` adapter |
| MD5 | `crypto::md5` | `moonbitlang/x/crypto@0.5.1` | Registry package; pre-1.0 | All configured targets | Yes, internal auth boundary |
| CRC32 | `utils/crypto/crc-32::crc32` | `utils/crypto/crc-32` (vendored) | Local, IEEE vector-tested | Pure MoonBit, isolated module | No – removable narrow provider |
| Constant-time byte comparison | Narrow local accumulator | Internal auth boundary | Auditable local helper | All configured targets | Yes; digest length is checked before full-byte XOR accumulation |
| Secure random bytes | OS CSPRNG via `/dev/urandom` | `moonbitlang/async/fs` (`File::read_exactly_at`) | Registry package; pre-1.0 | Native-only, Unix `/dev/urandom` path assumed | Yes; batched into a pool behind the sync `TransactionIdSource` seam |
| UDP | Async runtime, pinned | `moonbitlang/async@0.21.0` | Registry package; pre-1.0 | Native-only (`supported_targets = "+native"`); not yet wired to a socket | Yes, native transport boundary |
| TCP | Async runtime, pinned | `moonbitlang/async@0.21.0` | Registry package; pre-1.0 | Native-only (`supported_targets = "+native"`); not yet wired to a socket | Yes, native transport boundary |
| TLS | Async runtime, pinned | `moonbitlang/async@0.21.0` | Registry package; pre-1.0 | Native-only (`supported_targets = "+native"`); not yet wired to a socket | Yes, native transport boundary |
| Timers | Async runtime, pinned | `moonbitlang/async@0.21.0` | Registry package; pre-1.0 | Native-only (`supported_targets = "+native"`); smoke-tested via `@async.sleep` | Yes, native transport boundary |
| Structured concurrency | Async runtime, pinned | `moonbitlang/async@0.21.0` | Registry package; pre-1.0 | Native-only (`supported_targets = "+native"`); smoke-tested via `with_task_group` | Yes, native transport boundary |
| DNS | No provider selected | None | Deferred until required | Native constraints not established | Decide only if client scope requires DNS |

`moonbitlang/core` is available as the toolchain core library. `moonbitlang/x` has no constant-time comparison or secure-random API. The native symbol search found no UDP, TCP, TLS, timer, or DNS result under those generic queries.

Before introducing another dependency, run `moon add <module>`, `moon tree`, and `moon ide doc` against the locally resolved package. Keep cryptography behind a narrow internal adapter and keep async dependencies out of pure packages.
