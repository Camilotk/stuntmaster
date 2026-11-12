# IMPLEMENTATION_ROADMAP.md — stuntmaster: path to a complete RFC 8489 STUN library

> **Plan-mode note.** This file is the full deliverable. On approval, the first action is to copy it verbatim to `/Users/camilotk/Documents/stuntmaster/IMPLEMENTATION_ROADMAP.md` (the only repo file created in this planning phase; no `.mbt`, `moon.mod`, or `moon.pkg` file is touched).
> Audit basis: repository at commit `a035dbc` (v0.2.4), read directly — all `.mbt` sources, `.mbti`, `moon.mod`/`moon.pkg`, `DEPENDENCIES.md`, `CHANGELOG.md`, `README.md`, `CLAUDE.md`/`AGENTS.md`/`DEVELOPMENT.md`, git log, and the MoonBit core library listing under `~/.moon/lib/core`. Tests were **not executed** (plan mode); every "test count" below is from `grep ^test`.

---

## 1. Executive summary

stuntmaster is further along than a typical greenfield STUN library: the wire codec, the Binding-relevant attributes, both integrity algorithms, FINGERPRINT, all four RFC 5769 vectors, and a pure client-side transaction engine already exist, with disciplined conventions (private fields + accessors, `Result`-returning codecs, no `abort` in `protocol`/`engine`, block style).

What stands between the repo and "complete, correct, interoperable, dependency-free":

1. **Dependency policy (decided 2026-11-12):** "zero external dependencies" is interpreted as *no dependency outside the `moonbitlang/*` organisation*. `protocol` keeps `moonbitlang/x@0.5.1` for SHA-1/SHA-256/MD5/HMAC (official MoonBit package, pinned, behind the `crypto_backend.mbt` adapter); `moonbitlang/core` has no hashing, so vendoring was the only alternative and was rejected as more code with fewer reviewers. `cmd/main` keeps `moonbitlang/async` (native only). CRC-32 stays vendored as it already is.
2. **Three genuine RFC 8489 correctness gaps** in existing code: attribute length limits (USERNAME is capped at 763 bytes instead of 513; REALM/NONCE/SOFTWARE have no 128-character limit), truncated `MESSAGE-INTEGRITY-SHA256` (16–32 bytes, multiple of 4) is rejected, and no comprehension-required (`0x0000–0x7FFF`) semantics exist anywhere.
3. **Four RFC 8489-new attributes are missing**: `USERHASH`, `PASSWORD-ALGORITHM`, `PASSWORD-ALGORITHMS`, `ALTERNATE-DOMAIN` — plus SHA-256 long-term key derivation and OpaqueString/SASLprep.
4. **Behavioural completeness**: the engine is client-only and Binding-only-on-the-response-path. Missing: server-side Binding processing (incl. 420/400/401/438 generation), inbound indications, 300/ALTERNATE-SERVER consumption, FINGERPRINT checking on receive, unknown-comprehension-required handling, reliable-transport (TCP/TLS) framing and timing, password-algorithm negotiation in the client flow.
5. **Verification gaps**: no independent known-answer vectors for crypto primitives or SHA-256 integrity (RFC 5769 predates SHA-256), no negative-mutation tests on the RFC vectors, no per-attribute property tests.

**Roadmap shape:** 9 phases (0–8), 40 tasks (27 REQUIRED, 10 RECOMMENDED, 3 OPTIONAL), each one atomic commit. Critical path: Phase 1 (crypto KATs against the pinned provider) → Phase 2 (correctness fixes) → Phase 3/4 (attributes, long-term auth) → Phase 5/6 (engine + server) → Phase 7 (hardening) → Phase 8 (release).

---

## 2. Scope, assumptions, decisions needed

**In scope:** RFC 8489 (primary), RFC 5389 (compat context), RFC 5769 (vectors). **Out of scope (not planned, not stubbed):** ICE, TURN (incl. ChannelData), TURN over TCP/TLS, RFC 5780 NAT discovery, connectivity checks, candidate gathering, relay allocation, P2P.

| ID | Decision | Recommendation (used by the roadmap) | Alternative |
|---|---|---|---|
| **D1** | Crypto provider | **DECIDED (user): keep `moonbitlang/x@0.5.1`.** Dependencies within the `moonbitlang/*` org are allowed; keep it behind `protocol/crypto_backend.mbt`, pin the version, and add independent known-answer tests so a future bump is caught (T1.1). | (rejected: vendor SHA-1/SHA-256/MD5/HMAC — prototyped and removed, more code with fewer reviewers) |
| **D2** | `cmd/main` + `moonbitlang/async` + `/dev/urandom` TransactionId source (added in `fc04828`) | **DECIDED (user): keep `moonbitlang/async` in `cmd/main` as a documented exception.** Zero-dependency is defined as: `protocol`, `engine`, `server`, `utils/*` (and `mux`) import only `moonbitlang/core`. `cmd/main` (native-only) is the single permitted exception and must stay isolated (no core package may import it). | (rejected: split to sibling module; delete) |
| **D3** | `mux` package (RFC 7983 classifier: DTLS/TURN ChannelData/RTP) | Not STUN-spec scope and mentions TURN. Freeze it (no new work); recommend moving it out at the same time as D2. It has no deps beyond `protocol`, so it doesn't affect zero-dep. | Delete. |
| **D4** | OpaqueString (RFC 8265)/SASLprep for username & password | Full PRECIS needs Unicode NFKC + property tables (not in `moonbitlang/core`, verified). Recommend a **fail-closed subset** (ASCII fast path + explicit table for the code points RFC 5769 needs); unsupported code points return `Err`, never silently wrong. | Keep the current "caller preprocesses" boundary and document it as the only conformance gap. |
| **D5** | `TransactionId` has no byte accessor (deliberate, per CLAUDE.md) | Keep. Add only a `TransactionId::to_bytes()` copy accessor **if** server/diagnostic work needs it (T6.x decides); do not add `Hash`. | Public accessor + `HashMap` in `engine`. |

"Dependency-free" throughout this document therefore means: **any official `moonbitlang/*` module is allowed (pinned); no other publisher is.** Today that is `moonbitlang/core`, `moonbitlang/x` (`protocol` only) and `moonbitlang/async` (`cmd/main` only); `.githooks/pre-commit` rejects anything else in `moon.mod`.

---

## 3. Repository architecture audit

| Path | Role | State |
|---|---|---|
| `protocol/` (≈2.2k LOC src) | Pure wire model. `wire.mbt` (bounds-checked `read/write_u16/u32` returning `Result`), `header.mbt`, `attribute.mbt` (TLV, 4-byte padding), `message.mbt`, `protocol.mbt` (message-type bit packing, `TransactionId`), `address.mbt`, `text_attribute.mbt`, `error_attribute.mbt`, `authentication.mbt`, `message_integrity.mbt`, `fingerprint.mbt`, `security_order.mbt`, `crypto_backend.mbt` | Solid; gaps in §5–§6 |
| `engine/` | I/O-free event/effect client engine: `engine.mbt` (`Engine::handle`), `events.mbt`, `effects.mbt`, `transaction_map.mbt` (linear scan by design), `correlation.mbt`, `retransmission.mbt` (RFC 8489 §6.2.1 defaults 500 ms, Rc=7, Rm=16 → 39.5 s), `timer_guard.mbt` (generation counter), `transaction_id_source.mbt`, `binding.mbt`, `authenticated_binding.mbt` (short-term + legacy MD5 long-term 401/438 retry reusing the same TransactionId) | Client-only; gaps in §9 |
| `utils/crypto/crc-32/` | Vendored IEEE CRC-32 (table-driven) | Complete; add canonical vector (`"123456789"`→`0xCBF43926`) if absent |
| `mux/` | RFC 7983 first-byte classifier | Out of STUN scope (D3) |
| `cmd/main/` | `supported_targets="+native"`; `secure_transaction_id.mbt` (pool from `/dev/urandom`, aborts when exhausted), async smoke test | Violates D2 |
| Root | `moon.mod` imports `moonbitlang/x@0.5.1`, `moonbitlang/async@0.21.0`; `DEPENDENCIES.md`, `CHANGELOG.md`, `README(.mbt).md`; `.githooks/pre-commit`; `plans/` git-ignored (holds an older `remaining-prompts.md` for Phases 8–… — superseded by this file) | Untracked: root + `utils/crypto/crc-32` `pkg.generated.mbti` (T0.2) |

Conventions to preserve (from `CLAUDE.md`/`AGENTS.md`): `///|` blocks; private fields + `Type::field()` accessors; `Result[T, XxxError]` per concern (no shared error type until a stabilization pass); `pub fn` codecs named `encode_*/decode_*`; tests are blackbox `*_test.mbt`, whitebox `*_wbtest.mbt`, shared fixtures in `engine/test_helpers_test.mbt`; `@alias.` prefix across packages; `moon info && moon fmt` when `.mbti` changes; deprecated code → `deprecated.mbt`; engine invariants (single mutation point `Engine::handle`, no defaults on `Engine`, `EmitSuccess` carries raw `Message`, retry reuses TransactionId).

---

## 4. RFC 8489 compliance matrix

Legend: ✅ Complete · 🟡 Partial · ❌ Missing · ⚠ Incorrect · ➖ Not required

### A. Message format (§5)
| Item | Status | Evidence |
|---|---|---|
| 20-byte header, magic cookie `0x2112A442`, 96-bit TID | ✅ | `header.mbt::decode_header/encode_header`, `protocol.mbt::magic_cookie`, `TransactionId::from_bytes` (len==12) |
| Top two bits zero | ✅ | `decode_message_type` → `InvalidLeadingBits` |
| Message length multiple of 4, ≤ 0xFFFF, truncated body | ✅ | `MisalignedBodyLength`, `TruncatedBody`, `encode_header` range check |
| Network byte order | ✅ | `wire.mbt` |
| Method/class bit interleave | ✅ | `encode_message_type`/`decode_message_type` (+ round-trip test) |
| Trailing bytes after declared length ignored (UDP datagram) | ✅ | `decode_message` doc comment |
| Attribute TLV, padding to 4, padding bytes ignored on read, zero on write | ✅ | `attribute.mbt`, `message.mbt::encode_message` |
| Message serialization / parsing | ✅ | `encode_message`, `decode_message`, 4 property tests |
| `Method::Unknown(1)` is constructible and encodes identically to `Binding` but `!=` it | ⚠ minor | `protocol.mbt::method_number`, `decode_message_type` canonicalises only on decode → T2.3 |

### B. Classes and methods (§5, §6)
| Item | Status |
|---|---|
| Binding request / success / error / indication encode+decode | ✅ (codec); no builder for indication, no engine path → T5.4 |
| Unknown methods preserved as `Unknown(n)` | ✅ |

### C–D. Attributes & addresses → see §5 matrix and address rows there.

### E. Authentication & integrity (§9, §14)
| Item | Status | Evidence |
|---|---|---|
| Short-term key = password bytes | ✅ | `ShortTermCredential` |
| Long-term key = MD5(user:realm:pass) | ✅ (preprocessed input only) | `LongTermCredentialKey::from_credentials`; RFC 5769 long-term vector |
| Long-term key = SHA-256(user:realm:pass) | ❌ | T4.1 |
| OpaqueString/SASLprep | ❌ | D4, T4.3 |
| HMAC-SHA1 MI, header-length adjustment | ✅ | `message_integrity.mbt` |
| HMAC-SHA256 MI-SHA256, full 32 B | ✅ | same |
| MI-SHA256 truncated 16..32 B (multiple of 4) on receive | ⚠ | `MessageIntegritySha256::from_bytes` requires exactly 32 → T2.2 |
| FINGERPRINT CRC-32 XOR `0x5354554E`, must be last | ✅ | `fingerprint.mbt`, `security_order.mbt` |
| Attribute order (MI → MI-SHA256 → FINGERPRINT; no duplicates; no MI after SHA256) | ✅ | `security_order.mbt` |
| Prefer SHA-256, never downgrade, report authenticated boundary | ✅ | `verify_preferred_message_integrity` |
| Constant-time compare | ✅ | `authentication.mbt::constant_time_equal` |
| USERHASH, PASSWORD-ALGORITHM(S), nonce-cookie features | ❌ | Phase 3/4 |

### F. Processing rules (§7)
| Item | Status | Evidence |
|---|---|---|
| Client: retransmission RTO/Rc/Rm, stale-timer guard | ✅ | `retransmission.mbt`, `timer_guard.mbt` |
| Client: correlate response by TID + method + class | ✅ | `correlation.mbt` |
| Client: MI verification on correlated response when credentialed | ✅ | `authenticated_binding.mbt::verify_response_integrity` |
| Client: FINGERPRINT check on receive | ❌ | T5.1 |
| Client: unknown comprehension-required attribute handling (§7.3) | ❌ | T5.2 |
| Client: 300 + ALTERNATE-SERVER | ❌ | T5.3 |
| Client: 401/438 long-term retry | ✅ legacy MD5 only | T5.6 for SHA-256/USERHASH |
| Receive indications | ❌ | T5.4 |
| Server: Binding request processing, 420/400/401/438, XOR-MAPPED-ADDRESS reply | ❌ | Phase 6 |
| Reliable transport: no retransmit, Ti timer, stream framing (§6.2.2) | ❌ | T5.5, T5.7 |
| DNS discovery names/ports (§8) | ❌ | T7.1 (pure part only) |
| RFC 5389 compat | ✅ (8489 is wire-compatible) | RFC 3489 cookie-less not supported — correct per 8489 |

---

## 5. STUN attribute implementation matrix

| Attribute | Type | Status | Value/length/padding | Validation gaps | Evidence → task |
|---|---|---|---|---|---|
| MAPPED-ADDRESS | 0x0001 | ✅ | 4 + 4/16 B; reserved byte ignored | API is `BytesView→TransportAddress`/`→Bytes`, not frame-level (inconsistent with ALTERNATE-SERVER) | `address.mbt`; T2.6 |
| XOR-MAPPED-ADDRESS | 0x0020 | ✅ | port ^ cookie[0:2]; v4 ^ cookie; v6 ^ cookie‖TID; verified on RFC 5769 v4+v6 | frame-level wrapper missing | `address.mbt::xor_ipv6_bytes`; T2.6 |
| USERNAME | 0x0006 | ✅ (T2.1 done) | UTF-8, padded | was 763 B for all text attrs; RFC 8489 §14.3: **<509 bytes on send**, parse 763 | `text_attribute.mbt`; T2.1 |
| MESSAGE-INTEGRITY | 0x0008 | ✅ | 20 B HMAC-SHA1 | — | `message_integrity.mbt` |
| MESSAGE-INTEGRITY-SHA256 | 0x001C | ✅ (T2.2 done) | emits 32 B; accepts 16..32 (×4) with prefix compare | no externally generated vectors yet | `message_integrity.mbt::accepts_value_length`; T7.3 |
| USERHASH | 0x001E | ❌ | 32 B SHA-256(username ":" realm) | — | T3.1 |
| FINGERPRINT | 0x8028 | ✅ | 4 B CRC-32 ^ 0x5354554E, last | — | `fingerprint.mbt` |
| ERROR-CODE | 0x0009 | ✅ | class 3–6 (low 3 bits), number 0–99, reserved ignored, reason ≤763 B | reason 128-char limit unchecked; no named constants (300/400/401/420/438/500) | `error_attribute.mbt`; T2.1, T3.5 |
| UNKNOWN-ATTRIBUTES | 0x000A | ✅ | list of u16 | no helper that builds it from a message | `error_attribute.mbt`; T2.4/T6.x |
| REALM | 0x0014 | 🟡 | UTF-8 | <128 **characters** unchecked | T2.1 |
| NONCE | 0x0015 | 🟡 | UTF-8 | <128 characters unchecked; `obMatJos2` cookie/security-feature bits unparsed | T2.1, T3.6 |
| SOFTWARE | 0x8022 | 🟡 | UTF-8 | <128 characters unchecked | T2.1 |
| ALTERNATE-SERVER | 0x8023 | ✅ codec | same as MAPPED-ADDRESS | not consumed by engine | T5.3 |
| ALTERNATE-DOMAIN | 0x8003 | ❌ | ASCII/UTF-8 domain | — | T3.4 |
| PASSWORD-ALGORITHM | 0x001D | ❌ | u16 alg + u16 paramlen + params, padded | — | T3.2 |
| PASSWORD-ALGORITHMS | 0x8002 | ❌ | list of PASSWORD-ALGORITHM TLVs | — | T3.3 |

Cross-cutting, all attributes: **comprehension-required semantics (type < 0x8000) are not modelled** (T2.4); **duplicate handling** — decoder keeps every occurrence, callers (`extract_mapped_address`, `find_error_code`) take the first; RFC says only the first is processed → make this an explicit, tested helper (T2.5).

## 6. Message encoding/decoding audit — panic & safety review

- `grep` of `protocol/`, `engine/`, `mux/` for `abort|panic|unwrap`: **one** hit in library code — `engine/transaction_id_source.mbt:28` (`from_bytes(12 bytes).unwrap()`, length-invariant, safe; replace with a total construction in T2.8 for hygiene). `cmd/main/secure_transaction_id.mbt` aborts deliberately (D2).
- All reads go through bounds-checked `read_u16/u32` returning `Result`; slicing (`input[8:20]`, `input[header_size:body_end]`) is guarded by prior length checks (`HeaderTooShort`, `TruncatedBody`). `mux/classify.mbt::read_u32_be` indexes `[offset..offset+3]` after a `length() >= 8` guard.
- DoS bounds: body ≤ 65 535 B ⇒ ≤ 16 383 attribute frames; `parse_attribute_frames` is linear. Property tests exist for bounded arbitrary input (`codec_properties_test.mbt`).
- Observations: `Sha1Hasher` adapter buffers the whole message because `moonbitlang/x` exposes SHA-1 only one-shot (O(n) extra copy, bounded by 64 KiB; acceptable). Invalid-UTF-8 text is rejected at decode (`InvalidTextEncoding`) — fine, but see D4 for the encode side.

## 7. Cryptographic audit

| Need | Provider today | Within policy (D1/D2)? | Plan |
|---|---|---|---|
| SHA-1 | `moonbitlang/x/crypto::sha1` via `Sha1Hasher` adapter | ✅ | T1.1 KATs |
| SHA-256 | `@crypto.SHA256` | ✅ | T1.1 KATs |
| MD5 | `@crypto.md5` | ✅ | T1.1 KATs |
| HMAC | `@crypto.hmac` generic | ✅ | T1.1 KATs (RFC 2202/4231) |
| CRC-32 | vendored `utils/crypto/crc-32` | ✅ | — |
| Constant-time compare | local | ✅ | — |
| Random TID | `/dev/urandom` via async (`cmd/main`) | ✅ (D2 exception) | core already injects `TransactionIdSource` |
| Test vectors | RFC 5769 (MI-SHA1, FINGERPRINT, MD5 long-term) | partial | T1.1 primitive KATs; T7.3 independent SHA-256 integrity vectors (RFC 5769 has none) |

`moonbitlang/core` provides no crypto (verified directory listing), which is why `moonbitlang/x` is retained. `moonbitlang/core/quickcheck` and `test` are core, so tests remain dependency-free.

## 8. Public API assessment

Strong: consistent `encode_*/decode_*`, accessors, per-concern errors, `.mbti` tracked.
Gaps (all tasks below): no `Message::find_attribute(s)`/first-wins lookup (T2.5); inconsistent address API (bytes vs frame) (T2.6); `Message::new` doesn't validate `Method::Unknown` canonical form (T2.3); no comprehension-required predicate (T2.4); no builders for common messages (Binding request/indication/success/error) in `protocol` (T2.7); error taxonomy is per-entry-point and a stabilization pass is intentionally deferred — do **not** unify during this roadmap except in T8.2 (final API pass); `CredentialConfig::LongTerm(String,String)` cannot express SHA-256/USERHASH (T5.6).

## 9. Testing gap analysis

Existing: 105 test blocks (by `grep ^test`, not executed) — protocol 65 (address 10, protocol 11, message 6, attribute 4, codec props 4, rfc5769 4, error 4, text 2, fingerprint 3, MI 3, MI-SHA256 3, auth 3, security_order 3, wbtests 5); engine 30; mux 10.

| Gap | Task |
|---|---|
| No KATs for MD5/SHA-1/SHA-256/HMAC through the adapter (`crypto_backend_wbtest.mbt` has one smoke test) | T1.1 |
| No independent MI-SHA256 vector (incl. truncated) | T2.2, T7.3 |
| RFC 5769 vectors only asserted positively; no bit-flip/negative mutations; no round-trip re-encode == original bytes | T7.2 |
| No oversize/boundary tests for text (513/763 B, 127/128 chars), padding boundaries (len 1,2,3,4,5), max body 65 532 | T2.1, T7.4 |
| No per-attribute property tests (arbitrary bytes ⇒ never panics, valid ⇒ round-trip) | T7.4 |
| No IPv6 mapped/alternate-server malformed tests beyond length; no all-zeros/all-ones port/addr boundary | T7.4 |
| No tests for unknown comprehension-required / optional attributes | T2.4 |
| No engine tests for FINGERPRINT-bad responses, indications, 300, TCP mode | T5.x |
| No coverage baseline | T0.1 (`moon coverage analyze`), target ≥95 % lines in `protocol`, ≥90 % `engine` |

---

## 10. Missing-functionality inventory (summary)

Priority: **R**=REQUIRED, **C**=RECOMMENDED, **O**=OPTIONAL. (OUT OF SCOPE items are listed in §2 only.)

| ID | Feature | Status now | RFC | Prio |
|---|---|---|---|---|
| T0.1 | Baseline verification + coverage snapshot | – | – | R |
| T0.2 | Resolve untracked `.mbti` files | untracked | – | C |
| T0.3 | Apply D2/D3 (module split / freeze) | violates | – | R |
| T1.1 | Known-answer tests for the `moonbitlang/x` crypto adapter | 1 smoke test | RFC 1321/2202/4231, FIPS 180-4 | C |
| T2.1 | Attribute length limits | ⚠ | §14.3,14.4,14.5,14.9,14.14 | R |
| T2.2 | Truncated MI-SHA256 | ⚠ | §14.6 | R |
| T2.3 | Canonical `Method` | ⚠ minor | §5 | C |
| T2.4 | Comprehension-required helpers | ❌ | §5, §7.3, §15 | R |
| T2.5 | First-occurrence attribute lookup | ❌ | §7.3 | R |
| T2.6 | Frame-level (XOR-)MAPPED-ADDRESS | 🟡 | §14.1–14.2 | C |
| T2.7 | Message builders (Binding req/ind/resp/error) | ❌ | §6, §7 | R |
| T2.8 | Remove last `unwrap` | hygiene | – | C |
| T3.1 | USERHASH | ❌ | §14.4 | R |
| T3.2 | PASSWORD-ALGORITHM | ❌ | §14.12 | R |
| T3.3 | PASSWORD-ALGORITHMS | ❌ | §14.11 | R |
| T3.4 | ALTERNATE-DOMAIN | ❌ | §14.15 | R |
| T3.5 | Named error-code constants/helpers | ❌ | §14.8 | C |
| T3.6 | NONCE cookie / security-feature bits | ❌ | §9.2, §14.13 | O |
| T4.1 | SHA-256 long-term key + algorithm-aware key API | ❌ | §9.2.2, §14.12 | R |
| T4.2 | USERHASH-aware long-term verification helper | ❌ | §9.2.4 | R |
| T4.3 | OpaqueString/SASLprep (D4) | ❌ | §9.2, RFC 8265 | C |
| T5.1 | Engine: FINGERPRINT check on receive | ❌ | §7.3 | R |
| T5.2 | Engine: unknown comprehension-required in response | ❌ | §7.3.3 | R |
| T5.3 | Engine: 300 + ALTERNATE-SERVER/DOMAIN helper | ❌ | §7.3.4 | R |
| T5.4 | Binding indication send + receive | ❌ | §6.3, §7.2.2 | R |
| T5.5 | Reliable-transport transaction policy | ❌ | §6.2.2 | R |
| T5.6 | Client: SHA-256 / USERHASH / algorithm negotiation | ❌ | §9.2.3 | R |
| T5.7 | Stream framing (TCP/TLS) pure decoder | ❌ | §6.2.2, §7.1 | R |
| T6.1 | `server` pkg: request validation & classification | ❌ | §7.3 | R |
| T6.2 | Server: Binding success (XOR-MAPPED-ADDRESS, SOFTWARE, FINGERPRINT) | ❌ | §7.3.1 | R |
| T6.3 | Server: error responses 400/420(+UNKNOWN-ATTRIBUTES)/500 | ❌ | §7.3.1, §14.8 | R |
| T6.4 | Server: auth challenge 401/438, short- and long-term verification | ❌ | §9 | R |
| T7.1 | Pure DNS-discovery helpers (SRV names, default ports) | ❌ | §8 | O |
| T7.2 | Negative/mutation tests on RFC 5769 vectors | ❌ | – | C |
| T7.3 | Independent SHA-256 integrity vectors | ❌ | – | R |
| T7.4 | Property/boundary tests per attribute | ❌ | – | C |
| T7.5 | Benchmarks (`moon bench`) for codec & integrity | ❌ | – | O |
| T8.1 | Docs: README, DEPENDENCIES, CHANGELOG, examples | stale | – | R |
| T8.2 | Final API/error-taxonomy stabilization pass | deferred | – | C |
| T8.3 | Release 0.3.0 / `moon publish --dry-run` | – | – | R |

*(Counts: 27 R, 10 C, 3 O = 40 tasks.)*

---

## 11. Task dependency graph

```
T0.1 ─► T0.2 ─► T0.3
T0.1 ─► T1.1 (independent of everything below) ─────────────┐
T0.1 ─► T2.1, T2.2, T2.3, T2.8                               │
T2.4 ─► T2.5 ─► T2.6, T2.7                                   │
T2.1 ─► T3.5;  T3.1 (indep);  T2.5 ─► T3.2 ─► T3.3          │
T3.4 (indep);  T3.6 (indep, after T2.1)                      │
T3.2 ─► T4.1;  T3.1,T4.1 ─► T4.2;  T4.3 (after T4.1)        │
T2.4,T2.5 ─► T5.1 ─► T5.2 ─► T5.3(+T3.4) ; T2.7 ─► T5.4      │
T5.5 ─► T5.7;  T3.2,T3.3,T4.1,T4.2 ─► T5.6                   │
T2.4,T2.7,T3.5 ─► T6.1 ─► T6.2 ─► T6.3 ─► T6.4(+T4.x,T3.x)  │
T7.x after the code they test; T7.3 after T2.2, T4.1          │
T8.1 ─► T8.2 ─► T8.3  (after everything)  ◄──────────────────┘
```

---

## 12. Implementation roadmap (ordered)

### Conventions for every task
- **Definition of done (global):** all of — `moon fmt`, `moon fmt --check`, `moon check --deny-warn`, `moon test --deny-warn` green (with `export PATH="$HOME/.moon/bin:$PATH"`); `moon info && moon fmt` run if public surface changed and the `.mbti` diff reviewed and *intended*; CLAUDE.md conventions followed (`///|`, private fields + accessors, per-concern error enum, no `abort`/`unwrap` in `protocol`/`engine`/`server`); one atomic conventional commit (`feat(scope): …`, `fix(scope): …`, `test(scope): …`) ending with the attribution line the harness specifies; one `CHANGELOG.md` bullet under an "Unreleased" heading; the task's acceptance criteria demonstrably met.
- Task format: **Obj · Now · Change · Files · Deps · Approach · Accept · Tests**. "Tests" lists the minimum new blackbox `test` blocks.
- **Do not** refactor unrelated code, rename existing public symbols, or touch ICE/TURN.

---

### Phase 0 — Baseline & scope decisions

**T0.1 (R) Baseline.** *Obj:* record the true starting state. *Now:* tests not run in this audit. *Change:* run the full loop plus `moon coverage analyze > uncovered.log` (scratch dir, not committed); paste pass count + per-package coverage into the roadmap "Baseline" appendix. *Files:* `IMPLEMENTATION_ROADMAP.md` only. *Accept:* loop green or failures documented as Phase-0 blockers. *Tests:* none.

**T0.2 (C) Untracked interfaces.** *Now:* `pkg.generated.mbti` (root) and `utils/crypto/crc-32/pkg.generated.mbti` untracked; history shows tracking them was added then reverted (`a28aa9f`, `faf4b4b`). *Change:* follow that precedent — add both to `.gitignore`, or commit them; ask the maintainer once. *Accept:* `git status` clean. *Deps:* T0.1.

**T0.3 (R) Document the D2 exception / freeze `mux`.** *Change:* keep `cmd/main` and `moonbitlang/async` as-is; state in `DEPENDENCIES.md`/README that `cmd/main` is the only non-core import and that core packages must never depend on it; add a CI-able check (grep in §13) enforcing it; mark `mux` frozen. *Files:* `DEPENDENCIES.md`, `README.md`. *Accept:* §13 gate (adjusted: core packages only) passes. *Deps:* T0.1.

### Phase 1 — Cryptographic provider assurance (D1: keep `moonbitlang/x`)

**T1.1 (C) Known-answer tests for the crypto adapter.** *Obj:* make a future `moonbitlang/x` bump or a toolchain change that alters `@crypto` behaviour fail loudly, independently of the RFC 5769 vectors. *Now:* `protocol/crypto_backend_wbtest.mbt` has a single smoke test. *Change:* extend that whitebox file with standard vectors run through the *internal* adapter functions (`md5_digest`, `hmac_sha1`, `hmac_sha256`, and the `Sha1Hasher` path): RFC 1321 A.5 (MD5, all 7), FIPS 180-4 SHA-1/SHA-256 for `""`, `"abc"`, the 56-byte and 112-byte messages (via the HMAC-with-empty-key path is *not* equivalent — call the hashes directly where the adapter exposes them, otherwise test through `@crypto` in the wbtest), RFC 2202 HMAC-SHA1 cases 1–7, RFC 4231 HMAC-SHA256 cases 1–4, 6, 7 (long keys exercise the key-hashing branch). Also assert the pinned version is the one audited: add `moon tree` output check to `DEVELOPMENT.md` wording, not code. *Files:* `protocol/crypto_backend_wbtest.mbt`, `DEPENDENCIES.md` (re-audit line). *Accept:* every vector passes; no public API change (`protocol/pkg.generated.mbti` unchanged). *Deps:* T0.1.

### Phase 2 — Correctness fixes and protocol-layer API

**T2.1 (R) Attribute length limits — DONE 2026-11-12.** USERNAME ≤ 508 B on encode (RFC 8489 §14.3 "fewer than 509"), 763 B parse; REALM/NONCE/SOFTWARE/ERROR-CODE reason < 128 characters on encode (`EncodeError::AttributeValueTooLong`; `ErrorCode::new` → `TextAttributeTooLong`). Decode: REALM and NONCE enforce the character limit (they feed authentication); SOFTWARE and the reason phrase are lenient up to 763 B (informational, interop). Added `WireText::character_count`. Tests in `protocol/text_limits_test.mbt` cover 508/509/763/764 B, 127/128 ASCII and 127/128 three-byte characters.

**T2.2 (R) Truncated MESSAGE-INTEGRITY-SHA256 — DONE 2026-11-12** (`IntegrityAlgorithm::accepts_value_length`; whitebox test `message_integrity_sha256_truncation_wbtest.mbt` constructs truncated signatures per §14.6 and cross-checks the 32-byte case against the public signer). Original task text: *Now:* `MessageIntegritySha256::from_bytes` requires 32 B; verification slices `digest_length()`. *Change:* accept lengths 16, 20, 24, 28, 32 (RFC: ≥16, ≤32, multiple of 4) on decode/verify; compare the received prefix of the full HMAC; header-length adjustment uses the **actual** attribute size (`4 + n`). Signing stays full-length (RFC allows; keep current behaviour). Everything else (`< 16`, `> 32`, not ×4) → `InvalidSha256IntegrityLength`. Update `verify_preferred_integrity_with_key` length check (`message_integrity.mbt` ≈ line 270). *Accept:* a message signed with truncation to each valid length verifies; tampering a covered byte fails at every length; length 12/36/18 rejected. *Tests:* vectors built with `@crypto.hmac` in a wbtest or generated externally, cross-checked in T7.3. *Deps:* T0.1.

**T2.3 (C) Canonical `Method`.** *Change:* make `Method::Unknown(1)` unrepresentable as a distinct value — normalise in `Message::new`/`encode_header` or provide `Method::from_number(UInt)`; deprecate nothing. *Accept:* `Unknown(1)` encodes identically and a decode→encode round trip is stable. Prefer the smallest change (normalise in `method_number` consumers and doc it).

**T2.4 (R) Comprehension-required semantics.** *Change:* new `protocol/attribute_registry.mbt`: `pub fn is_comprehension_required(UInt) -> Bool` (`< 0x8000`), named `pub let` constants for every RFC 8489 type (MAPPED_ADDRESS…FINGERPRINT incl. new ones), and `pub fn Message::unknown_comprehension_required(self, known : ArrayView[UInt]) -> Array[UInt]` (order preserved, duplicates collapsed). Replace magic numbers in existing files opportunistically **only where already touched**. *Accept:* boundaries `0x7FFF`→true, `0x8000`→false; known/unknown partition on a 5-attribute message. *Tests:* those + empty message.

**T2.5 (R) First-occurrence lookup.** *Change:* `Message::find_attribute(self, UInt) -> AttributeFrame?` (first wins, per §7.3 duplicate rule) and `Message::find_attributes(self, UInt) -> Array[AttributeFrame]`. Refactor `engine/binding.mbt::{find_error_code, extract_mapped_address}` and `authenticated_binding.mbt::find_text_value` to use it (these three are the only existing duplicates of the loop). *Accept:* behaviour-identical, plus a test with two USERNAMEs proving first wins. *Deps:* T2.4.

**T2.6 (C) Frame-level address wrappers.** `encode_xor_mapped_address_attribute(addr, tid) -> Result[AttributeFrame, AddressError]`, `decode_xor_mapped_address_attribute(frame, tid)`, same for MAPPED-ADDRESS; mirror `encode_alternate_server`. Existing bytes-level functions stay (no breaking change). *Accept:* RFC 5769 v4/v6 vectors round-trip through the frame API; wrong attribute type → `UnexpectedAddressAttribute`.

**T2.7 (R) Message builders.** *Change:* `protocol/builders.mbt`: `build_binding_request(tid, ArrayView[AttributeFrame])`, `build_binding_indication(...)`, `build_binding_success(tid, TransportAddress, ...)`, `build_binding_error(tid, ErrorCode, ...)` returning `Result[Message, EncodeError]` (thin wrappers over `Message::new` + the frame encoders; no integrity — callers append via existing credential APIs). `engine/binding.mbt` already has a *private* `build_binding_request(tid, attrs) -> Result[Bytes, EncodeError]` (line 31) used by `start_binding` and `start_authenticated_binding`; replace its body with a call to the new `protocol` builder + `encode_message` (or delete it and call `protocol` directly) rather than keeping two copies. *Accept:* byte-identical to the current `start_binding` output (existing engine tests pass unchanged); success response decodes to the same address.

**T2.8 (C) Remove last `unwrap` — RESOLVED 2026-11-12 as "keep, tie to the invariant".** `engine/transaction_id_source.mbt` sizes its buffer from `@protocol.transaction_id_size` and documents why `from_bytes(...).unwrap()` cannot fail. Removing it entirely would need either dead fallback code or a new infallible public constructor on `protocol`; neither is worth it for a deterministic test-only source. Acceptance criterion relaxed to: no `unwrap`/`abort` in `protocol`/`engine`/`server` *except* this documented one.

### Phase 3 — Missing attributes (each: codec + typed value + frame encode/decode + tests; same file style as `text_attribute.mbt`)

**T3.1 (R) USERHASH 0x001E.** `Userhash` type (exactly 32 B), `Userhash::from_bytes`, `Userhash::compute(username, realm) -> Userhash` = SHA-256(`username ":" realm`) via a new `sha256_digest` helper in `crypto_backend.mbt`, `encode_userhash`/`decode_userhash`. *Tests:* 31/32/33-byte rejection; fixed known answer generated externally (record the generating command in the test comment). *Deps:* none.

**T3.2 (R) PASSWORD-ALGORITHM 0x001D.** `PasswordAlgorithm` = `{ algorithm : UInt (u16), parameters : Bytes }`; constants MD5=0x0001, SHA-256=0x0002; decode validates `4 + param_len ≤ value.length` and rejects trailing garbage; encode pads exactly once (attribute padding handled by the frame layer — don't double-pad). *Tests:* MD5/SHA-256 no params, unknown algorithm with params preserved, truncated params rejected.

**T3.3 (R) PASSWORD-ALGORITHMS 0x8002.** `PasswordAlgorithms` = ordered list of `PasswordAlgorithm` (inner entries are individually padded to 4 B per §14.11); decode parses sequentially and bounds each entry. *Tests:* empty list, two algorithms, params causing inner padding, overlong inner length rejected. *Deps:* T3.2.

**T3.4 (R) ALTERNATE-DOMAIN 0x8003.** Value is a domain-name string (UTF-8/ASCII, treat as `WireText`-style with the 763-B cap; add to `TextAttribute` enum? — **no**, that is a breaking exhaustive-enum change; add a sibling `AlternateDomain` type and `encode/decode_alternate_domain`). *Tests:* round trip, invalid UTF-8, empty.

**T3.5 (C) Error-code constants.** `pub let error_try_alternate = 300`, `error_bad_request = 400`, `error_unauthenticated = 401`, `error_unknown_attribute = 420`, `error_stale_nonce = 438`, `error_server_error = 500`; helper `ErrorCode::standard_reason(UInt) -> String?`. Use in `authenticated_binding.mbt` (replace literals 401/438). *Deps:* T2.1.

**T3.6 (O) NONCE cookie.** Parse/emit `obMatJos2` + 4-char base64 security-feature field (password-algorithms bit 0, userhash bit 1). Pure helper `NonceFeatures`. Only needed for servers advertising features; clients ignore unless advertised.

### Phase 4 — Long-term credentials per RFC 8489

**T4.1 (R) Algorithm-aware keys.** `LongTermCredentialKey::from_credentials_with_algorithm(username, realm, password, PasswordAlgorithm) -> Result[LongTermCredentialKey, AuthenticationError]`: MD5 → 16-B key, SHA-256 → 32-B key, unknown → `UnsupportedPasswordAlgorithm` (new variant on `AuthenticationError`, additive). Existing `from_credentials` remains (= MD5). Doc: MESSAGE-INTEGRITY (SHA-1) is always keyed with the MD5 key; MESSAGE-INTEGRITY-SHA256 with the algorithm-selected key — **re-read §9.2.2 & §14.12 before coding and cite the paragraph in the doc comment.** *Tests:* MD5 path reproduces RFC 5769 long-term vector; SHA-256 key length 32 and KAT from independent implementation; empty password/realm. *Deps:* T3.2.

**T4.2 (R) Userhash-aware identification helper.** `fn lookup_by_username_or_userhash(attrs, candidates)` in `protocol` kept pure: given the message's USERNAME or USERHASH and a caller-supplied list of `(username, realm)`, return the matching username (constant-time compare on userhash). No I/O, no credential store. *Tests:* username present, userhash present, both absent (→ `Err`), both present (RFC: must not both appear — reject). *Deps:* T3.1.

**T4.3 (C; decided: do it as fail-closed subset) OpaqueString / SASLprep (D4).** `protocol/opaque_string.mbt`: `prepare_opaque_string(String) -> Result[String, PrecisError]`: width/space mapping (map non-ASCII spaces → U+0020), reject control/format/unassigned per the subset table, NFC; **fail closed** for any code point not in the embedded tables (`UnsupportedCodePoint`). Embed only data you can test: ASCII, Latin-1 supplement, Hiragana/Katakana range used by RFC 5769, plus U+00AD/ª/Ⅸ mappings so the **full RFC 5769 §2.4 inputs (`The­MªtrⅨ` → `TheMatrIX`)** run end-to-end. Wire it as an *optional* preprocessing step (`LongTermCredentialKey::from_raw_credentials`), leaving the current preprocessed entry point intact. *Accept:* RFC 5769 long-term vector verifies from the raw, unprocessed password. *Risk:* tables bloat; stop at the subset if >~300 LOC and document the limitation in README.

### Phase 5 — Engine (client) completeness

**T5.1 (R) FINGERPRINT on receive.** In `engine/binding.mbt::handle_message_received`, after decode and before correlation effects: if a FINGERPRINT attribute is present and `@protocol.verify_fingerprint(bytes)` fails → drop silently (same style as integrity failure). Absent FINGERPRINT is allowed. *Accept:* engine test where a corrupted fingerprint leaves the transaction `Pending` with no effects; valid fingerprint completes. Use `build_success_response` + `append_fingerprint` in `test_helpers_test.mbt`.

**T5.2 (R) Unknown comprehension-required in response.** Before `binding_response_effects`, compute `message.unknown_comprehension_required(known_for_binding_response)`; per **RFC 8489 §7.3.3 (re-read exact wording)** treat as transaction failure/discard accordingly. Known set for Binding responses: MAPPED-ADDRESS, XOR-MAPPED-ADDRESS, ERROR-CODE, UNKNOWN-ATTRIBUTES, REALM, NONCE, PASSWORD-ALGORITHMS, PASSWORD-ALGORITHM, MESSAGE-INTEGRITY(-SHA256), USERNAME, USERHASH. Optional (≥0x8000) unknowns are ignored. If the spec says "fail", add `ProtocolErrorReason::UnknownComprehensionRequired(Array[UInt])` (additive). *Tests:* response with 0x7FFE → per-spec outcome; with 0x8FFE → success unaffected. *Deps:* T2.4, T5.1.

**T5.3 (R) 300 Try Alternate.** Do **not** add auto-retry to `Engine` (breaks "no defaults on Engine" invariant). Add `pub fn extract_alternate_server(Message) -> Result[TransportAddress, AlternateServerError]` (+ ALTERNATE-DOMAIN via T3.4) alongside `extract_mapped_address` in `binding.mbt`; caller starts a new transaction. Verify 300 responses carry ALTERNATE-SERVER; missing → error. *Tests:* 300 with v4, v6, with domain, without attribute. *Deps:* T2.5, T3.4.

**T5.4 (R) Indications.** *Send:* `start_binding_indication(destination, software?)` returns `Array[Effect]` with a single `SendDatagram` (no transaction tracked, no timer — indications are never retransmitted/acknowledged, §6.3/§7.2.2). *Receive:* in `handle_message_received`, a decoded `Indication` (any method) with valid cookie is surfaced as new `Effect::EmitIndication(Message)` (additive enum variant — note: `Effect` match sites in callers must add a case; document in CHANGELOG as additive-but-source-affecting). Unknown comprehension-required in an indication → ignore (drop). *Tests:* indication produces exactly one effect; response-class messages for unknown TIDs still drop. *Deps:* T2.7.

**T5.5 (R) Reliable-transport policy.** §6.2.2: no retransmissions on TCP/TLS; keep a single overall timeout Ti = 39.5 s. Add `pub let reliable_transport_policy : RetransmissionPolicy` (one send, one `Ti` wait) in `retransmission.mbt`; no engine mechanics change (policy already parametric). *Accept:* timeline test: SendDatagram once, ScheduleTimer(39 500 ms), TimerFired → `EmitTimeout` with no second send. *Deps:* none.

**T5.6 (R) Client password-algorithm negotiation.** Extend `CredentialConfig` additively: `LongTermV2(username, password, PasswordPolicy)` (leave `LongTerm(String,String)` unchanged for source compatibility). On 401 containing PASSWORD-ALGORITHMS: choose the first supported (SHA-256 preferred over MD5 if offered), retry with PASSWORD-ALGORITHM echoed, USERHASH when the server advertised it (§9.2.3), and MESSAGE-INTEGRITY-SHA256 (+ MESSAGE-INTEGRITY if the policy says so), still reusing the TransactionId (invariant). Verify inbound responses with `verify_preferred_message_integrity`. *Tests:* challenge offering `[SHA256, MD5]`, only `[MD5]`, none (legacy behaviour unchanged — existing tests untouched), 438 stale nonce, retry budget exhaustion. *Deps:* T3.1–T3.3, T4.1, T4.2.

**T5.7 (R) Stream framing.** `protocol/stream.mbt`: `pub fn next_stream_message_length(BytesView) -> StreamFrame` where `StreamFrame` = `NeedMore(Int)` | `Complete(Int)` | `Invalid(DecodeError)`; computes `20 + body_length` from the first 20 bytes, rejects bad cookie/leading bits/misaligned length early, never reads past the buffer. Accumulating `Bytes` buffering stays the driver's job (no I/O, no state in `protocol`). *Tests:* 0, 19, 20 bytes; exact message; message + partial next; two back-to-back messages; garbage first byte; max length 65 535+20. *Deps:* none.

### Phase 6 — Server-side processing (new pure package `server`)

Package `server/` (imports `protocol` only; same no-I/O/no-clock/no-RNG rule as `engine`; server-generated randomness such as NONCE is **injected** like `TransactionIdSource`).

**T6.1 (R) Request validation.** `server/validate.mbt`: classify an inbound datagram into `Request | Indication | Ignore(reason)`: decode failure ⇒ `Ignore`; response classes ⇒ `Ignore`; bad FINGERPRINT ⇒ `Ignore`; unknown method request ⇒ error response whose code the agent must take from RFC 8489 §7.3 (re-read and cite; not asserted here); unknown comprehension-required attributes in a request ⇒ `RejectUnknown(Array[UInt])`. *Deps:* T2.4, T2.7.

**T6.2 (R) Binding success.** `process_binding_request(datagram, source : TransportAddress, config : ServerConfig) -> ServerOutcome` returns `Respond(Bytes)`/`Drop`. Success response: XOR-MAPPED-ADDRESS = observed source (RFC 8489 requires XOR variant), optional SOFTWARE, FINGERPRINT if the request had one (§7.3.1 "SHOULD"; make it config), no MAPPED-ADDRESS by default. *Accept:* feed the RFC 5769 request packets; response decodes and `extract_mapped_address` returns the source; response TID/method match; IPv6 source works.

**T6.3 (R) Error responses.** 420 with UNKNOWN-ATTRIBUTES listing *all* unknown comprehension-required types; 400 for malformed attribute values in a request; 500 reserved for config/internal failure. Error responses carry ERROR-CODE with standard reasons (T3.5), FINGERPRINT per config. *Tests:* one 420 with two unknowns; optional unknown ignored; response preserves request TID.

**T6.4 (R) Authentication challenges.** Config variants `NoAuth | ShortTerm(lookup) | LongTerm(realm, nonce_source, lookup)` where `lookup : (username) -> Key?` is a caller function (no store here). Rules (re-read §9.1.2, §9.2.4 and cite): missing MI ⇒ 400 (short-term) / 401 with REALM+NONCE(+PASSWORD-ALGORITHMS, advertising USERHASH via NONCE features) (long-term); bad MI ⇒ 401; stale/invalid nonce ⇒ 438 with fresh NONCE; unknown user ⇒ 401. Success responses are signed with the same key/algorithm. *Tests:* full round-trip against `engine::start_authenticated_binding` (client ↔ server) in a test-only harness that pipes `SendDatagram` bytes into `process_binding_request` and the reply into `MessageReceived`, for NoAuth, short-term, long-term MD5, long-term SHA-256 (after T5.6). *Deps:* T4.1, T4.2, T3.x, T5.6.

### Phase 7 — Verification hardening & pure discovery helpers

**T7.1 (O) §8 discovery helpers.** Pure: `default_port(secure : Bool) -> Int` (3478/5349), `srv_query_name(domain, Transport)` for `_stun._udp`, `_stun._tcp`, `_stuns._tcp`, and an RFC 2782 ordering function taking `(priority, weight, target, port)` records plus an **injected** random-fraction function. No DNS I/O.

**T7.2 (C) Mutation tests on RFC 5769.** For each of the four packets: flip every bit in the covered region ⇒ MI/FINGERPRINT verification fails (loop over bits, assert); re-encode `decode_message` output and assert byte equality with the original (exposes any normalization bug); truncate at every length ⇒ `Err`, never panic.

**T7.3 (R) Independent SHA-256 integrity vectors.** Generate with Python (`hmac`/`hashlib`) or `openssl dgst -sha256 -hmac`, three messages (short-term key, long-term MD5-key, long-term SHA-256-key) including truncated variants 16/20/24/28; embed hex and **the generating one-liner in a comment**. *Deps:* T2.2, T4.1.

**T7.4 (C) Per-attribute properties/boundaries.** quickcheck properties (core `quickcheck`): for every decoder, arbitrary `Bytes` ⇒ never panics; for every encoder/decoder pair, `decode(encode(x)) == x`; padding at value lengths 0–9; max body 65 532; port 0/65 535; IPv4 `0.0.0.0`/`255.255.255.255`; IPv6 `::`/all-ones; v4-mapped IPv6 left as IPv6.

**T7.5 (O) Benchmarks.** `moon bench`: `decode_message`, `encode_message`, MI-SHA1/SHA256 verify, CRC-32, SHA-256 on 1 KiB; record in `DEVELOPMENT.md`, no regression gate.

### Phase 8 — Documentation, API pass, release

**T8.1 (R)** README/`README.mbt.md` (compilable doc examples: build request, parse response, extract mapped address, server reply), `DEPENDENCIES.md` (final re-audit of the two pins), `CHANGELOG.md`, `THIRD_PARTY_NOTICES.md` (**state only what is true**). *Deps:* everything.

**T8.2 (C)** Stabilization: review all `.mbti` diffs since 0.2.4; deprecate (in `deprecated.mbt`) anything superseded; decide whether to unify error enums into one public taxonomy (the maintainers' stated plan) — if yes, do it as a single dedicated commit with deprecated aliases.

**T8.3 (R)** `moon package --list`, `moon publish --dry-run`, version `0.3.0`, release commit `chore(release): 0.3.0` following history style.

---

## 13. Dependency-policy verification (final gate)

Pass criteria, all checkable: (a) `moon.mod` imports only `moonbitlang/x@0.5.1` and `moonbitlang/async@0.21.0` (both pinned); (b) `moon tree` shows nothing outside the `moonbitlang/*` org; (c) `grep -rl --include=moon.pkg --exclude-dir=.mooncakes --exclude-dir=_build --exclude-dir=target moonbitlang/async .` matches only `cmd/main/moon.pkg`, and `moonbitlang/x` is imported only by `protocol/moon.pkg` (enforced by `.githooks/pre-commit`); (d) no `extern`/FFI/`#cfg` native code in `protocol`, `engine`, `server`, `utils`; (e) default-target (`wasm`) and `--target js`/`native` `moon check` all pass for the core packages (record which targets were actually run — do not claim portability that wasn't tested).
Unresolved technical limits (documented, not silently expanded): real network I/O, DNS, TLS, OS CSPRNG are not expressible in pure MoonBit → they live behind the effect/seam boundary (`Effect`, `TransactionIdSource`, injected nonce/random sources) and in the optional native module (D2). Full PRECIS/Unicode normalization (D4).

## 14. Technical risks & open questions

1. **D1–D5 above** — D2 and D4 materially change scope; confirm before Phase 0/4.
2. **`moonbitlang/x` is pre-1.0:** API or behaviour may change on a bump. Mitigation: exact version pin, the `crypto_backend.mbt` adapter as the single touch point, and T1.1 KATs; re-run the full suite before any pin change.
3. **Spec wording — RESOLVED 2026-11-12 by reading rfc-editor.org/rfc/rfc8489.txt.** Corrections to the text above (the "§7.x" numbers in this document follow RFC 5389; RFC 8489 renumbered processing to **§6.3**, and FINGERPRINT is §7):
   - §6.3: an agent first checks the method is supported; if any check fails the message is **silently discarded** — no 400 for an unknown method (fixes T6.1). Unknown comprehension-*optional* attributes are always ignored.
   - §6.3.1 request with unknown comprehension-required ⇒ **420** + UNKNOWN-ATTRIBUTES. §6.3.2 indication ⇒ discard. §6.3.3 success response ⇒ discard, **transaction failed**. §6.3.4 error response with unknown comprehension-required *or no ERROR-CODE* ⇒ transaction failed (fixes T5.2: emit failure, not silent drop).
   - §6.3.4 codes 300–399: failed unless ALTERNATE-SERVER (§10) is used; the client retries at that server with the same transport and MUST NOT follow a redirect to a server contacted in the last five minutes (caller policy — note in T5.3).
   - §14.3 USERNAME: **fewer than 509 bytes on send**; parsers MUST accept 763. §14.8/14.9/14.10/14.14 REALM/NONCE/SOFTWARE/reason: **fewer than 128 characters** (≤509 B encode, 763 B parse). §14.6 MI-SHA256: 16..32 bytes, multiple of 4; full 32 unless a usage allows truncation. §14.16 ALTERNATE-DOMAIN: DNS name, **≤255 ASCII characters** (fixes T3.4). §14.11: each PASSWORD-ALGORITHMS entry is padded to 32 bits like an attribute, length excludes padding.
   - §18.5.1: MD5 key = `MD5(username ":" OpaqueString(realm) ":" OpaqueString(password))` (16 B, alg 0x0001); SHA-256 key = `SHA-256(same input)` (32 B, alg 0x0002); 0x0000 reserved. §14.4 `userhash = SHA-256(OpaqueString(username) ":" OpaqueString(realm))`, 32 B.
   - §9.2.4 server order: no integrity ⇒ 401 + REALM + NONCE (+PASSWORD-ALGORITHMS); integrity but missing USERNAME/USERHASH, REALM or NONCE ⇒ 400; PASSWORD-ALGORITHM inconsistent with the offered set ⇒ 400; unknown user ⇒ 401; bad HMAC ⇒ 401; stale nonce ⇒ 438 + NONCE + REALM + PASSWORD-ALGORITHMS. §9.2.5 client: pick the *first* server-listed algorithm it supports; USERHASH is mandatory when the nonce cookie's "Username anonymity" bit is set (so T5.6 "prefer SHA-256" is wrong — follow server order).
   - §9.2 / §18.1 nonce cookie: `"obMatJos2"` + 4-char base64 of 24 security-feature bits; bit 0 (MSB of first byte) = Password algorithms, bit 1 = Username anonymity.
   - §6.2.2: no STUN-level retransmission over TCP/TLS; Ti default 39.5 s (confirms T5.5).
4. **Source-affecting additive changes:** new `Effect::EmitIndication`, new error-enum variants break exhaustive `match` in downstream code even though they are "additive" → call out in CHANGELOG; version 0.3.0 (pre-1.0, acceptable).
5. **MoonBit toolchain pin** (Moon 0.1.20260819 / MoonC 0.10.9): deprecations listed in CLAUDE.md (`not`, `Ref::new`, `Option::is_empty`, no `Array +`); use them as-is. Re-verify target matrix if the toolchain changes.
6. **Performance of linear `TransactionMap`** is fine for client use; a busy server never holds transactions (stateless), so no change required.
7. **Interop testing without sockets:** only vector/loopback tests are possible in the core; real-server interop belongs to the native module (D2) and is not claimed by this library.

## 15. Final definition of done

- All REQUIRED tasks merged; RECOMMENDED done or explicitly deferred with reason in CHANGELOG.
- `moon fmt --check`, `moon check --deny-warn`, `moon test --deny-warn` green on the default target; coverage ≥ 95 % `protocol`, ≥ 90 % `engine`/`server`.
- §13 dependency-policy gate passes.
- Every attribute in the RFC 8489 §14 list has typed encode/decode with length, padding, comprehension-required, duplicate, and error behaviour tested (matrix in §5 has no ❌/🟡 left).
- All four RFC 5769 vectors pass **with** mutation tests; independent SHA-256 vectors pass.
- Client engine and server package interoperate in the loopback harness across NoAuth, short-term, long-term MD5, long-term SHA-256.
- No ICE/TURN code or references added; `mux` frozen/removed per D3.
- `.mbti` diffs reviewed; docs and CHANGELOG current; `moon publish --dry-run` clean.

## 16. Master implementation checklist

Phase 0: ☑T0.1 ☑T0.2 (decided: `.gitignore`) ☑T0.3 (decided: `cmd/main` exception kept; `mux` frozen)
Phase 1: ☑T1.1 (D1 decided: keep `moonbitlang/x`; vendored SHA-1/SHA-256/MD5 prototypes were removed)
Phase 2: ☑T2.1 ☑T2.2 ☑T2.3 ☑T2.4 ☑T2.5 ☑T2.6 ☑T2.7 ☑T2.8 (kept, documented)
Phase 3: ☑T3.1 ☑T3.2 ☑T3.3 ☑T3.4 ☑T3.5 ☐T3.6
Phase 4: ☐T4.1 ☐T4.2 ☐T4.3
Phase 5: ☐T5.1 ☐T5.2 ☐T5.3 ☐T5.4 ☐T5.5 ☐T5.6 ☐T5.7
Phase 6: ☐T6.1 ☐T6.2 ☐T6.3 ☐T6.4
Phase 7: ☐T7.1 ☐T7.2 ☐T7.3 ☐T7.4 ☐T7.5
Phase 8: ☐T8.1 ☐T8.2 ☐T8.3

Recommended execution order = phase order; within a phase, follow §11. Hand each task to an implementing agent with: this file, the task ID, and instruction "do only this task; run the global DoD loop; one commit."

## Appendix — Baseline (recorded at T0.1, 2026-11-12, commit `a035dbc`)

Toolchain: moon 0.1.20260819, moonc v0.10.9+6e6c44045, moonrun 0.1.20260819.

| Check | Result |
|---|---|
| `moon fmt --check` | clean ("no work to do") |
| `moon check --deny-warn` | clean (12 tasks) |
| `moon test --deny-warn` | **105 / 105 passed, 0 failed** (default `wasm` target; `cmd/main` native tests not included) |
| `moon tree` | `moonbitlang/async@0.21.0`, `moonbitlang/x@0.5.1` — both retained under D1/D2 |

Coverage (`moon test --enable-coverage` + `moon coverage report -f summary`, covered/total points; files absent from the report had no uncovered points):

| Package | Covered / total | % |
|---|---|---|
| `protocol` | 494 / 619 | 79.8 % |
| `engine` | 237 / 284 | 83.5 % |
| `mux`, `utils/crypto/crc-32` | fully covered | 100 % |
| **Total** | **903 / 1075** | **84.0 %** |

Lowest-covered files (targets for T7.x): `protocol/fingerprint.mbt` 68/99, `protocol/message_integrity.mbt` 119/168, `protocol/address.mbt` 95/115, `protocol/header.mbt` 35/43, `engine/authenticated_binding.mbt` 98/120, `engine/binding.mbt` 56/71, `engine/transaction_map.mbt` 16/20. The §15 targets (≥95 % `protocol`, ≥90 % `engine`) are therefore gaps of ~15 and ~7 points, mostly error branches.

No Phase-0 blockers.
