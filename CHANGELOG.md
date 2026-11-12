# Changelog

## Unreleased

- Added `IMPLEMENTATION_ROADMAP.md` (RFC 8489 audit and task plan) and a
  dependency policy: only pinned `moonbitlang/*` packages; `moonbitlang/x`
  is confined to `protocol`, `moonbitlang/async` to `cmd/main`; `mux` is
  frozen. `.githooks/pre-commit` enforces the package confinement.
- Added RFC 1321, FIPS 180-4, RFC 2202, and RFC 4231 known-answer tests to
  `protocol/crypto_backend_wbtest.mbt` so a `moonbitlang/x` version bump
  that changes MD5/SHA-1/SHA-256/HMAC output fails loudly.
- Enforced RFC 8489 text-attribute limits: USERNAME is rejected on encode
  above 508 bytes (§14.3, "fewer than 509"); REALM, NONCE, SOFTWARE and the
  ERROR-CODE reason phrase are rejected on encode above 127 characters
  (§14.8–14.10, §14.14), reported as `EncodeError::AttributeValueTooLong`
  (or `AttributeValueError::TextAttributeTooLong` from `ErrorCode::new`).
  REALM and NONCE also enforce the character limit on decode; SOFTWARE and
  the reason phrase stay lenient on decode up to the 763-byte parse limit.
  Added `WireText::character_count`.
- Truncated MESSAGE-INTEGRITY-SHA256 values (16–32 bytes, multiples of 4,
  RFC 8489 §14.6) are now accepted on verification and by
  `MessageIntegritySha256::from_bytes`; the header-length adjustment uses
  the attribute's actual size and the received prefix is compared in
  constant time. Signing still emits the full 32 bytes.
- Added `Method::from_number`/`Method::number`; `Message::new` canonicalises
  `Unknown(1)` to `Binding` so aliased methods compare and encode identically.
- Added `protocol/attribute_registry.mbt`: named constants for every RFC 8489
  attribute type, `rfc8489_attribute_types`, `is_comprehension_required`
  (type < 0x8000), and `Message::unknown_comprehension_required(known)` which
  returns the unknown comprehension-required types in first-occurrence order
  without duplicates — the exact UNKNOWN-ATTRIBUTES payload for a 420.
- Added `Message::find_attribute` (first occurrence, per RFC 8489 §6.3) and
  `Message::find_attributes`; `engine`'s ERROR-CODE, (XOR-)MAPPED-ADDRESS and
  REALM/NONCE lookups now use them instead of private scan loops.
- Added frame-level address codecs `encode/decode_mapped_address_attribute`
  and `encode/decode_xor_mapped_address_attribute`, mirroring
  ALTERNATE-SERVER; the bytes-level functions are unchanged.
- Added `protocol/builders.mbt`: `build_binding_request`,
  `build_binding_indication`, `build_binding_success_response` (leads with
  XOR-MAPPED-ADDRESS) and `build_binding_error_response` (leads with
  ERROR-CODE), returning `Result[Message, BindingBuildError]`. The engine's
  private request builder now delegates to it.
- Added USERHASH (RFC 8489 §14.4): `Userhash::compute(username, realm)` =
  SHA-256 of the exact UTF-8 bytes (callers apply OpaqueString first),
  `Userhash::matches` (constant time), `encode_userhash`/`decode_userhash`.
  `AttributeValueError` gained `UnexpectedAttributeType`,
  `InvalidUserhashLength`, `InvalidPasswordAlgorithmLength`,
  `PasswordAlgorithmOutOfRange` and `InvalidAlternateDomain` (additive;
  exhaustive matches downstream need new arms).
- Added PASSWORD-ALGORITHM (0x001D) and PASSWORD-ALGORITHMS (0x8002), RFC
  8489 §14.11–14.12 / §18.5.1: `PasswordAlgorithm` (number + opaque
  parameters, `md5()`/`sha256()` constructors), `PasswordAlgorithms`
  (ordered list with `contains`), and frame codecs. List entries are padded
  to 32 bits on encode; an unpadded final entry is tolerated on decode.
- Added ALTERNATE-DOMAIN (0x8003, RFC 8489 §14.16): `AlternateDomain::new`
  validates an RFC 1123 hostname of 1–255 ASCII characters (labels 1–63,
  letters/digits/hyphen, optional trailing dot), plus frame codecs.
- Added RFC 8489 §14.8 error-code constants (`error_try_alternate` …
  `error_server_error`), `standard_error_reason`, and `ErrorCode::standard`,
  which builds the code with its recommended reason phrase.

## 0.2.4 - 2026-09-02

- Added `moonbitlang/async@0.21.0` as a native-only dependency (`cmd/main`,
  the reserved CLI entry point), scoped so it cannot leak into `protocol` or
  `engine`; a smoke test proves the runtime starts and an async function can
  be awaited.
- Added the production `TransactionId` generator for the seam left by the
  transaction engine's injectable id source: `cmd/main/secure_transaction_id.mbt`
  sources OS-grade secure randomness from `/dev/urandom` and fails loudly
  rather than degrading if that source is ever exhausted.

## 0.2.3 - 2026-09-02

- Added `mux`, RFC 7983 first-byte demultiplexing: classifies an inbound
  datagram as STUN, DTLS, TURN ChannelData, RTP, or RTCP (with an `Unknown`
  fallback) using only leading bytes, no full protocol parsing. Depends
  only on `protocol` (for the STUN magic cookie) and raw bytes.

## 0.2.2 - 2026-08-28

- Added `engine`, a protocol-independent STUN transaction engine: an
  event/effect state machine (`Engine::handle`) with no I/O, clock, or
  randomness of its own.
- Added transaction tracking, response correlation, RFC 8489 §6.2.1
  retransmission timing, and a generation-based guard against stale timers.
- Added an injectable transaction-ID source, with a deterministic generator
  for tests; a secure production generator is not yet included.
- Added unauthenticated and short-/long-term-authenticated Binding
  transaction flows, including inbound MESSAGE-INTEGRITY verification on
  responses once a credential's key is established.

## 0.2.1 - 2026-08-21

- Vendored IEEE CRC-32 into `utils/crypto/crc-32` and removed `cc06b/mooncry` dependency; no protocol API change.

## 0.2.0 - 2026-08-21

- Added typed IPv4 and IPv6 transport addresses, MAPPED-ADDRESS,
  XOR-MAPPED-ADDRESS, and ALTERNATE-SERVER codecs.
- Added textual authentication, error-code, and unknown-attribute values.
- Added short-term credentials and legacy MD5 long-term key derivation.
- Added MESSAGE-INTEGRITY, full-length MESSAGE-INTEGRITY-SHA256, and preferred
  downgrade-resistant verification with an authenticated attribute boundary.
- Added FINGERPRINT and security-attribute ordering validation.
- Added all four RFC 5769 full-message vectors.
- Added pinned cryptographic and CRC-32 providers.

## 0.1.0 - 2026-08-21

- Added the pure RFC 8489 wire model, fixed-header codec, generic attribute
  framing, and generic message codec.
