# Changelog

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
