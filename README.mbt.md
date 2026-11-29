# Camilotk/stuntmaster

stuntmaster is the production-grade RFC 8489 STUN stack for MoonBit — proven against every RFC 5769 vector.

## Scope

The development line after 0.2.4 provides a pure RFC 8489 protocol
package, a protocol-independent STUN transaction engine, a pure STUN
server, RFC 7983 packet demultiplexing, and the native infrastructure the
upcoming UDP/TCP/TLS transports build on.

`protocol`:

- fixed-header, message-type, attribute-frame, and generic message codecs,
  plus stream framing for STUN over TCP/TLS (`next_stream_message_length`);
- IPv4 and IPv6 MAPPED-ADDRESS, XOR-MAPPED-ADDRESS, and ALTERNATE-SERVER values;
- USERNAME, REALM, NONCE, SOFTWARE, ERROR-CODE, UNKNOWN-ATTRIBUTES, USERHASH,
  PASSWORD-ALGORITHM(S), and ALTERNATE-DOMAIN values;
- the RFC 8489 nonce cookie and STUN Security Features;
- short-term credentials, MD5 and SHA-256 long-term key derivation
  (`from_credentials_with_algorithm`), and USERNAME/USERHASH identification;
- MESSAGE-INTEGRITY and MESSAGE-INTEGRITY-SHA256 signing and verification
  (truncated SHA-256 values accepted on receipt);
- FINGERPRINT generation and verification;
- security-attribute order validation, an attribute registry, and Binding
  message builders;
- pure server-discovery helpers (default ports, SRV names, RFC 2782 ordering); and
- complete RFC 5769 request and IPv4/IPv6 response vectors, mutation tests,
  and independently generated SHA-256 integrity vectors.

`engine`:

- an I/O-free, clock-free event/effect transaction state machine (`Engine::handle`);
- transaction tracking, response correlation, and RFC 8489 §6.2.1 retransmission
  timing, plus a single-send policy for reliable transports (§6.2.2);
- a generation-based guard against stale retransmission timers;
- an injectable transaction-ID source, with a deterministic generator for tests;
- unauthenticated and short-/long-term-authenticated Binding transaction flows,
  including inbound integrity verification, password-algorithm negotiation,
  and USERHASH when the server asks for username anonymity;
- FINGERPRINT checks and unknown comprehension-required attribute handling on
  receipt, `300 Try Alternate` reporting, and Binding indications.

`server`:

- I/O-free classification of inbound datagrams (RFC 8489 §6.3);
- Binding responses carrying XOR-MAPPED-ADDRESS, 420 for unknown
  comprehension-required attributes, configurable SOFTWARE and FINGERPRINT; and
- short-term (§9.1.3) and long-term (§9.2.4) authentication, with nonce
  issuance, nonce freshness, and password lookup injected by the caller.

`mux`:

- RFC 7983 §7 first-byte demultiplexing into STUN, DTLS, TURN ChannelData,
  RTP, or RTCP, with an `Unknown` fallback for short or unrecognized input;
- STUN classification confirmed by the RFC 8489 magic cookie; RTP/RTCP
  disambiguated by the RFC 5761 §4 RTCP packet-type range.

`cmd/main` (native target only):

- `moonbitlang/async@0.21.0`, the async runtime the UDP/TCP/TLS transports
  will run on, scoped so it cannot leak into `protocol`/`engine`; and
- the production `TransactionId` generator for `engine`'s injectable id
  source, sourcing OS-grade secure randomness from `/dev/urandom` and
  failing loudly rather than degrading if that source is ever exhausted.

Real sockets/DNS and full PRECIS processing are outside this release.
`prepare_opaque_string` (and `LongTermCredentialKey::from_raw_credentials`)
implement a fail-closed OpaqueString subset — ASCII, Latin-1, precomposed
kana, space mapping — and refuse anything else with `UnsupportedCodePoint`;
callers needing other scripts must prepare credentials themselves. Legacy
SASLprep is not provided.

## Installation

```sh
moon add Camilotk/stuntmaster@0.2.4
```

Import the packages from `Camilotk/stuntmaster/protocol`,
`Camilotk/stuntmaster/engine`, and `Camilotk/stuntmaster/server`.

## Security Boundaries

Use `verify_preferred_message_integrity` when either integrity algorithm may be
present. It verifies SHA-256 whenever that attribute exists, never downgrades an
invalid SHA-256 value to SHA-1, and returns the count of attributes preceding the
verified integrity attribute. Attributes at or after that boundary are not
authenticated and must not be treated as authenticated application input.

The algorithm-specific verification methods are low-level operations. A
FINGERPRINT detects accidental corruption and protocol multiplexing mistakes; it
does not authenticate a message.

`LongTermCredentialKey::from_credentials` (MD5) and
`from_credentials_with_algorithm` (MD5 or SHA-256) hash the exact UTF-8 bytes
of `username:realm:password`. Callers must apply the required OpaqueString or
legacy SASLprep processing before calling them. The
MESSAGE-INTEGRITY-SHA256 API always emits the RFC default full 32-byte value and
accepts any legal received length (16 to 32 bytes in multiples of 4, RFC 8489
§14.6), comparing the received prefix of the HMAC in constant time.

Generic decoding retains attribute values as views into the input and ignores
bytes beyond the length declared in the STUN header. Generic encoding emits zero
padding and does not recompute existing integrity or fingerprint attributes, so
signed messages must be regenerated through the security APIs after mutation.

## Development

```sh
moon fmt
moon fmt --check
moon check --deny-warn
moon test --deny-warn
```

## Dependency Policy

The module is pure MoonBit and depends only on pinned packages from the
MoonBit organisation: `moonbitlang/x/crypto@0.5.1` (MD5/SHA-1/SHA-256/HMAC,
used by `protocol` through one internal adapter) and `moonbitlang/async@0.21.0`
(used only by the native-only `cmd/main`). No library package may import
`cmd/main`. `mux` is frozen (bug fixes only) because RFC 7983 demultiplexing
is outside the RFC 8489 scope. Secure randomness and the async runtime stay
out of `protocol`, `engine`, and `server`; CRC-32 is vendored rather than
imported.

## Third-Party Notices

The RFC 5769 test vectors used in `protocol/rfc5769_test.mbt`,
`protocol/rfc5769_mutation_test.mbt`, and `server/binding_test.mbt` are
code components derived from IETF RFC 5769, "Test Vectors for Session
Traversal Utilities for NAT (STUN)", by Remi Denis-Courmont.

Copyright (c) 2010 IETF Trust and the persons identified as authors of the code.
All rights reserved.

Redistribution and use in source and binary forms, with or without modification,
are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this
   list of conditions and the following disclaimer.
2. Redistributions in binary form must reproduce the above copyright notice,
   this list of conditions and the following disclaimer in the documentation
   and/or other materials provided with the distribution.
3. Neither the name of Internet Society, IETF or IETF Trust, nor the names of
   specific contributors, may be used to endorse or promote products derived
   from this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE FOR
ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON
ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
