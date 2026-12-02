# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project

stuntmaster is a production-grade RFC 8489 STUN stack for MoonBit, proven against every RFC 5769 vector. It is organized as independent MoonBit packages layered from the wire format up:

- `protocol` — pure RFC 8489 wire model: header/message/attribute codecs, addresses, authentication, message integrity, fingerprint. No I/O.
- `engine` — protocol-independent STUN transaction engine (event/effect state machine: transaction tracking, correlation, retransmission, Binding flow). No I/O, no clock, no randomness.
- `server` — pure RFC 8489 server-side request processing. `admit_request`/`admit_short_term_request`/`admit_long_term_request` classify (§6.3), check, authenticate (§9.1.3/§9.2.4) and return either the response to send or an `AdmittedRequest` that replies (`respond_success`/`respond_error`) with the request's method, signed with the key that authenticated it — the seam a TURN server builds on. `process_*_binding_request` are thin Binding wrappers over them. Nonce issuance/freshness and password lookup are injected. Same no-I/O/no-clock/no-randomness rule as `engine`; imports `protocol` only.
- `transport` — native-only (`supported_targets = "+native"`) I/O driver on `moonbitlang/async`: `with_udp_agent` runs one UDP socket that carries client transactions (`UdpAgent::request`/`binding`, driving `engine`), a server request handler (`on_request`, e.g. `binding_responder` or a TURN server's `admit_request` handler), indications and non-STUN pass-through (`on_other`, `send_raw`). `with_tcp_connection`/`with_tcp_server` (and the client-only `with_tls_connection`: async's TLS server is internal/test-only, so there is no TLS server) do the same per connection (`StreamConnection`, reliable-transport rules) with a pluggable `StreamFramer` (`stun_framer`, `rfc4571_framer`, or a usage's own, e.g. TURN ChannelData). Owns the secure transaction-id source (`SecureIdPool`). The only library package that may import `moonbitlang/async`.
- `utils/crypto/crc-32` — vendored IEEE CRC-32 used by FINGERPRINT, to avoid a third-party supply-chain dependency.
- `cmd/main` — reserved for a future CLI entry point; holds only an async-runtime smoke test.

Toolchain audited 2026-12-02 with Moon `0.1.20261126`, MoonC `1.0.0-rc1+3c0520448`, MoonRun `0.1.20261126` (install that exact build with `curl -fsSL https://cli.moonbitlang.com/install/unix.sh | bash -s 1.0.0-rc1+3c0520448`; CI pins the same string). cli.moonbitlang.com drops old builds, so the previous pin, MoonC `0.10.9+6e6c44045`, can no longer be downloaded. Ensure `~/.moon/bin` is on `PATH` before invoking `moon` (`moon ide` specifically fails without it).

## Commands

Required verification loop for every coherent change:

```sh
moon fmt
moon fmt --check
moon check --deny-warn
moon test --deny-warn
moon info && moon fmt   # only when a package's public interface changed; check the .mbti diff
```

Other common invocations:

```sh
moon test protocol                       # run one package's tests
moon test -p engine -f "*retransmission*" # filter tests by glob within a package
moon test path/to/some_test.mbt          # run tests in one file
moon test --update                       # refresh snapshot-test expectations
moon bench                                # same target/warning/package/path selection flags as moon test
moon coverage analyze > uncovered.log     # see what's not covered by tests
moon tree                                 # inspect the resolved dependency graph
moon package --list                       # inspect what a package actually ships
moon ide doc <symbol>                     # locally resolvable symbol documentation
moon publish --dry-run                    # always run before `moon publish`
```

`moon info` regenerates `pkg.generated.mbti` per package (defaults to the `wasm` backend; pass `--target` to inspect a different backend without changing the canonical file). An unchanged `.mbti` after a change means the public surface didn't move — usually a safe refactor.

## Coding conventions (see `AGENTS.md`)

- Files are organized in blocks separated by `///|`; block order within a file is irrelevant, so refactors can proceed block-by-block.
- Every struct field is private by convention even without explicit visibility modifiers — packages expose accessor functions (e.g. `Header::stun_method(self)`) rather than public fields, and this holds across every wire type in `protocol`. `engine` follows the same pattern for `Transaction`/`TransactionMap`.
- Deprecated code lives in a package's `deprecated.mbt`.
- Every package has its own `moon.pkg` declaring its imports; blackbox tests (`*_test.mbt`) implicitly get access to their own package's public API under its `@<package>` alias (e.g. `protocol`'s own tests use `@protocol.X`) — cross-package references always need the `@alias.` prefix, but same-package files can use unqualified names.
- Prefer `assert_eq` or `assert_true(pattern is Pattern(...))` for stable results; for structured debugging output use `#derive(Debug)` + `debug_inspect` rather than `#derive(Show)`.
- MoonBit type aliases use `pub type Alias = Type` (the old `typealias Type as Alias` syntax is deprecated).

### MoonBit toolchain gotchas (this pinned version)

Surfaced empirically while building `engine`; not written down anywhere else, so re-discovering them costs a `moon check` round-trip each time:

- `derive(...)` after a type declaration is deprecated — write `#derive(...)` on the line before it (`moon fmt` rewrites it).
- An optional parameter with a default is spelled `label~ : T = default`; `label? : T = default` is deprecated (`moon fmt` rewrites it). `label? : T` with no default still means an `Option`-typed parameter.
- `StringBuilder::new()` is deprecated — use `StringBuilder()`.
- Importing a core package you never reference (e.g. `moonbitlang/core/array` just for `Array` methods) is an `unused_package` warning; builtin methods need no import.
- `not(x)` is deprecated — use `!x`.
- `@ref.Ref::new(x)` is deprecated — construct with `@ref.Ref::Ref(x)`.
- `Option::is_empty()` is deprecated for a `None`/`Some` check — use `x is None` / `x is Some(_)`.
- `Array` has no `+`/`op_add` operator; concatenate with `.add(...)` (e.g. `cancel_effects.add(more_effects)`).
- `StringView::to_string()` and `ArrayView::to_array()` are deprecated — use `.to_owned()`.
- `opaque` is a reserved word (warning 0035, fatal under `--deny-warn`); don't use it as an identifier, even for a test helper.
- `Option::unwrap()`/`Result::unwrap()` panic rather than raise, so a helper whose only failure path is `unwrap` must not be declared `raise` (unused-error-type warning).
- `.mbt` test files that use `@ref`, `@bench`, etc. need that core package in the `for "test"` import block of `moon.pkg`; implicit use is a deprecation error.
- `Array::retain(self, (T) -> Bool raise?) -> Unit` mutates in place — this is how `TransactionMap::remove` works without rebuilding the array.
- `Map[K, V]` (the builtin hash map) requires `K : Hash`; you cannot add a `Hash` impl for a type unless either the trait or the type is defined in your own package (MoonBit's orphan rule) — this is why `engine/transaction_map.mbt` uses a linear-scan `Array` instead of a `Map` keyed on `protocol.TransactionId`.
- A same-package `fn`/`enum` variant (no `pub`) is visible unqualified from every other file in that package, but a *different* package — including a package's own blackbox `*_test.mbt` files, which compile as a separate test package — must qualify every reference with `@<alias>.`, even for a bare enum variant used as a value (e.g. `@protocol.Request`, not `Request`).

## Architecture notes

### `protocol` package

Layered codec built from `wire.mbt`'s low-level `read_u16`/`write_u32`-style helpers up through `header.mbt` (fixed 20-byte header + `TransactionId`), `attribute.mbt` (generic TLV attribute-frame parsing with 4-byte padding), and `message.mbt` (ties header + attributes into `Message`, with `encode_message`/`decode_message` as the top-level codec entry points). `protocol.mbt` defines the message-type bit-packing (`Method`/`MessageClass` <-> the 14-bit STUN type field) and `TransactionId` (96-bit, no public byte accessor — see below).

Security-sensitive logic is split by concern and composed together rather than duplicated:
- `authentication.mbt` derives short-term (`ShortTermCredential`) and legacy-MD5 long-term (`LongTermCredentialKey`) keys, and appends/verifies `MESSAGE-INTEGRITY`/`MESSAGE-INTEGRITY-SHA256` via a shared internal `IntegrityAlgorithm`.
- `security_order.mbt` validates attribute ordering (integrity attributes before `FINGERPRINT`, no duplicates, no `MESSAGE-INTEGRITY` after `-SHA256`) and is invoked both when appending a new security attribute and when verifying one.
- `message_integrity.mbt`'s `verify_preferred_message_integrity` verifies SHA-256 when present (never downgrading an invalid SHA-256 to SHA-1) and returns the count of attributes authenticated by the HMAC — attributes at or after that boundary are not authenticated.
- `fingerprint.mbt` (backed by the vendored `utils/crypto/crc-32`) detects corruption/multiplexing mistakes only; it is not authentication.
- `crypto_backend.mbt` adapts `moonbitlang/x/crypto` (which only exposes SHA-1 as a one-shot hash) into the buffered `CryptoHasher` shape HMAC needs.

`address.mbt` implements `MAPPED-ADDRESS`/`XOR-MAPPED-ADDRESS`/`ALTERNATE-SERVER` (IPv4 + IPv6), with XOR-ing against the magic cookie + transaction ID done in one shared `xor_ipv6_bytes` helper reused by encode and decode. `text_attribute.mbt` and `error_attribute.mbt` cover `USERNAME`/`REALM`/`NONCE`/`SOFTWARE` and `ERROR-CODE`/`UNKNOWN-ATTRIBUTES` respectively. `rfc5769_test.mbt` is the canonical proof the whole stack composes correctly — it decodes real RFC 5769 packets and round-trips integrity + fingerprint over them.

`Message::processing_view` applies RFC 8489 §9: attributes after MESSAGE-INTEGRITY (other than MESSAGE-INTEGRITY-SHA256 and FINGERPRINT), or after a lone MESSAGE-INTEGRITY-SHA256 (other than FINGERPRINT), must be ignored. `engine` and `server` take this view immediately after `decode_message` and make every decision on it; integrity and FINGERPRINT verification still run over the raw bytes. Any new receive path must do the same.

Generic decoding retains attribute values as *views* into the input buffer (no copy) and ignores bytes beyond the header's declared length. Generic encoding zero-pads and never recomputes an existing integrity/fingerprint attribute — callers must regenerate those through the security APIs after any mutation.

### `engine` package

A pure event/effect state machine: `Engine::handle(event) -> Array[Effect]` is the only entry point, and nothing in the package touches a socket, a clock, or a source of randomness — the `transport` package translates `Effect`s to real I/O and real events back into `Event`s.

- `events.mbt` / `effects.mbt` define the vocabulary (`Event`, `Effect`, `TimerId`, `Duration`, `OutboundRequest`).
- `transaction_map.mbt` tracks `Transaction`s by `TransactionId` using a **linear-scan `Array`, not a `HashMap`** — `protocol.TransactionId` deliberately has no public byte accessor (consistent with the encapsulation convention above), and MoonBit's orphan rule blocks `engine` from implementing `Hash` for a type it doesn't own. This is documented inline in `transaction_map.mbt`.
- `correlation.mbt`'s `correlate()` is a pure validator: any failure (unknown id, wrong message class, method mismatch, not-pending) leaves the transaction map completely untouched.
- `retransmission.mbt` implements RFC 8489 §6.2.1 timing (default: 500ms doubling for 6 retransmits, then an 8s final quiet period — 39.5s total, matching the RFC's own example) as a pure function of `RetransmissionPolicy` + send count; nothing here reads a real clock.
- `timer_guard.mbt` is the key correctness mechanism tying timers to transaction lifecycle: every call to `Transaction::schedule_timer` bumps a per-transaction generation counter, and a `TimerFired` event is dropped unless its generation matches. This matters beyond simple cancellation — a long-term-credential challenge retry (`authenticated_binding.mbt`) sends a new request and reschedules a timer *while staying `Pending`*, so a `state != Pending` check alone would not catch the old, now-superseded timer.
- `transaction_id_source.mbt` defines the `TransactionIdSource` seam (`() -> TransactionId`) that every transaction-starting entry point takes as a parameter rather than owning internally; the deterministic `sequential_transaction_id_source` is for tests only.
- `transaction.mbt` holds the method-agnostic entry points (`start_transaction`, `send_indication`, `TransactionHandle`); `binding.mbt` and `authenticated_binding.mbt` build the Binding flows and the receive/credential logic on top of it. `authenticated_binding.mbt` hooks into `binding.mbt`'s error-response handling via `maybe_retry_challenge`, an extension point that returns `None` to fall through to plain failure unless the transaction carries a `LongTerm` credential and the response is a fresh, retryable `401`/`438`.

Implicit design invariants worth preserving when extending `engine` (none of these are enforced by the type system, so a careless addition can silently violate them):

- **`Engine::handle` is the only place that mutates a transaction.** `start_transaction` (and its Binding wrappers `start_binding`/`start_authenticated_binding`) never touch `TransactionMap` themselves — they build an `OutboundRequest` and call `engine.handle(SendRequested(request))`, going through the same pipeline as every other event. `start_transaction` is method-agnostic: it records the caller's own request attributes (`OutboundRequest::with_request_attributes`) so a long-term challenge retry re-sends the *same* request (method and attributes) with fresh credentials; the engine owns the credential attributes and FINGERPRINT and refuses them in caller attributes. New flows (a TURN library's Allocate/Refresh/...) go through `start_transaction` rather than side-door mutation methods on `Engine`.
- **`Engine` carries no per-transaction defaults.** It holds a `TransactionMap` and the usage's known attribute set (`Engine::new(additional_known_attributes~)`, RFC 8489's plus the usage's — needed for indications too, which belong to no transaction). It has no default `RetransmissionPolicy`, credential or budget: every value that varies per transaction (`policy`, `credential`, retry limits, retry ids, `TransportReliability`) travels explicitly through `OutboundRequest`, so concurrent transactions can run under different policies/credentials without any shared mutable config on `Engine`. Long-term sessions follow the same rule: `Engine::long_term_session(id)` reads one off a completed transaction and the caller passes it back via `start_transaction(session~)`; the engine never caches it (the transport's `Core` does, per server and username). A usage that adds attributes or methods (e.g. TURN) extends the RFC 8489 sets, never replaces them; `server::ServerConfig` mirrors this with `additional_methods`/`additional_known_attributes`.
- **`Effect::EmitSuccess` carries the raw `@protocol.Message`, not a pre-extracted result.** The engine has no opinion on what a successful response *means* for a given method — `binding.mbt::extract_mapped_address` does that translation as a separate step the caller invokes on the message from the effect. This keeps `Effect` stable as more STUN methods are added later; don't special-case a method's result shape into the `Effect` enum itself. Error responses follow the same rule: `ProtocolErrorReason::ServerError(code, message)` carries the response's processing view, and helpers such as `extract_unknown_attributes` read it.
- **A transaction has a stable logical id and a rotating wire id.** RFC 8489 §5 requires a new transaction id for every new request, so a long-term challenge retry goes out under a fresh *wire* id (`Transaction::wire_transaction_id`), taken from `OutboundRequest::retry_transaction_ids` — drawn up front by `start_transaction`, since the engine owns no randomness. The *logical* id (`Transaction::transaction_id`, the first request's id) never changes: `TransactionHandle` (alias `BindingHandle`), every `Effect`, `TimerId` and `TransactionMap::find`/`remove` use it, so callers never re-correlate. Only `correlate` matches the wire id (`TransactionMap::find_by_wire_id`); a retired wire id matches nothing. `TransactionMap::insert` rejects any transaction sharing an id (logical, wire or spare) with a live one. With no spare id left, a challenge is not retried — the id is never reused. Anything decoding id-dependent fields (XOR-MAPPED-ADDRESS) must use the message header's id, not the logical one.
- **Per-entry-point error enums** (`StartBindingError`, `AuthenticatedBindingError`, `MappedAddressError`, `CorrelationError`, ...) rather than one engine-wide error type — mirrors `protocol`'s per-concern error enums. A later stabilization pass is expected to unify these into one public error taxonomy; don't preempt that by inventing a shared error type piecemeal now.

### `transport` package

All engine driving lives in one private `Core` (`core.mbt`); `UdpAgent` (`agent.mbt`) and `StreamConnection` (`stream.mbt`) differ only in their `send`/`reply` closures and receive loops. `Core` is the only thing that turns `Effect`s into I/O: `SendDatagram` → `sendto` (a failed send → `TransportFailed` for the transaction the batch belongs to), `ScheduleTimer`/`CancelTimer` → sleeping child tasks of the agent's task group, terminal effects → the waiting `request` caller's queue. Facts worth knowing before changing it:

- **The engine never removes finished transactions; the agent does** (`resolve`, and `abandon` when a waiting caller is cancelled — `defer` in `request`). Removing a finished transaction from the map is not a mutation of a transaction, so the `Engine::handle` invariant above holds. Any new driver must do the same or leak.
- Inbound dispatch is by header: no valid STUN header → `on_other`; request → `on_request`, whose `Respond` goes back to the datagram's original `@socket.Addr` (`Datagram.reply_to`, which keeps the IPv6 zone `TransportAddress` cannot carry); indications and responses → `Engine::handle(MessageReceived)`. `Response`/`Datagram` carry the source and local address, so ICE gets them without an engine API change.
- `@socket.Addr` has no public IPv6 bytes: conversion goes through text (`address.mbt`, with a local RFC 4291 parser), round-trip-tested against `Addr`'s own formatter.
- **User handlers (`on_request`/`on_indication`/`on_other`) run in their own task, never inline in the receive loop** (`run_handler`): a handler that runs a transaction on its own agent (ICE triggered check, TURN server going upstream) would otherwise deadlock waiting for a response nobody reads. Engine-bound datagrams (responses, indications) are still processed inline, in arrival order.
- Under MoonC 1.0.0-rc1 cancellation is not an error: `catch` never sees it (`is_cancellation_error` is deprecated), so handler errors are swallowed with a plain `catch { _ => () }` and cancellation still propagates.
- Streams: one `Engine` per connection; `read_frames` cuts frames with the framer (a user framer's results are bounds-checked, and an incomplete frame may not buffer past `max_pending_stream_bytes`), each frame's payload is dispatched like a datagram, and every outgoing message goes through `framer.wrap` under a write mutex. When the read loop ends (or `close` cancels it — closing the socket does not wake a pending read, so `close` must cancel the receive task), `Core::shut_down` (synchronous, run from a `defer`) fails waiting transactions with `TransportFailure` (§6.2.7) and later requests fail at once. Engine effects caused by a received response that include a send (a challenge retry) run in a spawned task, so a blocked stream write never stops the read loop. `Stream` abstracts read/write/close; TLS is a `Stream` over `@tls.Tls`. Every stream read/write goes through a `Session` guard: after close it raises `StreamClosed`, and it frees the TLS session (`SSL_free`) only once no read or write is still inside it, while closing the socket at once to wake parked writers — calling into a freed session is a use-after-free in native code. `StreamConnection::close` cancels the receive task and closes the `Session`. Clients bound connect + TLS handshake with `connect_timeout_ms` (Ti does not apply before a transaction exists) and send close_notify (`finish`) when `f` returns normally. Zero-length frames (RFC 4571 keepalives) are skipped. TLS tests (`tls_wbtest.mbt`) front our responder with `openssl s_server -quiet` (needs the `openssl` CLI); `moon test` runs from the module root, so fixture paths are `transport/testdata/...`.
- A wildcard bind reports the wildcard as `local_address` (no IP_PKTINFO in `async`); bind a specific address when the exact 5-tuple matters.
- `moon info` writes only the canonical (wasm) backend, so native-only `transport` has no tracked `pkg.generated.mbti`; inspect `_build/native/debug/check/transport/transport.mbti` after `moon check --target native`.

### Dependencies

Only pinned `moonbitlang/*` modules are allowed (enforced by `.githooks/pre-commit`). Cryptography is kept behind one narrow internal adapter: `moonbitlang/x@0.5.1` supplies SHA-1/SHA-256/MD5/HMAC to `protocol` only (`crypto_backend.mbt`); CRC-32 is vendored rather than pulled in as a dependency. `moonbitlang/async@0.22.11` (native UDP/TCP/TLS/timers) is confined to `transport` (which also hosts the secure `TransactionId` source, `SecureIdPool`) and `cmd/main`; it must never leak into `protocol`, `engine` or `server`.

## Testing conventions

All blackbox test files in a package directory (`*_test.mbt`) compile together as one test package, so helpers defined in one file are visible, unqualified, in every sibling test file. `engine`'s tests use this deliberately: `test_helpers_test.mbt` holds the shared builders (`fresh_transaction_id(seed : Byte)` — fills all 12 id bytes with one byte, for readable fixed test ids; `loopback_destination()`; `build_success_response`/`build_error_response`/`build_challenge_response` — hand-encode a real wire message via `protocol`'s own codec rather than mocking one), and every other `engine/*_test.mbt` file calls into them unqualified. Add new shared fixtures there rather than duplicating a builder per test file.

Tests drive the engine purely through synthetic `Event`s/`OutboundRequest`s and assert on the exact `Array[Effect]` returned (down to byte contents and millisecond intervals) — there is no mock transport layer anywhere, by design (see `engine`'s no-I/O invariant above). When a test needs to inspect state after a step, it reads back through `engine.transactions().find(id).unwrap()`, never by threading a hand-built `Transaction` around.
