///|
/// Milliseconds. The engine never reads a clock or a timer service itself —
/// durations are opaque values it only ever passes through in effects.
pub type Duration = Int32

///|
/// Identifies one scheduled timer for one transaction at one generation.
///
/// The generation lets [`Event::TimerFired`] events that were scheduled by a
/// phase of the transaction that has since been superseded (a retransmission
/// overtaken by a response, a fresh challenge-retry request, cancellation)
/// be told apart from the transaction's current outstanding timer. See
/// `timer_guard.mbt`.
#derive(Eq, @debug.Debug)
pub struct TimerId {
  transaction_id : @protocol.TransactionId
  generation : Int32
}

///|
pub fn TimerId::new(
  transaction_id : @protocol.TransactionId,
  generation : Int32,
) -> TimerId {
  TimerId::{ transaction_id, generation, }
}

///|
pub fn TimerId::transaction_id(self : TimerId) -> @protocol.TransactionId {
  self.transaction_id
}

///|
pub fn TimerId::generation(self : TimerId) -> Int32 {
  self.generation
}

///|
/// Whether a request travels over an unreliable (UDP, DTLS-over-UDP) or a
/// reliable (TCP, TLS-over-TCP) transport. RFC 8489 §9.1.4/§9.2.5 handle a
/// response that fails its integrity check differently: discarded until
/// the transaction times out (unreliable) or ending the transaction at once
/// (reliable). Retransmission timing is chosen separately through
/// `RetransmissionPolicy`; pair `Reliable` with `reliable_transport_policy`.
#derive(Eq, @debug.Debug)
pub(all) enum TransportReliability {
  Unreliable
  Reliable
}

///|
/// Everything the engine needs to start tracking one outbound STUN
/// transaction: who it is, where it is going, its already-encoded wire
/// bytes, and the retransmission/authentication policy that governs it.
///
/// `message` is pre-encoded by the caller (`binding.mbt`,
/// `authenticated_binding.mbt`) rather than built inside the engine, since
/// the engine has no opinion on STUN method semantics beyond correlating
/// responses.
#derive(Eq, @debug.Debug)
pub struct OutboundRequest {
  transaction_id : @protocol.TransactionId
  stun_method : @protocol.Method
  destination : @protocol.TransportAddress
  message : Bytes
  policy : RetransmissionPolicy
  credential : CredentialConfig
  challenge_retry_limit : Int32
  /// Transaction ids for challenge retries, drawn up front because the
  /// engine owns no randomness. RFC 8489 §5 requires a new id for every new
  /// request, so a retry is only possible while one is left.
  priv retry_transaction_ids : Array[@protocol.TransactionId]
  /// How many 438 (Stale Nonce) responses may be answered with a retry,
  /// separately from `challenge_retry_limit`, which counts 401 retries.
  /// The long-term session the request was signed under, if any.
  priv long_term_session : LongTermSession?
  priv stale_nonce_retry_limit : Int32
  /// The transport the request is sent over (default `Unreliable`).
  priv transport_reliability : TransportReliability
  /// The request's own attributes (without credentials), so a challenge
  /// retry can re-send the same request with fresh credentials.
  priv request_attributes : Array[@protocol.AttributeFrame]
  /// Whether every request this transaction sends ends with FINGERPRINT
  /// (RFC 8489 §7: "When the FINGERPRINT extension is used, an agent
  /// includes the FINGERPRINT attribute in messages it sends").
  priv fingerprint : Bool
}

///|
/// A request with no retry transaction ids. For a `LongTerm` credential,
/// add them with `with_retry_transaction_ids`: without any, a 401/438
/// challenge cannot be answered (the original id is never reused) and the
/// transaction ends with `AuthenticationFailed` (or, for an unsigned
/// challenge over an unreliable transport, is discarded until the timeout). `start_authenticated_binding`
/// does this for you.
pub fn OutboundRequest::new(
  transaction_id : @protocol.TransactionId,
  stun_method : @protocol.Method,
  destination : @protocol.TransportAddress,
  message : Bytes,
  policy : RetransmissionPolicy,
  credential : CredentialConfig,
  challenge_retry_limit : Int32,
) -> OutboundRequest {
  OutboundRequest::{
    transaction_id,
    // The same canonical form the wire codec uses (`Unknown(1)` is
    // Binding), so correlation compares like with like.
    stun_method: @protocol.Method::from_number(stun_method.number()),
    destination,
    message,
    policy,
    credential,
    challenge_retry_limit,
    retry_transaction_ids: [],
    stale_nonce_retry_limit: default_max_stale_nonce_retries,
    long_term_session: None,
    transport_reliability: Unreliable,
    request_attributes: [],
    fingerprint: false,
  }
}

///|
/// The same request with FINGERPRINT appended (after integrity) to every
/// request the transaction sends, challenge retries included. A request
/// whose encoded bytes already end in FINGERPRINT turns this on by itself.
pub fn OutboundRequest::with_fingerprint(
  self : OutboundRequest,
  fingerprint : Bool,
) -> OutboundRequest {
  OutboundRequest::{ ..self, fingerprint, }
}

///|
/// The same request with `attributes` recorded as its own attributes —
/// everything but the credential attributes and FINGERPRINT — so that a
/// long-term challenge retry re-sends the same request (RFC 8489 §9.2.5).
/// `start_transaction` does this for you. Without it the engine takes them
/// from the encoded request itself. Either way, attributes the engine owns
/// (credentials, FINGERPRINT) are left out: it adds those itself.
pub fn OutboundRequest::with_request_attributes(
  self : OutboundRequest,
  attributes : ArrayView[@protocol.AttributeFrame],
) -> OutboundRequest {
  OutboundRequest::{ ..self, request_attributes: attributes.to_owned(), }
}

///|
/// The same request marked as sent over `reliability`. See
/// `TransportReliability`.
pub fn OutboundRequest::with_transport_reliability(
  self : OutboundRequest,
  reliability : TransportReliability,
) -> OutboundRequest {
  OutboundRequest::{ ..self, transport_reliability: reliability, }
}

///|
/// The same request with `limit` 438 (Stale Nonce) retries allowed instead
/// of `default_max_stale_nonce_retries`.
///
/// 401 and 438 retries draw from one pool of spare ids
/// (`with_retry_transaction_ids`), consumed in arrival order. To honour both
/// budgets fully, provide `challenge_retry_limit + stale_nonce_retry_limit`
/// spares; with fewer, whichever retry finds the pool empty ends the
/// transaction with `AuthenticationFailed` — except an unsigned challenge
/// over an unreliable transport, which may never end a transaction: it is
/// discarded and the transaction runs on to its timeout.
pub fn OutboundRequest::with_stale_nonce_retry_limit(
  self : OutboundRequest,
  limit : Int32,
) -> OutboundRequest {
  OutboundRequest::{ ..self, stale_nonce_retry_limit: limit, }
}

///|
/// The same request with `ids` as the transaction ids its challenge
/// retries may use, in order. Without any, a long-term challenge fails the
/// transaction instead of being retried (the original id is never reused).
pub fn OutboundRequest::with_retry_transaction_ids(
  self : OutboundRequest,
  ids : ArrayView[@protocol.TransactionId],
) -> OutboundRequest {
  OutboundRequest::{ ..self, retry_transaction_ids: ids.to_owned(), }
}

///|
/// The engine's complete inbound vocabulary. Nothing in `engine` performs
/// I/O, reads a clock, or generates randomness — every state change is
/// driven by one of these, fed in by a transport driver (Phase 11+) or a
/// higher-level flow (`binding.mbt`).
#derive(Eq, @debug.Debug)
pub(all) enum Event {
  /// Raw bytes received from the network, not yet decoded.
  MessageReceived(Bytes)
  /// The caller wants to start tracking and sending a new transaction.
  SendRequested(OutboundRequest)
  /// A previously scheduled timer has fired.
  TimerFired(TimerId)
  /// The transport layer failed to send or receive for this transaction.
  TransportFailed(@protocol.TransactionId)
  /// The caller wants to abandon a transaction before it completes.
  TransactionCancelled(@protocol.TransactionId)
}

///|
/// Records the `LongTermSession` the request was signed under, so the
/// transaction starts with its realm, nonce and algorithm as the
/// established key (`start_transaction` sets it).
pub fn OutboundRequest::with_long_term_session(
  self : OutboundRequest,
  session : LongTermSession,
) -> OutboundRequest {
  OutboundRequest::{ ..self, long_term_session: Some(session), }
}
