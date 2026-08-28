///|
/// Milliseconds. The engine never reads a clock or a timer service itself —
/// durations are opaque values it only ever passes through in effects.
pub type Duration = Int

///|
/// Identifies one scheduled timer for one transaction at one generation.
///
/// The generation lets [`Event::TimerFired`] events that were scheduled by a
/// phase of the transaction that has since been superseded (a retransmission
/// overtaken by a response, a fresh challenge-retry request, cancellation)
/// be told apart from the transaction's current outstanding timer. See
/// `timer_guard.mbt`.
pub struct TimerId {
  transaction_id : @protocol.TransactionId
  generation : Int
} derive(Eq, @debug.Debug)

///|
pub fn TimerId::new(
  transaction_id : @protocol.TransactionId,
  generation : Int,
) -> TimerId {
  TimerId::{ transaction_id, generation }
}

///|
pub fn TimerId::transaction_id(self : TimerId) -> @protocol.TransactionId {
  self.transaction_id
}

///|
pub fn TimerId::generation(self : TimerId) -> Int {
  self.generation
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
pub struct OutboundRequest {
  transaction_id : @protocol.TransactionId
  stun_method : @protocol.Method
  destination : @protocol.TransportAddress
  message : Bytes
  policy : RetransmissionPolicy
  credential : CredentialConfig
  challenge_retry_limit : Int
} derive(Eq, @debug.Debug)

///|
pub fn OutboundRequest::new(
  transaction_id : @protocol.TransactionId,
  stun_method : @protocol.Method,
  destination : @protocol.TransportAddress,
  message : Bytes,
  policy : RetransmissionPolicy,
  credential : CredentialConfig,
  challenge_retry_limit : Int,
) -> OutboundRequest {
  OutboundRequest::{
    transaction_id,
    stun_method,
    destination,
    message,
    policy,
    credential,
    challenge_retry_limit,
  }
}

///|
/// The engine's complete inbound vocabulary. Nothing in `engine` performs
/// I/O, reads a clock, or generates randomness — every state change is
/// driven by one of these, fed in by a transport driver (Phase 11+) or a
/// higher-level flow (`binding.mbt`).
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
} derive(Eq, @debug.Debug)
