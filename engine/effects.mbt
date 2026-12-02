///|
/// Why a transaction ended in `Effect::EmitProtocolError` rather than
/// `Effect::EmitSuccess`.
#derive(Eq, @debug.Debug)
pub(all) enum ProtocolErrorReason {
  /// The server returned a STUN error response; `ERROR-CODE` decoded
  /// cleanly. The response itself (its processing view, RFC 8489 §9) is
  /// carried too, like `EmitSuccess`'s: the usage decides what its other
  /// attributes mean — a 420's UNKNOWN-ATTRIBUTES
  /// (`extract_unknown_attributes`), or a usage's own.
  ServerError(@protocol.ErrorCode, @protocol.Message)
  /// A response correlated to the transaction but could not be decoded
  /// (e.g. an error response missing/mangling `ERROR-CODE`).
  MalformedResponse
  /// The transport layer reported a send/receive failure.
  TransportFailure
  /// A long-term-credential challenge loop exceeded its retry budget.
  AuthenticationFailed
  /// The response carried comprehension-required attributes this stack does
  /// not understand (RFC 8489 §6.3.3, §6.3.4), listed in first-occurrence
  /// order; the response is discarded and the transaction fails.
  UnknownComprehensionRequired(Array[UInt32])
  /// An authenticated, well-formed `300 Try Alternate` (RFC 8489 §10,
  /// §14.8): the server asks the client to retry against another server
  /// with the same credentials and transport. An authenticated 300 lacking a
  /// decodable ALTERNATE-SERVER is `MalformedResponse`. An unauthenticated
  /// 300 is never followed: on a transaction that holds no key yet (no
  /// credential, or long-term before its first challenge) it fails as
  /// `ServerError(300)`; on one that holds a key, an unsigned 300 is
  /// handled like any response whose integrity fails (see
  /// `IntegrityViolation`).
  TryAlternate(AlternateServer)
  /// Responses arrived but failed the credential's integrity check (RFC 8489
  /// §9.1.4, §9.2.5). Over a reliable transport the first such response
  /// ends the transaction; over an unreliable one they are discarded and
  /// this replaces `EmitTimeout` when the transaction then runs out of time.
  IntegrityViolation
}

///|
/// Everything the engine can ask the outside world to do. The engine never
/// performs any of these itself — a transport driver (Phase 11+) executes
/// `SendDatagram`/`ScheduleTimer`/`CancelTimer` against real sockets and
/// clocks, and a caller observes `EmitSuccess`/`EmitProtocolError`/
/// `EmitTimeout` as the outcome of a transaction.
#derive(Eq, @debug.Debug)
pub(all) enum Effect {
  /// Send `message` to `destination`.
  SendDatagram(Bytes, @protocol.TransportAddress)
  /// Arrange for `Event::TimerFired(TimerId)` to be delivered after `Duration`.
  ScheduleTimer(TimerId, Duration)
  /// A previously scheduled timer no longer matters; cancel it if possible.
  ///
  /// This is an optimization, not a correctness requirement — the generation
  /// guard in `timer_guard.mbt` makes a late `TimerFired` for a cancelled
  /// timer a no-op regardless of whether the driver actually cancels it.
  CancelTimer(TimerId)
  /// The transaction completed successfully; `message` is the success
  /// response's processing view (`Message::processing_view`, RFC 8489 §9),
  /// from which callers extract method-specific results (e.g.
  /// `binding.mbt::extract_mapped_address`).
  EmitSuccess(@protocol.TransactionId, @protocol.Message)
  /// The transaction failed for a protocol-level reason.
  EmitProtocolError(@protocol.TransactionId, ProtocolErrorReason)
  /// The transaction exhausted its retransmission budget with no response.
  EmitTimeout(@protocol.TransactionId)
  /// An indication arrived (any method). Indications belong to no
  /// transaction; `message` is the indication's processing view
  /// (`Message::processing_view`, RFC 8489 §9).
  EmitIndication(@protocol.Message)
}
