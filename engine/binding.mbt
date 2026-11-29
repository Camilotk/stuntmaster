///|
/// Handle returned by `start_binding`/`start_authenticated_binding`,
/// letting a caller identify which transaction a later `Effect` refers to.
pub struct BindingHandle {
  transaction_id : @protocol.TransactionId
} derive(Eq, @debug.Debug)

///|
pub fn BindingHandle::transaction_id(
  self : BindingHandle,
) -> @protocol.TransactionId {
  self.transaction_id
}

///|
pub(all) enum StartBindingError {
  EncodeFailed(@protocol.EncodeError)
  /// `generate_id` produced a `TransactionId` already tracked by `engine`
  /// (colliding with an in-flight or not-yet-cleaned-up transaction), so
  /// nothing was sent. Distinct from a silent-looking success so a caller
  /// never waits forever on a `BindingHandle` for a request that never went
  /// out.
  DuplicateTransactionId
} derive(Eq, @debug.Debug)

///|
/// Builds and encodes a plain Binding Request carrying `attributes`. Shared
/// by every place that constructs one on the wire: the initial request in
/// `start_binding`/`start_authenticated_binding`, and the signed retry in
/// `authenticated_binding.mbt::retry_with_challenge`.
fn build_binding_request(
  transaction_id : @protocol.TransactionId,
  attributes : ArrayView[@protocol.AttributeFrame],
) -> Result[Bytes, @protocol.EncodeError] {
  let message = match
    @protocol.build_binding_request(transaction_id, attributes) {
    Ok(value) => value
    // The request builder only ever fails on encode limits; it has no
    // address to fail on.
    Err(@protocol.EncodeFailed(error)) => return Err(error)
    Err(@protocol.AddressFailed(_)) => return Err(@protocol.MessageTooLarge)
  }
  @protocol.encode_message(message)
}

///|
/// Starts an unauthenticated STUN Binding transaction: allocates a fresh
/// transaction id, builds and encodes the Binding Request, and hands it to
/// the engine. Returns the handle plus the initial effects (encode already
/// done — send + schedule the first retransmission timer).
///
/// `reliability` says whether `destination` is reached over UDP/DTLS
/// (`Unreliable`, the default) or TCP/TLS (`Reliable`); pair `Reliable` with
/// `reliable_transport_policy`.
pub fn start_binding(
  engine : Engine,
  generate_id : TransactionIdSource,
  destination : @protocol.TransportAddress,
  policy : RetransmissionPolicy,
  reliability? : TransportReliability = Unreliable,
) -> Result[(BindingHandle, Array[Effect]), StartBindingError] {
  let transaction_id = generate_id()
  let empty_attributes : Array[@protocol.AttributeFrame] = []
  let encoded = match
    build_binding_request(transaction_id, empty_attributes[:]) {
    Ok(value) => value
    Err(error) => return Err(EncodeFailed(error))
  }
  let request = OutboundRequest::new(
    transaction_id,
    Binding,
    destination,
    encoded,
    policy,
    NoCredential,
    0,
  ).with_transport_reliability(reliability)
  let effects = engine.handle(SendRequested(request))
  if effects.is_empty() {
    Err(DuplicateTransactionId)
  } else {
    Ok((BindingHandle::{ transaction_id, }, effects))
  }
}

///|
/// Decodes inbound bytes, correlates them to a pending transaction
/// (`correlate`), and interprets the result as a Binding response. Any
/// decode or correlation failure is silently dropped, per `correlate`'s
/// contract. A correlated response that fails its integrity check
/// (`verify_response_integrity`) can never complete the transaction: over
/// an unreliable transport it is discarded (and a later timeout becomes
/// `IntegrityViolation`); over a reliable one it ends the transaction with
/// `IntegrityViolation`, as RFC 8489 §9.1.4/§9.2.5 require.
/// Everything is decided on the message's processing view (RFC 8489 §9), so
/// attributes appended after the integrity attribute have no effect, and
/// `EmitSuccess`/`EmitIndication` carry that view. A message carrying a
/// FINGERPRINT that does not verify is dropped before correlation
/// (`fingerprint_acceptable`). Long-term transactions also drop the
/// responses RFC 8489 §9.2.5 says to discard (`long_term_response_ignored`). A verified response carrying
/// unknown comprehension-required attributes fails the transaction
/// (RFC 8489 §6.3.3/§6.3.4), success or error alike, without attempting a
/// challenge retry; "known" means every RFC 8489 attribute type plus those
/// the engine was created with (`Engine::new`).
fn Engine::handle_message_received(
  self : Engine,
  bytes : Bytes,
) -> Array[Effect] {
  let message = match @protocol.decode_message(bytes[:]) {
    // RFC 8489 §9: attributes after the integrity attribute are ignored,
    // so every decision below is taken on the processing view.
    Ok(decoded) => decoded.processing_view()
    Err(_) => return []
  }
  if !fingerprint_acceptable(message, bytes) {
    []
  } else if message.header().message_class() == @protocol.Indication {
    indication_effects(message, self.known_attributes)
  } else {
    match correlate(self.transactions, message) {
      Err(_) => []
      Ok(transaction) =>
        match verify_response_integrity(transaction, message, bytes) {
          Rejected => integrity_rejected(transaction)
          integrity if long_term_response_ignored(
              transaction, message, integrity,
            ) => []
          integrity =>
            match
              message.unknown_comprehension_required(self.known_attributes) {
              [] =>
                binding_response_effects(
                  transaction,
                  message,
                  integrity == Authenticated,
                )
              unknown =>
                fail_transaction(
                  transaction,
                  UnknownComprehensionRequired(unknown),
                )
            }
        }
    }
  }
}

///|
/// A correlated response failed the credential's integrity check (RFC 8489
/// §9.1.4, §9.2.5). Over a reliable transport the transaction ends at once
/// with `IntegrityViolation`. Over an unreliable one the response is
/// discarded as if never received and remembered, so the eventual timeout
/// is reported as `IntegrityViolation` instead.
fn integrity_rejected(transaction : Transaction) -> Array[Effect] {
  match transaction.transport_reliability {
    Reliable => fail_transaction(transaction, IntegrityViolation)
    Unreliable => {
      transaction.integrity_failure_seen = true
      []
    }
  }
}

///|
/// RFC 8489 §6.3, §7: a FINGERPRINT, when present, must verify — a mismatch
/// means the datagram is corrupted or belongs to a multiplexed protocol, so
/// it must not touch any transaction. An absent FINGERPRINT is accepted.
fn fingerprint_acceptable(message : @protocol.Message, bytes : Bytes) -> Bool {
  match message.find_attribute(@protocol.attribute_fingerprint) {
    None => true
    Some(_) => @protocol.verify_fingerprint(bytes[:]) is Ok(_)
  }
}

///|
/// `authenticated` is true when `verify_response_integrity` returned
/// `Authenticated` for this response.
fn binding_response_effects(
  transaction : Transaction,
  message : @protocol.Message,
  authenticated : Bool,
) -> Array[Effect] {
  match message.header().message_class() {
    @protocol.SuccessResponse => {
      let cancel = transaction.cancel_current_timer()
      transaction.state = Completed
      cancel.add([EmitSuccess(transaction.transaction_id, message)])
    }
    @protocol.ErrorResponse =>
      handle_error_response(transaction, message, authenticated)
    _ => []
  }
}

///|
/// Handles a correlated STUN error response. `authenticated_binding.mbt`
/// hooks in here via `maybe_retry_challenge` to turn a 401/438 on a
/// long-term-credential transaction into a signed retry instead of a hard
/// failure; every other case (no credential, non-auth error, exhausted
/// retry budget, malformed challenge) falls through to a plain
/// `EmitProtocolError`.
fn handle_error_response(
  transaction : Transaction,
  message : @protocol.Message,
  authenticated : Bool,
) -> Array[Effect] {
  match maybe_retry_challenge(transaction, message, authenticated) {
    Some(effects) => effects
    None =>
      fail_transaction(
        transaction,
        extract_error_reason(message, authenticated),
      )
  }
}

///|
/// Terminal failure: cancels the pending timer, marks the transaction
/// `Failed`, and reports `reason`.
fn fail_transaction(
  transaction : Transaction,
  reason : ProtocolErrorReason,
) -> Array[Effect] {
  let cancel = transaction.cancel_current_timer()
  transaction.state = Failed
  cancel.add([EmitProtocolError(transaction.transaction_id, reason)])
}

///|
/// `authenticated` says whether `verify_response_integrity` returned
/// `Authenticated`. RFC 8489 §14.8: a 300 "MUST be protected with the
/// MESSAGE-INTEGRITY or MESSAGE-INTEGRITY-SHA256 attribute, and receivers
/// MUST validate" it "before redirecting", so only an authenticated 300 is
/// reported as `TryAlternate`. A 300 reaching here unauthenticated (the
/// transaction holds no key yet) fails the transaction as a plain
/// `ServerError(300)` (§6.3.4). An unsigned 300 on a transaction that does
/// hold a key never gets here: it is `Rejected` and handled by
/// `integrity_rejected` (discarded over UDP, `IntegrityViolation` over
/// TCP/TLS).
fn extract_error_reason(
  message : @protocol.Message,
  authenticated : Bool,
) -> ProtocolErrorReason {
  match find_error_code(message) {
    Some(error_code) if error_code.code() == @protocol.error_try_alternate &&
      authenticated =>
      match extract_alternate_server(message) {
        Ok(alternate) => TryAlternate(alternate)
        Err(_) => MalformedResponse
      }
    Some(error_code) => ServerError(error_code)
    None => MalformedResponse
  }
}

///|
fn find_error_code(message : @protocol.Message) -> @protocol.ErrorCode? {
  match message.find_attribute(@protocol.attribute_error_code) {
    Some(attribute) =>
      match @protocol.decode_error_code(attribute) {
        Ok(value) => Some(value)
        Err(_) => None
      }
    None => None
  }
}

///|
pub(all) enum MappedAddressError {
  MissingMappedAddress
  AddressDecodeFailed(@protocol.AddressError)
} derive(Eq, @debug.Debug)

///|
/// Extracts the mapped endpoint from a Binding success response, preferring
/// `XOR-MAPPED-ADDRESS` and falling back to the legacy `MAPPED-ADDRESS`.
/// Callers pull this from the `Message` carried by `Effect::EmitSuccess`.
///
/// The XOR is undone with the transaction id in `message`'s own header —
/// the id the response was actually sent with (RFC 8489 §14.2). After a
/// challenge retry that is the retry's wire id, not the logical id the
/// effect reports, so `_transaction_id` is accepted for source
/// compatibility but not used; it is a candidate for removal before 1.0.
pub fn extract_mapped_address(
  _transaction_id : @protocol.TransactionId,
  message : @protocol.Message,
) -> Result[@protocol.TransportAddress, MappedAddressError] {
  match message.find_attribute(@protocol.attribute_xor_mapped_address) {
    Some(attribute) =>
      return match
        @protocol.decode_xor_mapped_address(
          attribute.value(),
          message.header().transaction_id(),
        ) {
        Ok(address) => Ok(address)
        Err(error) => Err(AddressDecodeFailed(error))
      }
    None => ()
  }
  match message.find_attribute(@protocol.attribute_mapped_address) {
    Some(attribute) =>
      match @protocol.decode_mapped_address(attribute.value()) {
        Ok(address) => Ok(address)
        Err(error) => Err(AddressDecodeFailed(error))
      }
    None => Err(MissingMappedAddress)
  }
}
