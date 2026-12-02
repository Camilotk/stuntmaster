///|
/// The protocol-independent STUN transaction engine. Owns the set of active
/// transactions and turns `Event`s into `Effect`s; it never touches a
/// socket, a clock, or a source of randomness itself.
pub struct Engine {
  transactions : TransactionMap
  /// Comprehension-required attribute types this engine understands: RFC
  /// 8489's plus the usage's (RFC 8489 §6.3). A property of the usage the
  /// engine speaks — it also governs indications, which belong to no
  /// transaction — so it lives here rather than in `OutboundRequest`.
  priv known_attributes : Array[UInt32]
  /// Whether the usage requires FINGERPRINT on every message received
  /// (RFC 8489 §7): a response or indication without one is discarded.
  priv require_fingerprint : Bool
}

///|
/// An engine for plain RFC 8489, or — with `additional_known_attributes` —
/// for a usage that adds attribute types (ICE's PRIORITY, TURN's LIFETIME,
/// ...). The extra types are added to RFC 8489's, never instead of them.
///
/// `require_fingerprint` is for a usage that uses the FINGERPRINT
/// mechanism (RFC 8489 §7; ICE does): a received message must carry a
/// FINGERPRINT that verifies. Otherwise one is checked only when present.
pub fn Engine::new(
  additional_known_attributes~ : ArrayView[UInt32] = [],
  require_fingerprint~ : Bool = false,
) -> Engine {
  let known_attributes : Array[UInt32] = []
  for attribute_type in @protocol.rfc8489_attribute_types {
    known_attributes.push(attribute_type)
  }
  for attribute_type in additional_known_attributes {
    known_attributes.push(attribute_type)
  }
  Engine::{
    transactions: TransactionMap::new(),
    known_attributes,
    require_fingerprint,
  }
}

///|
/// Whether this engine requires FINGERPRINT on received messages
/// (`Engine::new(require_fingerprint~)`). A driver that also admits
/// requests itself applies the same rule to them.
pub fn Engine::requires_fingerprint(self : Engine) -> Bool {
  self.require_fingerprint
}

///|
pub fn Engine::transactions(self : Engine) -> TransactionMap {
  self.transactions
}

///|
/// The engine's single entry point: feed in one event, get back the
/// ordered effects it produces. Pure with respect to the outside world —
/// all state changes are confined to this engine's own `TransactionMap`.
pub fn Engine::handle(self : Engine, event : Event) -> Array[Effect] {
  match event {
    SendRequested(request) => self.handle_send_requested(request)
    MessageReceived(bytes) => self.handle_message_received(bytes)
    TimerFired(timer_id) => self.handle_timer_fired(timer_id)
    TransportFailed(transaction_id) =>
      self.handle_transport_failed(transaction_id)
    TransactionCancelled(transaction_id) =>
      self.handle_transaction_cancelled(transaction_id)
  }
}

///|
fn Engine::handle_send_requested(
  self : Engine,
  request : OutboundRequest,
) -> Array[Effect] {
  let transaction = Transaction::new(
    request.transaction_id,
    request.stun_method,
    request.destination,
    request.message,
    request.policy,
    request.credential,
    request.challenge_retry_limit,
  )
  transaction.spare_transaction_ids = request.retry_transaction_ids.copy()
  transaction.stale_nonce_retry_limit = request.stale_nonce_retry_limit
  transaction.transport_reliability = request.transport_reliability
  transaction.request_attributes = own_request_attributes(request)
  if request.long_term_session is Some(session) {
    session.establish(transaction)
  }
  transaction.fingerprint = request.fingerprint ||
    (match @protocol.decode_message(request.message[:]) {
      Ok(message) =>
        message.find_attribute(@protocol.attribute_fingerprint) is Some(_)
      Err(_) => false
    })
  match self.transactions.insert(transaction) {
    DuplicateRejected => []
    Inserted => start_transmission(transaction)
  }
}

///|
/// The request's own attributes, for re-sending it on a challenge retry:
/// those recorded with `OutboundRequest::with_request_attributes`, or —
/// when none were — the ones in the encoded request (its processing view).
/// Engine-owned types (`engine_owned_attribute_types`) are always left out,
/// since the engine adds credentials and FINGERPRINT itself.
fn own_request_attributes(
  request : OutboundRequest,
) -> Array[@protocol.AttributeFrame] {
  let candidates : Array[@protocol.AttributeFrame] = if request.request_attributes.is_empty() {
    match @protocol.decode_message(request.message[:]) {
      Ok(message) => message.processing_view().attributes().iter().to_array()
      Err(_) => []
    }
  } else {
    request.request_attributes
  }
  candidates.filter(fn(attribute) {
    !engine_owned_attribute_types.contains(attribute.attribute_type())
  })
}

///|
fn Engine::handle_transport_failed(
  self : Engine,
  transaction_id : @protocol.TransactionId,
) -> Array[Effect] {
  match self.transactions.find(transaction_id) {
    None => []
    Some(transaction) =>
      if transaction.state != Pending {
        []
      } else {
        let cancel = transaction.cancel_current_timer()
        transaction.state = Failed
        cancel.add([EmitProtocolError(transaction_id, TransportFailure)])
      }
  }
}

///|
fn Engine::handle_transaction_cancelled(
  self : Engine,
  transaction_id : @protocol.TransactionId,
) -> Array[Effect] {
  match self.transactions.find(transaction_id) {
    None => []
    Some(transaction) =>
      if transaction.state != Pending {
        []
      } else {
        let cancel = transaction.cancel_current_timer()
        transaction.state = Cancelled
        cancel
      }
  }
}
