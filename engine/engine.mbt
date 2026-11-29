///|
/// The protocol-independent STUN transaction engine. Owns the set of active
/// transactions and turns `Event`s into `Effect`s; it never touches a
/// socket, a clock, or a source of randomness itself.
pub struct Engine {
  transactions : TransactionMap
}

///|
pub fn Engine::new() -> Engine {
  Engine::{ transactions: TransactionMap::new() }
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
  match self.transactions.insert(transaction) {
    DuplicateRejected => []
    Inserted => start_transmission(transaction)
  }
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
