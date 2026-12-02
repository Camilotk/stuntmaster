///|
/// Why an inbound message was rejected as not correlating to an active
/// request. Every variant leaves `map` and all transactions in it untouched.
#derive(Eq, @debug.Debug)
pub(all) enum CorrelationError {
  UnknownTransaction
  UnexpectedMessageClass
  MethodMismatch
  TransactionNotPending
}

///|
/// Validates that `message` is a legitimate response to a still-pending
/// transaction tracked in `map`: its transaction id must be known, its
/// message class must be a response class, its method must match the
/// original request's, and the transaction must still be `Pending`.
///
/// On any failure, `map` and every transaction in it are left exactly as
/// they were — this never completes, cancels, or otherwise mutates a
/// transaction, matching or not.
pub fn correlate(
  map : TransactionMap,
  message : @protocol.Message,
) -> Result[Transaction, CorrelationError] {
  let transaction = match
    map.find_by_wire_id(message.header().transaction_id()) {
    Some(value) => value
    None => return Err(UnknownTransaction)
  }
  match message.header().message_class() {
    @protocol.SuccessResponse => ()
    @protocol.ErrorResponse => ()
    _ => return Err(UnexpectedMessageClass)
  }
  if message.header().stun_method() != transaction.stun_method {
    return Err(MethodMismatch)
  }
  if transaction.state != Pending {
    return Err(TransactionNotPending)
  }
  Ok(transaction)
}
