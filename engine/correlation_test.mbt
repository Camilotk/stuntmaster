///|
test "correlate: unknown transaction id" {
  let map = @engine.TransactionMap::new()
  let message = @protocol.Message::new(
    @protocol.Binding,
    @protocol.SuccessResponse,
    fresh_transaction_id(b'\x20'),
    no_attributes(),
  ).unwrap()
  assert_true(
    @engine.correlate(map, message) is Err(@engine.UnknownTransaction),
  )
}

///|
test "correlate: wrong transaction id does not touch the tracked transaction" {
  let map = @engine.TransactionMap::new()
  let tracked = sample_transaction(b'\x21')
  let _ = map.insert(tracked)
  let message = @protocol.Message::new(
    @protocol.Binding,
    @protocol.SuccessResponse,
    fresh_transaction_id(b'\x22'),
    no_attributes(),
  ).unwrap()
  assert_true(
    @engine.correlate(map, message) is Err(@engine.UnknownTransaction),
  )
  @test.assert_eq(
    map.find(tracked.transaction_id()).unwrap().state(),
    @engine.Pending,
  )
}

///|
test "correlate: mismatched method is rejected" {
  let map = @engine.TransactionMap::new()
  let tracked = sample_transaction(b'\x23')
  let _ = map.insert(tracked)
  let message = @protocol.Message::new(
    @protocol.Unknown(5U),
    @protocol.SuccessResponse,
    tracked.transaction_id(),
    no_attributes(),
  ).unwrap()
  assert_true(@engine.correlate(map, message) is Err(@engine.MethodMismatch))
  @test.assert_eq(
    map.find(tracked.transaction_id()).unwrap().state(),
    @engine.Pending,
  )
}

///|
test "correlate: a request-class message does not correlate" {
  let map = @engine.TransactionMap::new()
  let tracked = sample_transaction(b'\x24')
  let _ = map.insert(tracked)
  let message = @protocol.Message::new(
    @protocol.Binding,
    @protocol.Request,
    tracked.transaction_id(),
    no_attributes(),
  ).unwrap()
  assert_true(
    @engine.correlate(map, message) is Err(@engine.UnexpectedMessageClass),
  )
}

///|
test "correlate: a response to an already-completed transaction is rejected" {
  let engine = @engine.Engine::new()
  let transaction_id = fresh_transaction_id(b'\x25')
  let start = @engine.OutboundRequest::new(
    transaction_id,
    @protocol.Binding,
    loopback_destination(),
    b"request",
    @engine.default_retransmission_policy,
    @engine.NoCredential,
    0,
  )
  let _ = engine.handle(@engine.SendRequested(start))
  let address = loopback_destination()
  let _ = engine.handle(
    @engine.MessageReceived(build_success_response(transaction_id, address)),
  )
  @test.assert_eq(
    engine.transactions().find(transaction_id).unwrap().state(),
    @engine.Completed,
  )
  let second_response = @protocol.decode_message(
    build_success_response(transaction_id, address)[:],
  ).unwrap()
  assert_true(
    @engine.correlate(engine.transactions(), second_response)
    is Err(@engine.TransactionNotPending),
  )
}
