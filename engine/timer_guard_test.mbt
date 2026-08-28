///|
/// A response arriving before a scheduled retransmission timer fires must
/// leave that late timer event a no-op, while a fresh timer for
/// the transaction's *current* generation still works normally.
test "a response received before a scheduled timer fires makes that timer stale" {
  let engine = @engine.Engine::new()
  let transaction_id = fresh_transaction_id(b'\x40')
  let request = @engine.OutboundRequest::new(
    transaction_id,
    @protocol.Binding,
    loopback_destination(),
    b"request",
    @engine.default_retransmission_policy,
    @engine.NoCredential,
    0,
  )
  let start_effects = engine.handle(@engine.SendRequested(request))
  let stale_timer_id = schedule_timer_id(start_effects[1])
  let address = loopback_destination()
  let response_effects = engine.handle(
    @engine.MessageReceived(build_success_response(transaction_id, address)),
  )
  assert_true(
    response_effects.length() == 2 &&
    response_effects[0] is @engine.CancelTimer(_),
  )
  @test.assert_eq(
    engine.transactions().find(transaction_id).unwrap().state(),
    @engine.Completed,
  )

  // The pre-completion timer is now stale: firing it must be a no-op and
  // must not disturb the already-`Completed` transaction.
  @test.assert_eq(engine.handle(@engine.TimerFired(stale_timer_id)), [])
  @test.assert_eq(
    engine.transactions().find(transaction_id).unwrap().state(),
    @engine.Completed,
  )
}

///|
test "a timer at the current generation still fires normally" {
  let engine = @engine.Engine::new()
  let transaction_id = fresh_transaction_id(b'\x41')
  let request = @engine.OutboundRequest::new(
    transaction_id,
    @protocol.Binding,
    loopback_destination(),
    b"request",
    @engine.default_retransmission_policy,
    @engine.NoCredential,
    0,
  )
  let start_effects = engine.handle(@engine.SendRequested(request))
  let current_timer_id = schedule_timer_id(start_effects[1])
  let effects = engine.handle(@engine.TimerFired(current_timer_id))
  @test.assert_eq(effects.length(), 2)
  @test.assert_eq(
    effects[0],
    @engine.SendDatagram(b"request", loopback_destination()),
  )
}
