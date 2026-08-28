///|
/// The engine's core entry point is `handle(event) -> Array[Effect]`,
/// exercised here with synthetic events and no real transport.
test "an unknown timer firing produces no effects" {
  let engine = @engine.Engine::new()
  let timer_id = @engine.TimerId::new(fresh_transaction_id(b'\x01'), 1)
  @test.assert_eq(engine.handle(@engine.TimerFired(timer_id)), [])
}

///|
test "a transport failure for an unknown transaction produces no effects" {
  let engine = @engine.Engine::new()
  @test.assert_eq(
    engine.handle(@engine.TransportFailed(fresh_transaction_id(b'\x02'))),
    [],
  )
}

///|
test "cancelling an unknown transaction produces no effects" {
  let engine = @engine.Engine::new()
  @test.assert_eq(
    engine.handle(@engine.TransactionCancelled(fresh_transaction_id(b'\x03'))),
    [],
  )
}

///|
test "malformed inbound bytes produce no effects" {
  let engine = @engine.Engine::new()
  @test.assert_eq(engine.handle(@engine.MessageReceived(b"\x00")), [])
}

///|
test "starting a transaction sends the request and schedules a timer" {
  let engine = @engine.Engine::new()
  let transaction_id = fresh_transaction_id(b'\x04')
  let request = @engine.OutboundRequest::new(
    transaction_id,
    @protocol.Binding,
    loopback_destination(),
    b"request-bytes",
    @engine.default_retransmission_policy,
    @engine.NoCredential,
    0,
  )
  let effects = engine.handle(@engine.SendRequested(request))
  @test.assert_eq(effects.length(), 2)
  @test.assert_eq(
    effects[0],
    @engine.SendDatagram(b"request-bytes", loopback_destination()),
  )
  match effects[1] {
    @engine.ScheduleTimer(timer_id, interval) => {
      @test.assert_eq(timer_id.transaction_id(), transaction_id)
      @test.assert_eq(interval, 500)
    }
    _ => fail("expected a ScheduleTimer effect")
  }
}

///|
test "a transport failure for a pending transaction fails it" {
  let engine = @engine.Engine::new()
  let transaction_id = fresh_transaction_id(b'\x05')
  let request = @engine.OutboundRequest::new(
    transaction_id,
    @protocol.Binding,
    loopback_destination(),
    b"request-bytes",
    @engine.default_retransmission_policy,
    @engine.NoCredential,
    0,
  )
  let _ = engine.handle(@engine.SendRequested(request))
  let effects = engine.handle(@engine.TransportFailed(transaction_id))
  @test.assert_eq(effects.length(), 2)
  assert_true(
    effects[1] is @engine.EmitProtocolError(_, @engine.TransportFailure),
  )
  @test.assert_eq(
    engine.transactions().find(transaction_id).unwrap().state(),
    @engine.Failed,
  )
}
