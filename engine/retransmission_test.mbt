///|
fn schedule_timer_id(effect : @engine.Effect) -> @engine.TimerId raise {
  match effect {
    @engine.ScheduleTimer(timer_id, _) => timer_id
    _ => fail("expected a ScheduleTimer effect")
  }
}

///|
fn schedule_interval(effect : @engine.Effect) -> Int32 raise {
  match effect {
    @engine.ScheduleTimer(_, interval) => interval
    _ => fail("expected a ScheduleTimer effect")
  }
}

///|
/// The full retransmission sequence from first send through final timeout,
/// verifying the exact effect sequence and intervals against
/// RFC 8489's default schedule (500, 1000, 2000, 4000, 8000, 16000, then an
/// 8000ms final quiet period — 39.5s total, matching the RFC's own example).
test "full retransmission sequence through final timeout" {
  let engine = @engine.Engine::new()
  let transaction_id = fresh_transaction_id(b'\x30')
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
  @test.assert_eq(start_effects.length(), 2)
  @test.assert_eq(
    start_effects[0],
    @engine.SendDatagram(b"request", loopback_destination()),
  )
  @test.assert_eq(schedule_interval(start_effects[1]), 500)
  let expected_intervals = [1000, 2000, 4000, 8000, 16000, 8000]
  let mut timer_id = schedule_timer_id(start_effects[1])
  for expected_interval in expected_intervals {
    let effects = engine.handle(@engine.TimerFired(timer_id))
    @test.assert_eq(effects.length(), 2)
    @test.assert_eq(
      effects[0],
      @engine.SendDatagram(b"request", loopback_destination()),
    )
    @test.assert_eq(schedule_interval(effects[1]), expected_interval)
    timer_id = schedule_timer_id(effects[1])
  }
  let final_effects = engine.handle(@engine.TimerFired(timer_id))
  @test.assert_eq(final_effects, [@engine.EmitTimeout(transaction_id)])
  @test.assert_eq(
    engine.transactions().find(transaction_id).unwrap().state(),
    @engine.Failed,
  )
}

///|
test "a fast test policy times out after its own retransmit budget" {
  let engine = @engine.Engine::new()
  let transaction_id = fresh_transaction_id(b'\x31')
  let policy = @engine.RetransmissionPolicy::new(10, 1, 20)
  let request = @engine.OutboundRequest::new(
    transaction_id,
    @protocol.Binding,
    loopback_destination(),
    b"request",
    policy,
    @engine.NoCredential,
    0,
  )
  let start_effects = engine.handle(@engine.SendRequested(request))
  @test.assert_eq(schedule_interval(start_effects[1]), 10)
  let retransmit_effects = engine.handle(
    @engine.TimerFired(schedule_timer_id(start_effects[1])),
  )
  @test.assert_eq(retransmit_effects.length(), 2)
  @test.assert_eq(schedule_interval(retransmit_effects[1]), 20)
  let timeout_effects = engine.handle(
    @engine.TimerFired(schedule_timer_id(retransmit_effects[1])),
  )
  @test.assert_eq(timeout_effects, [@engine.EmitTimeout(transaction_id)])
}

///|
test "reliable transport policy sends once and times out after Ti" {
  let engine = @engine.Engine::new()
  let transaction_id = fresh_transaction_id(b'\x31')
  let request = @engine.OutboundRequest::new(
    transaction_id,
    @protocol.Binding,
    loopback_destination(),
    b"request",
    @engine.reliable_transport_policy,
    @engine.NoCredential,
    0,
  )
  let start_effects = engine.handle(@engine.SendRequested(request))
  @test.assert_eq(start_effects.length(), 2)
  @test.assert_eq(
    start_effects[0],
    @engine.SendDatagram(b"request", loopback_destination()),
  )
  @test.assert_eq(schedule_interval(start_effects[1]), 39500)
  let final_effects = engine.handle(
    @engine.TimerFired(schedule_timer_id(start_effects[1])),
  )
  @test.assert_eq(final_effects, [@engine.EmitTimeout(transaction_id)])
  @test.assert_eq(
    engine.transactions().find(transaction_id).unwrap().state(),
    @engine.Failed,
  )
}
