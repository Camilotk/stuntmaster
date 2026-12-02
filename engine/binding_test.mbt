///|
/// The full happy path, driven purely through synthetic events — no real
/// transport.
test "binding happy path returns the mapped address" {
  let engine = @engine.Engine::new()
  let generate_id = @engine.sequential_transaction_id_source(0U)
  let (handle, start_effects) = @engine.start_binding(
    engine,
    generate_id,
    loopback_destination(),
    @engine.default_retransmission_policy,
  ).unwrap()
  @test.assert_eq(start_effects.length(), 2)
  let mapped = @protocol.TransportAddress::new(
    @protocol.Ipv4(
      @protocol.Ipv4Address::from_bytes(b"\xC0\x00\x02\x01").unwrap(),
    ),
    @protocol.Port::new(32853U).unwrap(),
  )
  let response = build_success_response(handle.transaction_id(), mapped)
  let effects = engine.handle(@engine.MessageReceived(response))
  @test.assert_eq(effects.length(), 2)
  assert_true(effects[0] is @engine.CancelTimer(_))
  match effects[1] {
    @engine.EmitSuccess(transaction_id, message) => {
      @test.assert_eq(transaction_id, handle.transaction_id())
      @test.assert_eq(
        @engine.extract_mapped_address(transaction_id, message),
        Ok(mapped),
      )
    }
    _ => fail("expected an EmitSuccess effect")
  }
  @test.assert_eq(
    engine.transactions().find(handle.transaction_id()).unwrap().state(),
    @engine.Completed,
  )
}

///|
test "binding error response fails the transaction" {
  let engine = @engine.Engine::new()
  let generate_id = @engine.sequential_transaction_id_source(0U)
  let (handle, _) = @engine.start_binding(
    engine,
    generate_id,
    loopback_destination(),
    @engine.default_retransmission_policy,
  ).unwrap()
  let response = build_error_response(
    handle.transaction_id(),
    400U,
    "Bad Request",
  )
  let effects = engine.handle(@engine.MessageReceived(response))
  @test.assert_eq(effects.length(), 2)
  match effects[1] {
    @engine.EmitProtocolError(
      transaction_id,
      @engine.ServerError(error_code, _),
    ) => {
      @test.assert_eq(transaction_id, handle.transaction_id())
      @test.assert_eq(error_code.code(), 400U)
    }
    _ => fail("expected an EmitProtocolError(ServerError) effect")
  }
  @test.assert_eq(
    engine.transactions().find(handle.transaction_id()).unwrap().state(),
    @engine.Failed,
  )
}

///|
/// The timeout path — no response ever arrives, and the retransmission
/// budget runs out.
test "binding times out when no response ever arrives" {
  let engine = @engine.Engine::new()
  let generate_id = @engine.sequential_transaction_id_source(0U)
  let policy = @engine.RetransmissionPolicy::new(10, 0, 10)
  let (handle, start_effects) = @engine.start_binding(
    engine,
    generate_id,
    loopback_destination(),
    policy,
  ).unwrap()
  let timer_id = schedule_timer_id(start_effects[1])
  let effects = engine.handle(@engine.TimerFired(timer_id))
  @test.assert_eq(effects, [@engine.EmitTimeout(handle.transaction_id())])
  @test.assert_eq(
    engine.transactions().find(handle.transaction_id()).unwrap().state(),
    @engine.Failed,
  )
}

///|
/// A colliding `TransactionIdSource` must not look like success: the caller
/// gets a typed error rather than a `BindingHandle` for a request that was
/// never actually sent.
test "starting a binding with a colliding transaction id fails distinctly" {
  let engine = @engine.Engine::new()
  let fixed_id = fresh_transaction_id(b'\x50')
  let generate_fixed_id = fn() -> @protocol.TransactionId { fixed_id }
  let first = @engine.start_binding(
    engine,
    generate_fixed_id,
    loopback_destination(),
    @engine.default_retransmission_policy,
  ).unwrap()
  @test.assert_eq(first.0.transaction_id(), fixed_id)
  @test.assert_eq(
    @engine.start_binding(
      engine,
      generate_fixed_id,
      loopback_destination(),
      @engine.default_retransmission_policy,
    ),
    Err(@engine.DuplicateTransactionId),
  )
}
