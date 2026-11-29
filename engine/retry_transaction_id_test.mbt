///|
fn start_long_term_binding(
  engine : @engine.Engine,
) -> (@engine.BindingHandle, Array[@engine.Effect]) {
  @engine.start_authenticated_binding(
    engine,
    @engine.sequential_transaction_id_source(0U),
    loopback_destination(),
    @engine.default_retransmission_policy,
    @engine.LongTerm("user", "pass"),
  ).unwrap()
}

///|
fn long_term_test_key() -> @protocol.LongTermCredentialKey {
  @protocol.LongTermCredentialKey::from_credentials(
    "user", "example.org", "pass",
  )
}

///|
test "a challenge retry goes out with a fresh transaction id" {
  let engine = @engine.Engine::new()
  let (handle, start) = start_long_term_binding(engine)
  let first_id = sent_transaction_id(start)
  @test.assert_eq(first_id, handle.transaction_id())
  let retry_effects = engine.handle(
    @engine.MessageReceived(
      build_challenge_response(first_id, 401U, "example.org", "nonce-1"),
    ),
  )
  let retry_id = sent_transaction_id(retry_effects)
  // RFC 8489 §5: a new request needs a new transaction id. The sequential
  // source handed out the first id for the request and the next one was
  // drawn up front for the retry.
  assert_true(retry_id != first_id)
  @test.assert_eq(retry_id, @engine.sequential_transaction_id_source(1U)())
  // The handle and the transaction's logical id stay the same.
  let transaction = engine.transactions().find(handle.transaction_id()).unwrap()
  @test.assert_eq(transaction.transaction_id(), handle.transaction_id())
  @test.assert_eq(transaction.wire_transaction_id(), retry_id)
  // Effects report the logical id, timers included.
  for effect in retry_effects {
    match effect {
      @engine.ScheduleTimer(timer_id, _) | @engine.CancelTimer(timer_id) =>
        @test.assert_eq(timer_id.transaction_id(), handle.transaction_id())
      _ => ()
    }
  }
}

///|
test "the retried transaction completes on the new id and ignores the old one" {
  let engine = @engine.Engine::new()
  let (handle, _) = start_long_term_binding(engine)
  let retry_id = sent_transaction_id(
    engine.handle(
      @engine.MessageReceived(
        build_challenge_response(
          handle.transaction_id(),
          401U,
          "example.org",
          "nonce-1",
        ),
      ),
    ),
  )
  // A signed success on the retired id no longer correlates.
  let stale = build_signed_success_response(
    handle.transaction_id(),
    loopback_destination(),
    long_term_test_key(),
  )
  @test.assert_eq(engine.handle(@engine.MessageReceived(stale)), [])
  // IPv6 makes the XOR depend on the transaction id: extraction must use the
  // id the response was actually sent with, even though the effect reports
  // the logical id.
  let ipv6 = @protocol.TransportAddress::new(
    @protocol.Ipv6(
      @protocol.Ipv6Address::from_bytes(
        b"\x20\x01\x0D\xB8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x09",
      ).unwrap(),
    ),
    @protocol.Port::new(40000U).unwrap(),
  )
  let effects = engine.handle(
    @engine.MessageReceived(
      build_signed_success_response(retry_id, ipv6, long_term_test_key()),
    ),
  )
  @test.assert_eq(effects.length(), 2)
  match effects[1] {
    @engine.EmitSuccess(transaction_id, message) => {
      @test.assert_eq(transaction_id, handle.transaction_id())
      @test.assert_eq(
        @engine.extract_mapped_address(transaction_id, message),
        Ok(ipv6),
      )
    }
    _ => fail("expected EmitSuccess")
  }
}

///|
test "without a spare transaction id a 401 ends the transaction instead of reusing the id" {
  // A request built with `OutboundRequest::new` alone has no retry ids. The
  // original id must never be reused (RFC 8489 §5), so the challenge cannot
  // be answered: the transaction ends exactly as when its retry budget is
  // spent.
  let engine = @engine.Engine::new()
  let id = fresh_transaction_id(b'\x61')
  let request = @engine.OutboundRequest::new(
    id,
    @protocol.Binding,
    loopback_destination(),
    @protocol.encode_message(@protocol.build_binding_request(id, []).unwrap()).unwrap(),
    @engine.default_retransmission_policy,
    @engine.LongTerm("user", "pass"),
    1,
  )
  ignore(engine.handle(@engine.SendRequested(request)))
  let effects = engine.handle(
    @engine.MessageReceived(
      build_challenge_response(id, 401U, "example.org", "nonce-1"),
    ),
  )
  @test.assert_eq(effects.length(), 2)
  @test.assert_eq(
    effects[1],
    @engine.EmitProtocolError(id, @engine.AuthenticationFailed),
  )
}

///|
test "a transaction whose spare id is already in use is rejected" {
  let engine = @engine.Engine::new()
  let busy = fresh_transaction_id(b'\x62')
  ignore(
    engine.handle(
      @engine.SendRequested(
        @engine.OutboundRequest::new(
          busy,
          @protocol.Binding,
          loopback_destination(),
          b"request",
          @engine.default_retransmission_policy,
          @engine.NoCredential,
          0,
        ),
      ),
    ),
  )
  let colliding = @engine.OutboundRequest::new(
    fresh_transaction_id(b'\x63'),
    @protocol.Binding,
    loopback_destination(),
    b"request",
    @engine.default_retransmission_policy,
    @engine.LongTerm("user", "pass"),
    1,
  ).with_retry_transaction_ids([busy])
  @test.assert_eq(engine.handle(@engine.SendRequested(colliding)), [])
  @test.assert_eq(engine.transactions().length(), 1)
}

///|
fn long_term_request_with_spares(
  id : @protocol.TransactionId,
  spares : Array[@protocol.TransactionId],
) -> @engine.OutboundRequest {
  @engine.OutboundRequest::new(
    id,
    @protocol.Binding,
    loopback_destination(),
    @protocol.encode_message(@protocol.build_binding_request(id, []).unwrap()).unwrap(),
    @engine.default_retransmission_policy,
    @engine.LongTerm("user", "pass"),
    spares.length(),
  ).with_retry_transaction_ids(spares)
}

///|
test "spare ids must differ from each other and from the request's own id" {
  let engine = @engine.Engine::new()
  let id = fresh_transaction_id(b'\x64')
  let other = fresh_transaction_id(b'\x65')
  for spares in [[id], [other, other]] {
    @test.assert_eq(
      engine.handle(
        @engine.SendRequested(long_term_request_with_spares(id, spares)),
      ),
      [],
    )
  }
  @test.assert_eq(engine.transactions().length(), 0)
}

///|
test "a retired wire id stays reserved" {
  let engine = @engine.Engine::new()
  let first = fresh_transaction_id(b'\x66')
  let spare_1 = fresh_transaction_id(b'\x67')
  let spare_2 = fresh_transaction_id(b'\x68')
  ignore(
    engine.handle(
      @engine.SendRequested(
        long_term_request_with_spares(first, [spare_1, spare_2]),
      ),
    ),
  )
  // Retry once (wire id -> spare_1), then once more on a signed 438
  // (wire id -> spare_2), retiring spare_1.
  ignore(
    engine.handle(
      @engine.MessageReceived(
        build_challenge_response(first, 401U, "example.org", "nonce-1"),
      ),
    ),
  )
  let key = @protocol.LongTermCredentialKey::from_credentials(
    "user", "example.org", "pass",
  )
  let second = engine.handle(
    @engine.MessageReceived(
      build_signed_challenge_response(
        spare_1, 438U, "example.org", "nonce-2", key,
      ),
    ),
  )
  @test.assert_eq(sent_transaction_id(second), spare_2)
  // A new transaction on the retired spare_1 is refused, so a late response
  // to the old request can never correlate to it.
  @test.assert_eq(
    engine.handle(
      @engine.SendRequested(long_term_request_with_spares(spare_1, [])),
    ),
    [],
  )
}
