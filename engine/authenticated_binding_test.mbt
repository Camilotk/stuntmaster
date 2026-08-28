///|
/// A `401` challenge is answered with a signed retry that then succeeds.
test "long-term credential challenge is retried and then succeeds" {
  let engine = @engine.Engine::new()
  let generate_id = @engine.sequential_transaction_id_source(0U)
  let credential = @engine.LongTerm("user", "pass")
  let (handle, start_effects) = @engine.start_authenticated_binding(
    engine,
    generate_id,
    loopback_destination(),
    @engine.default_retransmission_policy,
    credential,
  ).unwrap()
  @test.assert_eq(start_effects.length(), 2)
  let challenge = build_challenge_response(
    handle.transaction_id(),
    401U,
    "example.org",
    "abcd1234",
  )
  let challenge_effects = engine.handle(@engine.MessageReceived(challenge))

  // Cancel the old timer, send the signed retry, schedule a new timer.
  @test.assert_eq(challenge_effects.length(), 3)
  assert_true(challenge_effects[0] is @engine.CancelTimer(_))
  assert_true(challenge_effects[1] is @engine.SendDatagram(_, _))
  assert_true(challenge_effects[2] is @engine.ScheduleTimer(_, _))
  @test.assert_eq(
    engine.transactions().find(handle.transaction_id()).unwrap().state(),
    @engine.Pending,
  )
  let mapped = @protocol.TransportAddress::new(
    @protocol.Ipv4(
      @protocol.Ipv4Address::from_bytes(b"\xC0\x00\x02\x01").unwrap(),
    ),
    @protocol.Port::new(32853U).unwrap(),
  )
  let key = @protocol.LongTermCredentialKey::from_credentials(
    "user", "example.org", "pass",
  )
  let success = build_signed_success_response(
    handle.transaction_id(),
    mapped,
    key,
  )
  let success_effects = engine.handle(@engine.MessageReceived(success))
  @test.assert_eq(success_effects.length(), 2)
  match success_effects[1] {
    @engine.EmitSuccess(transaction_id, message) =>
      @test.assert_eq(
        @engine.extract_mapped_address(transaction_id, message),
        Ok(mapped),
      )
    _ => fail("expected an EmitSuccess effect")
  }
  @test.assert_eq(
    engine.transactions().find(handle.transaction_id()).unwrap().state(),
    @engine.Completed,
  )
}

///|
/// A response's `MESSAGE-INTEGRITY` is verified once a challenge has
/// established a key: an unsigned success — indistinguishable from a
/// forged one — must not be able to complete the transaction.
test "an unsigned response after a key is established is silently dropped" {
  let engine = @engine.Engine::new()
  let generate_id = @engine.sequential_transaction_id_source(0U)
  let credential = @engine.LongTerm("user", "pass")
  let (handle, _) = @engine.start_authenticated_binding(
    engine,
    generate_id,
    loopback_destination(),
    @engine.default_retransmission_policy,
    credential,
  ).unwrap()
  let challenge = build_challenge_response(
    handle.transaction_id(),
    401U,
    "example.org",
    "abcd1234",
  )
  let _ = engine.handle(@engine.MessageReceived(challenge))
  let mapped = @protocol.TransportAddress::new(
    @protocol.Ipv4(
      @protocol.Ipv4Address::from_bytes(b"\xC0\x00\x02\x01").unwrap(),
    ),
    @protocol.Port::new(32853U).unwrap(),
  )
  let unsigned_success = build_success_response(handle.transaction_id(), mapped)
  @test.assert_eq(engine.handle(@engine.MessageReceived(unsigned_success)), [])
  @test.assert_eq(
    engine.transactions().find(handle.transaction_id()).unwrap().state(),
    @engine.Pending,
  )
}

///|
/// A `ShortTerm` credential's key is known from the start, so even the
/// first response must be signed to be accepted.
test "an unsigned response is dropped for a short-term-credentialed transaction" {
  let engine = @engine.Engine::new()
  let generate_id = @engine.sequential_transaction_id_source(0U)
  let credential = @engine.ShortTerm(b"secret-password")
  let (handle, _) = @engine.start_authenticated_binding(
    engine,
    generate_id,
    loopback_destination(),
    @engine.default_retransmission_policy,
    credential,
  ).unwrap()
  let unsigned = build_error_response(
    handle.transaction_id(),
    400U,
    "Bad Request",
  )
  @test.assert_eq(engine.handle(@engine.MessageReceived(unsigned)), [])
  @test.assert_eq(
    engine.transactions().find(handle.transaction_id()).unwrap().state(),
    @engine.Pending,
  )
}

///|
/// A repeated stale-nonce challenge must terminate with a hard
/// authentication-failure effect instead of retrying forever.
test "a repeated stale-nonce challenge terminates with an authentication error" {
  let engine = @engine.Engine::new()
  let generate_id = @engine.sequential_transaction_id_source(0U)
  let credential = @engine.LongTerm("user", "pass")
  let (handle, _) = @engine.start_authenticated_binding(
    engine,
    generate_id,
    loopback_destination(),
    @engine.default_retransmission_policy,
    credential,
  ).unwrap()
  let first_challenge = build_challenge_response(
    handle.transaction_id(),
    401U,
    "example.org",
    "nonce-1",
  )
  let first_effects = engine.handle(@engine.MessageReceived(first_challenge))
  @test.assert_eq(first_effects.length(), 3)
  let key = @protocol.LongTermCredentialKey::from_credentials(
    "user", "example.org", "pass",
  )
  let second_challenge = build_signed_challenge_response(
    handle.transaction_id(),
    438U,
    "example.org",
    "nonce-2",
    key,
  )
  let second_effects = engine.handle(@engine.MessageReceived(second_challenge))
  @test.assert_eq(second_effects.length(), 2)
  assert_true(second_effects[0] is @engine.CancelTimer(_))
  @test.assert_eq(
    second_effects[1],
    @engine.EmitProtocolError(
      handle.transaction_id(),
      @engine.AuthenticationFailed,
    ),
  )
  @test.assert_eq(
    engine.transactions().find(handle.transaction_id()).unwrap().state(),
    @engine.Failed,
  )
}

///|
test "short-term credentials attach message integrity up front" {
  let engine = @engine.Engine::new()
  let generate_id = @engine.sequential_transaction_id_source(0U)
  let credential = @engine.ShortTerm(b"secret-password")
  let (_, start_effects) = @engine.start_authenticated_binding(
    engine,
    generate_id,
    loopback_destination(),
    @engine.default_retransmission_policy,
    credential,
  ).unwrap()
  match start_effects[0] {
    @engine.SendDatagram(bytes, _) => {
      let message = @protocol.decode_message(bytes[:]).unwrap()
      let short_term_credential = @protocol.ShortTermCredential::new(
        b"secret-password"[:],
      )
      @test.assert_eq(
        short_term_credential.verify_message_integrity(bytes[:]),
        Ok(()),
      )
      assert_true(message.attributes().length() > 0)
    }
    _ => fail("expected a SendDatagram effect")
  }
}
