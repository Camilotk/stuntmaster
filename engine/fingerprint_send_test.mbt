///|
fn last_attribute_type(bytes : Bytes) -> UInt32 {
  let attributes = @protocol.decode_message(bytes[:]).unwrap().attributes()
  attributes[attributes.length() - 1].attribute_type()
}

///|
test "requests carry FINGERPRINT when the usage asks for it" {
  let engine = @engine.Engine::new()
  let (_, effects) = @engine.start_transaction(
    engine,
    @engine.sequential_transaction_id_source(0U),
    loopback_destination(),
    @protocol.Binding,
    [],
    @engine.default_retransmission_policy,
    @engine.ShortTermWithUsername("evtj:h6vY", short_term_test_password()),
    fingerprint=true,
  ).unwrap()
  let request = sent_datagram(effects)
  @test.assert_eq(last_attribute_type(request), @protocol.attribute_fingerprint)
  @test.assert_eq(@protocol.verify_fingerprint(request[:]), Ok(()))
  let credential = @protocol.ShortTermCredential::new(
    short_term_test_password()[:],
  )
  @test.assert_eq(
    credential.verify_message_integrity_sha256(request[:]),
    Ok(()),
  )
  // Without the option, no FINGERPRINT.
  let (_, plain) = @engine.start_transaction(
    @engine.Engine::new(),
    @engine.sequential_transaction_id_source(0U),
    loopback_destination(),
    @protocol.Binding,
    [],
    @engine.default_retransmission_policy,
    @engine.NoCredential,
  ).unwrap()
  assert_true(
    @protocol.decode_message(sent_datagram(plain)[:])
    .unwrap()
    .find_attribute(@protocol.attribute_fingerprint)
    is None,
  )
}

///|
test "challenge retries keep FINGERPRINT after the integrity attribute" {
  let engine = @engine.Engine::new()
  let (handle, start) = @engine.start_transaction(
    engine,
    @engine.sequential_transaction_id_source(0U),
    loopback_destination(),
    @protocol.Binding,
    [],
    @engine.default_retransmission_policy,
    @engine.LongTerm("user", "pass"),
    fingerprint=true,
  ).unwrap()
  @test.assert_eq(@protocol.verify_fingerprint(sent_datagram(start)[:]), Ok(()))
  let retry = sent_datagram(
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
  @test.assert_eq(last_attribute_type(retry), @protocol.attribute_fingerprint)
  @test.assert_eq(@protocol.verify_fingerprint(retry[:]), Ok(()))
  let key = @protocol.LongTermCredentialKey::from_credentials(
    "user", "example.org", "pass",
  )
  @test.assert_eq(key.verify_message_integrity(retry[:]), Ok(()))
}

///|
test "a hand-built request with FINGERPRINT keeps it on retries" {
  let engine = @engine.Engine::new()
  let id = fresh_transaction_id(b'\xB1')
  let encoded = @protocol.append_fingerprint(
    @protocol.encode_message(@protocol.build_binding_request(id, []).unwrap()).unwrap()[:],
  ).unwrap()
  ignore(
    engine.handle(
      @engine.SendRequested(
        @engine.OutboundRequest::new(
          id,
          @protocol.Binding,
          loopback_destination(),
          encoded,
          @engine.default_retransmission_policy,
          @engine.LongTerm("user", "pass"),
          1,
        ).with_retry_transaction_ids([fresh_transaction_id(b'\xB2')]),
      ),
    ),
  )
  let retry = sent_datagram(
    engine.handle(
      @engine.MessageReceived(
        build_challenge_response(id, 401U, "example.org", "nonce-1"),
      ),
    ),
  )
  @test.assert_eq(@protocol.verify_fingerprint(retry[:]), Ok(()))
}
