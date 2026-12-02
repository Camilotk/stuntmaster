///|
/// A method this library knows nothing about (TURN's Allocate, 0x003).
let allocate_method : @protocol.Method = @protocol.Unknown(0x003U)

///|
/// REQUESTED-TRANSPORT-like payload (0x0019, UDP): an attribute the usage
/// declares.
let requested_transport : UInt32 = 0x0019U

///|
fn transport_attribute() -> @protocol.AttributeFrame {
  @protocol.AttributeFrame::new(requested_transport, b"\x11\x00\x00\x00").unwrap()
}

///|
fn turn_like_engine() -> @engine.Engine {
  @engine.Engine::new(additional_known_attributes=[requested_transport])
}

///|
fn attribute_types(bytes : Bytes) -> Array[UInt32] {
  @protocol.decode_message(bytes[:])
  .unwrap()
  .attributes()
  .iter()
  .map(fn(frame) { frame.attribute_type() })
  .to_array()
}

///|
test "a non-Binding request goes out with its own method and attributes" {
  let engine = turn_like_engine()
  let (handle, effects) = @engine.start_transaction(
    engine,
    @engine.sequential_transaction_id_source(0U),
    loopback_destination(),
    allocate_method,
    [transport_attribute()],
    @engine.default_retransmission_policy,
    @engine.NoCredential,
  ).unwrap()
  let request = sent_datagram(effects)
  let message = @protocol.decode_message(request[:]).unwrap()
  @test.assert_eq(message.header().stun_method(), allocate_method)
  @test.assert_eq(message.header().message_class(), @protocol.Request)
  @test.assert_eq(attribute_types(request), [requested_transport])
  let done = engine.handle(
    @engine.MessageReceived(
      build_method_success_response(handle.transaction_id(), allocate_method),
    ),
  )
  assert_true(done[1] is @engine.EmitSuccess(_, _))
  // A response for another method does not correlate.
  let other = turn_like_engine()
  let (handle, _) = @engine.start_transaction(
    other,
    @engine.sequential_transaction_id_source(0U),
    loopback_destination(),
    allocate_method,
    [transport_attribute()],
    @engine.default_retransmission_policy,
    @engine.NoCredential,
  ).unwrap()
  @test.assert_eq(
    other.handle(
      @engine.MessageReceived(
        build_method_success_response(
          handle.transaction_id(),
          @protocol.Binding,
        ),
      ),
    ),
    [],
  )
}

///|
test "a 401 retry keeps the request's method and attributes" {
  let engine = turn_like_engine()
  let (handle, _) = @engine.start_transaction(
    engine,
    @engine.sequential_transaction_id_source(0U),
    loopback_destination(),
    allocate_method,
    [transport_attribute()],
    @engine.default_retransmission_policy,
    @engine.LongTerm("user", "pass"),
  ).unwrap()
  let challenge = build_method_challenge_response(
    allocate_method,
    handle.transaction_id(),
    401U,
    "example.org",
    "nonce-1",
  )
  let retry = sent_datagram(engine.handle(@engine.MessageReceived(challenge)))
  let message = @protocol.decode_message(retry[:]).unwrap()
  @test.assert_eq(message.header().stun_method(), allocate_method)
  @test.assert_eq(attribute_types(retry), [
    requested_transport, @protocol.attribute_username, @protocol.attribute_realm,
    @protocol.attribute_nonce, @protocol.attribute_message_integrity,
  ])
  let key = @protocol.LongTermCredentialKey::from_credentials(
    "user", "example.org", "pass",
  )
  @test.assert_eq(key.verify_message_integrity(retry[:]), Ok(()))
}

///|
test "a short-term request carries its attributes, then USERNAME and integrity" {
  let engine = turn_like_engine()
  let (_, effects) = @engine.start_transaction(
    engine,
    @engine.sequential_transaction_id_source(0U),
    loopback_destination(),
    allocate_method,
    [transport_attribute()],
    @engine.default_retransmission_policy,
    @engine.ShortTermWithUsername("evtj:h6vY", short_term_test_password()),
  ).unwrap()
  let request = sent_datagram(effects)
  @test.assert_eq(attribute_types(request), [
    requested_transport, @protocol.attribute_username, @protocol.attribute_message_integrity,
    @protocol.attribute_message_integrity_sha256,
  ])
  let credential = @protocol.ShortTermCredential::new(
    short_term_test_password()[:],
  )
  @test.assert_eq(
    credential.verify_message_integrity_sha256(request[:]),
    Ok(()),
  )
}

///|
test "credential and fingerprint attributes are reserved for the engine" {
  for
    reserved in [
      @protocol.attribute_username, @protocol.attribute_userhash, @protocol.attribute_realm,
      @protocol.attribute_nonce, @protocol.attribute_password_algorithm, @protocol.attribute_password_algorithms,
      @protocol.attribute_message_integrity, @protocol.attribute_message_integrity_sha256,
      @protocol.attribute_fingerprint,
    ] {
    let engine = @engine.Engine::new()
    @test.assert_eq(
      @engine.start_transaction(
        engine,
        @engine.sequential_transaction_id_source(0U),
        loopback_destination(),
        allocate_method,
        [@protocol.AttributeFrame::new(reserved, b"\x00\x00\x00\x00").unwrap()],
        @engine.default_retransmission_policy,
        @engine.NoCredential,
      ),
      Err(@engine.ReservedAttribute(reserved)),
    )
    @test.assert_eq(engine.transactions().length(), 0)
  }
}

///|
test "an indication of any method can be sent" {
  let effects = @engine.send_indication(
    @engine.sequential_transaction_id_source(3U),
    loopback_destination(),
    @protocol.Unknown(0x006U),
    [transport_attribute()],
  ).unwrap()
  @test.assert_eq(effects.length(), 1)
  let message = @protocol.decode_message(sent_datagram(effects)[:]).unwrap()
  @test.assert_eq(message.header().stun_method(), @protocol.Unknown(0x006U))
  @test.assert_eq(message.header().message_class(), @protocol.Indication)
}

///|
test "Binding written as Unknown(1) still correlates" {
  // The wire codec canonicalises method 1 to Binding; the transaction must
  // store the same canonical form or every response is a method mismatch.
  let engine = @engine.Engine::new()
  let (handle, _) = @engine.start_transaction(
    engine,
    @engine.sequential_transaction_id_source(0U),
    loopback_destination(),
    @protocol.Unknown(1U),
    [],
    @engine.default_retransmission_policy,
    @engine.NoCredential,
  ).unwrap()
  let done = engine.handle(
    @engine.MessageReceived(
      build_success_response(handle.transaction_id(), loopback_destination()),
    ),
  )
  assert_true(done[1] is @engine.EmitSuccess(_, _))
}

///|
test "a hand-built request keeps its own attributes on a challenge retry" {
  // Built with OutboundRequest::new only: the engine takes the request's own
  // attributes from the encoded request, minus the ones it owns.
  let engine = turn_like_engine()
  let id = fresh_transaction_id(b'\xA1')
  let encoded = @protocol.encode_message(
    @protocol.Message::new(allocate_method, @protocol.Request, id, [
      transport_attribute(),
    ]).unwrap(),
  ).unwrap()
  ignore(
    engine.handle(
      @engine.SendRequested(
        @engine.OutboundRequest::new(
          id,
          allocate_method,
          loopback_destination(),
          encoded,
          @engine.default_retransmission_policy,
          @engine.LongTerm("user", "pass"),
          1,
        ).with_retry_transaction_ids([fresh_transaction_id(b'\xA2')]),
      ),
    ),
  )
  let retry = sent_datagram(
    engine.handle(
      @engine.MessageReceived(
        build_method_challenge_response(
          allocate_method, id, 401U, "example.org", "nonce-1",
        ),
      ),
    ),
  )
  @test.assert_eq(attribute_types(retry)[0], requested_transport)
}

///|
test "engine-owned attributes given to with_request_attributes are left out" {
  let engine = turn_like_engine()
  let id = fresh_transaction_id(b'\xA3')
  ignore(
    engine.handle(
      @engine.SendRequested(
        @engine.OutboundRequest::new(
          id,
          allocate_method,
          loopback_destination(),
          @protocol.encode_message(
            @protocol.Message::new(allocate_method, @protocol.Request, id, []).unwrap(),
          ).unwrap(),
          @engine.default_retransmission_policy,
          @engine.LongTerm("user", "pass"),
          1,
        )
        .with_request_attributes([
          transport_attribute(),
          @protocol.AttributeFrame::new(
            @protocol.attribute_fingerprint, b"\x00\x00\x00\x00",
          ).unwrap(),
        ])
        .with_retry_transaction_ids([fresh_transaction_id(b'\xA4')]),
      ),
    ),
  )
  let retry = sent_datagram(
    engine.handle(
      @engine.MessageReceived(
        build_method_challenge_response(
          allocate_method, id, 401U, "example.org", "nonce-1",
        ),
      ),
    ),
  )
  // Retried properly (FINGERPRINT dropped, so signing succeeds).
  @test.assert_eq(attribute_types(retry), [
    requested_transport, @protocol.attribute_username, @protocol.attribute_realm,
    @protocol.attribute_nonce, @protocol.attribute_message_integrity,
  ])
}
