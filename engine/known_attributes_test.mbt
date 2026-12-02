///|
let ice_priority : UInt32 = 0x0024U

///|
fn success_with_priority(id : @protocol.TransactionId) -> Bytes {
  @protocol.encode_message(
    @protocol.Message::new(@protocol.Binding, @protocol.SuccessResponse, id, [
      @protocol.encode_xor_mapped_address_attribute(loopback_destination(), id).unwrap(),
      @protocol.AttributeFrame::new(ice_priority, b"\x6E\x00\x01\xFF").unwrap(),
    ]).unwrap(),
  ).unwrap()
}

///|
fn binding_on(engine : @engine.Engine) -> @protocol.TransactionId {
  let (handle, _) = @engine.start_binding(
    engine,
    @engine.sequential_transaction_id_source(0U),
    loopback_destination(),
    @engine.default_retransmission_policy,
  ).unwrap()
  handle.transaction_id()
}

///|
test "an attribute the usage declares is not unknown" {
  let plain = @engine.Engine::new()
  let id = binding_on(plain)
  @test.assert_eq(
    plain.handle(@engine.MessageReceived(success_with_priority(id)))[1],
    @engine.EmitProtocolError(
      id,
      @engine.UnknownComprehensionRequired([ice_priority]),
    ),
  )
  let ice = @engine.Engine::new(additional_known_attributes=[ice_priority])
  let id = binding_on(ice)
  assert_true(
    ice.handle(@engine.MessageReceived(success_with_priority(id)))[1]
    is @engine.EmitSuccess(_, _),
  )
}

///|
test "declared attributes also apply to indications" {
  let indication = @protocol.encode_message(
    @protocol.build_binding_indication(fresh_transaction_id(b'\x91'), [
      @protocol.AttributeFrame::new(ice_priority, b"\x00\x00\x00\x01").unwrap(),
    ]).unwrap(),
  ).unwrap()
  @test.assert_eq(
    @engine.Engine::new().handle(@engine.MessageReceived(indication)),
    [],
  )
  assert_true(
    @engine.Engine::new(additional_known_attributes=[ice_priority]).handle(
      @engine.MessageReceived(indication),
    )
    is [@engine.EmitIndication(_)],
  )
}

///|
test "the RFC 3489 legacy set lets classic servers' responses through" {
  // RFC 5389 §12.1: CHANGED-ADDRESS (0x0005) may appear in an RFC 3489
  // server's Binding response.
  let engine = @engine.Engine::new(
    additional_known_attributes=@protocol.rfc3489_legacy_response_attribute_types[:],
  )
  let id = binding_on(engine)
  let response = @protocol.encode_message(
    @protocol.Message::new(@protocol.Binding, @protocol.SuccessResponse, id, [
      @protocol.encode_mapped_address_attribute(loopback_destination()).unwrap(),
      @protocol.AttributeFrame::new(
        0x0005U,
        @protocol.encode_mapped_address(loopback_destination()).unwrap()[:],
      ).unwrap(),
    ]).unwrap(),
  ).unwrap()
  assert_true(
    engine.handle(@engine.MessageReceived(response))[1]
    is @engine.EmitSuccess(_, _),
  )
}
