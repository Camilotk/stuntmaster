///|
fn response_with_extra(
  transaction_id : @protocol.TransactionId,
  message_class : @protocol.MessageClass,
  extra : Array[@protocol.AttributeFrame],
) -> Bytes {
  let mapped = @protocol.TransportAddress::new(
    @protocol.Ipv4(
      @protocol.Ipv4Address::from_bytes(b"\xC0\x00\x02\x01").unwrap(),
    ),
    @protocol.Port::new(32853U).unwrap(),
  )
  let attributes : Array[@protocol.AttributeFrame] = match message_class {
    @protocol.SuccessResponse =>
      [
        @protocol.encode_xor_mapped_address_attribute(mapped, transaction_id).unwrap(),
      ]
    _ =>
      [
        @protocol.encode_error_code(
          @protocol.ErrorCode::standard(@protocol.error_bad_request).unwrap(),
        ).unwrap(),
      ]
  }
  let message = @protocol.Message::new(
    @protocol.Binding,
    message_class,
    transaction_id,
    attributes.add(extra)[:],
  ).unwrap()
  @protocol.encode_message(message).unwrap()
}

///|
fn opaque_frame(attribute_type : UInt32) -> @protocol.AttributeFrame {
  @protocol.AttributeFrame::new(attribute_type, b"\x00\x00\x00\x00").unwrap()
}

///|
fn start_unknown_attribute_binding(
  engine : @engine.Engine,
) -> @protocol.TransactionId {
  let (handle, _) = @engine.start_binding(
    engine,
    @engine.sequential_transaction_id_source(0U),
    loopback_destination(),
    @engine.default_retransmission_policy,
  ).unwrap()
  handle.transaction_id()
}

///|
test "success response with unknown comprehension-required attributes fails" {
  let engine = @engine.Engine::new()
  let id = start_unknown_attribute_binding(engine)
  let response = response_with_extra(id, @protocol.SuccessResponse, [
    opaque_frame(0x7FFEU),
    opaque_frame(0x0030U),
    opaque_frame(0x7FFEU),
  ])
  let effects = engine.handle(@engine.MessageReceived(response))
  @test.assert_eq(effects.length(), 2)
  assert_true(effects[0] is @engine.CancelTimer(_))
  @test.assert_eq(
    effects[1],
    @engine.EmitProtocolError(
      id,
      @engine.UnknownComprehensionRequired([0x7FFEU, 0x0030U]),
    ),
  )
  @test.assert_eq(
    engine.transactions().find(id).unwrap().state(),
    @engine.Failed,
  )
}

///|
test "error response with unknown comprehension-required attributes fails" {
  let engine = @engine.Engine::new()
  let id = start_unknown_attribute_binding(engine)
  let response = response_with_extra(id, @protocol.ErrorResponse, [
    opaque_frame(0x7FFEU),
  ])
  let effects = engine.handle(@engine.MessageReceived(response))
  @test.assert_eq(
    effects[1],
    @engine.EmitProtocolError(
      id,
      @engine.UnknownComprehensionRequired([0x7FFEU]),
    ),
  )
}

///|
test "unknown comprehension-optional attributes are ignored" {
  let engine = @engine.Engine::new()
  let id = start_unknown_attribute_binding(engine)
  let response = response_with_extra(id, @protocol.SuccessResponse, [
    opaque_frame(0x8FFEU),
  ])
  let effects = engine.handle(@engine.MessageReceived(response))
  assert_true(effects[1] is @engine.EmitSuccess(_, _))
  @test.assert_eq(
    engine.transactions().find(id).unwrap().state(),
    @engine.Completed,
  )
}
