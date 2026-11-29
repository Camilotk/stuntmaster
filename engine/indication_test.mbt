///|
test "sending a binding indication yields exactly one datagram" {
  let engine = @engine.Engine::new()
  let software = @protocol.encode_text_attribute(
    @protocol.Software(@protocol.WireText::from_bytes(b"stuntmaster").unwrap()),
  ).unwrap()
  let effects = @engine.send_binding_indication(
    @engine.sequential_transaction_id_source(7U),
    loopback_destination(),
    [software],
  ).unwrap()
  @test.assert_eq(effects.length(), 1)
  match effects[0] {
    @engine.SendDatagram(bytes, destination) => {
      @test.assert_eq(destination, loopback_destination())
      let message = @protocol.decode_message(bytes[:]).unwrap()
      @test.assert_eq(message.header().message_class(), @protocol.Indication)
      @test.assert_eq(message.header().stun_method(), @protocol.Binding)
      assert_true(
        message.find_attribute(@protocol.attribute_software) is Some(_),
      )
    }
    _ => fail("expected SendDatagram")
  }
  // Nothing is tracked, so the engine is unaffected.
  @test.assert_eq(engine.transactions().length(), 0)
}

///|
fn received_indication(
  attributes : Array[@protocol.AttributeFrame],
) -> (@protocol.Message, Bytes) {
  let message = @protocol.build_binding_indication(
    fresh_transaction_id(b'\x50'),
    attributes,
  ).unwrap()
  (message, @protocol.encode_message(message).unwrap())
}

///|
test "a received indication is surfaced without a transaction" {
  let engine = @engine.Engine::new()
  let (message, bytes) = received_indication([])
  @test.assert_eq(engine.handle(@engine.MessageReceived(bytes)), [
    @engine.EmitIndication(message),
  ])
  // With a valid FINGERPRINT too.
  let signed = @protocol.append_fingerprint(bytes[:]).unwrap()
  let effects = engine.handle(@engine.MessageReceived(signed))
  assert_true(effects is [@engine.EmitIndication(_)])
}

///|
test "indications with unknown comprehension-required attributes are dropped" {
  let engine = @engine.Engine::new()
  let (_, bytes) = received_indication([
    @protocol.AttributeFrame::new(0x7FFEU, b"").unwrap(),
  ])
  @test.assert_eq(engine.handle(@engine.MessageReceived(bytes)), [])
  let (_, optional) = received_indication([
    @protocol.AttributeFrame::new(0x8FFEU, b"").unwrap(),
  ])
  assert_true(
    engine.handle(@engine.MessageReceived(optional))
    is [@engine.EmitIndication(_)],
  )
}

///|
test "responses for unknown transactions are still dropped" {
  let engine = @engine.Engine::new()
  let response = build_success_response(
    fresh_transaction_id(b'\x51'),
    loopback_destination(),
  )
  @test.assert_eq(engine.handle(@engine.MessageReceived(response)), [])
}
