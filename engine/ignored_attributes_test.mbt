///|
test "attributes appended after the HMAC cannot fail an authenticated transaction" {
  let engine = @engine.Engine::new()
  let id = start_short_term_binding(engine)
  let signed = sign_short_term(
    build_success_response(id, loopback_destination()),
  )
  // RFC 8489 §9: everything after MESSAGE-INTEGRITY(-SHA256) other than
  // FINGERPRINT is ignored, so this comprehension-required attribute must
  // not trigger the unknown-attribute failure.
  let tampered = append_raw_attribute(signed, 0x7FFEU, b"\x00\x00\x00\x00")
  let effects = engine.handle(@engine.MessageReceived(tampered))
  @test.assert_eq(effects.length(), 2)
  match effects[1] {
    @engine.EmitSuccess(_, message) =>
      assert_true(
        message
        .attributes()
        .iter()
        .all(fn(frame) { frame.attribute_type() != 0x7FFEU }),
      )
    _ => fail("expected EmitSuccess")
  }
}

///|
test "an address appended after the HMAC cannot override the authenticated one" {
  let engine = @engine.Engine::new()
  let id = start_short_term_binding(engine)
  // The genuine response carries only the legacy MAPPED-ADDRESS...
  let genuine = @protocol.encode_message(
    @protocol.Message::new(@protocol.Binding, @protocol.SuccessResponse, id, [
      @protocol.encode_mapped_address_attribute(loopback_destination()).unwrap(),
    ]).unwrap(),
  ).unwrap()
  // ...and an attacker appends an XOR-MAPPED-ADDRESS, which extraction
  // would otherwise prefer.
  let attacker = @protocol.TransportAddress::new(
    @protocol.Ipv4(
      @protocol.Ipv4Address::from_bytes(b"\xCB\x00\x71\x09").unwrap(),
    ),
    @protocol.Port::new(4444U).unwrap(),
  )
  let tampered = append_raw_attribute(
    sign_short_term(genuine),
    @protocol.attribute_xor_mapped_address,
    @protocol.encode_xor_mapped_address(attacker, id).unwrap(),
  )
  let effects = engine.handle(@engine.MessageReceived(tampered))
  @test.assert_eq(effects.length(), 2)
  match effects[1] {
    @engine.EmitSuccess(transaction_id, message) =>
      @test.assert_eq(
        @engine.extract_mapped_address(transaction_id, message),
        Ok(loopback_destination()),
      )
    _ => fail("expected EmitSuccess")
  }
}
