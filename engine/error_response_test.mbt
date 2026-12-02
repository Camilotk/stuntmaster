///|
/// RFC 8489 §6.3.4: "in the case of 420 (Unknown Attribute), the response
/// should contain a UNKNOWN-ATTRIBUTES attribute that gives additional
/// information" — the caller must be able to read it.
test "a 420's UNKNOWN-ATTRIBUTES list reaches the caller" {
  let engine = @engine.Engine::new()
  let id = fresh_transaction_id(b'\x42')
  let (_, _) = @engine.start_binding(
    engine,
    () => id,
    loopback_destination(),
    @engine.default_retransmission_policy,
  ).unwrap()
  let unknown = @protocol.encode_unknown_attributes(
    @protocol.UnknownAttributes::new([0x0031U, 0x0032U]).unwrap(),
  ).unwrap()
  let response = append_raw_attribute(
    build_error_response(id, 420, "Unknown Attribute"),
    unknown.attribute_type(),
    unknown.value().to_owned(),
  )
  let effects = engine.handle(@engine.MessageReceived(response))
  guard effects
    .iter()
    .find_first(effect => effect is @engine.EmitProtocolError(_, _))
    is Some(
      @engine.EmitProtocolError(reported, @engine.ServerError(code, message)),
    ) else {
    fail("expected a ServerError, got \{@debug.to_string(effects)}")
  }
  assert_eq(reported, id)
  assert_eq(code.code(), 420)
  assert_eq(
    @engine.extract_unknown_attributes(message),
    Some([0x0031U, 0x0032U]),
  )
}

///|
test "extract_unknown_attributes is None without a decodable list" {
  let id = fresh_transaction_id(b'\x43')
  let plain = @protocol.decode_message(
    build_error_response(id, 420, "Unknown Attribute")[:],
  ).unwrap()
  assert_eq(@engine.extract_unknown_attributes(plain), None)
}
