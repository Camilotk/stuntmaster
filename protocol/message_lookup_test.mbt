///|
fn lookup_message() -> @protocol.Message {
  let transaction_id = @protocol.TransactionId::from_bytes(
    b"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0A\x0B",
  ).unwrap()
  let frames = [
    @protocol.AttributeFrame::new(0x8022U, b"soft"[:]).unwrap(),
    @protocol.AttributeFrame::new(0x0006U, b"first"[:]).unwrap(),
    @protocol.AttributeFrame::new(
      0x0001U,
      b"\x00\x01\x00\x00\x00\x00\x00\x00"[:],
    ).unwrap(),
    @protocol.AttributeFrame::new(0x0006U, b"second"[:]).unwrap(),
  ]
  @protocol.Message::new(
    @protocol.Binding,
    @protocol.Request,
    transaction_id,
    frames[:],
  ).unwrap()
}

///|
test "find_attribute returns the first occurrence only" {
  let message = lookup_message()
  let username = message.find_attribute(0x0006U).unwrap()
  @test.assert_eq(username.value(), b"first"[:])
  @test.assert_eq(message.find_attribute(0x8022U).unwrap().value(), b"soft"[:])
  assert_true(message.find_attribute(0x0009U) is None)
  // Survives a round trip through the wire codec unchanged.
  let decoded = @protocol.decode_message(
    @protocol.encode_message(message).unwrap()[:],
  ).unwrap()
  @test.assert_eq(decoded.find_attribute(0x0006U).unwrap().value(), b"first"[:])
}

///|
test "find_attributes returns every occurrence in wire order" {
  let message = lookup_message()
  let usernames = message.find_attributes(0x0006U)
  @test.assert_eq(usernames.length(), 2)
  @test.assert_eq(usernames[0].value(), b"first"[:])
  @test.assert_eq(usernames[1].value(), b"second"[:])
  @test.assert_eq(message.find_attributes(0x0001U).length(), 1)
  @test.assert_eq(message.find_attributes(0x0009U).length(), 0)
}
