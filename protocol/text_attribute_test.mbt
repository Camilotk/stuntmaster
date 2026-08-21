///|
test "text attributes preserve validated UTF-8 wire values" {
  let value = @protocol.WireText::from_bytes(b"test user").unwrap()
  let attributes = [
    @protocol.Username(value),
    @protocol.Realm(value),
    @protocol.Nonce(value),
    @protocol.Software(value),
  ]
  let types = [0x0006U, 0x0014U, 0x0015U, 0x8022U]
  for i = 0; i < attributes.length(); i = i + 1 {
    let frame = @protocol.encode_text_attribute(attributes[i]).unwrap()
    @test.assert_eq(frame.attribute_type(), types[i])
    @test.assert_eq(frame.value(), b"test user"[:])
    @test.assert_eq(@protocol.decode_text_attribute(frame), Ok(attributes[i]))
  }
}

///|
test "text attributes reject malformed wire values" {
  @test.assert_eq(
    @protocol.WireText::from_bytes(b"\xFF"),
    Err(@protocol.InvalidTextEncoding),
  )
  @test.assert_eq(
    @protocol.WireText::from_bytes(Bytes::make(764, b'a')),
    Err(@protocol.TextAttributeTooLong),
  )
  let unsupported = @protocol.AttributeFrame::new(0x0001U, b"text"[:]).unwrap()
  @test.assert_eq(
    @protocol.decode_text_attribute(unsupported),
    Err(@protocol.UnsupportedTextAttribute),
  )
}
