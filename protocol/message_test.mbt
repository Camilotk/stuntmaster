///|
test "generic message decoding handles empty attributes" {
  let packet = b"\x00\x01\x00\x00\x21\x12\xA4\x42\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0A\x0B"
  let message = @protocol.decode_message(packet[:]).unwrap()
  @test.assert_eq(message.header().stun_method(), @protocol.Binding)
  @test.assert_eq(message.attributes().length(), 0)
}

///|
test "generic message decoding preserves raw unknown attributes" {
  let packet = b"\x00\x01\x00\x08\x21\x12\xA4\x42\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0A\x0B\xFF\xFF\x00\x01\xAA\x00\x00\x00"
  let attributes = @protocol.decode_message(packet[:]).unwrap().attributes()
  @test.assert_eq(attributes.length(), 1)
  @test.assert_eq(attributes[0].attribute_type(), 0xFFFFU)
  @test.assert_eq(attributes[0].value(), b"\xAA"[:])
}

///|
test "generic message decoding handles adjacent attributes" {
  let packet = b"\x00\x01\x00\x10\x21\x12\xA4\x42\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0A\x0B\x00\x01\x00\x01\xAA\x00\x00\x00\x80\x22\x00\x04\x01\x02\x03\x04"
  let attributes = @protocol.decode_message(packet[:]).unwrap().attributes()
  @test.assert_eq(attributes.length(), 2)
  @test.assert_eq(attributes[0].attribute_type(), 0x0001U)
  @test.assert_eq(attributes[1].attribute_type(), 0x8022U)
}

///|
test "generic message decoding rejects malformed bodies" {
  let packet = b"\x00\x01\x00\x04\x21\x12\xA4\x42\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0A\x0B\x00\x01\x00\x01"
  @test.assert_eq(
    @protocol.decode_message(packet[:]),
    Err(@protocol.TruncatedAttributeValue),
  )
}

///|
test "generic messages encode byte exactly and round trip" {
  let transaction_id = @protocol.TransactionId::from_bytes(
    b"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0A\x0B",
  ).unwrap()
  let attributes = [
    @protocol.AttributeFrame::new(0x0001U, b"\xAA"[:]).unwrap(),
    @protocol.AttributeFrame::new(0x8022U, b"\x01\x02\x03\x04"[:]).unwrap(),
  ]
  let message = @protocol.Message::new(
    @protocol.Binding,
    @protocol.Request,
    transaction_id,
    attributes[:],
  ).unwrap()
  let expected = b"\x00\x01\x00\x10\x21\x12\xA4\x42\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0A\x0B\x00\x01\x00\x01\xAA\x00\x00\x00\x80\x22\x00\x04\x01\x02\x03\x04"
  let encoded = @protocol.encode_message(message).unwrap()
  @test.assert_eq(encoded, expected)
  @test.assert_eq(@protocol.decode_message(encoded[:]), Ok(message))
}

///|
test "generic message construction enforces wire limits" {
  @test.assert_eq(
    @protocol.AttributeFrame::new(0x10000U, b""[:]),
    Err(@protocol.AttributeTypeOutOfRange),
  )
  @test.assert_eq(
    @protocol.AttributeFrame::new(0x0001U, Bytes::make(0x10000, b'\x00')[:]),
    Err(@protocol.AttributeValueTooLong),
  )
  let transaction_id = @protocol.TransactionId::from_bytes(
    b"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0A\x0B",
  ).unwrap()
  let oversized = [
    @protocol.AttributeFrame::new(0x0001U, Bytes::make(0xFFFC, b'\x00')[:]).unwrap(),
  ]
  @test.assert_eq(
    @protocol.Message::new(
      @protocol.Binding,
      @protocol.Request,
      transaction_id,
      oversized[:],
    ),
    Err(@protocol.MessageTooLarge),
  )
}
