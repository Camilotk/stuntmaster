///|
fn builder_transaction_id() -> @protocol.TransactionId {
  @protocol.TransactionId::from_bytes(
    b"\xB7\xE7\xA7\x01\xBC\x34\xD6\x86\xFA\x87\xDF\xAE",
  ).unwrap()
}

///|
fn software_frame() -> @protocol.AttributeFrame {
  @protocol.encode_text_attribute(
    @protocol.Software(@protocol.WireText::from_bytes(b"test vector").unwrap()),
  ).unwrap()
}

///|
test "binding request and indication builders produce the expected headers" {
  let request = @protocol.build_binding_request(builder_transaction_id(), [][:]).unwrap()
  @test.assert_eq(
    @protocol.encode_message(request).unwrap(),
    b"\x00\x01\x00\x00\x21\x12\xA4\x42\xB7\xE7\xA7\x01\xBC\x34\xD6\x86\xFA\x87\xDF\xAE",
  )
  let indication = @protocol.build_binding_indication(
    builder_transaction_id(),
    [software_frame()][:],
  ).unwrap()
  @test.assert_eq(indication.header().message_class(), @protocol.Indication)
  @test.assert_eq(indication.header().stun_method(), @protocol.Binding)
  let encoded = @protocol.encode_message(indication).unwrap()
  @test.assert_eq(encoded[0:4], b"\x00\x11\x00\x10"[:])
  @test.assert_eq(
    @protocol.decode_message(encoded[:]).unwrap().attributes().length(),
    1,
  )
}

///|
test "binding success response leads with XOR-MAPPED-ADDRESS matching RFC 5769" {
  let mapped = @protocol.TransportAddress::new(
    @protocol.Ipv4(
      @protocol.Ipv4Address::from_bytes(b"\xC0\x00\x02\x01").unwrap(),
    ),
    @protocol.Port::new(32853U).unwrap(),
  )
  let response = @protocol.build_binding_success_response(
    builder_transaction_id(),
    mapped,
    [software_frame()][:],
  ).unwrap()
  @test.assert_eq(response.header().message_class(), @protocol.SuccessResponse)
  let attributes = response.attributes()
  @test.assert_eq(attributes.length(), 2)
  @test.assert_eq(attributes[0].attribute_type(), 0x0020U)
  @test.assert_eq(attributes[0].value(), b"\x00\x01\xA1\x47\xE1\x12\xA6\x43"[:])
  @test.assert_eq(attributes[1].attribute_type(), 0x8022U)
  let encoded = @protocol.encode_message(response).unwrap()
  @test.assert_eq(encoded[0:2], b"\x01\x01"[:])
  let decoded = @protocol.decode_message(encoded[:]).unwrap()
  @test.assert_eq(
    @protocol.decode_xor_mapped_address_attribute(
      decoded.find_attribute(0x0020U).unwrap(),
      builder_transaction_id(),
    ),
    Ok(mapped),
  )
}

///|
test "binding error response leads with ERROR-CODE" {
  let error_code = @protocol.ErrorCode::new(
    420U,
    @protocol.WireText::from_bytes(b"Unknown Attribute").unwrap(),
  ).unwrap()
  let unknown = @protocol.encode_unknown_attributes(
    @protocol.UnknownAttributes::new([0x7FFEU][:]).unwrap(),
  ).unwrap()
  let response = @protocol.build_binding_error_response(
    builder_transaction_id(),
    error_code,
    [unknown][:],
  ).unwrap()
  @test.assert_eq(response.header().message_class(), @protocol.ErrorResponse)
  @test.assert_eq(response.attributes()[0].attribute_type(), 0x0009U)
  @test.assert_eq(response.attributes()[1].attribute_type(), 0x000AU)
  let encoded = @protocol.encode_message(response).unwrap()
  @test.assert_eq(encoded[0:2], b"\x01\x11"[:])
  let decoded = @protocol.decode_message(encoded[:]).unwrap()
  @test.assert_eq(
    @protocol.decode_error_code(decoded.find_attribute(0x0009U).unwrap()),
    Ok(error_code),
  )
}

///|
test "builders surface wire-limit failures instead of panicking" {
  let huge = @protocol.AttributeFrame::new(
    0x7FF0U,
    Bytes::make(0xFFFC, b'\x00')[:],
  ).unwrap()
  let frames = [huge, huge, huge, huge, huge]
  @test.assert_eq(
    @protocol.build_binding_request(builder_transaction_id(), frames[:]),
    Err(@protocol.EncodeFailed(@protocol.MessageTooLarge)),
  )
}
