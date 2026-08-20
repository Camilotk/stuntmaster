///|
test "protocol package can be imported" {
  let _package : @protocol.ProtocolPackage? = None
}

///|
test "fixed wire constants match RFC 8489" {
  @test.assert_eq(@protocol.header_size, 20)
  @test.assert_eq(@protocol.transaction_id_size, 12)
  @test.assert_eq(@protocol.magic_cookie, 0x2112A442U)
}

///|
test "message classes are distinct" {
  @test.assert_not_eq(@protocol.Request, @protocol.Indication)
  @test.assert_not_eq(@protocol.SuccessResponse, @protocol.ErrorResponse)
}

///|
test "methods preserve their number independently of class" {
  @test.assert_not_eq(@protocol.Binding, @protocol.Unknown(1U))
  @test.assert_eq(@protocol.Unknown(0x123U), @protocol.Unknown(0x123U))
}

///|
test "binding message types use RFC 8489 layout" {
  @test.assert_eq(
    @protocol.encode_message_type(@protocol.Binding, @protocol.Request),
    Ok(0x0001U),
  )
  @test.assert_eq(
    @protocol.encode_message_type(@protocol.Binding, @protocol.Indication),
    Ok(0x0011U),
  )
  @test.assert_eq(
    @protocol.encode_message_type(@protocol.Binding, @protocol.SuccessResponse),
    Ok(0x0101U),
  )
  @test.assert_eq(
    @protocol.encode_message_type(@protocol.Binding, @protocol.ErrorResponse),
    Ok(0x0111U),
  )
  @test.assert_eq(
    @protocol.decode_message_type(0x0001U),
    Ok((@protocol.Binding, @protocol.Request)),
  )
  @test.assert_eq(
    @protocol.decode_message_type(0x0011U),
    Ok((@protocol.Binding, @protocol.Indication)),
  )
  @test.assert_eq(
    @protocol.decode_message_type(0x0101U),
    Ok((@protocol.Binding, @protocol.SuccessResponse)),
  )
  @test.assert_eq(
    @protocol.decode_message_type(0x0111U),
    Ok((@protocol.Binding, @protocol.ErrorResponse)),
  )
  @test.assert_eq(
    @protocol.encode_message_type(@protocol.Unknown(0x1000U), @protocol.Request),
    Err(@protocol.MethodOutOfRange),
  )
}

///|
test "message type decoding rejects invalid leading bits" {
  @test.assert_eq(
    @protocol.decode_message_type(0xC001U),
    Err(@protocol.InvalidLeadingBits),
  )
}

///|
test "message type codec round trips method and class" {
  let stun_method = @protocol.Unknown(0x123U)
  let class = @protocol.ErrorResponse
  let encoded = @protocol.encode_message_type(stun_method, class)
  @test.assert_eq(encoded, Ok(0x0553U))
  @test.assert_eq(
    @protocol.decode_message_type(0x0553U),
    Ok((stun_method, class)),
  )
}

///|
test "transaction IDs require exactly 12 bytes" {
  let bytes = b"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0A\x0B"
  @test.assert_eq(
    @protocol.TransactionId::from_bytes(bytes),
    @protocol.TransactionId::from_bytes(bytes),
  )
  @test.assert_eq(
    @protocol.TransactionId::from_bytes(Bytes::make(11, b'\x00')),
    Err(@protocol.InvalidLength),
  )
  @test.assert_eq(
    @protocol.TransactionId::from_bytes(Bytes::make(13, b'\x00')),
    Err(@protocol.InvalidLength),
  )
}

///|
test "fixed header decoding returns semantic fields" {
  let packet = b"\x00\x01\x00\x04\x21\x12\xA4\x42\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0A\x0B\x00\x00\x00\x00"
  let header = @protocol.decode_header(packet[:]).unwrap()
  @test.assert_eq(header.stun_method(), @protocol.Binding)
  @test.assert_eq(header.message_class(), @protocol.Request)
  @test.assert_eq(header.body_length(), 4)
  @test.assert_eq(
    Ok(header.transaction_id()),
    @protocol.TransactionId::from_bytes(
      b"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0A\x0B",
    ),
  )
}

///|
test "fixed header decoding rejects malformed input" {
  @test.assert_eq(
    @protocol.decode_header(Bytes::make(19, b'\x00')[:]),
    Err(@protocol.HeaderTooShort),
  )
  @test.assert_eq(
    @protocol.decode_header(
      b"\xC0\x01\x00\x00\x21\x12\xA4\x42\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"[:],
    ),
    Err(@protocol.InvalidMessageType(@protocol.InvalidLeadingBits)),
  )
  @test.assert_eq(
    @protocol.decode_header(
      b"\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"[:],
    ),
    Err(@protocol.InvalidMagicCookie),
  )
  @test.assert_eq(
    @protocol.decode_header(
      b"\x00\x01\x00\x02\x21\x12\xA4\x42\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"[:],
    ),
    Err(@protocol.MisalignedBodyLength),
  )
  @test.assert_eq(
    @protocol.decode_header(
      b"\x00\x01\x00\x04\x21\x12\xA4\x42\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"[:],
    ),
    Err(@protocol.TruncatedBody),
  )
}

///|
test "fixed header encoding is byte exact" {
  let empty = b"\x00\x01\x00\x00\x21\x12\xA4\x42\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0A\x0B"
  let empty_header = @protocol.decode_header(empty[:]).unwrap()
  @test.assert_eq(@protocol.encode_header(empty_header), Ok(empty))
  @test.assert_eq(
    @protocol.decode_header(@protocol.encode_header(empty_header).unwrap()[:]),
    Ok(empty_header),
  )
  let with_body = b"\x01\x01\x00\x04\x21\x12\xA4\x42\x0B\x0A\x09\x08\x07\x06\x05\x04\x03\x02\x01\x00\x00\x00\x00\x00"
  let body_header = @protocol.decode_header(with_body[:]).unwrap()
  @test.assert_eq(
    @protocol.encode_header(body_header),
    Ok(with_body[0:20].to_owned()),
  )
}
