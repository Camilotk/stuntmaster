///|
test "ERROR-CODE encodes and decodes exact wire fields" {
  let error_code = @protocol.ErrorCode::new(
    400U,
    @protocol.WireText::from_bytes(b"Bad Request").unwrap(),
  ).unwrap()
  let frame = @protocol.encode_error_code(error_code).unwrap()
  @test.assert_eq(frame.attribute_type(), 0x0009U)
  @test.assert_eq(frame.value(), b"\x00\x00\x04\x00Bad Request"[:])
  @test.assert_eq(@protocol.decode_error_code(frame), Ok(error_code))
  @test.assert_eq(error_code.code(), 400U)
}

///|
test "ERROR-CODE rejects malformed values" {
  @test.assert_eq(
    @protocol.decode_error_code(
      @protocol.AttributeFrame::new(0x0009U, b"\x00\x00\x04"[:]).unwrap(),
    ),
    Err(@protocol.InvalidErrorCodeLength),
  )
  @test.assert_eq(
    @protocol.decode_error_code(
      @protocol.AttributeFrame::new(0x0009U, b"\x00\x00\x02\x00"[:]).unwrap(),
    ),
    Err(@protocol.InvalidErrorCode),
  )
  @test.assert_eq(
    @protocol.decode_error_code(
      @protocol.AttributeFrame::new(0x0009U, b"\x00\x00\x04\x64"[:]).unwrap(),
    ),
    Err(@protocol.InvalidErrorCode),
  )
  @test.assert_eq(
    @protocol.decode_error_code(
      @protocol.AttributeFrame::new(0x0009U, b"\x00\x00\x04\x00\xFF"[:]).unwrap(),
    ),
    Err(@protocol.InvalidTextEncoding),
  )
}

///|
test "UNKNOWN-ATTRIBUTES encodes and decodes 16-bit types" {
  let unknown = @protocol.UnknownAttributes::new([0x0001U, 0x1234U, 0x7FFFU][:]).unwrap()
  let frame = @protocol.encode_unknown_attributes(unknown).unwrap()
  @test.assert_eq(frame.attribute_type(), 0x000AU)
  @test.assert_eq(frame.value(), b"\x00\x01\x12\x34\x7F\xFF"[:])
  @test.assert_eq(@protocol.decode_unknown_attributes(frame), Ok(unknown))
  @test.assert_eq(unknown.values().length(), 3)
}

///|
test "UNKNOWN-ATTRIBUTES rejects malformed values" {
  @test.assert_eq(
    @protocol.decode_unknown_attributes(
      @protocol.AttributeFrame::new(0x000AU, b"\x00"[:]).unwrap(),
    ),
    Err(@protocol.InvalidUnknownAttributesLength),
  )
  @test.assert_eq(
    @protocol.UnknownAttributes::new([0x10000U][:]),
    Err(@protocol.AttributeTypeOutOfRange),
  )
}
