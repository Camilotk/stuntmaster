///|
/// Appends a raw attribute after the existing ones and fixes the header
/// length, leaving integrity values untouched.
fn append_raw_attribute(
  message : Bytes,
  attribute_type : UInt32,
  value : Bytes,
) -> Bytes {
  let padded = (value.length() + 3) / 4 * 4
  let output = FixedArray::make(message.length() + 4 + padded, b'\x00')
  output.blit_from_bytes(0, message, 0, message.length())
  let offset = message.length()
  output[offset] = (attribute_type >> 8).to_byte()
  output[offset + 1] = attribute_type.to_byte()
  output[offset + 2] = (value.length() >> 8).to_byte()
  output[offset + 3] = value.length().to_byte()
  output.blit_from_bytes(offset + 4, value, 0, value.length())
  let body_length = output.length() - 20
  output[2] = (body_length >> 8).to_byte()
  output[3] = body_length.to_byte()
  Bytes::from_array(output)
}

///|
test "an unknown attribute after the request's HMAC does not earn a 420" {
  let signed = short_term_request(Some("evtj:h6vY"), sha256_signed)
  let request = append_raw_attribute(signed, 0x7FFEU, b"\x00\x00\x00\x00")
  let message = short_term_outcome(request)
  @test.assert_eq(message.header().message_class(), @protocol.SuccessResponse)
}

///|
test "a USERNAME that only appears after the HMAC counts as missing" {
  let request = append_raw_attribute(
    short_term_request(None, sha256_signed),
    @protocol.attribute_username,
    b"evtj:h6vY",
  )
  let message = short_term_outcome(request)
  @test.assert_eq(error_code_of(message), 400U)
}
