///|
/// Builds a Binding request carrying SOFTWARE "test" followed by a
/// MESSAGE-INTEGRITY-SHA256 whose value is the first `value_length` bytes of
/// the HMAC, computed per RFC 8489 §14.6 with the header length pointing at
/// the end of that (truncated) attribute. Whitebox because the public API
/// deliberately emits only full 32-byte values.
fn build_truncated_sha256_request(
  key : BytesView,
  value_length : Int32,
) -> Bytes {
  let prefix = b"\x00\x01\x00\x08\x21\x12\xA4\x42\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0A\x0B\x80\x22\x00\x04test"
  let covered = prefix.to_array()
  let covered_length = 8 + 4 + value_length
  covered[2] = (covered_length >> 8).to_byte()
  covered[3] = covered_length.to_byte()
  let digest = hmac_sha256(key, Bytes::from_array(covered)[:])
  let padded = (value_length + 3) / 4 * 4
  let output = covered.copy()
  let wire_length = 8 + 4 + padded
  output[2] = (wire_length >> 8).to_byte()
  output[3] = wire_length.to_byte()
  output.push(b'\x00')
  output.push(b'\x1C')
  output.push((value_length >> 8).to_byte())
  output.push(value_length.to_byte())
  for i in 0..<value_length {
    output.push(digest[i])
  }
  for _ in value_length..<padded {
    output.push(b'\x00')
  }
  Bytes::from_array(output)
}

///|
fn flip_bit(bytes : Bytes, index : Int32) -> Bytes {
  let output = bytes.to_array()
  output[index] = (output[index].to_uint() ^ 1U).to_byte()
  Bytes::from_array(output)
}

///|
test "truncated MESSAGE-INTEGRITY-SHA256 verifies at every legal length when allowed" {
  let credential = ShortTermCredential::new(b"key"[:])
  for length in [16, 20, 24, 28, 32] {
    let message = build_truncated_sha256_request(b"key"[:], length)
    @test.assert_eq(
      credential.verify_message_integrity_sha256(
        message[:],
        minimum_sha256_length=16,
      ),
      Ok(()),
    )
    let verified = credential
      .verify_preferred_message_integrity(message[:], minimum_sha256_length=16)
      .unwrap()
    @test.assert_eq(verified.algorithm(), Sha256)
    @test.assert_eq(verified.authenticated_attribute_count(), 1)
    let decoded = decode_message(message[:]).unwrap()
    let frame = decoded.attributes()[1]
    @test.assert_eq(frame.attribute_type(), 0x001CU)
    @test.assert_eq(
      decode_message_integrity_sha256(frame).unwrap().bytes().length(),
      length,
    )
  }
  // The full-length builder agrees with the public signing API.
  @test.assert_eq(
    build_truncated_sha256_request(b"key"[:], 32),
    credential
    .append_message_integrity_sha256(
      b"\x00\x01\x00\x08\x21\x12\xA4\x42\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0A\x0B\x80\x22\x00\x04test"[:],
    )
    .unwrap(),
  )
}

///|
test "tampering fails at every truncated length" {
  let credential = ShortTermCredential::new(b"key"[:])
  for length in [16, 20, 24, 28, 32] {
    let message = build_truncated_sha256_request(b"key"[:], length)
    // Byte 20 is the first byte of the covered SOFTWARE attribute.
    @test.assert_eq(
      credential.verify_message_integrity_sha256(
        flip_bit(message, 20)[:],
        minimum_sha256_length=16,
      ),
      Err(AuthenticationFailed),
    )
    // Last byte of the truncated HMAC itself.
    @test.assert_eq(
      credential.verify_message_integrity_sha256(
        flip_bit(message, message.length() - 1)[:],
        minimum_sha256_length=16,
      ),
      Err(AuthenticationFailed),
    )
    @test.assert_eq(
      ShortTermCredential::new(b"kez"[:]).verify_message_integrity_sha256(
        message[:],
        minimum_sha256_length=16,
      ),
      Err(AuthenticationFailed),
    )
  }
}

///|
test "illegal MESSAGE-INTEGRITY-SHA256 wire lengths are rejected before any HMAC" {
  let credential = ShortTermCredential::new(b"key"[:])
  for length in [4, 12, 15, 18, 30, 31] {
    let message = build_truncated_sha256_request(b"key"[:], length)
    @test.assert_eq(
      credential.verify_message_integrity_sha256(message[:]),
      Err(InvalidSha256IntegrityLength),
    )
    @test.assert_eq(
      credential.verify_preferred_message_integrity(message[:]),
      Err(InvalidSha256IntegrityLength),
    )
  }
  for length in [0, 12, 15, 17, 31, 33, 36] {
    @test.assert_eq(
      MessageIntegritySha256::from_bytes(Bytes::make(length, b'\x00')[:]),
      Err(InvalidSha256IntegrityLength),
    )
  }
  for length in [16, 20, 24, 28, 32] {
    assert_true(
      MessageIntegritySha256::from_bytes(Bytes::make(length, b'\x00')[:])
      is Ok(_),
    )
  }
}

///|
test "legacy MESSAGE-INTEGRITY still requires exactly 20 bytes" {
  for length in [16, 19, 21, 32] {
    @test.assert_eq(
      MessageIntegrity::from_bytes(Bytes::make(length, b'\x00')[:]),
      Err(InvalidIntegrityLength),
    )
  }
}
