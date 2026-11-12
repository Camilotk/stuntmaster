///|
test "PASSWORD-ALGORITHM encodes registered algorithms with empty parameters" {
  let md5 = @protocol.encode_password_algorithm(
    @protocol.PasswordAlgorithm::md5(),
  ).unwrap()
  @test.assert_eq(md5.attribute_type(), 0x001DU)
  @test.assert_eq(md5.value(), b"\x00\x01\x00\x00"[:])
  @test.assert_eq(
    @protocol.decode_password_algorithm(md5),
    Ok(@protocol.PasswordAlgorithm::md5()),
  )
  let sha256 = @protocol.encode_password_algorithm(
    @protocol.PasswordAlgorithm::sha256(),
  ).unwrap()
  @test.assert_eq(sha256.value(), b"\x00\x02\x00\x00"[:])
  @test.assert_eq(
    @protocol.decode_password_algorithm(sha256).unwrap().algorithm(),
    0x0002U,
  )
  @test.assert_eq(@protocol.password_algorithm_md5, 0x0001U)
  @test.assert_eq(@protocol.password_algorithm_sha256, 0x0002U)
}

///|
test "PASSWORD-ALGORITHM preserves unknown algorithms and their parameters" {
  let custom = @protocol.PasswordAlgorithm::new(0x7F01U, b"\xAA\xBB\xCC"[:]).unwrap()
  let frame = @protocol.encode_password_algorithm(custom).unwrap()
  @test.assert_eq(frame.value(), b"\x7F\x01\x00\x03\xAA\xBB\xCC"[:])
  let decoded = @protocol.decode_password_algorithm(frame).unwrap()
  @test.assert_eq(decoded.algorithm(), 0x7F01U)
  @test.assert_eq(decoded.parameters(), b"\xAA\xBB\xCC"[:])
  @test.assert_eq(decoded, custom)
  @test.assert_eq(
    @protocol.PasswordAlgorithm::new(0x10000U, b""[:]),
    Err(@protocol.PasswordAlgorithmOutOfRange),
  )
}

///|
test "PASSWORD-ALGORITHM rejects malformed values" {
  for value in [b"", b"\x00\x01", b"\x00\x01\x00", b"\x00\x01\x00\x02\xAA"] {
    @test.assert_eq(
      @protocol.decode_password_algorithm(
        @protocol.AttributeFrame::new(0x001DU, value[:]).unwrap(),
      ),
      Err(@protocol.InvalidPasswordAlgorithmLength),
    )
  }
  // Trailing bytes beyond the declared parameters are not allowed either.
  @test.assert_eq(
    @protocol.decode_password_algorithm(
      @protocol.AttributeFrame::new(0x001DU, b"\x00\x01\x00\x00\xFF"[:]).unwrap(),
    ),
    Err(@protocol.InvalidPasswordAlgorithmLength),
  )
  @test.assert_eq(
    @protocol.decode_password_algorithm(
      @protocol.AttributeFrame::new(0x8002U, b"\x00\x01\x00\x00"[:]).unwrap(),
    ),
    Err(@protocol.UnexpectedAttributeType),
  )
}

///|
test "PASSWORD-ALGORITHMS pads each entry to 32 bits and round trips" {
  let list = @protocol.PasswordAlgorithms::new(
    [
      @protocol.PasswordAlgorithm::sha256(),
      @protocol.PasswordAlgorithm::new(0x7F01U, b"\xAA\xBB\xCC"[:]).unwrap(),
      @protocol.PasswordAlgorithm::md5(),
    ][:],
  )
  let frame = @protocol.encode_password_algorithms(list).unwrap()
  @test.assert_eq(frame.attribute_type(), 0x8002U)
  @test.assert_eq(
    frame.value(),
    b"\x00\x02\x00\x00\x7F\x01\x00\x03\xAA\xBB\xCC\x00\x00\x01\x00\x00"[:],
  )
  let decoded = @protocol.decode_password_algorithms(frame).unwrap()
  @test.assert_eq(decoded, list)
  @test.assert_eq(decoded.entries().length(), 3)
  @test.assert_eq(decoded.entries()[0].algorithm(), 0x0002U)
  assert_true(decoded.contains(0x0001U))
  assert_true(decoded.contains(0x7F01U))
  assert_false(decoded.contains(0x0003U))
}

///|
test "PASSWORD-ALGORITHMS accepts an empty list and an unpadded final entry" {
  let empty = @protocol.encode_password_algorithms(
    @protocol.PasswordAlgorithms::new([][:]),
  ).unwrap()
  @test.assert_eq(empty.value().length(), 0)
  @test.assert_eq(
    @protocol.decode_password_algorithms(empty).unwrap().entries().length(),
    0,
  )
  // Sender omitted the final entry's padding: still parses.
  let unpadded = @protocol.AttributeFrame::new(
    0x8002U,
    b"\x00\x01\x00\x00\x7F\x01\x00\x01\xAA"[:],
  ).unwrap()
  let decoded = @protocol.decode_password_algorithms(unpadded).unwrap()
  @test.assert_eq(decoded.entries().length(), 2)
  @test.assert_eq(decoded.entries()[1].parameters(), b"\xAA"[:])
}

///|
test "PASSWORD-ALGORITHMS rejects an entry whose parameters overrun the value" {
  for value in [b"\x00\x01\x00", b"\x00\x01\x00\x00\x00\x02\x00\x05\xAA"] {
    @test.assert_eq(
      @protocol.decode_password_algorithms(
        @protocol.AttributeFrame::new(0x8002U, value[:]).unwrap(),
      ),
      Err(@protocol.InvalidPasswordAlgorithmLength),
    )
  }
}
