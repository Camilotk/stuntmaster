///|
test "MESSAGE-INTEGRITY signs exact adjusted header coverage" {
  let packet = b"\x00\x01\x00\x08\x21\x12\xA4\x42\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0A\x0B\x80\x22\x00\x04test"
  let credential = @protocol.ShortTermCredential::new(b"key"[:])
  let signed = credential.append_message_integrity(packet[:]).unwrap()
  @test.assert_eq(
    signed, b"\x00\x01\x00\x20\x21\x12\xA4\x42\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0A\x0B\x80\x22\x00\x04test\x00\x08\x00\x14\x3A\xDE\x46\xF3\x5C\xA2\x60\x2C\xF4\x1A\xCE\xD6\xB9\x00\x67\x3A\xDB\x5F\x73\xAF",
  )
  @test.assert_eq(credential.verify_message_integrity(signed[:]), Ok(()))
}

///|
test "MESSAGE-INTEGRITY verification excludes trailing attributes" {
  let credential = @protocol.ShortTermCredential::new(b"key"[:])
  let with_trailing_attribute = b"\x00\x01\x00\x28\x21\x12\xA4\x42\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0A\x0B\x80\x22\x00\x04test\x00\x08\x00\x14\x3A\xDE\x46\xF3\x5C\xA2\x60\x2C\xF4\x1A\xCE\xD6\xB9\x00\x67\x3A\xDB\x5F\x73\xAF\x80\x22\x00\x04tail"
  @test.assert_eq(
    credential.verify_message_integrity(with_trailing_attribute[:]),
    Ok(()),
  )
  let verified = credential
    .verify_preferred_message_integrity(with_trailing_attribute[:])
    .unwrap()
  @test.assert_eq(verified.algorithm(), @protocol.LegacySha1)
  @test.assert_eq(verified.authenticated_attribute_count(), 1)
  let changed_covered_bytes = b"\x00\x01\x00\x28\x21\x12\xA4\x42\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0A\x0B\x80\x22\x00\x04tEst\x00\x08\x00\x14\x3A\xDE\x46\xF3\x5C\xA2\x60\x2C\xF4\x1A\xCE\xD6\xB9\x00\x67\x3A\xDB\x5F\x73\xAF\x80\x22\x00\x04tail"
  @test.assert_eq(
    credential.verify_message_integrity(changed_covered_bytes[:]),
    Err(@protocol.AuthenticationFailed),
  )
}

///|
test "MESSAGE-INTEGRITY enforces its exact digest length" {
  @test.assert_eq(
    @protocol.decode_message_integrity(
      @protocol.AttributeFrame::new(
        0x0008U,
        b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"[:],
      ).unwrap(),
    ),
    Err(@protocol.InvalidIntegrityLength),
  )
}
