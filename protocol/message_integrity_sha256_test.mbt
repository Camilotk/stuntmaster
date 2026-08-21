///|
test "MESSAGE-INTEGRITY-SHA256 signs exact adjusted header coverage" {
  let packet = b"\x00\x01\x00\x08\x21\x12\xA4\x42\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0A\x0B\x80\x22\x00\x04test"
  let credential = @protocol.ShortTermCredential::new(b"key"[:])
  let signed = credential.append_message_integrity_sha256(packet[:]).unwrap()
  @test.assert_eq(
    signed, b"\x00\x01\x00\x2C\x21\x12\xA4\x42\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0A\x0B\x80\x22\x00\x04test\x00\x1C\x00\x20\x91\xFE\xE5\xD3\x7A\x90\x70\xCA\x15\xB7\xFB\x87\xDE\x84\x0F\x0B\xEB\xA6\x5E\x66\x7E\x88\x77\xE0\x90\x23\xB5\x27\xAC\x71\xBB\xCC",
  )
  @test.assert_eq(credential.verify_message_integrity_sha256(signed[:]), Ok(()))
}

///|
test "MESSAGE-INTEGRITY-SHA256 can follow legacy integrity" {
  let packet = b"\x00\x01\x00\x00\x21\x12\xA4\x42\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0A\x0B"
  let credential = @protocol.ShortTermCredential::new(b"password"[:])
  let legacy = credential.append_message_integrity(packet[:]).unwrap()
  let both = credential.append_message_integrity_sha256(legacy[:]).unwrap()
  @test.assert_eq(credential.verify_message_integrity(both[:]), Ok(()))
  @test.assert_eq(credential.verify_message_integrity_sha256(both[:]), Ok(()))
}

///|
test "MESSAGE-INTEGRITY-SHA256 enforces its exact digest length" {
  @test.assert_eq(
    @protocol.decode_message_integrity_sha256(
      @protocol.AttributeFrame::new(
        0x001CU,
        b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"[:],
      ).unwrap(),
    ),
    Err(@protocol.InvalidSha256IntegrityLength),
  )
}
