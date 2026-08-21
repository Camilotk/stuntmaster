///|
test "FINGERPRINT encodes exact CRC-32 XOR value" {
  let packet = b"\x00\x01\x00\x08\x21\x12\xA4\x42\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0A\x0B\x80\x22\x00\x04test"
  let fingerprinted = @protocol.append_fingerprint(packet[:]).unwrap()
  @test.assert_eq(
    fingerprinted, b"\x00\x01\x00\x10\x21\x12\xA4\x42\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0A\x0B\x80\x22\x00\x04test\x80\x28\x00\x04\xF1\x61\x3F\x9D",
  )
  @test.assert_eq(@protocol.verify_fingerprint(fingerprinted[:]), Ok(()))
}

///|
test "FINGERPRINT verification detects covered-byte changes" {
  let changed = b"\x00\x01\x00\x10\x21\x12\xA4\x42\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0A\x0B\x80\x22\x00\x04tEst\x80\x28\x00\x04\xF1\x61\x3F\x9D"
  @test.assert_eq(
    @protocol.verify_fingerprint(changed[:]),
    Err(@protocol.FingerprintMismatch),
  )
}

///|
test "FINGERPRINT enforces length and final position" {
  @test.assert_eq(
    @protocol.decode_fingerprint(
      @protocol.AttributeFrame::new(0x8028U, b"\x00\x00\x00"[:]).unwrap(),
    ),
    Err(@protocol.InvalidFingerprintLength),
  )
  let misplaced = b"\x00\x01\x00\x10\x21\x12\xA4\x42\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0A\x0B\x80\x28\x00\x04\x00\x00\x00\x00\x80\x22\x00\x04tail"
  @test.assert_eq(
    @protocol.verify_fingerprint(misplaced[:]),
    Err(@protocol.FingerprintNotLast),
  )
}
