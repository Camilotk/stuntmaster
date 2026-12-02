///|
fn security_frame(attribute_type : UInt32) -> @protocol.AttributeFrame {
  @protocol.AttributeFrame::new(attribute_type, b""[:]).unwrap()
}

///|
test "security attribute order accepts valid suffixes" {
  @test.assert_eq(
    @protocol.validate_security_attribute_order(
      [
        security_frame(0x8022U),
        security_frame(0x0008U),
        security_frame(0x8022U),
        security_frame(0x001CU),
        security_frame(0x8028U),
      ][:],
    ),
    Ok(()),
  )
  @test.assert_eq(
    @protocol.validate_security_attribute_order(
      [security_frame(0x001CU), security_frame(0x8028U)][:],
    ),
    Ok(()),
  )
}

///|
test "security attribute order rejects invalid permutations" {
  @test.assert_eq(
    @protocol.validate_security_attribute_order(
      [security_frame(0x001CU), security_frame(0x0008U)][:],
    ),
    Err(@protocol.MessageIntegrityAfterSha256),
  )
  @test.assert_eq(
    @protocol.validate_security_attribute_order(
      [security_frame(0x8028U), security_frame(0x8022U)][:],
    ),
    Err(@protocol.FingerprintNotFinal),
  )
}

///|
test "security attribute order rejects duplicate security attributes" {
  @test.assert_eq(
    @protocol.validate_security_attribute_order(
      [security_frame(0x0008U), security_frame(0x0008U)][:],
    ),
    Err(@protocol.DuplicateMessageIntegrity),
  )
  @test.assert_eq(
    @protocol.validate_security_attribute_order(
      [security_frame(0x001CU), security_frame(0x001CU)][:],
    ),
    Err(@protocol.DuplicateMessageIntegritySha256),
  )
  @test.assert_eq(
    @protocol.validate_security_attribute_order(
      [security_frame(0x8028U), security_frame(0x8028U)][:],
    ),
    Err(@protocol.DuplicateFingerprint),
  )
}
