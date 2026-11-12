///|
test "ALTERNATE-DOMAIN accepts valid DNS names and round trips" {
  for
    name in [
      "example.org", "stun.example.org.", "a", "xn--bcher-kva.example", "sub-domain.example.com",
      "123.example", "EXAMPLE.ORG",
    ] {
    let domain = @protocol.AlternateDomain::new(name).unwrap()
    @test.assert_eq(domain.name(), name)
    let frame = @protocol.encode_alternate_domain(domain)
    @test.assert_eq(frame.attribute_type(), 0x8003U)
    @test.assert_eq(@protocol.decode_alternate_domain(frame), Ok(domain))
  }
  // 255 characters: three 63-character labels plus one 63-character label
  // is 255 with the dots.
  let label = String::make(63, 'a')
  let max = label + "." + label + "." + label + "." + label
  @test.assert_eq(max.length(), 255)
  assert_true(@protocol.AlternateDomain::new(max) is Ok(_))
}

///|
test "ALTERNATE-DOMAIN rejects names that are not RFC 1123 hostnames" {
  let label = String::make(63, 'a')
  let too_long = label + "." + label + "." + label + "." + label + "b"
  for
    name in [
      "",
      ".",
      "..",
      "a..b",
      ".example.org",
      "-bad.example",
      "bad-.example",
      "exa mple.org",
      "exämple.org",
      "under_score.example",
      String::make(64, 'a'),
      too_long,
    ] {
    @test.assert_eq(
      @protocol.AlternateDomain::new(name),
      Err(@protocol.InvalidAlternateDomain),
    )
  }
  @test.assert_eq(
    @protocol.decode_alternate_domain(
      @protocol.AttributeFrame::new(0x8003U, b"ex\xFFample"[:]).unwrap(),
    ),
    Err(@protocol.InvalidAlternateDomain),
  )
  @test.assert_eq(
    @protocol.decode_alternate_domain(
      @protocol.AttributeFrame::new(0x8022U, b"example.org"[:]).unwrap(),
    ),
    Err(@protocol.UnexpectedAttributeType),
  )
}
