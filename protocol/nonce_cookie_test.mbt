///|
test "security feature bits encode per RFC 8489 section 18.1" {
  @test.assert_eq(@protocol.SecurityFeatures::none().encode(), "AAAA")
  @test.assert_eq(
    @protocol.SecurityFeatures::new(
      password_algorithms=true,
      username_anonymity=false,
    ).encode(),
    "gAAA",
  )
  @test.assert_eq(
    @protocol.SecurityFeatures::new(
      password_algorithms=false,
      username_anonymity=true,
    ).encode(),
    "QAAA",
  )
  let both = @protocol.SecurityFeatures::new(
    password_algorithms=true,
    username_anonymity=true,
  )
  @test.assert_eq(both.encode(), "wAAA")
  @test.assert_eq(both.nonce_cookie(), "obMatJos2wAAA")
  @test.assert_eq(both.bits(), 0xC00000U)
  assert_true(both.password_algorithms())
  assert_true(both.username_anonymity())
  @test.assert_eq(@protocol.nonce_cookie_length, 13)
}

///|
test "nonce cookie parses, preserving unassigned bits" {
  let nonce = @protocol.build_nonce_with_cookie(
    @protocol.SecurityFeatures::new(
      password_algorithms=true,
      username_anonymity=false,
    ),
    "f//499k954d6OL34oL9FSTvy64sA",
  ).unwrap()
  @test.assert_eq(nonce.bytes(), b"obMatJos2gAAAf//499k954d6OL34oL9FSTvy64sA")
  let features = @protocol.parse_nonce_cookie(nonce).unwrap()
  assert_true(features.password_algorithms())
  assert_false(features.username_anonymity())
  // All 24 bits set round-trip, including bits 2-23.
  let all = @protocol.parse_nonce_cookie(
    @protocol.WireText::from_bytes(b"obMatJos2////rest").unwrap(),
  ).unwrap()
  @test.assert_eq(all.bits(), 0xFFFFFFU)
  @test.assert_eq(all.encode(), "////")
  // Exactly the cookie with nothing after it is still a cookie.
  assert_true(
    @protocol.parse_nonce_cookie(
      @protocol.WireText::from_bytes(b"obMatJos2AAAA").unwrap(),
    )
    is Some(_),
  )
}

///|
test "nonces without a valid cookie report no features" {
  for
    nonce in [
      b"", b"obMatJos2", b"obMatJos2gAA", b"obMatJos2g!AAxyz", b"ObMatJos2gAAA",
      b"f//499k954d6OL34oL9FSTvy64sA",
    ] {
    @test.assert_eq(
      @protocol.parse_nonce_cookie(
        @protocol.WireText::from_bytes(nonce).unwrap(),
      ),
      None,
    )
  }
}

///|
test "nonce with cookie respects the 128-character limit" {
  let suffix = String::make(114, 'x') // 13 + 114 = 127
  assert_true(
    @protocol.build_nonce_with_cookie(
      @protocol.SecurityFeatures::none(),
      suffix,
    )
    is Ok(_),
  )
  @test.assert_eq(
    @protocol.build_nonce_with_cookie(
      @protocol.SecurityFeatures::none(),
      String::make(115, 'x'),
    ),
    Err(@protocol.TextAttributeTooLong),
  )
}

///|
test "nonces with non-BMP characters near the cookie boundary are rejected safely" {
  // The NONCE comes from the network. A character outside the BMP is two
  // UTF-16 code units; placed so the 9-character prefix boundary splits it,
  // parsing must answer `None` rather than abort.
  for
    nonce in [
      "obMatJos\u{1F600}AAAA", "obMatJo\u{1F600}AAAAA", "\u{1F600}obMatJos2AAAA",
      "obMatJos2\u{1F600}AAA", "obMatJos2AA\u{1F600}A",
    ] {
    @test.assert_eq(
      @protocol.parse_nonce_cookie(
        @protocol.WireText::from_bytes(@utf8.encode(nonce)).unwrap(),
      ),
      None,
    )
  }
  // A non-BMP character after a complete cookie is just suffix material.
  assert_true(
    @protocol.parse_nonce_cookie(
      @protocol.WireText::from_bytes(@utf8.encode("obMatJos2AAAA\u{1F600}")).unwrap(),
    )
    is Some(_),
  )
}
