///|
fn identification_request(
  attributes : Array[@protocol.AttributeFrame],
) -> @protocol.Message {
  @protocol.build_binding_request(
    @protocol.TransactionId::from_bytes(
      b"\x0A\x0B\x0C\x0D\x0E\x0F\x10\x11\x12\x13\x14\x15",
    ).unwrap(),
    attributes,
  ).unwrap()
}

///|
fn username_frame(name : String) -> @protocol.AttributeFrame {
  @protocol.encode_text_attribute(
    @protocol.Username(
      @protocol.WireText::from_bytes(@utf8.encode(name)).unwrap(),
    ),
  ).unwrap()
}

///|
let identification_candidates : Array[String] = ["alice", "bob", "carol"]

///|
test "USERNAME identifies the matching candidate" {
  @test.assert_eq(
    @protocol.identify_user(
      identification_request([username_frame("bob")]),
      "example.org",
      identification_candidates,
    ),
    Ok("bob"),
  )
  @test.assert_eq(
    @protocol.identify_user(
      identification_request([username_frame("mallory")]),
      "example.org",
      identification_candidates,
    ),
    Err(@protocol.UnknownUser),
  )
}

///|
test "USERHASH identifies the candidate hashed with the realm" {
  let hash = @protocol.encode_userhash(
    @protocol.Userhash::compute("carol", "example.org"),
  )
  @test.assert_eq(
    @protocol.identify_user(
      identification_request([hash]),
      "example.org",
      identification_candidates,
    ),
    Ok("carol"),
  )
  // The same username under a different realm hashes differently.
  @test.assert_eq(
    @protocol.identify_user(
      identification_request([hash]),
      "other.example",
      identification_candidates,
    ),
    Err(@protocol.UnknownUser),
  )
}

///|
test "requests must carry exactly one user identity" {
  @test.assert_eq(
    @protocol.identify_user(
      identification_request([]),
      "example.org",
      identification_candidates,
    ),
    Err(@protocol.MissingUserIdentity),
  )
  @test.assert_eq(
    @protocol.identify_user(
      identification_request([
        username_frame("alice"),
        @protocol.encode_userhash(
          @protocol.Userhash::compute("alice", "example.org"),
        ),
      ]),
      "example.org",
      identification_candidates,
    ),
    Err(@protocol.ConflictingUserIdentity),
  )
}

///|
test "malformed identities are reported, not matched" {
  let short_hash = @protocol.AttributeFrame::new(
    @protocol.attribute_userhash, b"\x00\x01\x02",
  ).unwrap()
  @test.assert_eq(
    @protocol.identify_user(
      identification_request([short_hash]),
      "example.org",
      identification_candidates,
    ),
    Err(@protocol.InvalidUserIdentity(@protocol.InvalidUserhashLength)),
  )
}
