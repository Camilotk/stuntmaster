///|
/// RFC 8489 §9.2.4, when the NONCE's cookie has the "Password algorithms"
/// bit set: "If the request contains neither the PASSWORD-ALGORITHMS nor
/// the PASSWORD-ALGORITHM algorithm, then the request is processed as
/// though PASSWORD-ALGORITHM were MD5. Otherwise, unless (1)
/// PASSWORD-ALGORITHM and PASSWORD-ALGORITHMS are both present, (2)
/// PASSWORD-ALGORITHMS matches the value sent in the response that sent
/// this NONCE, and (3) PASSWORD-ALGORITHM matches one of the entries in
/// PASSWORD-ALGORITHMS, the server MUST generate an error response with an
/// error code of 400 (Bad Request)."

///|
/// A nonce whose cookie sets the "Password algorithms" bit.
const ALGORITHMS_NONCE : String = "obMatJos2gAAAn1"

///|
fn offered_algorithms() -> @protocol.PasswordAlgorithms {
  @protocol.PasswordAlgorithms::new([
    @protocol.PasswordAlgorithm::sha256(),
    @protocol.PasswordAlgorithm::md5(),
  ])
}

///|
/// A long-term request with the given algorithm attributes, signed with the
/// key for `key_algorithm` (MESSAGE-INTEGRITY-SHA256 for SHA-256, else
/// MESSAGE-INTEGRITY).
fn negotiation_request(
  list : @protocol.PasswordAlgorithms?,
  chosen : @protocol.PasswordAlgorithm?,
  key_algorithm : @protocol.PasswordAlgorithm,
) -> Bytes {
  let attributes = [
    @protocol.encode_text_attribute(
      @protocol.Username(@protocol.WireText::from_bytes(b"user").unwrap()),
    ).unwrap(),
    @protocol.encode_text_attribute(
      @protocol.Realm(@protocol.WireText::from_bytes(b"example.org").unwrap()),
    ).unwrap(),
    @protocol.encode_text_attribute(
      @protocol.Nonce(
        @protocol.WireText::from_bytes(@utf8.encode(ALGORITHMS_NONCE)).unwrap(),
      ),
    ).unwrap(),
  ]
  if list is Some(list) {
    attributes.push(@protocol.encode_password_algorithms(list).unwrap())
  }
  if chosen is Some(chosen) {
    attributes.push(@protocol.encode_password_algorithm(chosen).unwrap())
  }
  let bytes = @protocol.encode_message(
    @protocol.build_binding_request(server_test_id(), attributes).unwrap(),
  ).unwrap()
  let key = example_org_key(key_algorithm)
  if key_algorithm == @protocol.PasswordAlgorithm::sha256() {
    key.append_message_integrity_sha256(bytes[:]).unwrap()
  } else {
    key.append_message_integrity(bytes[:]).unwrap()
  }
}

///|
/// The response's class and, for an error, its code.
fn negotiation_outcome(
  request : Bytes,
) -> (@protocol.MessageClass, UInt32?) raise {
  let response = long_term_response(
    request,
    long_term_auth(true, Some(offered_algorithms()), []),
  )
  let message = @protocol.decode_message(response[:]).unwrap()
  let code = message
    .find_attribute(@protocol.attribute_error_code)
    .map(frame => @protocol.decode_error_code(frame).unwrap().code())
  (message.header().message_class(), code)
}

///|
test "§9.2.4: neither algorithm attribute is processed as MD5" {
  let md5 = @protocol.PasswordAlgorithm::md5()
  @test.assert_eq(
    negotiation_outcome(negotiation_request(None, None, md5)),
    (@protocol.SuccessResponse, None),
  )
}

///|
test "§9.2.4: both attributes, the offered list and a listed choice succeed" {
  let sha256 = @protocol.PasswordAlgorithm::sha256()
  @test.assert_eq(
    negotiation_outcome(
      negotiation_request(Some(offered_algorithms()), Some(sha256), sha256),
    ),
    (@protocol.SuccessResponse, None),
  )
}

///|
test "§9.2.4 (1): PASSWORD-ALGORITHMS alone is a 400" {
  let md5 = @protocol.PasswordAlgorithm::md5()
  @test.assert_eq(
    negotiation_outcome(
      negotiation_request(Some(offered_algorithms()), None, md5),
    ),
    (@protocol.ErrorResponse, Some(400)),
  )
}

///|
test "§9.2.4 (1): PASSWORD-ALGORITHM alone is a 400" {
  let sha256 = @protocol.PasswordAlgorithm::sha256()
  @test.assert_eq(
    negotiation_outcome(negotiation_request(None, Some(sha256), sha256)),
    (@protocol.ErrorResponse, Some(400)),
  )
}

///|
test "§9.2.4 (2): a list other than the one offered is a 400" {
  let sha256 = @protocol.PasswordAlgorithm::sha256()
  for
    list in [
      // A downgrade: the client drops an offered algorithm.
      @protocol.PasswordAlgorithms::new([sha256]),
      // Same entries, different order: not the value that was sent.
      @protocol.PasswordAlgorithms::new([
        @protocol.PasswordAlgorithm::md5(),
        sha256,
      ]),
    ] {
    @test.assert_eq(
      negotiation_outcome(negotiation_request(Some(list), Some(sha256), sha256)),
      (@protocol.ErrorResponse, Some(400)),
    )
  }
}

///|
test "§9.2.4 (3): a choice outside the list is a 400" {
  let unlisted = @protocol.PasswordAlgorithm::new(0x0005, b""[:]).unwrap()
  let md5 = @protocol.PasswordAlgorithm::md5()
  @test.assert_eq(
    negotiation_outcome(
      negotiation_request(Some(offered_algorithms()), Some(unlisted), md5),
    ),
    (@protocol.ErrorResponse, Some(400)),
  )
}
