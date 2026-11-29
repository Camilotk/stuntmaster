///|
fn example_org_key(
  algorithm : @protocol.PasswordAlgorithm,
) -> @protocol.LongTermCredentialKey {
  @protocol.LongTermCredentialKey::from_credentials_with_algorithm(
    "user", "example.org", "pass", algorithm,
  ).unwrap()
}

///|
/// A signed long-term request: USERNAME, REALM, NONCE, optional
/// PASSWORD-ALGORITHMS/PASSWORD-ALGORITHM, then integrity via `sign`.
fn signed_long_term_request(
  nonce : String,
  algorithms : (@protocol.PasswordAlgorithms, @protocol.PasswordAlgorithm)?,
  sign : (Bytes) -> Bytes,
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
        @protocol.WireText::from_bytes(@utf8.encode(nonce)).unwrap(),
      ),
    ).unwrap(),
  ]
  match algorithms {
    Some((list, chosen)) => {
      attributes.push(@protocol.encode_password_algorithms(list).unwrap())
      attributes.push(@protocol.encode_password_algorithm(chosen).unwrap())
    }
    None => ()
  }
  sign(
    @protocol.encode_message(
      @protocol.build_binding_request(server_test_id(), attributes).unwrap(),
    ).unwrap(),
  )
}

///|
fn integrity_types(response : Bytes) -> (Bool, Bool) {
  let message = @protocol.decode_message(response[:]).unwrap()
  (
    message.find_attribute(@protocol.attribute_message_integrity) is Some(_),
    message.find_attribute(@protocol.attribute_message_integrity_sha256)
    is Some(_),
  )
}

///|
test "every challenge nonce carries the nonce cookie, all-zero without features" {
  // RFC 8489 §9.2: the server "MUST prepend" the cookie; with no features
  // "a byte array with all 24 bits set to zero MUST be encoded".
  let response = long_term_response(
    @protocol.encode_message(
      @protocol.build_binding_request(server_test_id(), []).unwrap(),
    ).unwrap(),
    long_term_auth(true, None, []),
  )
  let message = @protocol.decode_message(response[:]).unwrap()
  match
    @protocol.decode_text_attribute(
      message.find_attribute(@protocol.attribute_nonce).unwrap(),
    ) {
    Ok(@protocol.Nonce(text)) => {
      let features = @protocol.parse_nonce_cookie(text).unwrap()
      @test.assert_eq(features.bits(), 0U)
      @test.assert_eq(features.encode(), "AAAA")
    }
    _ => fail("expected NONCE")
  }
}

///|
test "nonce issuance and freshness see the request's source address" {
  // §9.2.4: the same NONCE MUST NOT go to two different sources.
  let issued_for : Array[@protocol.TransportAddress] = []
  let checked_for : Array[@protocol.TransportAddress] = []
  let auth = @server.LongTermAuthentication::new(
    "example.org",
    fn(source) {
      issued_for.push(source)
      "nonce-for-client"
    },
    fn(_, source) {
      checked_for.push(source)
      true
    },
    fn(name) { if name == "user" { Some("pass") } else { None } },
  )
  ignore(
    long_term_response(
      @protocol.encode_message(
        @protocol.build_binding_request(server_test_id(), []).unwrap(),
      ).unwrap(),
      auth,
    ),
  )
  @test.assert_eq(issued_for, [client_ipv4()])
  let key = example_org_key(@protocol.PasswordAlgorithm::md5())
  ignore(
    long_term_response(
      signed_long_term_request("obMatJos2AAAAnonce-for-client", None, fn(
        bytes,
      ) {
        key.append_message_integrity(bytes[:]).unwrap()
      }),
      auth,
    ),
  )
  @test.assert_eq(checked_for, [client_ipv4()])
}

///|
test "an MD5-processed request is answered with MESSAGE-INTEGRITY" {
  // §9.2.4: processed as MD5 (no PASSWORD-ALGORITHM(S)) → MESSAGE-INTEGRITY
  // "MUST be used instead of" MESSAGE-INTEGRITY-SHA256, even when the
  // request itself carried only MESSAGE-INTEGRITY-SHA256.
  let key = example_org_key(@protocol.PasswordAlgorithm::md5())
  let response = long_term_response(
    signed_long_term_request("obMatJos2AAAAn1", None, fn(bytes) {
      key.append_message_integrity_sha256(bytes[:]).unwrap()
    }),
    long_term_auth(true, None, []),
  )
  @test.assert_eq(integrity_types(response), (true, false))
  @test.assert_eq(key.verify_message_integrity(response[:]), Ok(()))
}

///|
test "a SHA-256-negotiated request must carry MESSAGE-INTEGRITY-SHA256" {
  let offered = @protocol.PasswordAlgorithms::new([
    @protocol.PasswordAlgorithm::sha256(),
  ])
  let key = example_org_key(@protocol.PasswordAlgorithm::sha256())
  let auth = long_term_auth(true, Some(offered), [])
  let nonce = "obMatJos2gAAAn1"
  // SHA-1-only integrity under SHA-256 negotiation is refused with a 401...
  let sha1_only = long_term_response(
    signed_long_term_request(
      nonce,
      Some((offered, @protocol.PasswordAlgorithm::sha256())),
      fn(bytes) { key.append_message_integrity(bytes[:]).unwrap() },
    ),
    auth,
  )
  @test.assert_eq(
    error_code_of(@protocol.decode_message(sha1_only[:]).unwrap()),
    401U,
  )
  // ...while MESSAGE-INTEGRITY-SHA256 succeeds and is answered in kind.
  let ok = long_term_response(
    signed_long_term_request(
      nonce,
      Some((offered, @protocol.PasswordAlgorithm::sha256())),
      fn(bytes) { key.append_message_integrity_sha256(bytes[:]).unwrap() },
    ),
    auth,
  )
  @test.assert_eq(integrity_types(ok), (false, true))
  @test.assert_eq(key.verify_message_integrity_sha256(ok[:]), Ok(()))
}

///|
test "a nonce whose cookie lost the password-algorithms bit is treated as stale" {
  // RFC 8489 §16.1.3: stripping the bit (a bid-down to MD5) is caught
  // because "the server will discover that when the next authenticated
  // transaction contains an invalid nonce". The server checks the echoed
  // cookie against the features it advertises; nonce_is_fresh only ever
  // sees the suffix it issued.
  let offered = @protocol.PasswordAlgorithms::new([
    @protocol.PasswordAlgorithm::sha256(),
  ])
  let seen : Array[String] = []
  let auth = @server.LongTermAuthentication::new(
    "example.org",
    fn(_) { "suffix-1" },
    fn(nonce, _) {
      seen.push(@utf8.decode(nonce.bytes()[:]) catch { _ => "" })
      true
    },
    fn(name) { if name == "user" { Some("pass") } else { None } },
    password_algorithms=offered,
  )
  let md5 = example_org_key(@protocol.PasswordAlgorithm::md5())
  // Bit cleared ("AAAA" instead of "gAAA"), legacy MD5 request.
  let stripped = long_term_response(
    signed_long_term_request("obMatJos2AAAAsuffix-1", None, fn(bytes) {
      md5.append_message_integrity(bytes[:]).unwrap()
    }),
    auth,
  )
  @test.assert_eq(
    error_code_of(@protocol.decode_message(stripped[:]).unwrap()),
    438U,
  )
  @test.assert_eq(seen, [])
  // The genuine cookie reaches nonce_is_fresh as the bare suffix.
  let sha256 = example_org_key(@protocol.PasswordAlgorithm::sha256())
  ignore(
    long_term_response(
      signed_long_term_request(
        "obMatJos2gAAAsuffix-1",
        Some((offered, @protocol.PasswordAlgorithm::sha256())),
        fn(bytes) { sha256.append_message_integrity_sha256(bytes[:]).unwrap() },
      ),
      auth,
    ),
  )
  @test.assert_eq(seen, ["suffix-1"])
}

///|
test "without the cookie bit only algorithms the server allows are accepted" {
  // No algorithms configured: the server only does MD5, so a client that
  // picks SHA-256 on its own is refused with 400.
  let key = example_org_key(@protocol.PasswordAlgorithm::sha256())
  let response = long_term_response(
    signed_long_term_request(
      "obMatJos2AAAAn1",
      Some(
        (
          @protocol.PasswordAlgorithms::new([
            @protocol.PasswordAlgorithm::sha256(),
          ]),
          @protocol.PasswordAlgorithm::sha256(),
        ),
      ),
      fn(bytes) { key.append_message_integrity_sha256(bytes[:]).unwrap() },
    ),
    long_term_auth(true, None, []),
  )
  @test.assert_eq(
    error_code_of(@protocol.decode_message(response[:]).unwrap()),
    400U,
  )
}

///|
test "without the cookie bit an explicit MD5 is legacy processing" {
  let key = example_org_key(@protocol.PasswordAlgorithm::md5())
  let response = long_term_response(
    signed_long_term_request(
      "obMatJos2AAAAn1",
      Some(
        (
          @protocol.PasswordAlgorithms::new([@protocol.PasswordAlgorithm::md5()]),
          @protocol.PasswordAlgorithm::md5(),
        ),
      ),
      fn(bytes) { key.append_message_integrity(bytes[:]).unwrap() },
    ),
    long_term_auth(true, None, []),
  )
  let message = @protocol.decode_message(response[:]).unwrap()
  @test.assert_eq(message.header().message_class(), @protocol.SuccessResponse)
  @test.assert_eq(key.verify_message_integrity(response[:]), Ok(()))
}
