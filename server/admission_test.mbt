///|
let allocate : @protocol.Method = @protocol.Unknown(0x003U)

///|
fn allocate_config() -> @server.ServerConfig {
  @server.ServerConfig::new(additional_methods=[allocate])
}

///|
fn method_of(bytes : Bytes) -> @protocol.Method {
  @protocol.decode_message(bytes[:]).unwrap().header().stun_method()
}

///|
fn admitted(admission : @server.Admission) -> @server.AdmittedRequest raise {
  match admission {
    @server.Admitted(request) => request
    _ => fail("expected Admitted")
  }
}

///|
fn answered(admission : @server.Admission) -> Bytes raise {
  match admission {
    @server.Answered(outcome) => respond_bytes(outcome)
    _ => fail("expected Answered")
  }
}

///|
/// A long-term request of `stun_method` signed under MD5 processing.
fn signed_long_term(
  stun_method : @protocol.Method,
  extra : Array[@protocol.AttributeFrame],
) -> Bytes {
  let attributes = extra.copy()
  attributes.append([
    @protocol.encode_text_attribute(
      @protocol.Username(@protocol.WireText::from_bytes(b"user").unwrap()),
    ).unwrap(),
    @protocol.encode_text_attribute(
      @protocol.Realm(@protocol.WireText::from_bytes(b"example.org").unwrap()),
    ).unwrap(),
    @protocol.encode_text_attribute(
      @protocol.Nonce(
        @protocol.WireText::from_bytes(b"obMatJos2AAAAn1").unwrap(),
      ),
    ).unwrap(),
  ])
  let key = @protocol.LongTermCredentialKey::from_credentials(
    "user", "example.org", "pass",
  )
  key
  .append_message_integrity(
    @protocol.encode_message(
      @protocol.Message::new(
        stun_method,
        @protocol.Request,
        server_test_id(),
        attributes,
      ).unwrap(),
    ).unwrap()[:],
  )
  .unwrap()
}

///|
test "long-term admission challenges a non-Binding request with its own method" {
  let unauthenticated = @protocol.encode_message(
    @protocol.Message::new(allocate, @protocol.Request, server_test_id(), []).unwrap(),
  ).unwrap()
  let challenge = answered(
    @server.admit_long_term_request(
      unauthenticated[:],
      client_ipv4(),
      allocate_config(),
      long_term_auth(true, None, []),
    ),
  )
  @test.assert_eq(method_of(challenge), allocate)
  @test.assert_eq(
    error_code_of(@protocol.decode_message(challenge[:]).unwrap()),
    401U,
  )
}

///|
test "an admitted request answers with its own method, signed" {
  let request = admitted(
    @server.admit_long_term_request(
      signed_long_term(allocate, [])[:],
      client_ipv4(),
      allocate_config(),
      long_term_auth(true, None, []),
    ),
  )
  @test.assert_eq(request.username(), Some("user"))
  @test.assert_eq(request.request().header().stun_method(), allocate)
  let key = @protocol.LongTermCredentialKey::from_credentials(
    "user", "example.org", "pass",
  )
  // A usage-specific success attribute (LIFETIME-like, 0x000D).
  let lifetime = @protocol.AttributeFrame::new(0x000DU, b"\x00\x00\x02\x58").unwrap()
  let success = respond_bytes(
    request.respond_success([lifetime], allocate_config()),
  )
  @test.assert_eq(method_of(success), allocate)
  @test.assert_eq(
    @protocol.decode_message(success[:]).unwrap().header().transaction_id(),
    server_test_id(),
  )
  @test.assert_eq(key.verify_message_integrity(success[:]), Ok(()))
  let error = respond_bytes(request.respond_error(486U, [], allocate_config()))
  @test.assert_eq(method_of(error), allocate)
  @test.assert_eq(
    error_code_of(@protocol.decode_message(error[:]).unwrap()),
    486U,
  )
  @test.assert_eq(key.verify_message_integrity(error[:]), Ok(()))
}

///|
test "admission answers unknown attributes only after authentication, signed" {
  let request = signed_long_term(allocate, [
    @protocol.AttributeFrame::new(0x7FFEU, b"\x00\x00\x00\x00").unwrap(),
  ])
  let reply = answered(
    @server.admit_long_term_request(
      request[:],
      client_ipv4(),
      allocate_config(),
      long_term_auth(true, None, []),
    ),
  )
  @test.assert_eq(
    error_code_of(@protocol.decode_message(reply[:]).unwrap()),
    420U,
  )
  @test.assert_eq(method_of(reply), allocate)
  let key = @protocol.LongTermCredentialKey::from_credentials(
    "user", "example.org", "pass",
  )
  @test.assert_eq(key.verify_message_integrity(reply[:]), Ok(()))
}

///|
test "short-term and unauthenticated admission" {
  let short = admitted(
    @server.admit_short_term_request(
      short_term_request(Some("evtj:h6vY"), sha256_signed)[:],
      @server.ServerConfig::new(),
      rfc5769_lookup,
    ),
  )
  @test.assert_eq(short.username(), Some("evtj:h6vY"))
  let plain = admitted(
    @server.admit_request(
      @protocol.encode_message(
        @protocol.Message::new(allocate, @protocol.Request, server_test_id(), []).unwrap(),
      ).unwrap()[:],
      allocate_config(),
    ),
  )
  @test.assert_eq(plain.username(), None)
  let success = respond_bytes(plain.respond_success([], allocate_config()))
  @test.assert_eq(method_of(success), allocate)
  assert_true(has_no_credentials(@protocol.decode_message(success[:]).unwrap()))
}

///|
test "the Binding processor drops another method without challenging it" {
  let unauthenticated = @protocol.encode_message(
    @protocol.Message::new(allocate, @protocol.Request, server_test_id(), []).unwrap(),
  ).unwrap()
  @test.assert_eq(
    @server.process_long_term_binding_request(
      unauthenticated[:],
      client_ipv4(),
      allocate_config(),
      long_term_auth(true, None, []),
    ),
    @server.Drop(@server.UnsupportedMethod(allocate)),
  )
}

///|
fn indication_bytes(
  stun_method : @protocol.Method,
  attributes : Array[@protocol.AttributeFrame],
) -> Bytes {
  @protocol.encode_message(
    @protocol.Message::new(
      stun_method,
      @protocol.Indication,
      server_test_id(),
      attributes,
    ).unwrap(),
  ).unwrap()
}

///|
test "admission hands indications of a supported method to the caller" {
  // E.g. TURN's Send indication: never answered, but it must reach the
  // usage's handler rather than be dropped.
  let indication = indication_bytes(allocate, [])
  match @server.admit_request(indication[:], allocate_config()) {
    @server.Indication(message) =>
      @test.assert_eq(message.header().stun_method(), allocate)
    _ => fail("expected Indication")
  }
  // The long-term mechanism cannot protect indications (RFC 8489 §9.2), so
  // they pass through unauthenticated.
  assert_true(
    @server.admit_long_term_request(
      indication[:],
      client_ipv4(),
      allocate_config(),
      long_term_auth(true, None, []),
    )
    is @server.Indication(_),
  )
}

///|
test "short-term admission checks indications and silently drops failures" {
  // RFC 8489 §9.1.3: an indication failing the checks is silently discarded.
  let unsigned = indication_bytes(@protocol.Binding, [])
  assert_true(
    @server.admit_short_term_request(
      unsigned[:],
      @server.ServerConfig::new(),
      rfc5769_lookup,
    )
    is @server.Answered(@server.Drop(_)),
  )
  let signed = @protocol.ShortTermCredential::new(rfc5769_password()[:])
    .append_message_integrity_sha256(
      indication_bytes(@protocol.Binding, [
        @protocol.encode_text_attribute(
          @protocol.Username(
            @protocol.WireText::from_bytes(b"evtj:h6vY").unwrap(),
          ),
        ).unwrap(),
      ])[:],
    )
    .unwrap()
  assert_true(
    @server.admit_short_term_request(
      signed[:],
      @server.ServerConfig::new(),
      rfc5769_lookup,
    )
    is @server.Indication(_),
  )
}

///|
test "responses refuse attributes the server adds itself" {
  let request = admitted(
    @server.admit_long_term_request(
      signed_long_term(allocate, [])[:],
      client_ipv4(),
      allocate_config(),
      long_term_auth(true, None, []),
    ),
  )
  let username = @protocol.encode_text_attribute(
    @protocol.Username(@protocol.WireText::from_bytes(b"user").unwrap()),
  ).unwrap()
  @test.assert_eq(
    request.respond_success([username], allocate_config()),
    @server.Drop(
      @server.ReservedResponseAttribute(@protocol.attribute_username),
    ),
  )
  @test.assert_eq(
    request.respond_error(486U, [username], allocate_config()),
    @server.Drop(
      @server.ReservedResponseAttribute(@protocol.attribute_username),
    ),
  )
}

///|
test "respond_error can carry a usage's own reason phrase" {
  let request = admitted(
    @server.admit_long_term_request(
      signed_long_term(allocate, [])[:],
      client_ipv4(),
      allocate_config(),
      long_term_auth(true, None, []),
    ),
  )
  let reason = @protocol.WireText::from_bytes(b"Allocation Quota Reached").unwrap()
  let error = respond_bytes(
    request.respond_error(486U, [], allocate_config(), reason~),
  )
  let code = @protocol.decode_error_code(
    @protocol.decode_message(error[:])
    .unwrap()
    .find_attribute(@protocol.attribute_error_code)
    .unwrap(),
  ).unwrap()
  @test.assert_eq(code.code(), 486U)
  @test.assert_eq(code.reason(), reason)
}

///|
test "a handler's own SOFTWARE replaces the configured one" {
  let configured = @server.ServerConfig::new(
    software=@protocol.WireText::from_bytes(b"configured").unwrap(),
    additional_methods=[allocate],
  )
  let request = admitted(
    @server.admit_long_term_request(
      signed_long_term(allocate, [])[:],
      client_ipv4(),
      configured,
      long_term_auth(true, None, []),
    ),
  )
  let own = @protocol.encode_text_attribute(
    @protocol.Software(@protocol.WireText::from_bytes(b"handler").unwrap()),
  ).unwrap()
  for
    outcome in [
      request.respond_success([own], configured),
      request.respond_error(486U, [own], configured),
    ] {
    let message = @protocol.decode_message(respond_bytes(outcome)[:]).unwrap()
    let software = message.find_attributes(@protocol.attribute_software)
    @test.assert_eq(software.length(), 1)
    @test.assert_eq(software[0], own)
  }
}
