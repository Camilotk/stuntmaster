///|
fn rfc5769_password() -> Bytes {
  b"VOkJxbRl1RmTxUk/WvJxBt"
}

///|
fn rfc5769_lookup(username : String) -> Bytes? {
  if username == "evtj:h6vY" {
    Some(rfc5769_password())
  } else {
    None
  }
}

///|
fn short_term_request(username : String?, sign : (Bytes) -> Bytes) -> Bytes {
  let attributes = match username {
    Some(name) =>
      [
        @protocol.encode_text_attribute(
          @protocol.Username(
            @protocol.WireText::from_bytes(@utf8.encode(name)).unwrap(),
          ),
        ).unwrap(),
      ]
    None => []
  }
  let encoded = @protocol.encode_message(
    @protocol.build_binding_request(
      @protocol.TransactionId::from_bytes(
        b"\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1A\x1B\x1C",
      ).unwrap(),
      attributes,
    ).unwrap(),
  ).unwrap()
  sign(encoded)
}

///|
fn sha256_signed(bytes : Bytes) -> Bytes {
  @protocol.ShortTermCredential::new(rfc5769_password()[:])
  .append_message_integrity_sha256(bytes[:])
  .unwrap()
}

///|
fn sha1_signed(bytes : Bytes) -> Bytes {
  @protocol.ShortTermCredential::new(rfc5769_password()[:])
  .append_message_integrity(bytes[:])
  .unwrap()
}

///|
fn short_term_outcome(request : Bytes) -> @protocol.Message raise {
  let response = respond_bytes(
    @server.process_short_term_binding_request(
      request[:],
      client_ipv4(),
      @server.ServerConfig::new(),
      rfc5769_lookup,
    ),
  )
  @protocol.decode_message(response[:]).unwrap()
}

///|
fn error_code_of(message : @protocol.Message) -> UInt32 {
  @protocol.decode_error_code(
    message.find_attribute(@protocol.attribute_error_code).unwrap(),
  )
  .unwrap()
  .code()
}

///|
fn has_no_credentials(message : @protocol.Message) -> Bool {
  message.find_attribute(@protocol.attribute_message_integrity) is None &&
  message.find_attribute(@protocol.attribute_message_integrity_sha256) is None &&
  message.find_attribute(@protocol.attribute_username) is None
}

///|
test "a SHA-256-signed request gets a SHA-256-signed success" {
  let request = short_term_request(Some("evtj:h6vY"), sha256_signed)
  let response = respond_bytes(
    @server.process_short_term_binding_request(
      request[:],
      client_ipv4(),
      @server.ServerConfig::new(),
      rfc5769_lookup,
    ),
  )
  let credential = @protocol.ShortTermCredential::new(rfc5769_password()[:])
  @test.assert_eq(
    credential.verify_message_integrity_sha256(response[:]),
    Ok(()),
  )
  let message = @protocol.decode_message(response[:]).unwrap()
  @test.assert_eq(message.header().message_class(), @protocol.SuccessResponse)
  assert_true(
    message.find_attribute(@protocol.attribute_message_integrity) is None,
  )
  assert_true(message.find_attribute(@protocol.attribute_username) is None)
}

///|
test "a SHA-1-signed request gets a SHA-1-signed success" {
  let request = short_term_request(Some("evtj:h6vY"), sha1_signed)
  let response = respond_bytes(
    @server.process_short_term_binding_request(
      request[:],
      client_ipv4(),
      @server.ServerConfig::new(),
      rfc5769_lookup,
    ),
  )
  let credential = @protocol.ShortTermCredential::new(rfc5769_password()[:])
  @test.assert_eq(credential.verify_message_integrity(response[:]), Ok(()))
  let message = @protocol.decode_message(response[:]).unwrap()
  assert_true(
    message.find_attribute(@protocol.attribute_message_integrity_sha256) is None,
  )
}

///|
test "the RFC 5769 request authenticates, then gets a signed 420" {
  let request = rfc5769_short_term_request()
  let response = respond_bytes(
    @server.process_short_term_binding_request(
      request[:],
      client_ipv4(),
      @server.ServerConfig::new(),
      rfc5769_lookup,
    ),
  )
  let message = @protocol.decode_message(response[:]).unwrap()
  @test.assert_eq(error_code_of(message), 420U)
  let credential = @protocol.ShortTermCredential::new(rfc5769_password()[:])
  @test.assert_eq(credential.verify_message_integrity(response[:]), Ok(()))
  @test.assert_eq(@protocol.verify_fingerprint(response[:]), Ok(()))
}

///|
test "missing integrity or USERNAME is a 400 without credentials" {
  for
    request in [
      short_term_request(Some("evtj:h6vY"), fn(bytes) { bytes }),
      short_term_request(None, sha256_signed),
    ] {
    let message = short_term_outcome(request)
    @test.assert_eq(error_code_of(message), 400U)
    assert_true(has_no_credentials(message))
  }
}

///|
test "unknown users and bad integrity are a 401 without credentials" {
  let unknown_user = short_term_outcome(
    short_term_request(Some("mallory"), sha256_signed),
  )
  @test.assert_eq(error_code_of(unknown_user), 401U)
  assert_true(has_no_credentials(unknown_user))
  let wrong_password = short_term_request(Some("evtj:h6vY"), fn(bytes) {
    @protocol.ShortTermCredential::new(b"not the password"[:])
    .append_message_integrity_sha256(bytes[:])
    .unwrap()
  })
  let rejected = short_term_outcome(wrong_password)
  @test.assert_eq(error_code_of(rejected), 401U)
  assert_true(has_no_credentials(rejected))
}

///|
test "an engine short-term client completes a binding against the server" {
  let engine = @engine.Engine::new()
  let (_, effects) = @engine.start_authenticated_binding(
    engine,
    @engine.sequential_transaction_id_source(0U),
    client_ipv4(),
    @engine.default_retransmission_policy,
    @engine.ShortTermWithUsername("evtj:h6vY", rfc5769_password()),
  ).unwrap()
  let request = match effects[0] {
    @engine.SendDatagram(bytes, _) => bytes
    _ => fail("expected SendDatagram")
  }
  let response = respond_bytes(
    @server.process_short_term_binding_request(
      request[:],
      client_ipv4(),
      @server.ServerConfig::new(),
      rfc5769_lookup,
    ),
  )
  let outcome = engine.handle(@engine.MessageReceived(response))
  match outcome[1] {
    @engine.EmitSuccess(id, message) =>
      @test.assert_eq(
        @engine.extract_mapped_address(id, message),
        Ok(client_ipv4()),
      )
    _ => fail("expected EmitSuccess")
  }
}
