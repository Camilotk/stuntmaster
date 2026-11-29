///|
fn long_term_auth(
  fresh : Bool,
  algorithms : @protocol.PasswordAlgorithms?,
  usernames : Array[String],
) -> @server.LongTermAuthentication {
  let counter = @ref.Ref::Ref(0)
  let issue = fn(_source : @protocol.TransportAddress) {
    counter.val = counter.val + 1
    "nonce-\{counter.val}"
  }
  let lookup = fn(name : String) -> String? {
    if name == "user" {
      Some("pass")
    } else {
      None
    }
  }
  match algorithms {
    Some(list) =>
      @server.LongTermAuthentication::new(
        "example.org",
        issue,
        fn(_, _) { fresh },
        lookup,
        password_algorithms=list,
        usernames~,
      )
    None =>
      @server.LongTermAuthentication::new(
        "example.org",
        issue,
        fn(_, _) { fresh },
        lookup,
        usernames~,
      )
  }
}

///|
fn first_datagram(effects : Array[@engine.Effect]) -> Bytes? {
  for effect in effects {
    if effect is @engine.SendDatagram(bytes, _) {
      return Some(bytes)
    }
  }
  None
}

///|
/// Pipes every datagram the engine sends through the server and every
/// response back into the engine until the transaction ends. Returns the
/// final effects and the last request the server saw.
fn run_long_term_exchange(
  auth : @server.LongTermAuthentication,
  password : String,
) -> (Array[@engine.Effect], Bytes) raise {
  let engine = @engine.Engine::new()
  let (_, start) = @engine.start_authenticated_binding(
    engine,
    @engine.sequential_transaction_id_source(0U),
    client_ipv4(),
    @engine.default_retransmission_policy,
    @engine.LongTerm("user", password),
  ).unwrap()
  let mut effects = start
  let mut last_request = b""
  for _round in 0..<4 {
    match first_datagram(effects) {
      None => break
      Some(request) => {
        last_request = request
        match
          @server.process_long_term_binding_request(
            request[:],
            client_ipv4(),
            @server.ServerConfig::new(),
            auth,
          ) {
          @server.Respond(response) =>
            effects = engine.handle(@engine.MessageReceived(response))
          @server.Drop(_) => fail("server dropped a request")
        }
      }
    }
  }
  (effects, last_request)
}

///|
fn completed_with_source(effects : Array[@engine.Effect]) -> Bool {
  effects
  .iter()
  .any(fn(effect) {
    match effect {
      @engine.EmitSuccess(id, message) =>
        @engine.extract_mapped_address(id, message) == Ok(client_ipv4())
      _ => false
    }
  })
}

///|
test "legacy long-term client and server complete a binding" {
  let (effects, request) = run_long_term_exchange(
    long_term_auth(true, None, []),
    "pass",
  )
  assert_true(completed_with_source(effects))
  let message = @protocol.decode_message(request[:]).unwrap()
  assert_true(
    message.find_attribute(@protocol.attribute_message_integrity) is Some(_),
  )
}

///|
test "SHA-256 password algorithm negotiation completes end to end" {
  let offered = @protocol.PasswordAlgorithms::new([
    @protocol.PasswordAlgorithm::sha256(),
    @protocol.PasswordAlgorithm::md5(),
  ])
  let (effects, request) = run_long_term_exchange(
    long_term_auth(true, Some(offered), []),
    "pass",
  )
  assert_true(completed_with_source(effects))
  let message = @protocol.decode_message(request[:]).unwrap()
  @test.assert_eq(
    @protocol.decode_password_algorithm(
      message.find_attribute(@protocol.attribute_password_algorithm).unwrap(),
    ),
    Ok(@protocol.PasswordAlgorithm::sha256()),
  )
}

///|
test "USERHASH anonymity completes end to end" {
  let offered = @protocol.PasswordAlgorithms::new([
    @protocol.PasswordAlgorithm::sha256(),
  ])
  let (effects, request) = run_long_term_exchange(
    long_term_auth(true, Some(offered), ["user"]),
    "pass",
  )
  assert_true(completed_with_source(effects))
  let message = @protocol.decode_message(request[:]).unwrap()
  assert_true(message.find_attribute(@protocol.attribute_username) is None)
  assert_true(message.find_attribute(@protocol.attribute_userhash) is Some(_))
}

///|
fn long_term_response(
  request : Bytes,
  auth : @server.LongTermAuthentication,
) -> Bytes raise {
  respond_bytes(
    @server.process_long_term_binding_request(
      request[:],
      client_ipv4(),
      @server.ServerConfig::new(),
      auth,
    ),
  )
}

///|
test "an unauthenticated request is challenged with REALM and NONCE" {
  let offered = @protocol.PasswordAlgorithms::new([
    @protocol.PasswordAlgorithm::sha256(),
  ])
  let request = @protocol.encode_message(
    @protocol.build_binding_request(server_test_id(), []).unwrap(),
  ).unwrap()
  let response = long_term_response(
    request,
    long_term_auth(true, Some(offered), []),
  )
  let message = @protocol.decode_message(response[:]).unwrap()
  @test.assert_eq(error_code_of(message), 401U)
  assert_true(message.find_attribute(@protocol.attribute_realm) is Some(_))
  let nonce = match
    @protocol.decode_text_attribute(
      message.find_attribute(@protocol.attribute_nonce).unwrap(),
    ) {
    Ok(@protocol.Nonce(text)) => text
    _ => fail("expected NONCE")
  }
  assert_true(
    @protocol.parse_nonce_cookie(nonce).unwrap().password_algorithms(),
  )
  @test.assert_eq(
    @protocol.decode_password_algorithms(
      message.find_attribute(@protocol.attribute_password_algorithms).unwrap(),
    ),
    Ok(offered),
  )
  assert_true(has_no_credentials(message))
}

///|
/// The engine's signed retry after a first challenge from `auth`.
fn signed_retry(
  auth : @server.LongTermAuthentication,
  password : String,
) -> Bytes raise {
  let engine = @engine.Engine::new()
  let (_, start) = @engine.start_authenticated_binding(
    engine,
    @engine.sequential_transaction_id_source(0U),
    client_ipv4(),
    @engine.default_retransmission_policy,
    @engine.LongTerm("user", password),
  ).unwrap()
  let challenge = long_term_response(first_datagram(start).unwrap(), auth)
  first_datagram(engine.handle(@engine.MessageReceived(challenge))).unwrap()
}

///|
test "a wrong password gets an unsigned 401" {
  let auth = long_term_auth(true, None, [])
  let response = long_term_response(signed_retry(auth, "wrong"), auth)
  let message = @protocol.decode_message(response[:]).unwrap()
  @test.assert_eq(error_code_of(message), 401U)
  assert_true(has_no_credentials(message))
}

///|
test "a stale nonce gets a signed 438 with a new nonce" {
  let auth = long_term_auth(false, None, [])
  let response = long_term_response(signed_retry(auth, "pass"), auth)
  let message = @protocol.decode_message(response[:]).unwrap()
  @test.assert_eq(error_code_of(message), 438U)
  let key = @protocol.LongTermCredentialKey::from_credentials(
    "user", "example.org", "pass",
  )
  @test.assert_eq(key.verify_message_integrity(response[:]), Ok(()))
  assert_true(message.find_attribute(@protocol.attribute_nonce) is Some(_))
}

///|
test "integrity without REALM is a 400" {
  let key = @protocol.LongTermCredentialKey::from_credentials(
    "user", "example.org", "pass",
  )
  let username = @protocol.encode_text_attribute(
    @protocol.Username(@protocol.WireText::from_bytes(b"user").unwrap()),
  ).unwrap()
  let nonce = @protocol.encode_text_attribute(
    @protocol.Nonce(@protocol.WireText::from_bytes(b"nonce-1").unwrap()),
  ).unwrap()
  let request = key
    .append_message_integrity(
      @protocol.encode_message(
        @protocol.build_binding_request(server_test_id(), [username, nonce]).unwrap(),
      ).unwrap()[:],
    )
    .unwrap()
  let message = @protocol.decode_message(
    long_term_response(request, long_term_auth(true, None, []))[:],
  ).unwrap()
  @test.assert_eq(error_code_of(message), 400U)
}
