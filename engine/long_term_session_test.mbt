///|
/// RFC 8489 §9.2.3.2: once a transaction has completed, "the client SHOULD
/// cache the username, password, realm, and nonce", and a subsequent
/// request "MUST include either the USERNAME or USERHASH, REALM, NONCE, and
/// PASSWORD-ALGORITHM attributes with these cached values" and the
/// integrity attribute matching the first response's (§9.1.5).

///|
fn session_auth(
  algorithms : @protocol.PasswordAlgorithms?,
  anonymity : Bool,
  fresh : (@protocol.WireText) -> Bool,
  counter : @ref.Ref[Int32],
) -> @server.LongTermAuthentication {
  let issue = _ => {
    counter.val += 1
    "nonce-\{counter.val}"
  }
  let lookup = name => if name == "user" { Some("pass") } else { None }
  let usernames = if anonymity { ["user"] } else { [] }
  match algorithms {
    Some(list) =>
      @server.LongTermAuthentication::new(
        "example.org",
        issue,
        (nonce, _) => fresh(nonce),
        lookup,
        password_algorithms=list,
        usernames~,
      )
    None =>
      @server.LongTermAuthentication::new(
        "example.org",
        issue,
        (nonce, _) => fresh(nonce),
        lookup,
        usernames~,
      )
  }
}

///|
/// Runs one Binding transaction against the server; returns the requests
/// the server saw, the final effects and the transaction id.
fn run_binding(
  engine : @engine.Engine,
  auth : @server.LongTermAuthentication,
  seed : UInt32,
  session : @engine.LongTermSession?,
) -> (Array[Bytes], Array[@engine.Effect], @protocol.TransactionId) raise {
  let (handle, start) = @engine.start_transaction(
    engine,
    @engine.sequential_transaction_id_source(seed),
    loopback_destination(),
    @protocol.Binding,
    [],
    @engine.default_retransmission_policy,
    @engine.LongTerm("user", "pass"),
    session?,
  ).unwrap()
  let requests = []
  let mut effects = start
  for _ in 0..<4 {
    guard effects.iter().find_first(e => e is @engine.SendDatagram(_, _))
      is Some(@engine.SendDatagram(request, _)) else {
      break
    }
    requests.push(request)
    match
      @server.process_long_term_binding_request(
        request[:],
        loopback_destination(),
        @server.ServerConfig::new(),
        auth,
      ) {
      @server.Respond(response) =>
        effects = engine.handle(@engine.MessageReceived(response))
      @server.Drop(_) => fail("server dropped a request")
    }
  }
  (requests, effects, handle.transaction_id())
}

///|
fn succeeded(effects : Array[@engine.Effect]) -> Bool {
  effects.iter().any(e => e is @engine.EmitSuccess(_, _))
}

///|
fn has(request : Bytes, attribute_type : UInt32) -> Bool {
  @protocol.decode_message(request[:]).unwrap().find_attribute(attribute_type)
  is Some(_)
}

///|
test "a session makes the next request authenticated from the start" {
  let counter = @ref.Ref::Ref(0)
  let auth = session_auth(None, false, _ => true, counter)
  let engine = @engine.Engine::new()
  let (first, effects, id) = run_binding(engine, auth, 0, None)
  assert_true(succeeded(effects))
  assert_eq(first.length(), 2)
  guard engine.long_term_session(id) is Some(session) else {
    fail("no session after a successful long-term transaction")
  }
  assert_eq(session.realm().bytes(), b"example.org")
  let (second, effects, _) = run_binding(engine, auth, 100, Some(session))
  assert_true(succeeded(effects))
  // One request, already carrying the credentials (no 401 round trip).
  assert_eq(second.length(), 1)
  for
    attribute_type in [
      @protocol.attribute_username, @protocol.attribute_realm, @protocol.attribute_nonce,
      @protocol.attribute_message_integrity,
    ] {
    assert_true(has(second[0], attribute_type))
  }
  assert_false(has(second[0], @protocol.attribute_message_integrity_sha256))
}

///|
test "a session keeps SHA-256 negotiation and sends only MESSAGE-INTEGRITY-SHA256" {
  let counter = @ref.Ref::Ref(0)
  let offered = @protocol.PasswordAlgorithms::new([
    @protocol.PasswordAlgorithm::sha256(),
    @protocol.PasswordAlgorithm::md5(),
  ])
  let auth = session_auth(Some(offered), false, _ => true, counter)
  let engine = @engine.Engine::new()
  let (_, effects, id) = run_binding(engine, auth, 0, None)
  assert_true(succeeded(effects))
  let session = engine.long_term_session(id).unwrap()
  assert_eq(
    session.password_algorithm(),
    Some(@protocol.PasswordAlgorithm::sha256()),
  )
  let (second, effects, _) = run_binding(engine, auth, 100, Some(session))
  assert_true(succeeded(effects))
  assert_eq(second.length(), 1)
  assert_true(has(second[0], @protocol.attribute_password_algorithms))
  assert_true(has(second[0], @protocol.attribute_password_algorithm))
  assert_true(has(second[0], @protocol.attribute_message_integrity_sha256))
  assert_false(has(second[0], @protocol.attribute_message_integrity))
}

///|
test "a session keeps username anonymity (USERHASH)" {
  let counter = @ref.Ref::Ref(0)
  let auth = session_auth(None, true, _ => true, counter)
  let engine = @engine.Engine::new()
  let (_, effects, id) = run_binding(engine, auth, 0, None)
  assert_true(succeeded(effects))
  let session = engine.long_term_session(id).unwrap()
  let (second, effects, _) = run_binding(engine, auth, 100, Some(session))
  assert_true(succeeded(effects))
  assert_eq(second.length(), 1)
  assert_true(has(second[0], @protocol.attribute_userhash))
  assert_false(has(second[0], @protocol.attribute_username))
}

///|
/// §9.2.5: a 438 is retried with the new NONCE; the session then carries it.
test "a stale session nonce is refreshed through a 438" {
  let counter = @ref.Ref::Ref(0)
  let auth = session_auth(
    None,
    false,
    nonce => {
      let text = @utf8.decode(nonce.bytes()[:]) catch { _ => "" }
      text.has_suffix("nonce-\{counter.val}")
    },
    counter,
  )
  let engine = @engine.Engine::new()
  let (_, effects, id) = run_binding(engine, auth, 0, None)
  assert_true(succeeded(effects))
  let session = engine.long_term_session(id).unwrap()
  // The server moves on: the cached nonce is now stale.
  counter.val += 1
  let (second, effects, id) = run_binding(engine, auth, 100, Some(session))
  assert_true(succeeded(effects))
  assert_eq(second.length(), 2)
  let refreshed = engine.long_term_session(id).unwrap()
  assert_true(refreshed.nonce() != session.nonce())
}

///|
test "a session is used only with the credential it was made with" {
  let counter = @ref.Ref::Ref(0)
  let auth = session_auth(None, false, _ => true, counter)
  let engine = @engine.Engine::new()
  let (_, _, id) = run_binding(engine, auth, 0, None)
  let session = engine.long_term_session(id).unwrap()
  let (_, start) = @engine.start_transaction(
    engine,
    @engine.sequential_transaction_id_source(200),
    loopback_destination(),
    @protocol.Binding,
    [],
    @engine.default_retransmission_policy,
    @engine.LongTerm("someone-else", "pass"),
    session~,
  ).unwrap()
  guard start.iter().find_first(e => e is @engine.SendDatagram(_, _))
    is Some(@engine.SendDatagram(request, _)) else {
    fail("expected a request")
  }
  // §9.2.3.1: an unestablished credential sends the first request bare.
  assert_false(has(request, @protocol.attribute_username))
  assert_false(has(request, @protocol.attribute_message_integrity))
}

///|
test "no session without a completed long-term transaction" {
  let engine = @engine.Engine::new()
  let (handle, _) = @engine.start_binding(
    engine,
    @engine.sequential_transaction_id_source(300),
    loopback_destination(),
    @engine.default_retransmission_policy,
  ).unwrap()
  assert_eq(engine.long_term_session(handle.transaction_id()), None)
}
