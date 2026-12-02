///|
/// One send, then one short wait before the transaction times out.
fn quick_policy() -> @engine.RetransmissionPolicy {
  @engine.RetransmissionPolicy::new(10, 0, 10)
}

///|
fn short_term_request(
  id : @protocol.TransactionId,
  reliability : @engine.TransportReliability,
) -> @engine.OutboundRequest {
  let bytes = @protocol.ShortTermCredential::new(short_term_test_password()[:])
    .append_message_integrity_sha256(
      @protocol.encode_message(@protocol.build_binding_request(id, []).unwrap()).unwrap()[:],
    )
    .unwrap()
  @engine.OutboundRequest::new(
    id,
    @protocol.Binding,
    loopback_destination(),
    bytes,
    quick_policy(),
    @engine.ShortTermWithUsername("evtj:h6vY", short_term_test_password()),
    0,
  ).with_transport_reliability(reliability)
}

///|
fn timer_of(effects : Array[@engine.Effect]) -> @engine.TimerId raise {
  for effect in effects {
    if effect is @engine.ScheduleTimer(timer_id, _) {
      return timer_id
    }
  }
  fail("expected a ScheduleTimer effect")
}

///|
fn forged_success(id : @protocol.TransactionId) -> Bytes {
  build_success_response(id, loopback_destination())
}

///|
test "unreliable: only forged responses then a timeout signal an integrity violation" {
  let engine = @engine.Engine::new()
  let id = fresh_transaction_id(b'\x81')
  let timer = timer_of(
    engine.handle(
      @engine.SendRequested(short_term_request(id, @engine.Unreliable)),
    ),
  )
  @test.assert_eq(engine.handle(@engine.MessageReceived(forged_success(id))), [])
  @test.assert_eq(engine.handle(@engine.TimerFired(timer)), [
    @engine.EmitProtocolError(id, @engine.IntegrityViolation),
  ])
  @test.assert_eq(
    engine.transactions().find(id).unwrap().state(),
    @engine.Failed,
  )
}

///|
test "unreliable: a timeout without forged responses is still a timeout" {
  let engine = @engine.Engine::new()
  let id = fresh_transaction_id(b'\x82')
  let timer = timer_of(
    engine.handle(
      @engine.SendRequested(short_term_request(id, @engine.Unreliable)),
    ),
  )
  @test.assert_eq(engine.handle(@engine.TimerFired(timer)), [
    @engine.EmitTimeout(id),
  ])
}

///|
test "reliable: a forged response ends the transaction immediately" {
  let engine = @engine.Engine::new()
  let id = fresh_transaction_id(b'\x83')
  ignore(
    engine.handle(
      @engine.SendRequested(short_term_request(id, @engine.Reliable)),
    ),
  )
  let effects = engine.handle(@engine.MessageReceived(forged_success(id)))
  @test.assert_eq(effects.length(), 2)
  assert_true(effects[0] is @engine.CancelTimer(_))
  @test.assert_eq(
    effects[1],
    @engine.EmitProtocolError(id, @engine.IntegrityViolation),
  )
  @test.assert_eq(
    engine.transactions().find(id).unwrap().state(),
    @engine.Failed,
  )
}

///|
test "reliable: a genuine response completes normally" {
  let engine = @engine.Engine::new()
  let id = fresh_transaction_id(b'\x84')
  ignore(
    engine.handle(
      @engine.SendRequested(short_term_request(id, @engine.Reliable)),
    ),
  )
  let effects = engine.handle(
    @engine.MessageReceived(sign_short_term(forged_success(id))),
  )
  assert_true(effects[1] is @engine.EmitSuccess(_, _))
}

///|
test "a challenge retry starts a fresh attempt for integrity accounting" {
  let engine = @engine.Engine::new()
  let (handle, _) = start_long_term_binding(engine)
  let key = @protocol.LongTermCredentialKey::from_credentials(
    "user", "example.org", "pass",
  )
  let first_retry = engine.handle(
    @engine.MessageReceived(
      build_challenge_response(
        handle.transaction_id(),
        401U,
        "example.org",
        "nonce-1",
      ),
    ),
  )
  let retry_id = sent_transaction_id(first_retry)
  // A forged (unsigned) success on the live wire id is discarded...
  @test.assert_eq(
    engine.handle(@engine.MessageReceived(forged_success(retry_id))),
    [],
  )
  // ...then a genuine 438 starts a new attempt...
  let second_retry = engine.handle(
    @engine.MessageReceived(
      build_signed_challenge_response(
        retry_id, 438U, "example.org", "nonce-2", key,
      ),
    ),
  )
  // ...which times out on its own, with nothing forged: a plain timeout.
  let mut timer = timer_of(second_retry)
  let mut last : Array[@engine.Effect] = []
  for _ in 0..<10 {
    last = engine.handle(@engine.TimerFired(timer))
    match last {
      [@engine.EmitTimeout(_)] | [@engine.EmitProtocolError(_, _)] => break
      _ => timer = timer_of(last)
    }
  }
  @test.assert_eq(last, [@engine.EmitTimeout(handle.transaction_id())])
}

///|
test "long-term: a forged response after the retry then a timeout is a violation" {
  let engine = @engine.Engine::new()
  let (handle, _) = start_long_term_binding(engine)
  let retry = engine.handle(
    @engine.MessageReceived(
      build_challenge_response(
        handle.transaction_id(),
        401U,
        "example.org",
        "nonce-1",
      ),
    ),
  )
  let retry_id = sent_transaction_id(retry)
  @test.assert_eq(
    engine.handle(@engine.MessageReceived(forged_success(retry_id))),
    [],
  )
  let mut timer = timer_of(retry)
  let mut last : Array[@engine.Effect] = []
  for _ in 0..<10 {
    last = engine.handle(@engine.TimerFired(timer))
    match last {
      [@engine.EmitTimeout(_)] | [@engine.EmitProtocolError(_, _)] => break
      _ => timer = timer_of(last)
    }
  }
  @test.assert_eq(last, [
    @engine.EmitProtocolError(
      handle.transaction_id(),
      @engine.IntegrityViolation,
    ),
  ])
}

///|
/// A long-term binding over `reliability` that has answered its first 401;
/// returns the handle and the retry's wire id.
fn long_term_after_challenge(
  engine : @engine.Engine,
  reliability : @engine.TransportReliability,
) -> (@engine.BindingHandle, @protocol.TransactionId) raise {
  let (handle, _) = @engine.start_authenticated_binding(
    engine,
    @engine.sequential_transaction_id_source(0U),
    loopback_destination(),
    @engine.default_retransmission_policy,
    @engine.LongTerm("user", "pass"),
    reliability~,
  ).unwrap()
  let retry = engine.handle(
    @engine.MessageReceived(
      build_challenge_response(
        handle.transaction_id(),
        401U,
        "example.org",
        "nonce-1",
      ),
    ),
  )
  (handle, sent_transaction_id(retry))
}

///|
test "reliable: an unsigned 401 after the retry means rejected credentials" {
  // RFC 8489 §9.2.4: the server need not sign a 401 for bad credentials.
  // Same realm, unchanged credentials: no retry (§9.2.5). Injecting into a
  // TCP/TLS stream needs an on-path attacker, so end the transaction now.
  let engine = @engine.Engine::new()
  let (handle, retry_id) = long_term_after_challenge(engine, @engine.Reliable)
  let effects = engine.handle(
    @engine.MessageReceived(
      build_challenge_response(retry_id, 401U, "example.org", "nonce-2"),
    ),
  )
  @test.assert_eq(effects.length(), 2)
  @test.assert_eq(
    effects[1],
    @engine.EmitProtocolError(
      handle.transaction_id(),
      @engine.AuthenticationFailed,
    ),
  )
}

///|
test "unreliable: a forged unsigned 401 cannot end the transaction early" {
  // Over UDP an off-path attacker can inject an unsigned 401. It is
  // remembered, not acted on: the genuine signed success still completes.
  let engine = @engine.Engine::new()
  let (handle, retry_id) = long_term_after_challenge(engine, @engine.Unreliable)
  @test.assert_eq(
    engine.handle(
      @engine.MessageReceived(
        build_challenge_response(retry_id, 401U, "example.org", "nonce-2"),
      ),
    ),
    [],
  )
  let key = @protocol.LongTermCredentialKey::from_credentials(
    "user", "example.org", "pass",
  )
  let effects = engine.handle(
    @engine.MessageReceived(
      build_signed_success_response(retry_id, loopback_destination(), key),
    ),
  )
  @test.assert_eq(effects.length(), 2)
  assert_true(effects[1] is @engine.EmitSuccess(_, _))
  @test.assert_eq(
    engine.transactions().find(handle.transaction_id()).unwrap().state(),
    @engine.Completed,
  )
}

///|
test "unreliable: a rejection that is all we hear ends as AuthenticationFailed" {
  let engine = @engine.Engine::new()
  let (handle, _) = @engine.start_authenticated_binding(
    engine,
    @engine.sequential_transaction_id_source(0U),
    loopback_destination(),
    quick_policy(),
    @engine.LongTerm("user", "pass"),
  ).unwrap()
  let retry = engine.handle(
    @engine.MessageReceived(
      build_challenge_response(
        handle.transaction_id(),
        401U,
        "example.org",
        "nonce-1",
      ),
    ),
  )
  let retry_id = sent_transaction_id(retry)
  ignore(
    engine.handle(
      @engine.MessageReceived(
        build_challenge_response(retry_id, 401U, "example.org", "nonce-2"),
      ),
    ),
  )
  @test.assert_eq(engine.handle(@engine.TimerFired(timer_of(retry))), [
    @engine.EmitProtocolError(
      handle.transaction_id(),
      @engine.AuthenticationFailed,
    ),
  ])
}

///|
test "an unsigned challenge cannot change the realm once a key exists" {
  // Otherwise a forged 438 for another realm would make the client derive a
  // new key and reject every genuine response afterwards.
  // Over UDP it is discarded and the genuine success still completes;
  // over TCP/TLS it ends the transaction (see the reliable test below).
  for reliability in [@engine.Unreliable] {
    let engine = @engine.Engine::new()
    let (handle, retry_id) = long_term_after_challenge(engine, reliability)
    for code in [438U, 401U] {
      @test.assert_eq(
        engine.handle(
          @engine.MessageReceived(
            build_challenge_response(retry_id, code, "evil.example", "nonce-x"),
          ),
        ),
        [],
      )
    }
    let key = @protocol.LongTermCredentialKey::from_credentials(
      "user", "example.org", "pass",
    )
    let effects = engine.handle(
      @engine.MessageReceived(
        build_signed_success_response(retry_id, loopback_destination(), key),
      ),
    )
    assert_true(effects[1] is @engine.EmitSuccess(_, _))
    @test.assert_eq(
      engine.transactions().find(handle.transaction_id()).unwrap().state(),
      @engine.Completed,
    )
  }
}

///|
test "an unsigned 438 after the retry is retried with the new nonce" {
  // RFC 8489 §9.2.4: a 438 "MAY include" integrity; the client "MUST retry".
  for reliability in [@engine.Unreliable, @engine.Reliable] {
    let engine = @engine.Engine::new()
    let (_, retry_id) = long_term_after_challenge(engine, reliability)
    let effects = engine.handle(
      @engine.MessageReceived(
        build_challenge_response(retry_id, 438U, "example.org", "nonce-2"),
      ),
    )
    @test.assert_eq(effects.length(), 3)
    assert_true(effects[1] is @engine.SendDatagram(_, _))
  }
}

///|
test "an unsigned 400 after the retry is discarded, even over a reliable transport" {
  let engine = @engine.Engine::new()
  let (handle, retry_id) = long_term_after_challenge(engine, @engine.Reliable)
  @test.assert_eq(
    engine.handle(
      @engine.MessageReceived(
        build_error_response(retry_id, 400U, "Bad Request"),
      ),
    ),
    [],
  )
  @test.assert_eq(
    engine.transactions().find(handle.transaction_id()).unwrap().state(),
    @engine.Pending,
  )
}

///|
test "a 401 whose integrity is present but wrong is an integrity failure" {
  let engine = @engine.Engine::new()
  let (handle, retry_id) = long_term_after_challenge(engine, @engine.Reliable)
  let wrong_key = @protocol.LongTermCredentialKey::from_credentials(
    "user", "example.org", "not-the-password",
  )
  let effects = engine.handle(
    @engine.MessageReceived(
      build_signed_challenge_response(
        retry_id, 401U, "example.org", "nonce-2", wrong_key,
      ),
    ),
  )
  @test.assert_eq(effects.length(), 2)
  @test.assert_eq(
    effects[1],
    @engine.EmitProtocolError(
      handle.transaction_id(),
      @engine.IntegrityViolation,
    ),
  )
}

///|
test "start_binding and start_authenticated_binding accept a transport reliability" {
  let engine = @engine.Engine::new()
  let (handle, _) = @engine.start_authenticated_binding(
    engine,
    @engine.sequential_transaction_id_source(0U),
    loopback_destination(),
    @engine.reliable_transport_policy,
    @engine.ShortTermWithUsername("evtj:h6vY", short_term_test_password()),
    reliability=@engine.Reliable,
  ).unwrap()
  let effects = engine.handle(
    @engine.MessageReceived(forged_success(handle.transaction_id())),
  )
  @test.assert_eq(
    effects[1],
    @engine.EmitProtocolError(
      handle.transaction_id(),
      @engine.IntegrityViolation,
    ),
  )
  let plain = @engine.Engine::new()
  let (_, start) = @engine.start_binding(
    plain,
    @engine.sequential_transaction_id_source(0U),
    loopback_destination(),
    @engine.reliable_transport_policy,
    reliability=@engine.Reliable,
  ).unwrap()
  @test.assert_eq(start.length(), 2)
}

///|
fn signed_success_for(id : @protocol.TransactionId) -> Bytes {
  build_signed_success_response(
    id,
    loopback_destination(),
    @protocol.LongTermCredentialKey::from_credentials(
      "user", "example.org", "pass",
    ),
  )
}

///|
test "unreliable: forged unsigned 438s cannot exhaust the budget into a failure" {
  let engine = @engine.Engine::new()
  let (handle, retry_id) = long_term_after_challenge(engine, @engine.Unreliable)
  let mut wire_id = retry_id
  // Far more forged 438s than the stale-nonce budget and the spare ids.
  for round in 0..<6 {
    let effects = engine.handle(
      @engine.MessageReceived(
        build_challenge_response(
          wire_id,
          438U,
          "example.org",
          "forged-\{round}",
        ),
      ),
    )
    for effect in effects {
      assert_false(effect is @engine.EmitProtocolError(_, _))
    }
    match effects {
      [] => ()
      _ => wire_id = sent_transaction_id(effects)
    }
  }
  let done = engine.handle(@engine.MessageReceived(signed_success_for(wire_id)))
  assert_true(done[1] is @engine.EmitSuccess(_, _))
  @test.assert_eq(
    engine.transactions().find(handle.transaction_id()).unwrap().state(),
    @engine.Completed,
  )
}

///|
test "unreliable: a forged unsigned 438 without a NONCE is discarded" {
  let engine = @engine.Engine::new()
  let (handle, retry_id) = long_term_after_challenge(engine, @engine.Unreliable)
  let no_nonce = @protocol.encode_message(
    @protocol.Message::new(
      @protocol.Binding,
      @protocol.ErrorResponse,
      retry_id,
      [
        @protocol.encode_error_code(
          @protocol.ErrorCode::standard(@protocol.error_stale_nonce).unwrap(),
        ).unwrap(),
        @protocol.encode_text_attribute(
          @protocol.Realm(
            @protocol.WireText::from_bytes(b"example.org").unwrap(),
          ),
        ).unwrap(),
      ],
    ).unwrap(),
  ).unwrap()
  @test.assert_eq(engine.handle(@engine.MessageReceived(no_nonce)), [])
  @test.assert_eq(
    engine.transactions().find(handle.transaction_id()).unwrap().state(),
    @engine.Pending,
  )
}

///|
test "unreliable: a forged unsigned 438 does not erase a recorded rejection" {
  let engine = @engine.Engine::new()
  let (handle, _) = @engine.start_authenticated_binding(
    engine,
    @engine.sequential_transaction_id_source(0U),
    loopback_destination(),
    quick_policy(),
    @engine.LongTerm("user", "pass"),
  ).unwrap()
  let retry = engine.handle(
    @engine.MessageReceived(
      build_challenge_response(
        handle.transaction_id(),
        401U,
        "example.org",
        "nonce-1",
      ),
    ),
  )
  let retry_id = sent_transaction_id(retry)
  // The genuine server rejects the credentials (unsigned 401)...
  ignore(
    engine.handle(
      @engine.MessageReceived(
        build_challenge_response(retry_id, 401U, "example.org", "nonce-2"),
      ),
    ),
  )
  // ...and a forged unsigned 438 provokes another retry.
  let forged = engine.handle(
    @engine.MessageReceived(
      build_challenge_response(retry_id, 438U, "example.org", "forged"),
    ),
  )
  @test.assert_eq(engine.handle(@engine.TimerFired(timer_of(forged))), [
    @engine.EmitProtocolError(
      handle.transaction_id(),
      @engine.AuthenticationFailed,
    ),
  ])
}

///|
/// A long-term binding over `reliability` answered with a 401 whose NONCE
/// cookie advertises password algorithms (SHA-256) and username anonymity;
/// returns the handle, the retry's wire id and the retry datagram.
fn anonymous_long_term_binding(
  engine : @engine.Engine,
  reliability : @engine.TransportReliability,
) -> (@engine.BindingHandle, @protocol.TransactionId, Bytes) raise {
  let (handle, _) = @engine.start_authenticated_binding(
    engine,
    @engine.sequential_transaction_id_source(0U),
    loopback_destination(),
    @engine.default_retransmission_policy,
    @engine.LongTerm("user", "pass"),
    reliability~,
  ).unwrap()
  let retry = sent_datagram(
    engine.handle(
      @engine.MessageReceived(
        anonymity_challenge(handle.transaction_id(), 401U, true, "nonce-1"),
      ),
    ),
  )
  let id = @protocol.decode_message(retry[:]).unwrap().header().transaction_id()
  (handle, id, retry)
}

///|
/// An unsigned challenge for "example.org" offering SHA-256, whose cookie
/// sets "password algorithms" and, when `anonymous`, "username anonymity".
fn anonymity_challenge(
  id : @protocol.TransactionId,
  code : UInt32,
  anonymous : Bool,
  suffix : String,
) -> Bytes {
  let nonce = @protocol.build_nonce_with_cookie(
    @protocol.SecurityFeatures::new(
      password_algorithms=true,
      username_anonymity=anonymous,
    ),
    suffix,
  ).unwrap()
  @protocol.encode_message(
    @protocol.Message::new(@protocol.Binding, @protocol.ErrorResponse, id, [
      @protocol.encode_error_code(@protocol.ErrorCode::standard(code).unwrap()).unwrap(),
      @protocol.encode_text_attribute(
        @protocol.Realm(@protocol.WireText::from_bytes(b"example.org").unwrap()),
      ).unwrap(),
      @protocol.encode_text_attribute(@protocol.Nonce(nonce)).unwrap(),
      @protocol.encode_password_algorithms(
        @protocol.PasswordAlgorithms::new([
          @protocol.PasswordAlgorithm::sha256(),
        ]),
      ).unwrap(),
    ]).unwrap(),
  ).unwrap()
}

///|
test "a forged unsigned 438 cannot switch off username anonymity" {
  // RFC 8489 §16.1.3: dropping a security feature on the path is a
  // bid-down. An unprotected challenge must keep the whole security-feature
  // field of the current key, or the client would send USERNAME in clear.
  let engine = @engine.Engine::new()
  let (handle, retry_id, retry) = anonymous_long_term_binding(
    engine,
    @engine.Unreliable,
  )
  assert_true(
    @protocol.decode_message(retry[:])
    .unwrap()
    .find_attribute(@protocol.attribute_userhash)
    is Some(_),
  )
  @test.assert_eq(
    engine.handle(
      @engine.MessageReceived(
        anonymity_challenge(retry_id, 438U, false, "forged"),
      ),
    ),
    [],
  )
  @test.assert_eq(
    engine
    .transactions()
    .find(handle.transaction_id())
    .unwrap()
    .wire_transaction_id(),
    retry_id,
  )
  // The same 438 keeping the features is still retried with USERHASH.
  let genuine = sent_datagram(
    engine.handle(
      @engine.MessageReceived(anonymity_challenge(retry_id, 438U, true, "n2")),
    ),
  )
  let message = @protocol.decode_message(genuine[:]).unwrap()
  assert_true(message.find_attribute(@protocol.attribute_username) is None)
  assert_true(message.find_attribute(@protocol.attribute_userhash) is Some(_))
}

///|
test "reliable: an unprotected challenge that would change the key ends the transaction" {
  let engine = @engine.Engine::new()
  let (handle, retry_id) = long_term_after_challenge(engine, @engine.Reliable)
  let effects = engine.handle(
    @engine.MessageReceived(
      build_challenge_response(retry_id, 438U, "evil.example", "nonce-x"),
    ),
  )
  @test.assert_eq(effects.length(), 2)
  @test.assert_eq(
    effects[1],
    @engine.EmitProtocolError(
      handle.transaction_id(),
      @engine.IntegrityViolation,
    ),
  )
}

///|
test "unreliable: an unprotected key-changing challenge is recorded as an integrity failure" {
  let engine = @engine.Engine::new()
  let (handle, _) = @engine.start_authenticated_binding(
    engine,
    @engine.sequential_transaction_id_source(0U),
    loopback_destination(),
    quick_policy(),
    @engine.LongTerm("user", "pass"),
  ).unwrap()
  let retry = engine.handle(
    @engine.MessageReceived(
      build_challenge_response(
        handle.transaction_id(),
        401U,
        "example.org",
        "nonce-1",
      ),
    ),
  )
  let retry_id = sent_transaction_id(retry)
  @test.assert_eq(
    engine.handle(
      @engine.MessageReceived(
        build_challenge_response(retry_id, 438U, "evil.example", "nonce-x"),
      ),
    ),
    [],
  )
  @test.assert_eq(engine.handle(@engine.TimerFired(timer_of(retry))), [
    @engine.EmitProtocolError(
      handle.transaction_id(),
      @engine.IntegrityViolation,
    ),
  ])
}
