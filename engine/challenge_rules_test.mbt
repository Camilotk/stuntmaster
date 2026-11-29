///|
fn example_org_key() -> @protocol.LongTermCredentialKey {
  @protocol.LongTermCredentialKey::from_credentials(
    "user", "example.org", "pass",
  )
}

///|
/// Starts a long-term binding and answers its first request with a 401
/// for "example.org"; returns the handle and the retry's wire id.
fn challenged_long_term_binding(
  engine : @engine.Engine,
) -> (@engine.BindingHandle, @protocol.TransactionId) raise {
  let (handle, _) = @engine.start_authenticated_binding(
    engine,
    @engine.sequential_transaction_id_source(0U),
    loopback_destination(),
    @engine.default_retransmission_policy,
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
  (handle, sent_transaction_id(retry))
}

///|
fn nonce_of(request : Bytes) -> String {
  let message = @protocol.decode_message(request[:]).unwrap()
  match
    @protocol.decode_text_attribute(
      message.find_attribute(@protocol.attribute_nonce).unwrap(),
    ) {
    Ok(@protocol.Nonce(text)) => @utf8.decode(text.bytes()[:]) catch { _ => "" }
    _ => ""
  }
}

///|
test "a stale nonce after the 401 retry is retried with the new nonce" {
  // RFC 8489 §9.2.5: on 438 "the client MUST retry the request, using the
  // new NONCE attribute supplied in the 438 (Stale Nonce) response".
  let engine = @engine.Engine::new()
  let (handle, retry_id) = challenged_long_term_binding(engine)
  let stale = engine.handle(
    @engine.MessageReceived(
      build_signed_challenge_response(
        retry_id,
        438U,
        "example.org",
        "nonce-2",
        example_org_key(),
      ),
    ),
  )
  let second_retry = sent_datagram(stale)
  @test.assert_eq(nonce_of(second_retry), "nonce-2")
  let second_id = sent_transaction_id(stale)
  assert_true(second_id != retry_id)
  let done = engine.handle(
    @engine.MessageReceived(
      build_signed_success_response(
        second_id,
        loopback_destination(),
        example_org_key(),
      ),
    ),
  )
  @test.assert_eq(done.length(), 2)
  assert_true(done[1] is @engine.EmitSuccess(_, _))
  @test.assert_eq(
    engine.transactions().find(handle.transaction_id()).unwrap().state(),
    @engine.Completed,
  )
}

///|
test "repeated stale nonces stop after the stale-nonce budget" {
  let engine = @engine.Engine::new()
  let (handle, retry_id) = challenged_long_term_binding(engine)
  let mut wire_id = retry_id
  // default_max_stale_nonce_retries 438s are each answered...
  for round in 0..<@engine.default_max_stale_nonce_retries {
    let effects = engine.handle(
      @engine.MessageReceived(
        build_signed_challenge_response(
          wire_id,
          438U,
          "example.org",
          "stale-\{round}",
          example_org_key(),
        ),
      ),
    )
    wire_id = sent_transaction_id(effects)
  }
  // ...and the next one ends the transaction.
  let last = engine.handle(
    @engine.MessageReceived(
      build_signed_challenge_response(
        wire_id,
        438U,
        "example.org",
        "stale-last",
        example_org_key(),
      ),
    ),
  )
  @test.assert_eq(last.length(), 2)
  @test.assert_eq(
    last[1],
    @engine.EmitProtocolError(
      handle.transaction_id(),
      @engine.AuthenticationFailed,
    ),
  )
}

///|
test "a 401 under the same realm is not retried with unchanged credentials" {
  // RFC 8489 §9.2.5: "The client MUST NOT perform this retry if it is not
  // changing the USERNAME, USERHASH, REALM, or its associated password from
  // the previous attempt." The budget is raised so only that rule can stop
  // the retry.
  let engine = @engine.Engine::new()
  let id = fresh_transaction_id(b'\x71')
  let spares = [
    fresh_transaction_id(b'\x72'),
    fresh_transaction_id(b'\x73'),
    fresh_transaction_id(b'\x74'),
  ]
  ignore(
    engine.handle(
      @engine.SendRequested(
        @engine.OutboundRequest::new(
          id,
          @protocol.Binding,
          loopback_destination(),
          @protocol.encode_message(
            @protocol.build_binding_request(id, []).unwrap(),
          ).unwrap(),
          @engine.default_retransmission_policy,
          @engine.LongTerm("user", "pass"),
          3,
        ).with_retry_transaction_ids(spares),
      ),
    ),
  )
  let retry_id = sent_transaction_id(
    engine.handle(
      @engine.MessageReceived(
        build_challenge_response(id, 401U, "example.org", "nonce-1"),
      ),
    ),
  )
  // The server rejects the credentials, signing with the previous key.
  let rejected = engine.handle(
    @engine.MessageReceived(
      build_signed_challenge_response(
        retry_id,
        401U,
        "example.org",
        "nonce-2",
        example_org_key(),
      ),
    ),
  )
  @test.assert_eq(rejected.length(), 2)
  @test.assert_eq(
    rejected[1],
    @engine.EmitProtocolError(id, @engine.AuthenticationFailed),
  )
}

///|
test "a 401 under a different realm is retried while budget remains" {
  let engine = @engine.Engine::new()
  let id = fresh_transaction_id(b'\x75')
  ignore(
    engine.handle(
      @engine.SendRequested(
        @engine.OutboundRequest::new(
          id,
          @protocol.Binding,
          loopback_destination(),
          @protocol.encode_message(
            @protocol.build_binding_request(id, []).unwrap(),
          ).unwrap(),
          @engine.default_retransmission_policy,
          @engine.LongTerm("user", "pass"),
          2,
        ).with_retry_transaction_ids([
          fresh_transaction_id(b'\x76'),
          fresh_transaction_id(b'\x77'),
        ]),
      ),
    ),
  )
  let retry_id = sent_transaction_id(
    engine.handle(
      @engine.MessageReceived(
        build_challenge_response(id, 401U, "example.org", "nonce-1"),
      ),
    ),
  )
  let moved = engine.handle(
    @engine.MessageReceived(
      build_signed_challenge_response(
        retry_id,
        401U,
        "other.example",
        "nonce-2",
        example_org_key(),
      ),
    ),
  )
  @test.assert_eq(sent_transaction_id(moved), fresh_transaction_id(b'\x77'))
}

///|
test "a 438 does not consume the 401 budget" {
  // Defaults: one 401 retry, two 438 retries. A 438 on the very first
  // request is retried; a later 401 under a new realm must still get the
  // 401 retry it is entitled to.
  let engine = @engine.Engine::new()
  let (handle, _) = @engine.start_authenticated_binding(
    engine,
    @engine.sequential_transaction_id_source(0U),
    loopback_destination(),
    @engine.default_retransmission_policy,
    @engine.LongTerm("user", "pass"),
  ).unwrap()
  let after_stale = sent_transaction_id(
    engine.handle(
      @engine.MessageReceived(
        build_challenge_response(
          handle.transaction_id(),
          438U,
          "example.org",
          "nonce-1",
        ),
      ),
    ),
  )
  let moved = engine.handle(
    @engine.MessageReceived(
      build_signed_challenge_response(
        after_stale,
        401U,
        "other.example",
        "nonce-2",
        example_org_key(),
      ),
    ),
  )
  @test.assert_eq(moved.length(), 3)
  assert_true(moved[1] is @engine.SendDatagram(_, _))
}

///|
test "a same-realm 401 that changes the password algorithm is retried" {
  // The derived key changes (MD5 -> SHA-256), so the credentials used are
  // not unchanged in the sense of RFC 8489 §9.2.5.
  let engine = @engine.Engine::new()
  let id = fresh_transaction_id(b'\x78')
  ignore(
    engine.handle(
      @engine.SendRequested(
        @engine.OutboundRequest::new(
          id,
          @protocol.Binding,
          loopback_destination(),
          @protocol.encode_message(
            @protocol.build_binding_request(id, []).unwrap(),
          ).unwrap(),
          @engine.default_retransmission_policy,
          @engine.LongTerm("user", "pass"),
          2,
        ).with_retry_transaction_ids([
          fresh_transaction_id(b'\x79'),
          fresh_transaction_id(b'\x7A'),
        ]),
      ),
    ),
  )
  let retry_id = sent_transaction_id(
    engine.handle(
      @engine.MessageReceived(
        build_challenge_response(id, 401U, "example.org", "nonce-1"),
      ),
    ),
  )
  // Same realm, now with the nonce cookie advertising PASSWORD-ALGORITHMS.
  let nonce = @protocol.build_nonce_with_cookie(
    @protocol.SecurityFeatures::new(
      password_algorithms=true,
      username_anonymity=false,
    ),
    "nonce-2",
  ).unwrap()
  let challenge = @protocol.encode_message(
    @protocol.Message::new(
      @protocol.Binding,
      @protocol.ErrorResponse,
      retry_id,
      [
        @protocol.encode_error_code(
          @protocol.ErrorCode::standard(@protocol.error_unauthenticated).unwrap(),
        ).unwrap(),
        @protocol.encode_text_attribute(
          @protocol.Realm(
            @protocol.WireText::from_bytes(b"example.org").unwrap(),
          ),
        ).unwrap(),
        @protocol.encode_text_attribute(@protocol.Nonce(nonce)).unwrap(),
        @protocol.encode_password_algorithms(
          @protocol.PasswordAlgorithms::new([
            @protocol.PasswordAlgorithm::sha256(),
          ]),
        ).unwrap(),
      ],
    ).unwrap(),
  ).unwrap()
  let signed = example_org_key().append_message_integrity(challenge[:]).unwrap()
  let effects = engine.handle(@engine.MessageReceived(signed))
  @test.assert_eq(sent_transaction_id(effects), fresh_transaction_id(b'\x7A'))
}
