///|
fn start_bare_long_term(engine : @engine.Engine) -> @protocol.TransactionId {
  start_long_term_binding(engine).0.transaction_id()
}

///|
/// An error response with `code` and, when given, a NONCE attribute.
fn error_response_with_nonce(
  id : @protocol.TransactionId,
  code : UInt32,
  nonce : @protocol.WireText?,
) -> Bytes {
  let attributes = [
    @protocol.encode_error_code(@protocol.ErrorCode::standard(code).unwrap()).unwrap(),
  ]
  match nonce {
    Some(text) =>
      attributes.push(
        @protocol.encode_text_attribute(@protocol.Nonce(text)).unwrap(),
      )
    None => ()
  }
  @protocol.encode_message(
    @protocol.Message::new(
      @protocol.Binding,
      @protocol.ErrorResponse,
      id,
      attributes,
    ).unwrap(),
  ).unwrap()
}

///|
fn cookie_nonce(password_algorithms : Bool) -> @protocol.WireText {
  @protocol.build_nonce_with_cookie(
    @protocol.SecurityFeatures::new(
      password_algorithms~,
      username_anonymity=false,
    ),
    "abcd",
  ).unwrap()
}

///|
test "an unsigned 400 on a long-term transaction is discarded as never received" {
  let engine = @engine.Engine::new()
  let id = start_bare_long_term(engine)
  @test.assert_eq(
    engine.handle(
      @engine.MessageReceived(
        error_response_with_nonce(id, @protocol.error_bad_request, None),
      ),
    ),
    [],
  )
  @test.assert_eq(
    engine.transactions().find(id).unwrap().state(),
    @engine.Pending,
  )
}

///|
test "a signed 400 after the challenge fails the long-term transaction" {
  let engine = @engine.Engine::new()
  let id = start_bare_long_term(engine)
  let retry_id = sent_transaction_id(
    engine.handle(
      @engine.MessageReceived(
        build_challenge_response(id, 401U, "example.org", "nonce-1"),
      ),
    ),
  )
  let signed = @protocol.LongTermCredentialKey::from_credentials(
      "user", "example.org", "pass",
    )
    .append_message_integrity(
      error_response_with_nonce(retry_id, @protocol.error_bad_request, None)[:],
    )
    .unwrap()
  let effects = engine.handle(@engine.MessageReceived(signed))
  @test.assert_eq(effects.length(), 2)
  match effects[1] {
    @engine.EmitProtocolError(_, @engine.ServerError(error_code, _)) =>
      @test.assert_eq(error_code.code(), 400U)
    _ => fail("expected ServerError(400)")
  }
}

///|
test "a response advertising password algorithms without listing them is ignored" {
  let engine = @engine.Engine::new()
  let id = start_bare_long_term(engine)
  @test.assert_eq(
    engine.handle(
      @engine.MessageReceived(
        error_response_with_nonce(
          id,
          @protocol.error_server_error,
          Some(cookie_nonce(true)),
        ),
      ),
    ),
    [],
  )
  @test.assert_eq(
    engine.transactions().find(id).unwrap().state(),
    @engine.Pending,
  )
}

///|
test "the same response without the password-algorithms bit fails normally" {
  let engine = @engine.Engine::new()
  let id = start_bare_long_term(engine)
  let effects = engine.handle(
    @engine.MessageReceived(
      error_response_with_nonce(
        id,
        @protocol.error_server_error,
        Some(cookie_nonce(false)),
      ),
    ),
  )
  @test.assert_eq(effects.length(), 2)
  assert_true(
    effects[1] is @engine.EmitProtocolError(_, @engine.ServerError(_, _)),
  )
}

///|
test "the 400 discard rule is long-term only" {
  let engine = @engine.Engine::new()
  let (handle, _) = @engine.start_binding(
    engine,
    @engine.sequential_transaction_id_source(0U),
    loopback_destination(),
    @engine.default_retransmission_policy,
  ).unwrap()
  let effects = engine.handle(
    @engine.MessageReceived(
      error_response_with_nonce(
        handle.transaction_id(),
        @protocol.error_bad_request,
        None,
      ),
    ),
  )
  @test.assert_eq(effects.length(), 2)
  match effects[1] {
    @engine.EmitProtocolError(_, @engine.ServerError(error_code, _)) =>
      @test.assert_eq(error_code.code(), 400U)
    _ => fail("expected ServerError(400)")
  }
  @test.assert_eq(
    engine.transactions().find(handle.transaction_id()).unwrap().state(),
    @engine.Failed,
  )
}

///|
test "a 400 carrying an integrity attribute is not discarded before the challenge" {
  // RFC 8489 §9.2.5 discards a 400 that "does not contain either" integrity
  // attribute. Before the first challenge nothing can be verified, so an
  // attribute that is present is not "absent": the 400 fails the
  // transaction like any other unauthenticated error at that stage.
  let engine = @engine.Engine::new()
  let id = start_bare_long_term(engine)
  let with_integrity = @protocol.ShortTermCredential::new(b"unverifiable"[:])
    .append_message_integrity(
      error_response_with_nonce(id, @protocol.error_bad_request, None)[:],
    )
    .unwrap()
  let effects = engine.handle(@engine.MessageReceived(with_integrity))
  @test.assert_eq(effects.length(), 2)
  match effects[1] {
    @engine.EmitProtocolError(_, @engine.ServerError(error_code, _)) =>
      @test.assert_eq(error_code.code(), 400U)
    _ => fail("expected ServerError(400)")
  }
}

///|
test "the 400 rule applies to error responses only" {
  // A success response carrying a stray ERROR-CODE 400 still completes.
  let engine = @engine.Engine::new()
  let id = start_bare_long_term(engine)
  let success = @protocol.encode_message(
    @protocol.Message::new(@protocol.Binding, @protocol.SuccessResponse, id, [
      @protocol.encode_xor_mapped_address_attribute(loopback_destination(), id).unwrap(),
      @protocol.encode_error_code(
        @protocol.ErrorCode::standard(@protocol.error_bad_request).unwrap(),
      ).unwrap(),
    ]).unwrap(),
  ).unwrap()
  let effects = engine.handle(@engine.MessageReceived(success))
  @test.assert_eq(effects.length(), 2)
  assert_true(effects[1] is @engine.EmitSuccess(_, _))
}
