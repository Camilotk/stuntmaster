///|
fn negotiation_challenge(
  transaction_id : @protocol.TransactionId,
  features : @protocol.SecurityFeatures?,
  offered : Array[@protocol.PasswordAlgorithm],
) -> Bytes {
  challenge_with_offer(transaction_id, features, Some(offered))
}

///|
fn challenge_with_offer(
  transaction_id : @protocol.TransactionId,
  features : @protocol.SecurityFeatures?,
  offered : Array[@protocol.PasswordAlgorithm]?,
) -> Bytes {
  let nonce = match features {
    Some(value) =>
      @protocol.build_nonce_with_cookie(value, "f//499k954d6OL34").unwrap()
    None => @protocol.WireText::from_bytes(b"f//499k954d6OL34").unwrap()
  }
  let attributes = [
    @protocol.encode_error_code(
      @protocol.ErrorCode::standard(@protocol.error_unauthenticated).unwrap(),
    ).unwrap(),
    @protocol.encode_text_attribute(
      @protocol.Realm(@protocol.WireText::from_bytes(b"example.org").unwrap()),
    ).unwrap(),
    @protocol.encode_text_attribute(@protocol.Nonce(nonce)).unwrap(),
  ]
  match offered {
    Some(list) =>
      attributes.push(
        @protocol.encode_password_algorithms(
          @protocol.PasswordAlgorithms::new(list),
        ).unwrap(),
      )
    None => ()
  }
  @protocol.encode_message(
    @protocol.Message::new(
      @protocol.Binding,
      @protocol.ErrorResponse,
      transaction_id,
      attributes,
    ).unwrap(),
  ).unwrap()
}

///|
fn start_negotiating_binding(
  engine : @engine.Engine,
) -> @protocol.TransactionId {
  let (handle, _) = @engine.start_authenticated_binding(
    engine,
    @engine.sequential_transaction_id_source(0U),
    loopback_destination(),
    @engine.default_retransmission_policy,
    @engine.LongTerm("user", "pass"),
  ).unwrap()
  handle.transaction_id()
}

///|
fn sent_request(effects : Array[@engine.Effect]) -> Bytes raise {
  for effect in effects {
    if effect is @engine.SendDatagram(bytes, _) {
      return bytes
    }
  }
  fail("expected a SendDatagram effect")
}

///|
fn negotiated_key(
  algorithm : @protocol.PasswordAlgorithm,
) -> @protocol.LongTermCredentialKey {
  @protocol.LongTermCredentialKey::from_credentials_with_algorithm(
    "user", "example.org", "pass", algorithm,
  ).unwrap()
}

///|
let password_algorithms_only : @protocol.SecurityFeatures = @protocol.SecurityFeatures::new(
  password_algorithms=true,
  username_anonymity=false,
)

///|
test "a SHA-256 offer is answered with PASSWORD-ALGORITHM and SHA-256 integrity" {
  let engine = @engine.Engine::new()
  let id = start_negotiating_binding(engine)
  let effects = engine.handle(
    @engine.MessageReceived(
      negotiation_challenge(id, Some(password_algorithms_only), [
        @protocol.PasswordAlgorithm::sha256(),
        @protocol.PasswordAlgorithm::md5(),
      ]),
    ),
  )
  let retry = sent_request(effects)
  let message = @protocol.decode_message(retry[:]).unwrap()
  @test.assert_eq(
    @protocol.decode_password_algorithm(
      message.find_attribute(@protocol.attribute_password_algorithm).unwrap(),
    ),
    Ok(@protocol.PasswordAlgorithm::sha256()),
  )
  @test.assert_eq(
    @protocol.decode_password_algorithms(
      message.find_attribute(@protocol.attribute_password_algorithms).unwrap(),
    ).unwrap(),
    @protocol.PasswordAlgorithms::new([
      @protocol.PasswordAlgorithm::sha256(),
      @protocol.PasswordAlgorithm::md5(),
    ]),
  )
  assert_true(message.find_attribute(@protocol.attribute_username) is Some(_))
  assert_true(
    message.find_attribute(@protocol.attribute_message_integrity) is None,
  )
  let key = negotiated_key(@protocol.PasswordAlgorithm::sha256())
  assert_true(key.verify_message_integrity_sha256(retry[:]) is Ok(_))
  // A SHA-1-only response is a downgrade and is dropped...
  let success = build_success_response(id, loopback_destination())
  let sha1_only = key.append_message_integrity(success[:]).unwrap()
  @test.assert_eq(engine.handle(@engine.MessageReceived(sha1_only)), [])
  // ...while a SHA-256-signed one completes the transaction.
  let signed = key.append_message_integrity_sha256(success[:]).unwrap()
  let done = engine.handle(@engine.MessageReceived(signed))
  assert_true(done[1] is @engine.EmitSuccess(_, _))
}

///|
test "an MD5-only offer uses the MD5 key with SHA-256 integrity" {
  let engine = @engine.Engine::new()
  let id = start_negotiating_binding(engine)
  let retry = sent_request(
    engine.handle(
      @engine.MessageReceived(
        negotiation_challenge(id, Some(password_algorithms_only), [
          @protocol.PasswordAlgorithm::md5(),
        ]),
      ),
    ),
  )
  let message = @protocol.decode_message(retry[:]).unwrap()
  @test.assert_eq(
    @protocol.decode_password_algorithm(
      message.find_attribute(@protocol.attribute_password_algorithm).unwrap(),
    ),
    Ok(@protocol.PasswordAlgorithm::md5()),
  )
  let key = negotiated_key(@protocol.PasswordAlgorithm::md5())
  assert_true(key.verify_message_integrity_sha256(retry[:]) is Ok(_))
}

///|
test "first supported algorithm wins in the server's order" {
  let engine = @engine.Engine::new()
  let id = start_negotiating_binding(engine)
  let unknown = @protocol.PasswordAlgorithm::new(0x0007U, b"").unwrap()
  let retry = sent_request(
    engine.handle(
      @engine.MessageReceived(
        negotiation_challenge(id, Some(password_algorithms_only), [
          unknown,
          @protocol.PasswordAlgorithm::md5(),
          @protocol.PasswordAlgorithm::sha256(),
        ]),
      ),
    ),
  )
  let message = @protocol.decode_message(retry[:]).unwrap()
  @test.assert_eq(
    @protocol.decode_password_algorithm(
      message.find_attribute(@protocol.attribute_password_algorithm).unwrap(),
    ),
    Ok(@protocol.PasswordAlgorithm::md5()),
  )
}

///|
test "no retry when the cookie advertises algorithms but none are listed" {
  let engine = @engine.Engine::new()
  let id = start_negotiating_binding(engine)
  let effects = engine.handle(
    @engine.MessageReceived(
      challenge_with_offer(id, Some(password_algorithms_only), None),
    ),
  )
  @test.assert_eq(effects.length(), 2)
  assert_true(
    effects[1] is @engine.EmitProtocolError(_, @engine.ServerError(_)),
  )
  @test.assert_eq(
    engine.transactions().find(id).unwrap().state(),
    @engine.Failed,
  )
}

///|
test "no retry when no offered algorithm is supported" {
  let engine = @engine.Engine::new()
  let id = start_negotiating_binding(engine)
  let effects = engine.handle(
    @engine.MessageReceived(
      negotiation_challenge(id, Some(password_algorithms_only), [
        @protocol.PasswordAlgorithm::new(0x0007U, b"").unwrap(),
      ]),
    ),
  )
  assert_true(
    effects[1] is @engine.EmitProtocolError(_, @engine.ServerError(_)),
  )
}

///|
test "username anonymity sends USERHASH instead of USERNAME" {
  let engine = @engine.Engine::new()
  let id = start_negotiating_binding(engine)
  let retry = sent_request(
    engine.handle(
      @engine.MessageReceived(
        negotiation_challenge(
          id,
          Some(
            @protocol.SecurityFeatures::new(
              password_algorithms=true,
              username_anonymity=true,
            ),
          ),
          [@protocol.PasswordAlgorithm::sha256()],
        ),
      ),
    ),
  )
  let message = @protocol.decode_message(retry[:]).unwrap()
  assert_true(message.find_attribute(@protocol.attribute_username) is None)
  @test.assert_eq(
    @protocol.decode_userhash(
      message.find_attribute(@protocol.attribute_userhash).unwrap(),
    ),
    Ok(@protocol.Userhash::compute("user", "example.org")),
  )
}

///|
test "a legacy challenge keeps USERNAME and MESSAGE-INTEGRITY" {
  let engine = @engine.Engine::new()
  let id = start_negotiating_binding(engine)
  let retry = sent_request(
    engine.handle(@engine.MessageReceived(challenge_with_offer(id, None, None))),
  )
  let message = @protocol.decode_message(retry[:]).unwrap()
  assert_true(
    message.find_attribute(@protocol.attribute_password_algorithm) is None,
  )
  let key = @protocol.LongTermCredentialKey::from_credentials(
    "user", "example.org", "pass",
  )
  assert_true(key.verify_message_integrity(retry[:]) is Ok(_))
}
