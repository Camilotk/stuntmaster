///|
fn alternate_ipv4() -> @protocol.TransportAddress {
  @protocol.TransportAddress::new(
    @protocol.Ipv4(
      @protocol.Ipv4Address::from_bytes(b"\xC6\x33\x64\x07").unwrap(),
    ),
    @protocol.Port::new(3479U).unwrap(),
  )
}

///|
fn try_alternate_response(
  transaction_id : @protocol.TransactionId,
  extra : Array[@protocol.AttributeFrame],
) -> @protocol.Message {
  let attributes = [
    @protocol.encode_error_code(
      @protocol.ErrorCode::standard(@protocol.error_try_alternate).unwrap(),
    ).unwrap(),
  ]
  @protocol.Message::new(
    @protocol.Binding,
    @protocol.ErrorResponse,
    transaction_id,
    attributes.add(extra)[:],
  ).unwrap()
}

///|
test "extract_alternate_server reads IPv4 and IPv6 targets" {
  let id = fresh_transaction_id(b'\x40')
  let message = try_alternate_response(id, [
    @protocol.encode_alternate_server(alternate_ipv4()).unwrap(),
  ])
  let alternate = @engine.extract_alternate_server(message).unwrap()
  @test.assert_eq(alternate.address(), alternate_ipv4())
  @test.assert_eq(alternate.domain(), None)
  let ipv6 = @protocol.TransportAddress::new(
    @protocol.Ipv6(
      @protocol.Ipv6Address::from_bytes(
        b"\x20\x01\x0D\xB8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01",
      ).unwrap(),
    ),
    @protocol.Port::new(5349U).unwrap(),
  )
  let message = try_alternate_response(id, [
    @protocol.encode_alternate_server(ipv6).unwrap(),
  ])
  @test.assert_eq(
    @engine.extract_alternate_server(message).unwrap().address(),
    ipv6,
  )
}

///|
test "extract_alternate_server carries ALTERNATE-DOMAIN" {
  let domain = @protocol.AlternateDomain::new("stun2.example.net").unwrap()
  let message = try_alternate_response(fresh_transaction_id(b'\x41'), [
    @protocol.encode_alternate_server(alternate_ipv4()).unwrap(),
    @protocol.encode_alternate_domain(domain),
  ])
  @test.assert_eq(
    @engine.extract_alternate_server(message).unwrap().domain(),
    Some(domain),
  )
}

///|
test "extract_alternate_server rejects non-300 and incomplete responses" {
  let id = fresh_transaction_id(b'\x42')
  @test.assert_eq(
    @engine.extract_alternate_server(try_alternate_response(id, [])),
    Err(@engine.MissingAlternateServer),
  )
  let bad_request = @protocol.Message::new(
    @protocol.Binding,
    @protocol.ErrorResponse,
    id,
    [
      @protocol.encode_error_code(
        @protocol.ErrorCode::standard(@protocol.error_bad_request).unwrap(),
      ).unwrap(),
      @protocol.encode_alternate_server(alternate_ipv4()).unwrap(),
    ],
  ).unwrap()
  @test.assert_eq(
    @engine.extract_alternate_server(bad_request),
    Err(@engine.NotTryAlternate),
  )
}

///|
fn signed_try_alternate(
  id : @protocol.TransactionId,
  sign : (Bytes) -> Bytes,
) -> Bytes {
  sign(
    @protocol.encode_message(
      try_alternate_response(id, [
        @protocol.encode_alternate_server(alternate_ipv4()).unwrap(),
      ]),
    ).unwrap(),
  )
}

///|
test "an unauthenticated 300 fails the transaction without redirecting" {
  // RFC 8489 §14.8: receivers MUST validate the integrity of a 300 before
  // redirecting; with no credential there is nothing to validate.
  let engine = @engine.Engine::new()
  let (handle, _) = @engine.start_binding(
    engine,
    @engine.sequential_transaction_id_source(0U),
    loopback_destination(),
    @engine.default_retransmission_policy,
  ).unwrap()
  let id = handle.transaction_id()
  let effects = engine.handle(
    @engine.MessageReceived(signed_try_alternate(id, fn(bytes) { bytes })),
  )
  @test.assert_eq(effects.length(), 2)
  match effects[1] {
    @engine.EmitProtocolError(
      transaction_id,
      @engine.ServerError(error_code, _),
    ) => {
      @test.assert_eq(transaction_id, id)
      @test.assert_eq(error_code.code(), 300U)
    }
    _ => fail("expected ServerError(300)")
  }
  @test.assert_eq(
    engine.transactions().find(id).unwrap().state(),
    @engine.Failed,
  )
}

///|
test "a 300 signed with the short-term credential is reported as TryAlternate" {
  let engine = @engine.Engine::new()
  let id = start_short_term_binding(engine)
  let effects = engine.handle(
    @engine.MessageReceived(signed_try_alternate(id, sign_short_term)),
  )
  @test.assert_eq(effects.length(), 2)
  match effects[1] {
    @engine.EmitProtocolError(transaction_id, @engine.TryAlternate(alternate)) => {
      @test.assert_eq(transaction_id, id)
      @test.assert_eq(alternate.address(), alternate_ipv4())
    }
    _ => fail("expected TryAlternate")
  }
}

///|
test "an unsigned 300 on a short-term transaction is dropped" {
  let engine = @engine.Engine::new()
  let id = start_short_term_binding(engine)
  @test.assert_eq(
    engine.handle(
      @engine.MessageReceived(signed_try_alternate(id, fn(bytes) { bytes })),
    ),
    [],
  )
  @test.assert_eq(
    engine.transactions().find(id).unwrap().state(),
    @engine.Pending,
  )
}

///|
test "a long-term 300 before any challenge does not redirect" {
  let engine = @engine.Engine::new()
  let (handle, _) = @engine.start_authenticated_binding(
    engine,
    @engine.sequential_transaction_id_source(0U),
    loopback_destination(),
    @engine.default_retransmission_policy,
    @engine.LongTerm("user", "pass"),
  ).unwrap()
  let id = handle.transaction_id()
  let effects = engine.handle(
    @engine.MessageReceived(signed_try_alternate(id, fn(bytes) { bytes })),
  )
  @test.assert_eq(effects.length(), 2)
  match effects[1] {
    @engine.EmitProtocolError(
      transaction_id,
      @engine.ServerError(error_code, _),
    ) => {
      @test.assert_eq(transaction_id, id)
      @test.assert_eq(error_code.code(), 300U)
    }
    _ => fail("expected ServerError(300)")
  }
  @test.assert_eq(
    engine.transactions().find(id).unwrap().state(),
    @engine.Failed,
  )
}

///|
test "a long-term 300 signed after the challenge is reported as TryAlternate" {
  let engine = @engine.Engine::new()
  let (handle, _) = @engine.start_authenticated_binding(
    engine,
    @engine.sequential_transaction_id_source(0U),
    loopback_destination(),
    @engine.default_retransmission_policy,
    @engine.LongTerm("user", "pass"),
  ).unwrap()
  let retry = sent_datagram(
    engine.handle(
      @engine.MessageReceived(
        build_challenge_response(
          handle.transaction_id(),
          401U,
          "example.org",
          "nonce-1",
        ),
      ),
    ),
  )
  // Answer on whatever transaction id the retry went out with.
  let retry_id = @protocol.decode_message(retry[:])
    .unwrap()
    .header()
    .transaction_id()
  let key = @protocol.LongTermCredentialKey::from_credentials(
    "user", "example.org", "pass",
  )
  let effects = engine.handle(
    @engine.MessageReceived(
      signed_try_alternate(retry_id, fn(bytes) {
        key.append_message_integrity(bytes[:]).unwrap()
      }),
    ),
  )
  @test.assert_eq(effects.length(), 2)
  match effects[1] {
    @engine.EmitProtocolError(transaction_id, @engine.TryAlternate(alternate)) => {
      @test.assert_eq(transaction_id, handle.transaction_id())
      @test.assert_eq(alternate.address(), alternate_ipv4())
    }
    _ => fail("expected TryAlternate")
  }
  @test.assert_eq(
    engine.transactions().find(handle.transaction_id()).unwrap().state(),
    @engine.Failed,
  )
}

///|
test "an authenticated 300 without ALTERNATE-SERVER is malformed" {
  let engine = @engine.Engine::new()
  let id = start_short_term_binding(engine)
  let response = sign_short_term(
    @protocol.encode_message(try_alternate_response(id, [])).unwrap(),
  )
  let effects = engine.handle(@engine.MessageReceived(response))
  @test.assert_eq(
    effects[1],
    @engine.EmitProtocolError(id, @engine.MalformedResponse),
  )
}

///|
fn alternate_ipv6() -> @protocol.TransportAddress {
  @protocol.TransportAddress::new(
    @protocol.Ipv6(
      @protocol.Ipv6Address::from_bytes(
        b"\x20\x01\x0D\xB8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x07",
      ).unwrap(),
    ),
    @protocol.Port::new(3479U).unwrap(),
  )
}

///|
/// RFC 8489 §10: the server "SHOULD include an additional ALTERNATE-SERVER
/// attribute, after the mandatory one", of the other address family; the
/// client must be able to see both.
test "extract_alternate_server keeps every ALTERNATE-SERVER in order" {
  let message = try_alternate_response(fresh_transaction_id(b'\x44'), [
    @protocol.encode_alternate_server(alternate_ipv4()).unwrap(),
    @protocol.encode_alternate_server(alternate_ipv6()).unwrap(),
  ])
  let alternate = @engine.extract_alternate_server(message).unwrap()
  @test.assert_eq(alternate.address(), alternate_ipv4())
  @test.assert_eq(alternate.addresses(), [alternate_ipv4(), alternate_ipv6()])
}

///|
test "a malformed additional ALTERNATE-SERVER fails the extraction" {
  let message = try_alternate_response(fresh_transaction_id(b'\x45'), [
    @protocol.encode_alternate_server(alternate_ipv4()).unwrap(),
    @protocol.AttributeFrame::new(
      @protocol.attribute_alternate_server,
      b"\x00\x07\x0D\x96"[:],
    ).unwrap(),
  ])
  assert_true(
    @engine.extract_alternate_server(message)
    is Err(@engine.AlternateServerDecodeFailed(_)),
  )
}
