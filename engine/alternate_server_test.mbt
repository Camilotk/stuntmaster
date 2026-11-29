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
test "the engine reports a well-formed 300 as TryAlternate" {
  let engine = @engine.Engine::new()
  let (handle, _) = @engine.start_binding(
    engine,
    @engine.sequential_transaction_id_source(0U),
    loopback_destination(),
    @engine.default_retransmission_policy,
  ).unwrap()
  let id = handle.transaction_id()
  let response = @protocol.encode_message(
    try_alternate_response(id, [
      @protocol.encode_alternate_server(alternate_ipv4()).unwrap(),
    ]),
  ).unwrap()
  let effects = engine.handle(@engine.MessageReceived(response))
  @test.assert_eq(effects.length(), 2)
  match effects[1] {
    @engine.EmitProtocolError(transaction_id, @engine.TryAlternate(alternate)) => {
      @test.assert_eq(transaction_id, id)
      @test.assert_eq(alternate.address(), alternate_ipv4())
    }
    _ => fail("expected TryAlternate")
  }
  @test.assert_eq(
    engine.transactions().find(id).unwrap().state(),
    @engine.Failed,
  )
}

///|
test "the engine reports a 300 without ALTERNATE-SERVER as malformed" {
  let engine = @engine.Engine::new()
  let (handle, _) = @engine.start_binding(
    engine,
    @engine.sequential_transaction_id_source(0U),
    loopback_destination(),
    @engine.default_retransmission_policy,
  ).unwrap()
  let id = handle.transaction_id()
  let response = @protocol.encode_message(try_alternate_response(id, [])).unwrap()
  let effects = engine.handle(@engine.MessageReceived(response))
  @test.assert_eq(
    effects[1],
    @engine.EmitProtocolError(id, @engine.MalformedResponse),
  )
}
