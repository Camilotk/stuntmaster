///|
fn alternate_v4() -> @protocol.TransportAddress {
  @protocol.TransportAddress::new(
    @protocol.Ipv4(
      @protocol.Ipv4Address::from_bytes(b"\xC6\x33\x64\x09").unwrap(),
    ),
    @protocol.Port::new(3478U).unwrap(),
  )
}

///|
fn alternate_v6() -> @protocol.TransportAddress {
  @protocol.TransportAddress::new(
    @protocol.Ipv6(
      @protocol.Ipv6Address::from_bytes(
        b"\x20\x01\x0D\xB8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x09",
      ).unwrap(),
    ),
    @protocol.Port::new(3478U).unwrap(),
  )
}

///|
fn admitted_short_term() -> @server.AdmittedRequest raise {
  admitted(
    @server.admit_short_term_request(
      short_term_request(Some("evtj:h6vY"), sha256_signed)[:],
      @server.ServerConfig::new(),
      rfc5769_lookup,
    ),
  )
}

///|
/// RFC 8489 §10: at least one ALTERNATE-SERVER "of the same address family
/// as the source IP address of the request", then (SHOULD) one of the other
/// family; §14.8: the 300 "MUST be protected" with integrity.
test "a 300 lists the request's family first and is signed" {
  let request = admitted_short_term()
  let outcome = request
    .respond_try_alternate(
      client_ipv4(),
      [alternate_v6(), alternate_v4()],
      @server.ServerConfig::new(),
    )
    .unwrap()
  let response = respond_bytes(outcome)
  let message = @protocol.decode_message(response[:]).unwrap()
  @test.assert_eq(error_code_of(message), 300)
  assert_true(
    @protocol.ShortTermCredential::new(rfc5769_password()[:]).verify_message_integrity_sha256(
      response[:],
    )
    is Ok(_),
  )
  let alternate = @engine.extract_alternate_server(message).unwrap()
  @test.assert_eq(alternate.addresses(), [alternate_v4(), alternate_v6()])
  @test.assert_eq(alternate.domain(), None)
}

///|
test "a 300 carries ALTERNATE-DOMAIN when given" {
  let domain = @protocol.AlternateDomain::new("stun2.example.net").unwrap()
  let outcome = admitted_short_term()
    .respond_try_alternate(
      client_ipv4(),
      [alternate_v4()],
      @server.ServerConfig::new(),
      domain~,
    )
    .unwrap()
  let message = @protocol.decode_message(respond_bytes(outcome)[:]).unwrap()
  @test.assert_eq(
    @engine.extract_alternate_server(message).unwrap().domain(),
    Some(domain),
  )
}

///|
/// §14.8: the 300 "MUST only be sent if the request included either a
/// USERNAME or USERHASH attribute and a valid MESSAGE-INTEGRITY or
/// MESSAGE-INTEGRITY-SHA256 attribute; otherwise, it MUST NOT be sent and
/// error code 400 (Bad Request) is suggested".
test "a 300 is refused for an unauthenticated request" {
  let request = admitted(
    @server.admit_request(
      short_term_request(None, bytes => bytes)[:],
      @server.ServerConfig::new(),
    ),
  )
  @test.assert_eq(
    request
    .respond_try_alternate(
      client_ipv4(),
      [alternate_v4()],
      @server.ServerConfig::new(),
    )
    .map(_ => ()),
    Err(@server.UnauthenticatedRequest),
  )
}

///|
test "a 300 needs an alternate of the request's family" {
  let request = admitted_short_term()
  for alternates in [[], [alternate_v6()]] {
    @test.assert_eq(
      request
      .respond_try_alternate(
        client_ipv4(),
        alternates,
        @server.ServerConfig::new(),
      )
      .map(_ => ()),
      Err(@server.NoAlternateOfRequestFamily),
    )
  }
}

///|
test "an engine short-term client is redirected by the server's 300" {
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
  let outcome = admitted(
      @server.admit_short_term_request(
        request[:],
        @server.ServerConfig::new(),
        rfc5769_lookup,
      ),
    )
    .respond_try_alternate(
      client_ipv4(),
      [alternate_v4(), alternate_v6()],
      @server.ServerConfig::new(),
    )
    .unwrap()
  let effects = engine.handle(@engine.MessageReceived(respond_bytes(outcome)))
  guard effects.iter().find_first(e => e is @engine.EmitProtocolError(_, _))
    is Some(@engine.EmitProtocolError(_, @engine.TryAlternate(alternate))) else {
    fail("expected TryAlternate, got \{@debug.to_string(effects)}")
  }
  @test.assert_eq(alternate.addresses(), [alternate_v4(), alternate_v6()])
}

///|
/// A dual-stack socket reports IPv4 clients as ::ffff:a.b.c.d; they are
/// IPv4 clients, so an IPv4 alternate is the mandatory one.
test "a v4-mapped IPv6 source counts as IPv4" {
  let mapped = @protocol.TransportAddress::new(
    @protocol.Ipv6(
      @protocol.Ipv6Address::from_bytes(
        b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xFF\xFF\xC0\x00\x02\x01",
      ).unwrap(),
    ),
    @protocol.Port::new(32853U).unwrap(),
  )
  let outcome = admitted_short_term()
    .respond_try_alternate(
      mapped,
      [alternate_v6(), alternate_v4()],
      @server.ServerConfig::new(),
    )
    .unwrap()
  let message = @protocol.decode_message(respond_bytes(outcome)[:]).unwrap()
  @test.assert_eq(
    @engine.extract_alternate_server(message).unwrap().addresses(),
    [alternate_v4(), alternate_v6()],
  )
}
