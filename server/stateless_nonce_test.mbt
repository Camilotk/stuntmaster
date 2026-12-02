///|
fn test_secret() -> Bytes {
  Bytes::makei(32, i => i.to_byte())
}

///|
/// A clock the test moves by hand (milliseconds).
fn nonces_at(clock : @ref.Ref[Int64]) -> @server.StatelessNonces {
  @server.StatelessNonces::new(
    test_secret(),
    () => clock.val,
    lifetime_ms=60_000L,
  ).unwrap()
}

///|
fn as_wire(nonce : String) -> @protocol.WireText {
  @protocol.WireText::from_bytes(@utf8.encode(nonce)).unwrap()
}

///|
fn other_port() -> @protocol.TransportAddress {
  @protocol.TransportAddress::new(
    client_ipv4().ip(),
    @protocol.Port::new(client_ipv4().port().value() + 1).unwrap(),
  )
}

///|
test "an issued nonce is fresh for its source until it expires" {
  let clock = @ref.Ref::Ref(1_000_000L)
  let nonces = nonces_at(clock)
  let nonce = nonces.issue(client_ipv4())
  assert_true(nonces.is_fresh(as_wire(nonce), client_ipv4()))
  clock.val = clock.val + 59_999L
  assert_true(nonces.is_fresh(as_wire(nonce), client_ipv4()))
  clock.val = clock.val + 1L
  assert_false(nonces.is_fresh(as_wire(nonce), client_ipv4()))
}

///|
/// RFC 8489 §9.2.4: the same NONCE MUST NOT go to two requests "unless
/// they have the same source IP address and port".
test "a nonce is bound to the source address and port" {
  let clock = @ref.Ref::Ref(5_000L)
  let nonces = nonces_at(clock)
  let nonce = nonces.issue(client_ipv4())
  assert_false(nonces.is_fresh(as_wire(nonce), other_port()))
  assert_true(nonce != nonces.issue(other_port()))
}

///|
test "a tampered, malformed or foreign nonce is not fresh" {
  let clock = @ref.Ref::Ref(5_000L)
  let nonces = nonces_at(clock)
  let nonce = nonces.issue(client_ipv4())
  // Push the expiry forward: the MAC no longer matches.
  let tampered = "f" + nonce.clamped_view(start=1).to_owned()
  assert_false(nonces.is_fresh(as_wire(tampered), client_ipv4()))
  for
    garbage in [
      "",
      "00",
      nonce + "00",
      "zz" + nonce.clamped_view(start=2).to_owned(),
    ] {
    assert_false(nonces.is_fresh(as_wire(garbage), client_ipv4()))
  }
  let foreign = @server.StatelessNonces::new(Bytes::make(32, 7), () => clock.val).unwrap()
  assert_false(foreign.is_fresh(as_wire(nonce), client_ipv4()))
}

///|
test "StatelessNonces refuses a short secret or a non-positive lifetime" {
  assert_true(
    @server.StatelessNonces::new(Bytes::make(15, 1), () => 0L)
    is Err(@server.SecretTooShort),
  )
  assert_true(
    @server.StatelessNonces::new(test_secret(), () => 0L, lifetime_ms=0L)
    is Err(@server.NonPositiveLifetime),
  )
}

///|
test "a long-term Binding completes with stateless nonces" {
  let clock = @ref.Ref::Ref(1_000_000L)
  let nonces = nonces_at(clock)
  let auth = @server.LongTermAuthentication::new(
    "example.org",
    source => nonces.issue(source),
    (nonce, source) => nonces.is_fresh(nonce, source),
    name => if name == "user" { Some("pass") } else { None },
  )
  let (effects, _) = run_long_term_exchange(auth, "pass")
  assert_true(completed_with_source(effects))
}
