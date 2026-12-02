///|
/// RFC 7064 Appendix A.
test "the RFC 7064 examples parse, with the default ports" {
  let uri = @protocol.parse_stun_uri("stun:example.org").unwrap()
  assert_eq(uri.scheme(), @protocol.Stun)
  assert_eq(uri.host(), @protocol.HostName("example.org"))
  assert_eq(uri.port().value(), 3478)
  assert_eq(uri.transport_address(), None)
  let uri = @protocol.parse_stun_uri("stuns:example.org").unwrap()
  assert_eq(uri.scheme(), @protocol.Stuns)
  assert_eq(uri.port().value(), 5349)
  let uri = @protocol.parse_stun_uri("stun:example.org:8000").unwrap()
  assert_eq(uri.port().value(), 8000)
}

///|
test "IP hosts give a transport address for stun:" {
  let uri = @protocol.parse_stun_uri("stun:192.0.2.1:3479").unwrap()
  assert_eq(
    uri.transport_address(),
    Some(
      @protocol.TransportAddress::new(
        @protocol.Ipv4(
          @protocol.Ipv4Address::from_bytes(b"\xC0\x00\x02\x01").unwrap(),
        ),
        @protocol.Port::new(3479).unwrap(),
      ),
    ),
  )
  let uri = @protocol.parse_stun_uri("stun:[2001:db8::1]").unwrap()
  assert_eq(
    uri.host(),
    @protocol.HostAddress(
      @protocol.Ipv6(
        @protocol.Ipv6Address::from_bytes(
          b"\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01",
        ).unwrap(),
      ),
    ),
  )
  assert_eq(uri.port().value(), 3478)
  assert_eq(
    @protocol.parse_stun_uri("stun:[::1]:5000").unwrap().port().value(),
    5000,
  )
}

///|
/// RFC 8489 §8.1: "A 'stuns' URI containing an IP address MUST be rejected."
test "a stuns URI naming an IP address is rejected" {
  for text in ["stuns:192.0.2.1", "stuns:[2001:db8::1]:5349"] {
    assert_eq(@protocol.parse_stun_uri(text), Err(@protocol.StunsWithIpAddress))
  }
}

///|
test "scheme and host are case-insensitive; the host is lowercased" {
  let uri = @protocol.parse_stun_uri("STUN:Example.ORG").unwrap()
  assert_eq(uri.scheme(), @protocol.Stun)
  assert_eq(uri.host(), @protocol.HostName("example.org"))
}

///|
test "a numeric-looking name that is not an IPv4 address is a name" {
  // RFC 3986 first-match: not an IPv4address, so a reg-name.
  for host in ["999.1.1.1", "192.0.2.01", "1.2.3"] {
    assert_eq(
      @protocol.parse_stun_uri("stuns:" + host).unwrap().host(),
      @protocol.HostName(host),
    )
  }
}

///|
/// RFC 7064 §3.1: STUN URIs are not hierarchical.
test "malformed STUN URIs are rejected" {
  let cases : Array[(String, @protocol.StunUriError)] = [
    ("turn:example.org", UnknownScheme),
    ("example.org", UnknownScheme),
    ("stun:", InvalidHost),
    ("stun://example.org", InvalidHost),
    ("stun:example.org/path", InvalidHost),
    ("stun:example.org?x=1", InvalidHost),
    ("stun:user@example.org", InvalidHost),
    ("stun:2001:db8::1", InvalidPort),
    ("stun:[2001:db8::1", InvalidHost),
    ("stun:[2001:db8::1]x", InvalidHost),
    ("stun:[v1.fe]", InvalidHost),
    ("stun:[]", InvalidHost),
    ("stun:ex%2", InvalidHost),
    ("stun:example.org:65536", InvalidPort),
    ("stun:example.org:80a", InvalidPort),
    ("stun:example.org:123456", InvalidPort),
  ]
  for case in cases {
    let (text, error) = case
    assert_eq(@protocol.parse_stun_uri(text), Err(error), msg=text)
  }
}

///|
test "an empty port means the default; percent-encoding is allowed" {
  assert_eq(
    @protocol.parse_stun_uri("stun:example.org:").unwrap().port().value(),
    3478,
  )
  // RFC 3986 §2.1: percent-encoded octets are decoded for resolution.
  assert_eq(
    @protocol.parse_stun_uri("stun:ex%41mple.org").unwrap().host(),
    @protocol.HostName("example.org"),
  )
  // A decoded name must be UTF-8.
  assert_eq(
    @protocol.parse_stun_uri("stun:ex%ffmple.org"),
    Err(@protocol.InvalidHost),
  )
}

///|
test "Ipv4Address::parse refuses leading zeros and out-of-range octets" {
  assert_true(@protocol.Ipv4Address::parse("192.0.2.1") is Some(_))
  for text in ["192.0.2.01", "256.0.0.1", "1.2.3", "1.2.3.4.5", ""] {
    assert_true(@protocol.Ipv4Address::parse(text) is None, msg=text)
  }
}
