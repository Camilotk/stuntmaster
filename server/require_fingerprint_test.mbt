///|
fn binding_request_bytes(fingerprint : Bool) -> Bytes {
  let bytes = @protocol.encode_message(
    @protocol.build_binding_request(server_test_id(), []).unwrap(),
  ).unwrap()
  if fingerprint {
    @protocol.append_fingerprint(bytes[:]).unwrap()
  } else {
    bytes
  }
}

///|
/// RFC 8489 §7: when the usage uses FINGERPRINT, the receiver "checks that
/// the message contains a FINGERPRINT attribute and that the attribute
/// contains the correct value".
test "a server requiring FINGERPRINT drops requests without one" {
  let strict = @server.ServerConfig::new(require_fingerprint=true)
  @test.assert_eq(
    @server.process_binding_request(
      binding_request_bytes(false)[:],
      client_ipv4(),
      strict,
    ),
    @server.Drop(@server.BadFingerprint),
  )
  assert_true(
    @server.process_binding_request(
      binding_request_bytes(true)[:],
      client_ipv4(),
      strict,
    )
    is @server.Respond(_),
  )
  // The default still accepts a request without one.
  assert_true(
    @server.process_binding_request(
      binding_request_bytes(false)[:],
      client_ipv4(),
      @server.ServerConfig::new(),
    )
    is @server.Respond(_),
  )
}
