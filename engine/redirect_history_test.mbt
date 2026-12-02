///|
fn server_at(last : Byte, port : UInt32) -> @protocol.TransportAddress {
  @protocol.TransportAddress::new(
    @protocol.Ipv4(
      @protocol.Ipv4Address::from_bytes(
        Bytes::makei(4, i => if i == 3 { last } else { b'\x0A' }),
      ).unwrap(),
    ),
    @protocol.Port::new(port).unwrap(),
  )
}

///|
/// RFC 8489 §10: "If the client has been redirected to a server to which it
/// has already sent this request within the last five minutes, it MUST
/// ignore the redirection and consider the transaction to have failed."
test "a redirect back to a server tried in the last five minutes is refused" {
  let history = @engine.RedirectHistory::new()
  history.record(server_at(1, 3478), now_ms=0L)
  history.record(server_at(2, 3478), now_ms=1_000L)
  assert_false(history.may_follow(server_at(1, 3478), now_ms=2_000L))
  assert_true(history.may_follow(server_at(3, 3478), now_ms=2_000L))
  // Same IP, another port: another server.
  assert_true(history.may_follow(server_at(1, 3479), now_ms=2_000L))
}

///|
test "after five minutes a server may be tried again" {
  let history = @engine.RedirectHistory::new()
  history.record(server_at(1, 3478), now_ms=0L)
  assert_false(history.may_follow(server_at(1, 3478), now_ms=300_000L))
  assert_true(history.may_follow(server_at(1, 3478), now_ms=300_001L))
}
