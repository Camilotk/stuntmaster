///|
test "default ports and SRV names follow RFC 8489 section 8" {
  @test.assert_eq(@protocol.default_port(@protocol.Udp), 3478)
  @test.assert_eq(@protocol.default_port(@protocol.Tcp), 3478)
  @test.assert_eq(@protocol.default_port(@protocol.Tls), 5349)
  @test.assert_eq(@protocol.default_port(@protocol.Dtls), 5349)
  @test.assert_eq(
    @protocol.srv_query_name("example.org", @protocol.Udp),
    "_stun._udp.example.org",
  )
  @test.assert_eq(
    @protocol.srv_query_name("example.org", @protocol.Tcp),
    "_stun._tcp.example.org",
  )
  @test.assert_eq(
    @protocol.srv_query_name("example.org", @protocol.Tls),
    "_stuns._tcp.example.org",
  )
  @test.assert_eq(
    @protocol.srv_query_name("example.org", @protocol.Dtls),
    "_stuns._udp.example.org",
  )
}

///|
fn srv_targets(records : Array[@protocol.SrvRecord]) -> Array[String] {
  records.map(fn(record) { record.target() })
}

///|
test "SRV records are ordered by ascending priority" {
  let records = [
    @protocol.SrvRecord::new(20, 0, "backup", 3478),
    @protocol.SrvRecord::new(10, 5, "primary-a", 3478),
    @protocol.SrvRecord::new(10, 5, "primary-b", 3478),
  ]
  @test.assert_eq(
    srv_targets(@protocol.order_srv_records(records, fn(_) { 0 })),
    ["primary-a", "primary-b", "backup"],
  )
}

///|
test "weighted selection uses the injected random value" {
  let records = [
    @protocol.SrvRecord::new(10, 1, "light", 3478),
    @protocol.SrvRecord::new(10, 0, "zero", 3478),
    @protocol.SrvRecord::new(10, 3, "heavy", 3478),
  ]
  // The lowest draw always takes the head of the list: zero weights first.
  @test.assert_eq(
    srv_targets(@protocol.order_srv_records(records, fn(_) { 0 })),
    ["zero", "light", "heavy"],
  )
  // The highest draw takes the record that completes the running sum.
  @test.assert_eq(
    srv_targets(@protocol.order_srv_records(records, fn(total) { total })),
    ["heavy", "light", "zero"],
  )
  // A draw of 2 out of 4 lands inside "heavy"'s range (1, 4].
  let draws = [2, 0, 0]
  let index = [0]
  let scripted = fn(_) {
    let value = draws[index[0]]
    index[0] = index[0] + 1
    value
  }
  @test.assert_eq(srv_targets(@protocol.order_srv_records(records, scripted)), [
    "heavy", "zero", "light",
  ])
}

///|
test "a sole '.' target means the service is unavailable" {
  @test.assert_eq(
    @protocol.order_srv_records([@protocol.SrvRecord::new(0, 0, ".", 0)], fn(
      _,
    ) {
      0
    }),
    [],
  )
}
