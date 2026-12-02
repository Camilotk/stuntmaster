///|
/// RFC 6298 §2 with RFC 8489 §6.2.1's exceptions: initial RTO 500 ms, 1 ms
/// accuracy (no rounding up to a second), Karn's algorithm.
test "the first sample sets SRTT = R and RTTVAR = R/2" {
  let estimator = @engine.RtoEstimator::new()
  assert_eq(estimator.rto_ms(), 500)
  estimator.record(100, retransmitted=false)
  // RTO = SRTT + max(G, 4 * RTTVAR) = 100 + 4 * 50.
  assert_eq(estimator.rto_ms(), 300)
}

///|
test "later samples smooth with alpha 1/8 and beta 1/4" {
  let estimator = @engine.RtoEstimator::new()
  estimator.record(100, retransmitted=false)
  estimator.record(200, retransmitted=false)
  // RTTVAR = 3/4 * 50 + 1/4 * |100 - 200| = 62.5
  // SRTT = 7/8 * 100 + 1/8 * 200 = 112.5
  // RTO = 112.5 + 4 * 62.5 = 362.5 → 362 (1 ms accuracy)
  assert_eq(estimator.rto_ms(), 362)
}

///|
test "a sample from a retransmitted transaction is ignored (Karn)" {
  let estimator = @engine.RtoEstimator::new()
  estimator.record(100, retransmitted=true)
  assert_eq(estimator.rto_ms(), 500)
}

///|
test "a tiny RTT is floored at min_rto_ms, 100 ms by default" {
  // Samples near zero would otherwise put the RTO below the peer's own
  // processing time and cause spurious retransmissions.
  let estimator = @engine.RtoEstimator::new()
  estimator.record(2, retransmitted=false)
  assert_eq(estimator.rto_ms(), 100)
}

///|
test "with a 1 ms floor the RTO keeps 1 ms accuracy (no 1 s rounding)" {
  let estimator = @engine.RtoEstimator::new(min_rto_ms=1)
  estimator.record(0, retransmitted=false)
  assert_eq(estimator.rto_ms(), 1)
  let estimator = @engine.RtoEstimator::new(min_rto_ms=1)
  estimator.record(2, retransmitted=false)
  assert_eq(estimator.rto_ms(), 6)
}

///|
test "a timeout doubles the RTO, up to 60 s" {
  let estimator = @engine.RtoEstimator::new()
  estimator.timed_out()
  assert_eq(estimator.rto_ms(), 1000)
  for _ in 0..<10 {
    estimator.timed_out()
  }
  assert_eq(estimator.rto_ms(), 60_000)
}

///|
test "an initial RTO below 500 ms is allowed only on request" {
  // §6.2.1: ICE and known networks may use less.
  assert_eq(@engine.RtoEstimator::new(initial_rto_ms=50).rto_ms(), 50)
}

///|
/// §6.2.1: "Retransmissions continue until ... a total of Rc requests have
/// been sent" (default 7), then "a duration equal to Rm times the RTO"
/// (default 16).
test "from_rto with RTO 500 ms is the RFC's default schedule" {
  assert_eq(
    @engine.RetransmissionPolicy::from_rto(500),
    @engine.default_retransmission_policy,
  )
  assert_eq(
    @engine.RetransmissionPolicy::from_rto(100, rc=3, rm=4),
    @engine.RetransmissionPolicy::new(100, 2, 400),
  )
}

///|
fn ip(last : Byte, port : UInt32) -> @protocol.TransportAddress {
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
/// §6.2.1: "The value for RTO SHOULD be cached by a client ... for the next
/// transaction to the same server (based on equality of IP address). The
/// value SHOULD be considered stale and discarded if no transactions have
/// occurred to the same server in the last 10 minutes."
test "the RTO cache is per IP address and goes stale after 10 minutes" {
  let cache = @engine.RtoCache::new()
  cache.record(ip(1, 3478), 100, retransmitted=false, now_ms=0L)
  // Another port, same IP: same server.
  assert_eq(cache.rto_ms(ip(1, 5349), now_ms=1_000L), 300)
  // Another IP: the initial value.
  assert_eq(cache.rto_ms(ip(2, 3478), now_ms=1_000L), 500)
  // Ten minutes without a transaction: discarded.
  assert_eq(cache.rto_ms(ip(1, 3478), now_ms=601_001L), 500)
}

///|
test "a cache lookup keeps the entry fresh" {
  let cache = @engine.RtoCache::new()
  cache.record(ip(1, 3478), 100, retransmitted=false, now_ms=0L)
  assert_eq(cache.rto_ms(ip(1, 3478), now_ms=500_000L), 300)
  assert_eq(cache.rto_ms(ip(1, 3478), now_ms=1_000_000L), 300)
}

///|
test "peeking at the cache neither refreshes nor creates an entry" {
  let cache = @engine.RtoCache::new()
  cache.record(ip(1, 3478), 100, retransmitted=false, now_ms=0L)
  assert_eq(cache.peek_rto_ms(ip(1, 3478), now_ms=500_000L), 300)
  // The peek did not count as a transaction: still stale at 10 min + 1.
  assert_eq(cache.peek_rto_ms(ip(1, 3478), now_ms=600_001L), 500)
}
