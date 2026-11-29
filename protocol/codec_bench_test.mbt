///|
// Benchmarks (roadmap T7.5), run with `moon bench -p protocol`. There is
// no regression gate; they exist to spot order-of-magnitude changes.

///|
fn bench_short_term_credential() -> @protocol.ShortTermCredential {
  @protocol.ShortTermCredential::new(b"VOkJxbRl1RmTxUk/WvJxBt"[:])
}

///|
test "bench decode_message (RFC 5769 request)" (it : @bench.T) {
  let packet = rfc5769_short_term_request()
  it.bench(fn() { it.keep(@protocol.decode_message(packet[:])) })
}

///|
test "bench encode_message (RFC 5769 request)" (it : @bench.T) {
  let message = @protocol.decode_message(rfc5769_short_term_request()[:]).unwrap()
  it.bench(fn() { it.keep(@protocol.encode_message(message)) })
}

///|
test "bench verify MESSAGE-INTEGRITY (HMAC-SHA1)" (it : @bench.T) {
  let packet = rfc5769_short_term_request()
  let credential = bench_short_term_credential()
  it.bench(fn() { it.keep(credential.verify_message_integrity(packet[:])) })
}

///|
test "bench verify MESSAGE-INTEGRITY-SHA256" (it : @bench.T) {
  let packet = independent_short_term_vectors()[0].1
  let credential = @protocol.ShortTermCredential::new(
    independent_short_term_key()[:],
  )
  it.bench(fn() {
    it.keep(credential.verify_message_integrity_sha256(packet[:]))
  })
}

///|
test "bench verify FINGERPRINT (CRC-32)" (it : @bench.T) {
  let packet = rfc5769_short_term_request()
  it.bench(fn() { it.keep(@protocol.verify_fingerprint(packet[:])) })
}

///|
test "bench USERHASH (SHA-256)" (it : @bench.T) {
  it.bench(fn() { it.keep(@protocol.Userhash::compute("user", "example.org")) })
}
