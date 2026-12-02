///|
/// Byte offset of the first attribute of `attribute_type` in `packet`.
fn attribute_offset(packet : Bytes, attribute_type : UInt32) -> Int32 {
  let message = @protocol.decode_message(packet[:]).unwrap()
  let mut offset = 20
  for frame in message.attributes() {
    if frame.attribute_type() == attribute_type {
      return offset
    }
    offset = offset + 4 + (frame.value().length() + 3) / 4 * 4
  }
  abort("attribute not present")
}

///|
fn flip_bit(packet : Bytes, bit : Int32) -> Bytes {
  let bytes = packet.to_fixedarray()
  bytes[bit / 8] = bytes[bit / 8] ^ (b'\x01' << (bit % 8))
  Bytes::from_array(bytes)
}

///|
fn rfc5769_long_term_key() -> @protocol.LongTermCredentialKey {
  @protocol.LongTermCredentialKey::from_credentials(
    String::from_array([
      '\u{30DE}', '\u{30C8}', '\u{30EA}', '\u{30C3}', '\u{30AF}', '\u{30B9}',
    ]),
    "example.org",
    "TheMatrIX",
  )
}

///|
/// Every RFC 5769 packet with a verifier for its MESSAGE-INTEGRITY.
fn rfc5769_signed_packets() -> Array[(Bytes, (Bytes) -> Bool)] {
  let short_term = @protocol.ShortTermCredential::new(
    b"VOkJxbRl1RmTxUk/WvJxBt"[:],
  )
  let short_term_verifier = fn(packet : Bytes) {
    short_term.verify_message_integrity(packet[:]) is Ok(_)
  }
  [
    (rfc5769_short_term_request(), short_term_verifier),
    (rfc5769_ipv4_response(), short_term_verifier),
    (rfc5769_ipv6_response(), short_term_verifier),
    (
      rfc5769_long_term_request(),
      fn(packet : Bytes) {
        rfc5769_long_term_key().verify_message_integrity(packet[:]) is Ok(_)
      },
    ),
  ]
}

///|
test "flipping any covered bit breaks MESSAGE-INTEGRITY" {
  for entry in rfc5769_signed_packets() {
    let (packet, verifies) = entry
    assert_true(verifies(packet))
    // Everything before the MESSAGE-INTEGRITY value: header, preceding
    // attributes (including their non-zero padding) and the MI type/length.
    let covered_end = attribute_offset(packet, 0x0008U) + 4
    for bit in 0..<(covered_end * 8) {
      assert_false(verifies(flip_bit(packet, bit)))
    }
    // The HMAC value itself is also checked.
    for bit in (covered_end * 8)..<((covered_end + 20) * 8) {
      assert_false(verifies(flip_bit(packet, bit)))
    }
  }
}

///|
test "flipping any bit before FINGERPRINT's value breaks FINGERPRINT" {
  for
    packet in [
      rfc5769_short_term_request(),
      rfc5769_ipv4_response(),
      rfc5769_ipv6_response(),
    ] {
    @test.assert_eq(@protocol.verify_fingerprint(packet[:]), Ok(()))
    for bit in 0..<(packet.length() * 8) {
      assert_true(
        @protocol.verify_fingerprint(flip_bit(packet, bit)[:]) is Err(_),
      )
    }
  }
}

///|
test "decoding then encoding reproduces the RFC 5769 packets" {
  // The long-term request pads with zeros, so it round-trips exactly.
  let long_term = rfc5769_long_term_request()
  @test.assert_eq(
    @protocol.encode_message(@protocol.decode_message(long_term[:]).unwrap()),
    Ok(long_term),
  )
  // The other three pad with spaces (RFC 5769 §2); encoding zero-pads, so
  // only padding bytes may differ and the result decodes identically.
  for
    packet in [
      rfc5769_short_term_request(),
      rfc5769_ipv4_response(),
      rfc5769_ipv6_response(),
    ] {
    let message = @protocol.decode_message(packet[:]).unwrap()
    let encoded = @protocol.encode_message(message).unwrap()
    @test.assert_eq(encoded.length(), packet.length())
    @test.assert_eq(@protocol.decode_message(encoded[:]), Ok(message))
    let mut differing = 0
    for i in 0..<packet.length() {
      if packet[i] != encoded[i] {
        @test.assert_eq(encoded[i], b'\x00')
        differing = differing + 1
      }
    }
    assert_true(differing > 0)
  }
}

///|
test "every truncation of an RFC 5769 packet is rejected, never panics" {
  for entry in rfc5769_signed_packets() {
    let (packet, verifies) = entry
    for length in 0..<packet.length() {
      let truncated = packet[0:length].to_owned()
      assert_true(@protocol.decode_message(truncated[:]) is Err(_))
      assert_false(verifies(truncated))
      assert_true(@protocol.verify_fingerprint(truncated[:]) is Err(_))
    }
  }
}
