///|
// The test vectors below are code components from RFC 5769, Copyright (c)
// 2010 IETF Trust and the persons identified as authors of the code, used
// under the BSD-style license reproduced in full in README.mbt.md
// ("Third-Party Notices").

///|
fn rfc5769_short_term_request() -> Bytes {
  b"\x00\x01\x00\x58\x21\x12\xA4\x42\xB7\xE7\xA7\x01\xBC\x34\xD6\x86\xFA\x87\xDF\xAE\x80\x22\x00\x10STUN test client\x00\x24\x00\x04\x6E\x00\x01\xFF\x80\x29\x00\x08\x93\x2F\xF9\xB1\x51\x26\x3B\x36\x00\x06\x00\x09evtj:h6vY\x20\x20\x20\x00\x08\x00\x14\x9A\xEA\xA7\x0C\xBF\xD8\xCB\x56\x78\x1E\xF2\xB5\xB2\xD3\xF2\x49\xC1\xB5\x71\xA2\x80\x28\x00\x04\xE5\x7A\x3B\xCF"
}

///|
fn rfc5769_ipv4_response() -> Bytes {
  b"\x01\x01\x00\x3C\x21\x12\xA4\x42\xB7\xE7\xA7\x01\xBC\x34\xD6\x86\xFA\x87\xDF\xAE\x80\x22\x00\x0Btest vector\x20\x00\x20\x00\x08\x00\x01\xA1\x47\xE1\x12\xA6\x43\x00\x08\x00\x14\x2B\x91\xF5\x99\xFD\x9E\x90\xC3\x8C\x74\x89\xF9\x2A\xF9\xBA\x53\xF0\x6B\xE7\xD7\x80\x28\x00\x04\xC0\x7D\x4C\x96"
}

///|
fn rfc5769_ipv6_response() -> Bytes {
  b"\x01\x01\x00\x48\x21\x12\xA4\x42\xB7\xE7\xA7\x01\xBC\x34\xD6\x86\xFA\x87\xDF\xAE\x80\x22\x00\x0Btest vector\x20\x00\x20\x00\x14\x00\x02\xA1\x47\x01\x13\xA9\xFA\xA5\xD3\xF1\x79\xBC\x25\xF4\xB5\xBE\xD2\xB9\xD9\x00\x08\x00\x14\xA3\x82\x95\x4E\x4B\xE6\x7B\xF1\x17\x84\xC9\x7C\x82\x92\xC2\x75\xBF\xE3\xED\x41\x80\x28\x00\x04\xC8\xFB\x0B\x4C"
}

///|
fn rfc5769_long_term_request() -> Bytes {
  b"\x00\x01\x00\x60\x21\x12\xA4\x42\x78\xAD\x34\x33\xC6\xAD\x72\xC0\x29\xDA\x41\x2E\x00\x06\x00\x12\xE3\x83\x9E\xE3\x83\x88\xE3\x83\xAA\xE3\x83\x83\xE3\x82\xAF\xE3\x82\xB9\x00\x00\x00\x15\x00\x1Cf//499k954d6OL34oL9FSTvy64sA\x00\x14\x00\x0Bexample.org\x00\x00\x08\x00\x14\xF6\x70\x24\x65\x6D\xD6\x4A\x3E\x02\xB8\xE0\x71\x2E\x85\xC9\xA2\x8C\xA8\x96\x66"
}

///|
test "RFC 5769 short-term request" {
  let packet = rfc5769_short_term_request()
  let message = @protocol.decode_message(packet[:]).unwrap()
  @test.assert_eq(message.header().message_class(), @protocol.Request)
  @test.assert_eq(message.attributes().length(), 6)
  @test.assert_eq(message.attributes()[4].attribute_type(), 0x0008U)
  @test.assert_eq(message.attributes()[5].attribute_type(), 0x8028U)
  let credential = @protocol.ShortTermCredential::new(
    b"VOkJxbRl1RmTxUk/WvJxBt"[:],
  )
  @test.assert_eq(credential.verify_message_integrity(packet[:]), Ok(()))
  @test.assert_eq(@protocol.verify_fingerprint(packet[:]), Ok(()))
}

///|
test "RFC 5769 IPv4 response" {
  let packet = rfc5769_ipv4_response()
  let message = @protocol.decode_message(packet[:]).unwrap()
  let attributes = message.attributes()
  @test.assert_eq(message.header().message_class(), @protocol.SuccessResponse)
  let address = @protocol.decode_xor_mapped_address(
    attributes[1].value(),
    message.header().transaction_id(),
  ).unwrap()
  @test.assert_eq(
    address,
    @protocol.TransportAddress::new(
      @protocol.Ipv4(
        @protocol.Ipv4Address::from_bytes(b"\xC0\x00\x02\x01").unwrap(),
      ),
      @protocol.Port::new(32853U).unwrap(),
    ),
  )
  let credential = @protocol.ShortTermCredential::new(
    b"VOkJxbRl1RmTxUk/WvJxBt"[:],
  )
  @test.assert_eq(credential.verify_message_integrity(packet[:]), Ok(()))
  @test.assert_eq(@protocol.verify_fingerprint(packet[:]), Ok(()))
}

///|
test "RFC 5769 IPv6 response" {
  let packet = rfc5769_ipv6_response()
  let message = @protocol.decode_message(packet[:]).unwrap()
  let address = @protocol.decode_xor_mapped_address(
    message.attributes()[1].value(),
    message.header().transaction_id(),
  ).unwrap()
  @test.assert_eq(
    address,
    @protocol.TransportAddress::new(
      @protocol.Ipv6(
        @protocol.Ipv6Address::from_bytes(
          b"\x20\x01\x0D\xB8\x12\x34\x56\x78\x00\x11\x22\x33\x44\x55\x66\x77",
        ).unwrap(),
      ),
      @protocol.Port::new(32853U).unwrap(),
    ),
  )
  let credential = @protocol.ShortTermCredential::new(
    b"VOkJxbRl1RmTxUk/WvJxBt"[:],
  )
  @test.assert_eq(credential.verify_message_integrity(packet[:]), Ok(()))
  @test.assert_eq(@protocol.verify_fingerprint(packet[:]), Ok(()))
}

///|
test "RFC 5769 long-term request" {
  let packet = rfc5769_long_term_request()
  let message = @protocol.decode_message(packet[:]).unwrap()
  @test.assert_eq(message.header().message_class(), @protocol.Request)
  @test.assert_eq(message.attributes().length(), 4)
  let username = String::from_array([
    '\u{30DE}', '\u{30C8}', '\u{30EA}', '\u{30C3}', '\u{30AF}', '\u{30B9}',
  ])
  let key = @protocol.LongTermCredentialKey::from_credentials(
    username, "example.org", "TheMatrIX",
  )
  @test.assert_eq(key.verify_message_integrity(packet[:]), Ok(()))
}
