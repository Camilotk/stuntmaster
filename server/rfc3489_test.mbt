///|
/// A 16-byte RFC 3489 transaction id: its first four bytes sit where RFC
/// 8489's magic cookie does, and are not the cookie.
fn legacy_id() -> Bytes {
  b"\xAA\xBB\xCC\xDD\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0A\x0B\x0C"
}

///|
/// An RFC 3489 Binding request with raw `(type, value)` attributes.
fn legacy_request(attributes : Array[(UInt32, Bytes)]) -> Bytes {
  let body = []
  for attribute in attributes {
    let (attribute_type, value) = attribute
    body.push((attribute_type >> 8).to_byte())
    body.push(attribute_type.to_byte())
    body.push((value.length() >> 8).to_byte())
    body.push(value.length().to_byte())
    for byte in value {
      body.push(byte)
    }
  }
  let message = [
    b'\x00',
    b'\x01',
    (body.length() >> 8).to_byte(),
    body.length().to_byte(),
  ]
  for byte in legacy_id() {
    message.push(byte)
  }
  message.append(body)
  Bytes::from_array(message[:])
}

///|
fn legacy_config() -> @server.ServerConfig {
  @server.ServerConfig::new(accept_rfc3489=true)
}

///|
/// The response's raw attributes, in order.
fn raw_attributes(response : Bytes) -> Array[(UInt32, Bytes)] {
  let out = []
  let mut offset = 20
  while offset + 4 <= response.length() {
    let attribute_type = (response[offset].to_uint() << 8) |
      response[offset + 1].to_uint()
    let length = (response[offset + 2].to_int() << 8) |
      response[offset + 3].to_int()
    out.push(
      (attribute_type, response[offset + 4:offset + 4 + length].to_owned()),
    )
    offset = offset + 4 + (length + 3) / 4 * 4
  }
  out
}

///|
/// RFC 5389 §12.2: on a cookie-less Binding request the server "SHOULD copy
/// the value seen in the magic cookie field in the Binding request to the
/// magic cookie field in the Binding response message, and insert a
/// MAPPED-ADDRESS attribute instead of an XOR-MAPPED-ADDRESS attribute".
test "an RFC 3489 Binding request gets a MAPPED-ADDRESS response" {
  let response = respond_bytes(
    @server.process_binding_request(
      legacy_request([])[:],
      client_ipv4(),
      legacy_config(),
    ),
  )
  @test.assert_eq(response[0:2].to_owned(), b"\x01\x01")
  @test.assert_eq(response[4:20].to_owned(), legacy_id())
  @test.assert_eq(
    (response[2].to_int() << 8) | response[3].to_int(),
    response.length() - 20,
  )
  guard raw_attributes(response) is [(attribute_type, value)] else {
    fail("expected exactly MAPPED-ADDRESS")
  }
  @test.assert_eq(attribute_type, @protocol.attribute_mapped_address)
  @test.assert_eq(@protocol.decode_mapped_address(value[:]), Ok(client_ipv4()))
}

///|
test "an RFC 3489 response carries the configured SOFTWARE" {
  let config = @server.ServerConfig::new(
    accept_rfc3489=true,
    software=@protocol.WireText::from_bytes(b"test").unwrap(),
  )
  let response = respond_bytes(
    @server.process_binding_request(
      legacy_request([])[:],
      client_ipv4(),
      config,
    ),
  )
  @test.assert_eq(raw_attributes(response).map(a => a.0), [
    @protocol.attribute_mapped_address, @protocol.attribute_software,
  ])
}

///|
/// RFC 5389 §12.2: RESPONSE-ADDRESS or CHANGE-REQUEST are "unknown
/// comprehension-required attributes" and get an error response. RFC 3489
/// §11.2.11: an odd-length UNKNOWN-ATTRIBUTES list repeats an entry.
test "an RFC 3489 CHANGE-REQUEST gets a 420 listing it" {
  let response = respond_bytes(
    @server.process_binding_request(
      legacy_request([(0x0003, b"\x00\x00\x00\x06")])[:],
      client_ipv4(),
      legacy_config(),
    ),
  )
  @test.assert_eq(response[0:2].to_owned(), b"\x01\x11")
  @test.assert_eq(response[4:20].to_owned(), legacy_id())
  let attributes = raw_attributes(response)
  guard attributes.iter().find_first(a => a.0 == @protocol.attribute_error_code)
    is Some((_, error)) else {
    fail("expected ERROR-CODE")
  }
  @test.assert_eq(error[2:4].to_owned(), b"\x04\x14")
  guard attributes
    .iter()
    .find_first(a => a.0 == @protocol.attribute_unknown_attributes)
    is Some((_, unknown)) else {
    fail("expected UNKNOWN-ATTRIBUTES")
  }
  @test.assert_eq(unknown, b"\x00\x03\x00\x03")
}

///|
test "RFC 3489 requests are dropped unless accepted" {
  assert_true(
    @server.process_binding_request(
      legacy_request([])[:],
      client_ipv4(),
      @server.ServerConfig::new(),
    )
    is @server.Drop(_),
  )
}

///|
test "is_rfc3489_binding_request recognises only well-formed legacy requests" {
  assert_true(@server.is_rfc3489_binding_request(legacy_request([])[:]))
  // RFC 8489 requests carry the cookie.
  let modern = @protocol.encode_message(
    @protocol.build_binding_request(server_test_id(), []).unwrap(),
  ).unwrap()
  assert_false(@server.is_rfc3489_binding_request(modern[:]))
  let malformed = [
    // Too short.
    legacy_request([])[0:19].to_owned(),
    // Not a Binding request (Binding response type).
    Bytes::makei(20, i => {
      if i == 1 {
        b'\x01'
      } else if i == 0 {
        b'\x01'
      } else {
        b'\xAA'
      }
    }),
    // Length not a multiple of 4.
    legacy_request([(0x8022, b"abc")]),
    // An attribute running past the message.
    Bytes::makei(28, i => {
      match i {
        0 | 2 => b'\x00'
        1 => b'\x01'
        3 => b'\x08'
        22 => b'\x00'
        23 => b'\x40'
        _ => b'\xAA'
      }
    }),
  ]
  for bytes in malformed {
    assert_false(@server.is_rfc3489_binding_request(bytes[:]))
  }
}

///|
/// RFC 3489 test I: CHANGE-REQUEST with both flags clear asks for nothing,
/// and classic clients send it on every request.
test "an RFC 3489 CHANGE-REQUEST with no flags is answered normally" {
  let response = respond_bytes(
    @server.process_binding_request(
      legacy_request([(0x0003, b"\x00\x00\x00\x00")])[:],
      client_ipv4(),
      legacy_config(),
    ),
  )
  @test.assert_eq(response[0:2].to_owned(), b"\x01\x01")
}

///|
/// A required FINGERPRINT cannot be met by RFC 3489, which has none.
test "a server requiring FINGERPRINT does not answer RFC 3489 requests" {
  let config = @server.ServerConfig::new(
    accept_rfc3489=true,
    require_fingerprint=true,
  )
  assert_true(
    @server.process_binding_request(
      legacy_request([])[:],
      client_ipv4(),
      config,
    )
    is @server.Drop(_),
  )
}

///|
/// RFC 3489 defines MAPPED-ADDRESS for IPv4 only.
test "RFC 3489 requests from IPv6 sources are not answered" {
  assert_true(
    @server.process_binding_request(
      legacy_request([])[:],
      client_ipv6(),
      legacy_config(),
    )
    is @server.Drop(_),
  )
}
