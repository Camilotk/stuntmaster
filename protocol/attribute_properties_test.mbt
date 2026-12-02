///|
fn property_transaction_id() -> @protocol.TransactionId {
  @protocol.TransactionId::from_bytes(
    b"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0A\x0B",
  ).unwrap()
}

///|
/// Runs every attribute-value decoder on `value`, framed with the type
/// each expects. Only the absence of a panic is being tested.
fn decode_with_every_decoder(value : Bytes) -> Unit {
  let frame = fn(attribute_type : UInt32) {
    @protocol.AttributeFrame::new(attribute_type, value[:]).unwrap()
  }
  for
    text_type in [
      @protocol.attribute_username, @protocol.attribute_realm, @protocol.attribute_nonce,
      @protocol.attribute_software,
    ] {
    ignore(@protocol.decode_text_attribute(frame(text_type)))
  }
  ignore(@protocol.decode_error_code(frame(@protocol.attribute_error_code)))
  ignore(
    @protocol.decode_unknown_attributes(
      frame(@protocol.attribute_unknown_attributes),
    ),
  )
  ignore(@protocol.decode_userhash(frame(@protocol.attribute_userhash)))
  ignore(
    @protocol.decode_password_algorithm(
      frame(@protocol.attribute_password_algorithm),
    ),
  )
  ignore(
    @protocol.decode_password_algorithms(
      frame(@protocol.attribute_password_algorithms),
    ),
  )
  ignore(
    @protocol.decode_alternate_domain(
      frame(@protocol.attribute_alternate_domain),
    ),
  )
  ignore(
    @protocol.decode_alternate_server(
      frame(@protocol.attribute_alternate_server),
    ),
  )
  ignore(@protocol.decode_mapped_address(value[:]))
  ignore(
    @protocol.decode_xor_mapped_address(value[:], property_transaction_id()),
  )
  ignore(@protocol.decode_fingerprint(frame(@protocol.attribute_fingerprint)))
  ignore(
    @protocol.decode_message_integrity(
      frame(@protocol.attribute_message_integrity),
    ),
  )
  ignore(
    @protocol.decode_message_integrity_sha256(
      frame(@protocol.attribute_message_integrity_sha256),
    ),
  )
  match @protocol.WireText::from_bytes(value) {
    Ok(text) => ignore(@protocol.parse_nonce_cookie(text))
    Err(_) => ()
  }
}

///|
test "property: every attribute decoder tolerates arbitrary values" {
  @quickcheck.check(
    (value : Bytes) => {
      decode_with_every_decoder(value)
      true
    },
    count=512,
    max_size=96,
    seed=1489,
  )
}

///|
test "property: stream framing and fingerprint checks tolerate arbitrary input" {
  @quickcheck.check(
    (input : Bytes) => {
      ignore(@protocol.verify_fingerprint(input[:]))
      match @protocol.next_stream_message_length(input[:]) {
        @protocol.Complete(length) => length >= 20 && length <= input.length()
        @protocol.NeedMore(missing) => missing > 0
        @protocol.Invalid(_) => true
      }
    },
    count=512,
    max_size=96,
    seed=6455,
  )
}

///|
test "property: PASSWORD-ALGORITHM(S) round trip" {
  @quickcheck.check(
    (input : (UInt32, Bytes, UInt32)) => {
      let (number, parameters, second) = input
      let first = @protocol.PasswordAlgorithm::new(
        number & 0xFFFFU,
        parameters[:],
      ).unwrap()
      let other = @protocol.PasswordAlgorithm::new(second & 0xFFFFU, b"").unwrap()
      let single = @protocol.encode_password_algorithm(first).unwrap()
      let list = @protocol.PasswordAlgorithms::new([first, other])
      @protocol.decode_password_algorithm(single) == Ok(first) &&
      @protocol.decode_password_algorithms(
        @protocol.encode_password_algorithms(list).unwrap(),
      ) ==
      Ok(list)
    },
    count=256,
    max_size=24,
    seed=1812,
  )
}

///|
test "property: UNKNOWN-ATTRIBUTES round trip" {
  @quickcheck.check(
    (values : Array[UInt32]) => {
      let types = values.map(fn(value) { value & 0xFFFFU })
      let unknown = @protocol.UnknownAttributes::new(types).unwrap()
      @protocol.decode_unknown_attributes(
        @protocol.encode_unknown_attributes(unknown).unwrap(),
      ) ==
      Ok(unknown)
    },
    count=256,
    max_size=32,
    seed=1420,
  )
}

///|
test "property: IPv4 and IPv6 addresses round trip through every codec" {
  @quickcheck.check(
    (input : (UInt32, UInt32, UInt64, UInt64)) => {
      let (ipv4, port_seed, high, low) = input
      let port = @protocol.Port::new(port_seed & 0xFFFFU).unwrap()
      let ipv4_bytes = FixedArray::make(4, b'\x00')
      for i in 0..<4 {
        ipv4_bytes[i] = (ipv4 >> (24 - 8 * i)).to_byte()
      }
      let ipv6_bytes = FixedArray::make(16, b'\x00')
      for i in 0..<8 {
        ipv6_bytes[i] = (high >> (56 - 8 * i)).to_byte()
        ipv6_bytes[8 + i] = (low >> (56 - 8 * i)).to_byte()
      }
      let addresses = [
        @protocol.TransportAddress::new(
          @protocol.Ipv4(
            @protocol.Ipv4Address::from_bytes(Bytes::from_array(ipv4_bytes)).unwrap(),
          ),
          port,
        ),
        @protocol.TransportAddress::new(
          @protocol.Ipv6(
            @protocol.Ipv6Address::from_bytes(Bytes::from_array(ipv6_bytes)).unwrap(),
          ),
          port,
        ),
      ]
      addresses
      .iter()
      .all(fn(address) {
        let id = property_transaction_id()
        @protocol.decode_mapped_address(
          @protocol.encode_mapped_address(address).unwrap()[:],
        ) ==
        Ok(address) &&
        @protocol.decode_xor_mapped_address(
          @protocol.encode_xor_mapped_address(address, id).unwrap()[:],
          id,
        ) ==
        Ok(address) &&
        @protocol.decode_alternate_server(
          @protocol.encode_alternate_server(address).unwrap(),
        ) ==
        Ok(address)
      })
    },
    count=256,
    seed=1414,
  )
}

///|
test "address boundaries survive the XOR codec" {
  let id = property_transaction_id()
  let ipv6_cases = [
    Bytes::make(16, b'\x00'),
    Bytes::make(16, b'\xFF'),
    // A v4-mapped IPv6 address (::ffff:192.0.2.1) stays IPv6.
    b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xFF\xFF\xC0\x00\x02\x01",
  ]
  for port_number in [0U, 65535U] {
    let port = @protocol.Port::new(port_number).unwrap()
    for ipv4 in [b"\x00\x00\x00\x00", b"\xFF\xFF\xFF\xFF"] {
      let address = @protocol.TransportAddress::new(
        @protocol.Ipv4(@protocol.Ipv4Address::from_bytes(ipv4).unwrap()),
        port,
      )
      @test.assert_eq(
        @protocol.decode_xor_mapped_address(
          @protocol.encode_xor_mapped_address(address, id).unwrap()[:],
          id,
        ),
        Ok(address),
      )
    }
    for ipv6 in ipv6_cases {
      let address = @protocol.TransportAddress::new(
        @protocol.Ipv6(@protocol.Ipv6Address::from_bytes(ipv6).unwrap()),
        port,
      )
      let decoded = @protocol.decode_xor_mapped_address(
        @protocol.encode_xor_mapped_address(address, id).unwrap()[:],
        id,
      )
      @test.assert_eq(decoded, Ok(address))
      assert_true(decoded.unwrap().ip() is @protocol.Ipv6(_))
    }
  }
  assert_true(@protocol.Port::new(65536U) is Err(_))
}

///|
test "attribute padding is exact for value lengths 0 through 9" {
  for length in 0..<10 {
    let frame = @protocol.AttributeFrame::new(
      0x8FFFU,
      Bytes::make(length, b'\xAB')[:],
    ).unwrap()
    let message = @protocol.Message::new(
      @protocol.Binding,
      @protocol.Indication,
      property_transaction_id(),
      [frame],
    ).unwrap()
    let encoded = @protocol.encode_message(message).unwrap()
    let padded = (length + 3) / 4 * 4
    @test.assert_eq(encoded.length(), 20 + 4 + padded)
    for i in (24 + length)..<encoded.length() {
      @test.assert_eq(encoded[i], b'\x00')
    }
    @test.assert_eq(@protocol.decode_message(encoded[:]), Ok(message))
  }
}
