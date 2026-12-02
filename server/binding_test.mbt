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
fn rfc5769_long_term_request() -> Bytes {
  b"\x00\x01\x00\x60\x21\x12\xA4\x42\x78\xAD\x34\x33\xC6\xAD\x72\xC0\x29\xDA\x41\x2E\x00\x06\x00\x12\xE3\x83\x9E\xE3\x83\x88\xE3\x83\xAA\xE3\x83\x83\xE3\x82\xAF\xE3\x82\xB9\x00\x00\x00\x15\x00\x1Cf//499k954d6OL34oL9FSTvy64sA\x00\x14\x00\x0Bexample.org\x00\x00\x08\x00\x14\xF6\x70\x24\x65\x6D\xD6\x4A\x3E\x02\xB8\xE0\x71\x2E\x85\xC9\xA2\x8C\xA8\x96\x66"
}

///|
fn client_ipv4() -> @protocol.TransportAddress {
  @protocol.TransportAddress::new(
    @protocol.Ipv4(
      @protocol.Ipv4Address::from_bytes(b"\xC0\x00\x02\x01").unwrap(),
    ),
    @protocol.Port::new(32853U).unwrap(),
  )
}

///|
fn client_ipv6() -> @protocol.TransportAddress {
  @protocol.TransportAddress::new(
    @protocol.Ipv6(
      @protocol.Ipv6Address::from_bytes(
        b"\x20\x01\x0D\xB8\x12\x34\x56\x78\x00\x11\x22\x33\x44\x55\x66\x77",
      ).unwrap(),
    ),
    @protocol.Port::new(32853U).unwrap(),
  )
}

///|
fn respond_bytes(outcome : @server.ServerOutcome) -> Bytes raise {
  match outcome {
    @server.Respond(bytes) => bytes
    @server.Drop(_) => fail("expected a response")
  }
}

///|
test "a Binding request gets XOR-MAPPED-ADDRESS of its source" {
  let request = rfc5769_long_term_request()
  for source in [client_ipv4(), client_ipv6()] {
    let response = respond_bytes(
      @server.process_binding_request(
        request[:],
        source,
        @server.ServerConfig::new(),
      ),
    )
    let message = @protocol.decode_message(response[:]).unwrap()
    let request_id = @protocol.decode_message(request[:])
      .unwrap()
      .header()
      .transaction_id()
    @test.assert_eq(message.header().transaction_id(), request_id)
    @test.assert_eq(message.header().stun_method(), @protocol.Binding)
    @test.assert_eq(message.header().message_class(), @protocol.SuccessResponse)
    @test.assert_eq(
      @engine.extract_mapped_address(request_id, message),
      Ok(source),
    )
    assert_true(
      message.find_attribute(@protocol.attribute_mapped_address) is None,
    )
    // The request had no FINGERPRINT, so by default neither does the reply.
    assert_true(message.find_attribute(@protocol.attribute_fingerprint) is None)
  }
}

///|
test "SOFTWARE and FINGERPRINT follow the configuration" {
  let software = @protocol.WireText::from_bytes(b"stuntmaster").unwrap()
  let response = respond_bytes(
    @server.process_binding_request(
      rfc5769_long_term_request()[:],
      client_ipv4(),
      @server.ServerConfig::new(
        software~,
        fingerprint=@server.AlwaysFingerprint,
      ),
    ),
  )
  @test.assert_eq(@protocol.verify_fingerprint(response[:]), Ok(()))
  let message = @protocol.decode_message(response[:]).unwrap()
  @test.assert_eq(
    @protocol.decode_text_attribute(
      message.find_attribute(@protocol.attribute_software).unwrap(),
    ),
    Ok(@protocol.Software(software)),
  )
}

///|
test "unknown comprehension-required attributes get a 420" {
  // The RFC 5769 short-term request carries ICE's PRIORITY (0x0024), which
  // a plain STUN server does not understand; its FINGERPRINT is mirrored.
  let response = respond_bytes(
    @server.process_binding_request(
      rfc5769_short_term_request()[:],
      client_ipv4(),
      @server.ServerConfig::new(),
    ),
  )
  @test.assert_eq(@protocol.verify_fingerprint(response[:]), Ok(()))
  let message = @protocol.decode_message(response[:]).unwrap()
  @test.assert_eq(message.header().message_class(), @protocol.ErrorResponse)
  @test.assert_eq(
    @protocol.decode_error_code(
      message.find_attribute(@protocol.attribute_error_code).unwrap(),
    )
    .unwrap()
    .code(),
    420U,
  )
  let unknown = @protocol.decode_unknown_attributes(
    message.find_attribute(@protocol.attribute_unknown_attributes).unwrap(),
  ).unwrap()
  @test.assert_eq(unknown.values().length(), 1)
  @test.assert_eq(unknown.values()[0], 0x0024U)
}

///|
test "indications and garbage produce no response" {
  let indication = @protocol.encode_message(
    @protocol.build_binding_indication(
      @protocol.TransactionId::from_bytes(
        b"\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0A\x0B\x0C",
      ).unwrap(),
      [],
    ).unwrap(),
  ).unwrap()
  @test.assert_eq(
    @server.process_binding_request(
      indication[:],
      client_ipv4(),
      @server.ServerConfig::new(),
    ),
    @server.Drop(@server.IndicationReceived),
  )
  assert_true(
    @server.process_binding_request(
      b"\xFF\xFF"[:],
      client_ipv4(),
      @server.ServerConfig::new(),
    )
    is @server.Drop(@server.Undecodable(_)),
  )
}

///|
test "an engine client completes a binding against the server" {
  let engine = @engine.Engine::new()
  let (handle, effects) = @engine.start_binding(
    engine,
    @engine.sequential_transaction_id_source(0U),
    client_ipv4(),
    @engine.default_retransmission_policy,
  ).unwrap()
  let request = match effects[0] {
    @engine.SendDatagram(bytes, _) => bytes
    _ => fail("expected SendDatagram")
  }
  let response = respond_bytes(
    @server.process_binding_request(
      request[:],
      client_ipv6(),
      @server.ServerConfig::new(),
    ),
  )
  let outcome = engine.handle(@engine.MessageReceived(response))
  match outcome[1] {
    @engine.EmitSuccess(id, message) => {
      @test.assert_eq(id, handle.transaction_id())
      @test.assert_eq(
        @engine.extract_mapped_address(id, message),
        Ok(client_ipv6()),
      )
    }
    _ => fail("expected EmitSuccess")
  }
}

///|
fn request_with_raw_attribute(attribute_type : UInt32, value : Bytes) -> Bytes {
  @protocol.encode_message(
    @protocol.build_binding_request(server_test_id(), [
      @protocol.AttributeFrame::new(attribute_type, value[:]).unwrap(),
    ]).unwrap(),
  ).unwrap()
}

///|
test "malformed attribute values in a request get a 400" {
  for
    request in [
      // REALM that is not UTF-8.
      request_with_raw_attribute(@protocol.attribute_realm, b"\xFF\xFE"),
      // USERHASH one byte short of 32.
      request_with_raw_attribute(
        @protocol.attribute_userhash,
        Bytes::make(31, b'\x00'),
      ),
      // PASSWORD-ALGORITHM whose parameters overrun the value.
      request_with_raw_attribute(
        @protocol.attribute_password_algorithm, b"\x00\x02\x00\x08",
      ),
    ] {
    let response = respond_bytes(
      @server.process_binding_request(
        request[:],
        client_ipv4(),
        @server.ServerConfig::new(),
      ),
    )
    let message = @protocol.decode_message(response[:]).unwrap()
    @test.assert_eq(error_code_of(message), 400U)
    @test.assert_eq(message.header().transaction_id(), server_test_id())
  }
}

///|
test "well-formed and out-of-place attributes do not trigger a 400" {
  let software = request_with_raw_attribute(
    @protocol.attribute_software, b"client 1.0",
  )
  // ERROR-CODE has no business in a request; it is ignored, not checked.
  let error_code = request_with_raw_attribute(
    @protocol.attribute_error_code, b"\x00",
  )
  for request in [software, error_code] {
    let message = @protocol.decode_message(
      respond_bytes(
        @server.process_binding_request(
          request[:],
          client_ipv4(),
          @server.ServerConfig::new(),
        ),
      )[:],
    ).unwrap()
    @test.assert_eq(message.header().message_class(), @protocol.SuccessResponse)
  }
}

///|
test "authenticated entry points also reject malformed values with 400" {
  let request = request_with_raw_attribute(@protocol.attribute_nonce, b"\xC0")
  for
    outcome in [
      @server.process_short_term_binding_request(
        request[:],
        client_ipv4(),
        @server.ServerConfig::new(),
        rfc5769_lookup,
      ),
      @server.process_long_term_binding_request(
        request[:],
        client_ipv4(),
        @server.ServerConfig::new(),
        long_term_auth(true, None, []),
      ),
    ] {
    let message = @protocol.decode_message(respond_bytes(outcome)[:]).unwrap()
    @test.assert_eq(error_code_of(message), 400U)
    assert_true(has_no_credentials(message))
  }
}
