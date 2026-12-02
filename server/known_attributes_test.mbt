///|
let ice_priority_type : UInt32 = 0x0024U

///|
fn request_with_priority() -> Bytes {
  @protocol.encode_message(
    @protocol.build_binding_request(server_test_id(), [
      @protocol.AttributeFrame::new(ice_priority_type, b"\x6E\x00\x01\xFF").unwrap(),
    ]).unwrap(),
  ).unwrap()
}

///|
test "a server that declares an attribute does not answer 420 for it" {
  let default_reply = respond_bytes(
    @server.process_binding_request(
      request_with_priority()[:],
      client_ipv4(),
      @server.ServerConfig::new(),
    ),
  )
  @test.assert_eq(
    error_code_of(@protocol.decode_message(default_reply[:]).unwrap()),
    420U,
  )
  let ice_reply = respond_bytes(
    @server.process_binding_request(
      request_with_priority()[:],
      client_ipv4(),
      @server.ServerConfig::new(additional_known_attributes=[ice_priority_type]),
    ),
  )
  @test.assert_eq(
    @protocol.decode_message(ice_reply[:]).unwrap().header().message_class(),
    @protocol.SuccessResponse,
  )
}

///|
test "a declared extra method is classified but never answered as Binding" {
  let allocate = @protocol.Unknown(0x003U)
  let request = @protocol.encode_message(
    @protocol.Message::new(allocate, @protocol.Request, server_test_id(), []).unwrap(),
  ).unwrap()
  let config = @server.ServerConfig::new(additional_methods=[allocate])
  @test.assert_eq(
    @server.classify_inbound(request[:]),
    @server.Ignore(@server.UnsupportedMethod(allocate)),
  )
  assert_true(
    @server.classify_inbound(request[:], config~) is @server.ProcessRequest(_),
  )
  @test.assert_eq(
    @server.process_binding_request(request[:], client_ipv4(), config),
    @server.Drop(@server.UnsupportedMethod(allocate)),
  )
}
