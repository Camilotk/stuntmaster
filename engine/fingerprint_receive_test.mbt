///|
fn fingerprint_test_mapped() -> @protocol.TransportAddress {
  @protocol.TransportAddress::new(
    @protocol.Ipv4(
      @protocol.Ipv4Address::from_bytes(b"\xC0\x00\x02\x01").unwrap(),
    ),
    @protocol.Port::new(32853U).unwrap(),
  )
}

///|
fn start_fingerprint_binding(
  engine : @engine.Engine,
) -> @protocol.TransactionId {
  let (handle, _) = @engine.start_binding(
    engine,
    @engine.sequential_transaction_id_source(0U),
    loopback_destination(),
    @engine.default_retransmission_policy,
  ).unwrap()
  handle.transaction_id()
}

///|
test "a response with a valid FINGERPRINT completes the transaction" {
  let engine = @engine.Engine::new()
  let id = start_fingerprint_binding(engine)
  let response = @protocol.append_fingerprint(
    build_success_response(id, fingerprint_test_mapped())[:],
  ).unwrap()
  let effects = engine.handle(@engine.MessageReceived(response))
  @test.assert_eq(effects.length(), 2)
  assert_true(effects[1] is @engine.EmitSuccess(_, _))
  @test.assert_eq(
    engine.transactions().find(id).unwrap().state(),
    @engine.Completed,
  )
}

///|
test "a response with a corrupted FINGERPRINT is dropped" {
  let engine = @engine.Engine::new()
  let id = start_fingerprint_binding(engine)
  let response = @protocol.append_fingerprint(
    build_success_response(id, fingerprint_test_mapped())[:],
  ).unwrap()
  let corrupted = response.to_fixedarray()
  let last = corrupted.length() - 1
  corrupted[last] = corrupted[last] ^ b'\x01'
  @test.assert_eq(
    engine.handle(@engine.MessageReceived(Bytes::from_array(corrupted))),
    [],
  )
  @test.assert_eq(
    engine.transactions().find(id).unwrap().state(),
    @engine.Pending,
  )
  // The genuine response still completes the transaction afterwards.
  let effects = engine.handle(@engine.MessageReceived(response))
  assert_true(effects[1] is @engine.EmitSuccess(_, _))
}

///|
test "a response without FINGERPRINT is still accepted" {
  let engine = @engine.Engine::new()
  let id = start_fingerprint_binding(engine)
  let effects = engine.handle(
    @engine.MessageReceived(
      build_success_response(id, fingerprint_test_mapped()),
    ),
  )
  assert_true(effects[1] is @engine.EmitSuccess(_, _))
}
