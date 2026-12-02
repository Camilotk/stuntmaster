///|
/// RFC 8489 §7: "When the FINGERPRINT extension is used, ... the agent also
/// checks that the message contains a FINGERPRINT attribute and that the
/// attribute contains the correct value" (ICE, for one, requires it).
fn response_effects(
  require_fingerprint : Bool,
  fingerprint : Bool,
) -> Array[@engine.Effect] {
  let engine = @engine.Engine::new(require_fingerprint~)
  let id = fresh_transaction_id(b'\x61')
  let _ = @engine.start_binding(
    engine,
    () => id,
    loopback_destination(),
    @engine.default_retransmission_policy,
  ).unwrap()
  let response = build_success_response(id, loopback_destination())
  let response = if fingerprint {
    @protocol.append_fingerprint(response[:]).unwrap()
  } else {
    response
  }
  engine.handle(@engine.MessageReceived(response))
}

///|
fn completed(effects : Array[@engine.Effect]) -> Bool {
  effects.iter().any(effect => effect is @engine.EmitSuccess(_, _))
}

///|
test "a required FINGERPRINT must be present" {
  assert_false(completed(response_effects(true, false)))
  assert_true(completed(response_effects(true, true)))
}

///|
test "FINGERPRINT is optional unless required" {
  assert_true(completed(response_effects(false, false)))
  assert_true(completed(response_effects(false, true)))
}

///|
test "a required FINGERPRINT applies to indications too" {
  let indication = @protocol.encode_message(
    @protocol.Message::new(
      @protocol.Binding,
      @protocol.Indication,
      fresh_transaction_id(b'\x62'),
      [],
    ).unwrap(),
  ).unwrap()
  let strict = @engine.Engine::new(require_fingerprint=true)
  assert_eq(strict.handle(@engine.MessageReceived(indication)), [])
  let with_fingerprint = @protocol.append_fingerprint(indication[:]).unwrap()
  assert_true(
    strict.handle(@engine.MessageReceived(with_fingerprint))
    is [@engine.EmitIndication(_)],
  )
}
