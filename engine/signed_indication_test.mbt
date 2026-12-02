///|
fn short_term_indication(
  password : Bytes,
  fingerprint : Bool,
) -> Result[Array[@engine.Effect], @engine.StartTransactionError] {
  @engine.send_short_term_indication(
    () => fresh_transaction_id(b'\x51'),
    loopback_destination(),
    @protocol.Binding,
    no_attributes(),
    "alice:bob",
    password,
    fingerprint~,
  )
}

///|
fn lookup_alice(username : String) -> Bytes? {
  if username == "alice:bob" {
    Some(b"secret")
  } else {
    None
  }
}

///|
/// RFC 8489 §9.1.2: "For a request or indication message, the agent MUST
/// include the USERNAME, MESSAGE-INTEGRITY-SHA256, and MESSAGE-INTEGRITY
/// attributes". Checked against this library's own server (§9.1.3).
test "a short-term indication is signed with both integrity attributes" {
  let effects = short_term_indication(b"secret", false).unwrap()
  guard effects is [@engine.SendDatagram(bytes, destination)] else {
    fail("expected one SendDatagram")
  }
  assert_eq(destination, loopback_destination())
  let message = @protocol.decode_message(bytes[:]).unwrap()
  assert_eq(message.header().message_class(), @protocol.Indication)
  let types = message
    .attributes()
    .iter()
    .map(a => a.attribute_type())
    .to_array()
  assert_eq(types, [
    @protocol.attribute_username, @protocol.attribute_message_integrity, @protocol.attribute_message_integrity_sha256,
  ])
  let config = @server.ServerConfig::new()
  assert_true(
    @server.admit_short_term_request(bytes[:], config, lookup_alice)
    is @server.Indication(_),
  )
}

///|
test "a short-term indication with the wrong password is not admitted" {
  let effects = short_term_indication(b"wrong", false).unwrap()
  guard effects is [@engine.SendDatagram(bytes, _)] else {
    fail("expected one SendDatagram")
  }
  let config = @server.ServerConfig::new()
  assert_true(
    @server.admit_short_term_request(bytes[:], config, lookup_alice)
    is @server.Answered(_),
  )
}

///|
test "a short-term indication can carry FINGERPRINT last" {
  let effects = short_term_indication(b"secret", true).unwrap()
  guard effects is [@engine.SendDatagram(bytes, _)] else {
    fail("expected one SendDatagram")
  }
  let message = @protocol.decode_message(bytes[:]).unwrap()
  let types = message
    .attributes()
    .iter()
    .map(a => a.attribute_type())
    .to_array()
  assert_eq(types[types.length() - 1], @protocol.attribute_fingerprint)
  assert_true(@protocol.verify_fingerprint(bytes[:]) is Ok(_))
}

///|
test "a short-term indication refuses engine-owned attributes" {
  let username = @protocol.encode_text_attribute(
    @protocol.Username(@protocol.WireText::from_bytes(b"mallory").unwrap()),
  ).unwrap()
  let result = @engine.send_short_term_indication(
    () => fresh_transaction_id(b'\x52'),
    loopback_destination(),
    @protocol.Binding,
    [username],
    "alice:bob",
    b"secret",
  )
  assert_true(
    result is Err(@engine.ReservedAttribute(t)) &&
    t == @protocol.attribute_username,
  )
}
