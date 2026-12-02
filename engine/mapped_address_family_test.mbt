///|
/// A Binding success response carrying the given raw attributes.
fn success_with(
  id : @protocol.TransactionId,
  attributes : Array[@protocol.AttributeFrame],
) -> @protocol.Message {
  @protocol.Message::new(
    @protocol.Binding,
    @protocol.SuccessResponse,
    id,
    attributes[:],
  ).unwrap()
}

///|
/// An address attribute with family 0x03, which no STUN version defines.
fn unknown_family(attribute_type : UInt32) -> @protocol.AttributeFrame {
  @protocol.AttributeFrame::new(
    attribute_type,
    b"\x00\x03\x0D\x96\xC0\x00\x02\x01"[:],
  ).unwrap()
}

///|
/// RFC 8489 §6.3.16 (Binding success): "The client checks the address
/// family specified. If it is an unsupported address family, the attribute
/// SHOULD be ignored."
test "an XOR-MAPPED-ADDRESS of an unsupported family is ignored" {
  let id = fresh_transaction_id(b'\x71')
  let message = success_with(id, [
    unknown_family(@protocol.attribute_xor_mapped_address),
  ])
  assert_eq(
    @engine.extract_mapped_address(id, message),
    Err(@engine.MissingMappedAddress),
  )
}

///|
test "an ignored XOR-MAPPED-ADDRESS falls back to MAPPED-ADDRESS" {
  let id = fresh_transaction_id(b'\x72')
  let message = success_with(id, [
    unknown_family(@protocol.attribute_xor_mapped_address),
    @protocol.encode_mapped_address_attribute(loopback_destination()).unwrap(),
  ])
  assert_eq(
    @engine.extract_mapped_address(id, message),
    Ok(loopback_destination()),
  )
}

///|
test "a malformed address of a supported family is still an error" {
  let id = fresh_transaction_id(b'\x73')
  // Family 0x01 (IPv4) with a 16-byte address.
  let malformed = @protocol.AttributeFrame::new(
    @protocol.attribute_xor_mapped_address,
    Bytes::makei(20, i => if i == 1 { b'\x01' } else { b'\x00' })[:],
  ).unwrap()
  assert_true(
    @engine.extract_mapped_address(id, success_with(id, [malformed]))
    is Err(@engine.AddressDecodeFailed(_)),
  )
}
