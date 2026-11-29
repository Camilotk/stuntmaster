///|
/// Builds a Binding Indication (e.g. a NAT keepalive, RFC 8489 §6.3) toward
/// `destination`. Indications are fire-and-forget (§6.2: never
/// retransmitted, never answered), so nothing is tracked: the result is the
/// single `SendDatagram` to execute, and `engine` state is untouched.
pub fn send_binding_indication(
  generate_id : TransactionIdSource,
  destination : @protocol.TransportAddress,
  attributes : ArrayView[@protocol.AttributeFrame],
) -> Result[Array[Effect], @protocol.EncodeError] {
  let message = match
    @protocol.build_binding_indication(generate_id(), attributes) {
    Ok(value) => value
    Err(@protocol.EncodeFailed(error)) => return Err(error)
    Err(@protocol.AddressFailed(_)) => return Err(@protocol.MessageTooLarge)
  }
  match @protocol.encode_message(message) {
    Ok(bytes) => Ok([SendDatagram(bytes, destination)])
    Err(error) => Err(error)
  }
}

///|
/// A received indication of any method is surfaced as `EmitIndication`
/// without touching a transaction; one carrying unknown
/// comprehension-required attributes is discarded (RFC 8489 §6.3.2), as
/// is anything that fails `fingerprint_acceptable` upstream.
fn indication_effects(
  message : @protocol.Message,
  known_attributes : Array[UInt],
) -> Array[Effect] {
  match message.unknown_comprehension_required(known_attributes) {
    [] => [EmitIndication(message)]
    _ => []
  }
}
