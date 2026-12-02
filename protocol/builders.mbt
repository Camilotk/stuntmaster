///|
/// Why a convenience builder could not produce a `Message`.
#derive(Eq, @debug.Debug)
pub(all) enum BindingBuildError {
  EncodeFailed(EncodeError)
  AddressFailed(AddressError)
}

///|
fn build_binding(
  message_class : MessageClass,
  transaction_id : TransactionId,
  attributes : ArrayView[AttributeFrame],
) -> Result[Message, BindingBuildError] {
  match Message::new(Binding, message_class, transaction_id, attributes) {
    Ok(message) => Ok(message)
    Err(error) => Err(EncodeFailed(error))
  }
}

///|
/// A Binding Request (RFC 8489 §6.1) carrying `attributes` in the given
/// order. No integrity or fingerprint is added — append those with the
/// credential / `append_fingerprint` APIs after encoding.
pub fn build_binding_request(
  transaction_id : TransactionId,
  attributes : ArrayView[AttributeFrame],
) -> Result[Message, BindingBuildError] {
  build_binding(Request, transaction_id, attributes)
}

///|
/// A Binding Indication (RFC 8489 §6.1, §7.2.2 of RFC 5389): never
/// retransmitted and never answered; typically used as a keep-alive.
pub fn build_binding_indication(
  transaction_id : TransactionId,
  attributes : ArrayView[AttributeFrame],
) -> Result[Message, BindingBuildError] {
  build_binding(Indication, transaction_id, attributes)
}

///|
/// A Binding Success Response (RFC 8489 §6.3.1 / §7.3.1 of RFC 5389) whose
/// first attribute is XOR-MAPPED-ADDRESS for `mapped`, followed by
/// `attributes` (e.g. SOFTWARE). RFC 8489 requires XOR-MAPPED-ADDRESS; the
/// legacy MAPPED-ADDRESS is not added.
pub fn build_binding_success_response(
  transaction_id : TransactionId,
  mapped : TransportAddress,
  attributes : ArrayView[AttributeFrame],
) -> Result[Message, BindingBuildError] {
  let xor_mapped = match
    encode_xor_mapped_address_attribute(mapped, transaction_id) {
    Ok(frame) => frame
    Err(error) => return Err(AddressFailed(error))
  }
  let all : Array[AttributeFrame] = [xor_mapped]
  for attribute in attributes {
    all.push(attribute)
  }
  build_binding(SuccessResponse, transaction_id, all[:])
}

///|
/// A Binding Error Response whose first attribute is ERROR-CODE for
/// `error_code`, followed by `attributes` (e.g. UNKNOWN-ATTRIBUTES for a
/// 420, REALM/NONCE for a 401, ALTERNATE-SERVER for a 300).
pub fn build_binding_error_response(
  transaction_id : TransactionId,
  error_code : ErrorCode,
  attributes : ArrayView[AttributeFrame],
) -> Result[Message, BindingBuildError] {
  let error_frame = match encode_error_code(error_code) {
    Ok(frame) => frame
    Err(error) => return Err(EncodeFailed(error))
  }
  let all : Array[AttributeFrame] = [error_frame]
  for attribute in attributes {
    all.push(attribute)
  }
  build_binding(ErrorResponse, transaction_id, all[:])
}
