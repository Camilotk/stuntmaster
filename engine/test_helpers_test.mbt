///|
fn fresh_transaction_id(seed : Byte) -> @protocol.TransactionId {
  let bytes = FixedArray::make(12, seed)
  @protocol.TransactionId::from_bytes(Bytes::from_array(bytes)).unwrap()
}

///|
fn loopback_destination() -> @protocol.TransportAddress {
  @protocol.TransportAddress::new(
    @protocol.Ipv4(
      @protocol.Ipv4Address::from_bytes(b"\x7F\x00\x00\x01").unwrap(),
    ),
    @protocol.Port::new(3478U).unwrap(),
  )
}

///|
fn no_attributes() -> ArrayView[@protocol.AttributeFrame] {
  ([] : Array[@protocol.AttributeFrame])[:]
}

///|
fn build_success_response(
  transaction_id : @protocol.TransactionId,
  address : @protocol.TransportAddress,
) -> Bytes {
  let xor_bytes = @protocol.encode_xor_mapped_address(address, transaction_id).unwrap()
  let frame = @protocol.AttributeFrame::new(0x0020U, xor_bytes[:]).unwrap()
  let attributes = [frame]
  let message = @protocol.Message::new(
    @protocol.Binding,
    @protocol.SuccessResponse,
    transaction_id,
    attributes[:],
  ).unwrap()
  @protocol.encode_message(message).unwrap()
}

///|
fn build_error_response(
  transaction_id : @protocol.TransactionId,
  code : UInt,
  reason : String,
) -> Bytes {
  let reason_text = @protocol.WireText::from_bytes(@utf8.encode(reason)).unwrap()
  let error_code = @protocol.ErrorCode::new(code, reason_text).unwrap()
  let frame = @protocol.encode_error_code(error_code).unwrap()
  let attributes = [frame]
  let message = @protocol.Message::new(
    @protocol.Binding,
    @protocol.ErrorResponse,
    transaction_id,
    attributes[:],
  ).unwrap()
  @protocol.encode_message(message).unwrap()
}

///|
fn build_challenge_response(
  transaction_id : @protocol.TransactionId,
  code : UInt,
  realm : String,
  nonce : String,
) -> Bytes {
  let reason_text = @protocol.WireText::from_bytes(b"Unauthorized").unwrap()
  let error_code = @protocol.ErrorCode::new(code, reason_text).unwrap()
  let error_frame = @protocol.encode_error_code(error_code).unwrap()
  let realm_text = @protocol.WireText::from_bytes(@utf8.encode(realm)).unwrap()
  let nonce_text = @protocol.WireText::from_bytes(@utf8.encode(nonce)).unwrap()
  let realm_frame = @protocol.encode_text_attribute(@protocol.Realm(realm_text)).unwrap()
  let nonce_frame = @protocol.encode_text_attribute(@protocol.Nonce(nonce_text)).unwrap()
  let attributes = [error_frame, realm_frame, nonce_frame]
  let message = @protocol.Message::new(
    @protocol.Binding,
    @protocol.ErrorResponse,
    transaction_id,
    attributes[:],
  ).unwrap()
  @protocol.encode_message(message).unwrap()
}

///|
/// Like `build_success_response`, but signed with `key` — what a real
/// long-term-authenticated server sends once it has validated the client's
/// signed request (the shape `engine`'s response-integrity verification now
/// requires once a challenge has established a key).
fn build_signed_success_response(
  transaction_id : @protocol.TransactionId,
  address : @protocol.TransportAddress,
  key : @protocol.LongTermCredentialKey,
) -> Bytes {
  key
  .append_message_integrity(build_success_response(transaction_id, address)[:])
  .unwrap()
}

///|
/// Like `build_challenge_response`, but signed with `key` — a subsequent
/// (e.g. stale-nonce) challenge after a key has already been established.
fn build_signed_challenge_response(
  transaction_id : @protocol.TransactionId,
  code : UInt,
  realm : String,
  nonce : String,
  key : @protocol.LongTermCredentialKey,
) -> Bytes {
  key
  .append_message_integrity(
    build_challenge_response(transaction_id, code, realm, nonce)[:],
  )
  .unwrap()
}
