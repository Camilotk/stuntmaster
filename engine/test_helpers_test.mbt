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
  code : UInt32,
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
  code : UInt32,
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
  code : UInt32,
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

///|
/// Appends a raw attribute to an encoded message and fixes the header's
/// length, without touching any integrity or fingerprint value — what an
/// on-path attacker can do to a signed message.
fn append_raw_attribute(
  message : Bytes,
  attribute_type : UInt32,
  value : Bytes,
) -> Bytes {
  let frame = @protocol.AttributeFrame::new(attribute_type, value[:]).unwrap()
  let padded = (value.length() + 3) / 4 * 4
  let output = FixedArray::make(message.length() + 4 + padded, b'\x00')
  output.blit_from_bytes(0, message, 0, message.length())
  let offset = message.length()
  output[offset] = (frame.attribute_type() >> 8).to_byte()
  output[offset + 1] = frame.attribute_type().to_byte()
  output[offset + 2] = (value.length() >> 8).to_byte()
  output[offset + 3] = value.length().to_byte()
  output.blit_from_bytes(offset + 4, value, 0, value.length())
  let body_length = output.length() - 20
  output[2] = (body_length >> 8).to_byte()
  output[3] = body_length.to_byte()
  Bytes::from_array(output)
}

///|
/// The RFC 5769 short-term password, shared by short-term tests.
fn short_term_test_password() -> Bytes {
  b"VOkJxbRl1RmTxUk/WvJxBt"
}

///|
fn start_short_term_binding(engine : @engine.Engine) -> @protocol.TransactionId {
  let (handle, _) = @engine.start_authenticated_binding(
    engine,
    @engine.sequential_transaction_id_source(0U),
    loopback_destination(),
    @engine.default_retransmission_policy,
    @engine.ShortTermWithUsername("evtj:h6vY", short_term_test_password()),
  ).unwrap()
  handle.transaction_id()
}

///|
fn sign_short_term(bytes : Bytes) -> Bytes {
  @protocol.ShortTermCredential::new(short_term_test_password()[:])
  .append_message_integrity_sha256(bytes[:])
  .unwrap()
}

///|
/// The bytes of the first `SendDatagram` among `effects`.
fn sent_datagram(effects : Array[@engine.Effect]) -> Bytes raise {
  for effect in effects {
    if effect is @engine.SendDatagram(bytes, _) {
      return bytes
    }
  }
  fail("expected a SendDatagram effect")
}

///|
/// The transaction ID in the header of the first datagram among `effects`:
/// the wire ID a challenge retry actually went out with.
fn sent_transaction_id(
  effects : Array[@engine.Effect],
) -> @protocol.TransactionId raise {
  @protocol.decode_message(sent_datagram(effects)[:])
  .unwrap()
  .header()
  .transaction_id()
}

///|
/// Starts a `LongTerm("user", "pass")` binding with a fresh sequential id
/// source; returns the handle and the initial effects.
fn start_long_term_binding(
  engine : @engine.Engine,
) -> (@engine.BindingHandle, Array[@engine.Effect]) {
  @engine.start_authenticated_binding(
    engine,
    @engine.sequential_transaction_id_source(0U),
    loopback_destination(),
    @engine.default_retransmission_policy,
    @engine.LongTerm("user", "pass"),
  ).unwrap()
}

///|
/// A success response of `stun_method` carrying XOR-MAPPED-ADDRESS.
fn build_method_success_response(
  transaction_id : @protocol.TransactionId,
  stun_method : @protocol.Method,
) -> Bytes {
  @protocol.encode_message(
    @protocol.Message::new(
      stun_method,
      @protocol.SuccessResponse,
      transaction_id,
      [
        @protocol.encode_xor_mapped_address_attribute(
          loopback_destination(),
          transaction_id,
        ).unwrap(),
      ],
    ).unwrap(),
  ).unwrap()
}

///|
/// Like `build_challenge_response`, for a request of `stun_method`.
fn build_method_challenge_response(
  stun_method : @protocol.Method,
  transaction_id : @protocol.TransactionId,
  code : UInt32,
  realm : String,
  nonce : String,
) -> Bytes {
  @protocol.encode_message(
    @protocol.Message::new(
      stun_method,
      @protocol.ErrorResponse,
      transaction_id,
      [
        @protocol.encode_error_code(
          @protocol.ErrorCode::standard(code).unwrap(),
        ).unwrap(),
        @protocol.encode_text_attribute(
          @protocol.Realm(
            @protocol.WireText::from_bytes(@utf8.encode(realm)).unwrap(),
          ),
        ).unwrap(),
        @protocol.encode_text_attribute(
          @protocol.Nonce(
            @protocol.WireText::from_bytes(@utf8.encode(nonce)).unwrap(),
          ),
        ).unwrap(),
      ],
    ).unwrap(),
  ).unwrap()
}
