///|
/// What `next_stream_message_length` learned from the front of a stream
/// buffer (RFC 8489 §6.2.2: over TCP/TLS, STUN messages are delimited only
/// by the header's message length).
#derive(Eq, @debug.Debug)
pub(all) enum StreamFrame {
  /// At least this many more bytes are needed before the next message's
  /// extent is known or complete.
  NeedMore(Int32)
  /// The buffer starts with a complete message of exactly this many bytes
  /// (20-byte header plus body); any bytes after it belong to the next one.
  Complete(Int32)
  /// The buffer does not start with a STUN header; the stream cannot be
  /// resynchronised and should be closed.
  Invalid(DecodeError)
}

///|
/// Finds the extent of the STUN message at the front of `buffer`. Checks the
/// header as soon as enough of it has arrived — leading bits from the first
/// byte, magic cookie from 8 bytes, 32-bit body alignment from 20 — so
/// garbage is rejected early, and never reads past the buffer. Pure: the
/// caller owns accumulation and slices `Complete(n)` bytes off for
/// `decode_message`.
pub fn next_stream_message_length(buffer : BytesView) -> StreamFrame {
  let available = buffer.length()
  if available >= 1 && (buffer[0].to_uint() & 0xC0U) != 0U {
    return Invalid(InvalidMessageType(InvalidLeadingBits))
  }
  if available >= 8 {
    match read_u32(buffer, 4) {
      Ok(cookie) if cookie == magic_cookie => ()
      _ => return Invalid(InvalidMagicCookie)
    }
  }
  if available < header_size {
    return NeedMore(header_size - available)
  }
  let encoded_type = match read_u16(buffer, 0) {
    Ok(value) => value
    Err(_) => return Invalid(HeaderTooShort)
  }
  match decode_message_type(encoded_type) {
    Ok(_) => ()
    Err(error) => return Invalid(InvalidMessageType(error))
  }
  let body_length = match read_u16(buffer, 2) {
    Ok(value) => value.reinterpret_as_int()
    Err(_) => return Invalid(HeaderTooShort)
  }
  if (body_length & 3) != 0 {
    return Invalid(MisalignedBodyLength)
  }
  let total = header_size + body_length
  if available < total {
    NeedMore(total - available)
  } else {
    Complete(total)
  }
}
