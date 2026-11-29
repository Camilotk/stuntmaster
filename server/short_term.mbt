///|
/// Processes one inbound datagram as a Binding server that requires the
/// short-term credential mechanism (RFC 8489 §9.1.3). `lookup_password`
/// maps a USERNAME to its (already preprocessed) password bytes, or `None`
/// for a username that is not currently valid; the server holds no store.
///
/// - No MESSAGE-INTEGRITY(-SHA256), or no USERNAME → 400; a USERNAME whose
///   value does not decode → 400.
/// - Unknown username, or an integrity value that does not verify → 401.
///   MESSAGE-INTEGRITY-SHA256 is checked when present, otherwise
///   MESSAGE-INTEGRITY.
/// - These error responses carry no integrity attribute and no USERNAME:
///   the server cannot assume a shared key.
/// - Only after authentication are unknown comprehension-required
///   attributes checked (420). The 420 and the success response are
///   signed with the algorithm that authenticated the request and never
///   carry USERNAME.
///
/// Indications and everything `classify_inbound` ignores send nothing.
pub fn process_short_term_binding_request(
  datagram : BytesView,
  source : @protocol.TransportAddress,
  config : ServerConfig,
  lookup_password : (String) -> Bytes?,
) -> ServerOutcome {
  let (request, unknown) = match classify_inbound(datagram) {
    Ignore(reason) => return Drop(reason)
    ProcessIndication(_) => return Drop(IndicationReceived)
    ProcessRequest(request) => (request, [])
    RejectUnknownAttributes(request, unknown) => (request, unknown)
  }
  let has_integrity = request.find_attribute(
      @protocol.attribute_message_integrity,
    )
    is Some(_) ||
    request.find_attribute(@protocol.attribute_message_integrity_sha256)
    is Some(_)
  let username_frame = match
    request.find_attribute(@protocol.attribute_username) {
    Some(frame) if has_integrity => frame
    _ => return bad_request(request, config)
  }
  let username = match decode_username(username_frame) {
    Some(value) => value
    None => return bad_request(request, config)
  }
  let credential = match lookup_password(username) {
    Some(password) => @protocol.ShortTermCredential::new(password[:])
    None => return unauthenticated(request, config, [])
  }
  let signer = match credential.verify_preferred_message_integrity(datagram) {
    Ok(verified) =>
      match verified.algorithm() {
        @protocol.Sha256 => ShortTermSha256(credential)
        @protocol.LegacySha1 => ShortTermSha1(credential)
      }
    Err(_) => return unauthenticated(request, config, [])
  }
  if unknown.length() > 0 {
    return unknown_attributes_response(request, unknown, config, signer)
  }
  let built = @protocol.build_binding_success_response(
    request.header().transaction_id(),
    source,
    software_attributes(config),
  )
  finish_response(request, built, config, signer)
}

///|
fn decode_username(frame : @protocol.AttributeFrame) -> String? {
  match @protocol.decode_text_attribute(frame) {
    Ok(@protocol.Username(text)) =>
      try @utf8.decode(text.bytes()[:]) catch {
        _ => None
      } noraise {
        value => Some(value)
      }
    _ => None
  }
}

///|
/// 400 (Bad Request), unsigned.
fn bad_request(
  request : @protocol.Message,
  config : ServerConfig,
) -> ServerOutcome {
  error_response(
    request,
    @protocol.error_bad_request,
    software_attributes(config),
    config,
    Unsigned,
  )
}

///|
/// 401 (Unauthenticated), unsigned, followed by `extra` (REALM/NONCE for the
/// long-term mechanism).
fn unauthenticated(
  request : @protocol.Message,
  config : ServerConfig,
  extra : Array[@protocol.AttributeFrame],
) -> ServerOutcome {
  error_response(
    request,
    @protocol.error_unauthenticated,
    extra.add(software_attributes(config)),
    config,
    Unsigned,
  )
}
