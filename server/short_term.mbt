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
/// Indications, everything `classify_inbound` ignores, and methods other
/// than Binding send nothing. Built on `admit_short_term_request`.
pub fn process_short_term_binding_request(
  datagram : BytesView,
  source : @protocol.TransportAddress,
  config : ServerConfig,
  lookup_password : (String) -> Bytes?,
) -> ServerOutcome {
  match
    admit_short_term_request(datagram, config.binding_only(), lookup_password) {
    Answered(outcome) => outcome
    // A Binding indication needs no processing (§6.3.2).
    Indication(_) => Drop(IndicationReceived)
    Admitted(request) => request.respond_binding_success(source, config)
  }
}

///|
/// Admits one inbound request of any method `config` supports under the
/// short-term credential mechanism (RFC 8489 §9.1.3), with the checks and
/// error responses `process_short_term_binding_request` documents.
/// `Admitted` carries the authenticated request; reply through it so the
/// response is signed with the integrity algorithm that authenticated it.
pub fn admit_short_term_request(
  datagram : BytesView,
  config : ServerConfig,
  lookup_password : (String) -> Bytes?,
) -> Admission {
  // §9.1.3 applies the same checks to requests and indications; a request
  // that fails gets 400/401, an indication is silently discarded.
  let (message, unknown, indication) = match accept_request(datagram, config) {
    Ok(RequestIntake(request, unknown)) => (request, unknown, false)
    Ok(IndicationIntake(message)) => (message, [], true)
    Err(outcome) => return Answered(outcome)
  }
  let refuse = fn(outcome : ServerOutcome) -> Admission {
    if indication {
      Answered(Drop(UnauthenticatedIndication))
    } else {
      Answered(outcome)
    }
  }
  let has_integrity = message.find_attribute(
      @protocol.attribute_message_integrity,
    )
    is Some(_) ||
    message.find_attribute(@protocol.attribute_message_integrity_sha256)
    is Some(_)
  let username_frame = match
    message.find_attribute(@protocol.attribute_username) {
    Some(frame) if has_integrity => frame
    _ => return refuse(bad_request(message, config))
  }
  let username = match decode_username(username_frame) {
    Some(value) => value
    None => return refuse(bad_request(message, config))
  }
  let credential = match lookup_password(username) {
    Some(password) => @protocol.ShortTermCredential::new(password[:])
    None => return refuse(unauthenticated(message, config, []))
  }
  let signer = match credential.verify_preferred_message_integrity(datagram) {
    Ok(verified) =>
      match verified.algorithm() {
        @protocol.Sha256 => ShortTermSha256(credential)
        @protocol.LegacySha1 => ShortTermSha1(credential)
      }
    Err(_) => return refuse(unauthenticated(message, config, []))
  }
  if indication {
    Indication(message)
  } else {
    admitted_or_unknown(message, unknown, config, signer, Some(username))
  }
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
