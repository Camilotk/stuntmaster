///|
/// When the server appends FINGERPRINT to what it sends. RFC 8489 leaves
/// the choice to the usage (§7); a basic server may use it but must not
/// require it (§12).
#derive(Eq, @debug.Debug)
pub(all) enum FingerprintPolicy {
  /// Never append FINGERPRINT.
  NeverFingerprint
  /// Append FINGERPRINT exactly when the request carried one (default).
  MirrorRequest
  /// Always append FINGERPRINT (e.g. when multiplexed with other protocols).
  AlwaysFingerprint
}

///|
/// Per-server response settings. Holds no credential store and no
/// randomness; authentication is configured separately.
#derive(Eq, @debug.Debug)
pub struct ServerConfig {
  software : @protocol.WireText?
  fingerprint : FingerprintPolicy
  /// Methods beyond Binding that `classify_inbound` accepts (RFC 8489 §6.3:
  /// "the method value is a supported method").
  priv methods : Array[@protocol.Method]
  /// Comprehension-required attribute types this server understands: RFC
  /// 8489's plus the usage's.
  priv known_attributes : Array[UInt32]
  /// Whether every message received must carry a FINGERPRINT (RFC 8489
  /// §7).
  priv require_fingerprint : Bool
  /// Whether `process_binding_request` answers RFC 3489 clients (RFC 5389
  /// §12.2).
  priv accept_rfc3489 : Bool
}

///|
/// `software` becomes the SOFTWARE attribute on every response (§6.3.1.1
/// says the server SHOULD add one).
///
/// `additional_methods` and `additional_known_attributes` declare what a
/// usage adds to RFC 8489 (e.g. TURN's methods and attributes); they extend
/// the RFC 8489 sets and can never remove from them. The
/// `process_*_binding_request` functions still answer Binding only and drop
/// any other method; a usage's own handler admits those with
/// `admit_request` / `admit_short_term_request` / `admit_long_term_request`
/// and replies through the `AdmittedRequest`.
///
/// `require_fingerprint` is for a usage that uses the FINGERPRINT mechanism
/// (RFC 8489 §7): a request or indication without a FINGERPRINT that
/// verifies is dropped (`BadFingerprint`). Otherwise one is checked only
/// when present.
///
/// `accept_rfc3489` makes `process_binding_request` answer RFC 3489
/// ("classic STUN") Binding requests too — those without the magic cookie
/// (RFC 8489 §12: a server SHOULD support them; RFC 5389 §12.2). It is off
/// by default: RFC 5389 §12.2 says 3489-compatible STUN "SHOULD NOT be used
/// in cases where STUN will be multiplexed with another protocol", as it is
/// with ICE and TURN. The authenticated `process_*_binding_request`
/// variants never answer such requests: RFC 3489 cannot authenticate the
/// RFC 8489 way.
pub fn ServerConfig::new(
  software? : @protocol.WireText,
  fingerprint~ : FingerprintPolicy = MirrorRequest,
  additional_methods~ : ArrayView[@protocol.Method] = [],
  additional_known_attributes~ : ArrayView[UInt32] = [],
  require_fingerprint~ : Bool = false,
  accept_rfc3489~ : Bool = false,
) -> ServerConfig {
  let methods : Array[@protocol.Method] = []
  for stun_method in supported_methods {
    methods.push(stun_method)
  }
  for stun_method in additional_methods {
    methods.push(stun_method)
  }
  let known_attributes : Array[UInt32] = []
  for attribute_type in @protocol.rfc8489_attribute_types {
    known_attributes.push(attribute_type)
  }
  for attribute_type in additional_known_attributes {
    known_attributes.push(attribute_type)
  }
  ServerConfig::{
    software,
    fingerprint,
    methods,
    known_attributes,
    require_fingerprint,
    accept_rfc3489,
  }
}

///|
pub fn ServerConfig::software(self : ServerConfig) -> @protocol.WireText? {
  self.software
}

///|
pub fn ServerConfig::fingerprint(self : ServerConfig) -> FingerprintPolicy {
  self.fingerprint
}

///|
/// The server's verdict for one datagram.
#derive(Eq, @debug.Debug)
pub(all) enum ServerOutcome {
  /// Send these bytes back to the request's source (UDP) or on the same
  /// connection (TCP/TLS), per §6.3.1.2.
  Respond(Bytes)
  /// Send nothing.
  Drop(IgnoreReason)
}

///|
/// Processes one inbound datagram as an unauthenticated Binding server
/// (RFC 8489 §6.3.1, §12). `source` is the request's source transport
/// address as observed by the server.
///
/// - A valid Binding request is answered with a success response whose
///   XOR-MAPPED-ADDRESS is `source` (no legacy MAPPED-ADDRESS, §14.1).
/// - A request with unknown comprehension-required attributes is answered
///   with 420 listing all of them in UNKNOWN-ATTRIBUTES.
/// - A request whose known attributes have malformed values (see
///   `has_malformed_attribute`) is answered with 400.
/// - Indications, every `Ignore` case of `classify_inbound`, and requests
///   for methods other than Binding (even ones `config` declares, which are
///   for the caller's own handler via `admit_request`) send nothing.
///
/// Responses keep the request's method and transaction id, carry SOFTWARE
/// when configured and FINGERPRINT per `FingerprintPolicy`. If a response
/// cannot be encoded the server falls back to a 500 (Server Error).
pub fn process_binding_request(
  datagram : BytesView,
  source : @protocol.TransportAddress,
  config : ServerConfig,
) -> ServerOutcome {
  // RFC 3489 has no FINGERPRINT, so a server requiring one cannot answer
  // it; and its MAPPED-ADDRESS is IPv4-only.
  if config.accept_rfc3489 &&
    !config.require_fingerprint &&
    source.ip() is Ipv4(_) &&
    legacy_attributes(datagram) is Some(attributes) {
    return legacy_binding_response(datagram, attributes, source, config)
  }
  match admit_request(datagram, config.binding_only()) {
    Answered(outcome) => outcome
    // A Binding indication needs no processing (§6.3.2).
    Indication(_) => Drop(IndicationReceived)
    Admitted(request) => request.respond_binding_success(source, config)
  }
}

///|
/// The intake every admission shares: `classify_inbound`, then a 400 (Bad
/// Request) for a request whose known attributes have malformed values.
/// `Err` holds the outcome to return as is.
fn accept_request(
  datagram : BytesView,
  config : ServerConfig,
) -> Result[Intake, ServerOutcome] {
  let (request, unknown) = match classify_inbound(datagram, config~) {
    Ignore(reason) => return Err(Drop(reason))
    ProcessIndication(indication) => return Ok(IndicationIntake(indication))
    ProcessRequest(request) => (request, [])
    RejectUnknownAttributes(request, unknown) => (request, unknown)
  }
  if has_malformed_attribute(request) {
    Err(bad_request(request, config))
  } else {
    Ok(RequestIntake(request, unknown))
  }
}

///|
/// What `accept_request` lets through: a request (with its unknown
/// comprehension-required attribute types, answered after authentication)
/// or an indication (never answered).
priv enum Intake {
  RequestIntake(@protocol.Message, Array[UInt32])
  IndicationIntake(@protocol.Message)
}

///|
/// Whether any attribute a request may legitimately carry has a value its
/// decoder rejects (e.g. a REALM that is not UTF-8 or too long, a USERHASH
/// that is not 32 bytes). Such a request is malformed and earns a 400
/// (RFC 8489 §6.3.1). Known attributes that do not belong in a request are
/// ignored rather than checked (§6.3), and FINGERPRINT has already been
/// verified by `classify_inbound`.
fn has_malformed_attribute(request : @protocol.Message) -> Bool {
  for frame in request.attributes() {
    let attribute_type = frame.attribute_type()
    let malformed = if attribute_type == @protocol.attribute_username ||
      attribute_type == @protocol.attribute_realm ||
      attribute_type == @protocol.attribute_nonce ||
      attribute_type == @protocol.attribute_software {
      @protocol.decode_text_attribute(frame) is Err(_)
    } else if attribute_type == @protocol.attribute_userhash {
      @protocol.decode_userhash(frame) is Err(_)
    } else if attribute_type == @protocol.attribute_password_algorithm {
      @protocol.decode_password_algorithm(frame) is Err(_)
    } else if attribute_type == @protocol.attribute_password_algorithms {
      @protocol.decode_password_algorithms(frame) is Err(_)
    } else if attribute_type == @protocol.attribute_message_integrity {
      @protocol.decode_message_integrity(frame) is Err(_)
    } else if attribute_type == @protocol.attribute_message_integrity_sha256 {
      @protocol.decode_message_integrity_sha256(frame) is Err(_)
    } else {
      false
    }
    if malformed {
      return true
    }
  }
  false
}

///|
/// 420 (Unknown Attribute) listing every unknown comprehension-required
/// type in UNKNOWN-ATTRIBUTES (§6.3.1).
fn unknown_attributes_response(
  request : @protocol.Message,
  unknown : Array[UInt32],
  config : ServerConfig,
  signer : ResponseSigner,
) -> ServerOutcome {
  let attributes = software_attributes(config)
  match @protocol.UnknownAttributes::new(unknown) {
    Ok(value) =>
      match @protocol.encode_unknown_attributes(value) {
        Ok(frame) => attributes.insert(0, frame)
        Err(_) => return server_error(request, config, signer)
      }
    Err(_) => return server_error(request, config, signer)
  }
  error_response(
    request, @protocol.error_unknown_attribute, attributes, config, signer,
  )
}

///|
fn software_attributes(
  config : ServerConfig,
) -> Array[@protocol.AttributeFrame] {
  match config.software {
    None => []
    Some(text) =>
      match @protocol.encode_text_attribute(@protocol.Software(text)) {
        Ok(frame) => [frame]
        // A configured SOFTWARE that cannot be encoded is left out rather
        // than failing every response.
        Err(_) => []
      }
  }
}

///|
/// An error response with the standard reason phrase for `code`.
fn error_response(
  request : @protocol.Message,
  code : UInt32,
  attributes : Array[@protocol.AttributeFrame],
  config : ServerConfig,
  signer : ResponseSigner,
) -> ServerOutcome {
  match @protocol.ErrorCode::standard(code) {
    Ok(error_code) =>
      error_code_response(request, error_code, attributes, config, signer)
    Err(_) => Drop(ResponseEncodingFailed)
  }
}

///|
/// An error response carrying ERROR-CODE `error_code`, then `attributes`.
fn error_code_response(
  request : @protocol.Message,
  error_code : @protocol.ErrorCode,
  attributes : Array[@protocol.AttributeFrame],
  config : ServerConfig,
  signer : ResponseSigner,
) -> ServerOutcome {
  let error_frame = match @protocol.encode_error_code(error_code) {
    Ok(frame) => frame
    Err(_) => return server_error(request, config, signer)
  }
  let all = [error_frame]
  all.append(attributes)
  finish_response(
    request,
    build_response(request, @protocol.ErrorResponse, all),
    config,
    signer,
  )
}

///|
/// A response to `request`: same method and transaction id (RFC 8489
/// §6.3.1.1, §5), class `message_class`, carrying `attributes`.
fn build_response(
  request : @protocol.Message,
  message_class : @protocol.MessageClass,
  attributes : ArrayView[@protocol.AttributeFrame],
) -> @protocol.Message? {
  match
    @protocol.Message::new(
      request.header().stun_method(),
      message_class,
      request.header().transaction_id(),
      attributes,
    ) {
    Ok(message) => Some(message)
    Err(_) => None
  }
}

///|
/// 500 (Server Error): the fallback when the intended response cannot be
/// built. If even that fails, nothing is sent.
fn server_error(
  request : @protocol.Message,
  config : ServerConfig,
  signer : ResponseSigner,
) -> ServerOutcome {
  let error_code = match
    @protocol.ErrorCode::standard(@protocol.error_server_error) {
    Ok(value) => value
    Err(_) => return Drop(ResponseEncodingFailed)
  }
  let error_frame = match @protocol.encode_error_code(error_code) {
    Ok(frame) => frame
    Err(_) => return Drop(ResponseEncodingFailed)
  }
  match build_response(request, @protocol.ErrorResponse, [error_frame]) {
    Some(message) =>
      match encode_response(request, message, config, signer) {
        Some(bytes) => Respond(bytes)
        None => Drop(ResponseEncodingFailed)
      }
    None => Drop(ResponseEncodingFailed)
  }
}

///|
fn finish_response(
  request : @protocol.Message,
  built : @protocol.Message?,
  config : ServerConfig,
  signer : ResponseSigner,
) -> ServerOutcome {
  match built {
    None => server_error(request, config, signer)
    Some(message) =>
      match encode_response(request, message, config, signer) {
        Some(bytes) => Respond(bytes)
        None => server_error(request, config, signer)
      }
  }
}

///|
/// Encodes `response`, appends its integrity attribute per `signer`, then
/// FINGERPRINT per the policy — in the order §6.3 requires.
fn encode_response(
  request : @protocol.Message,
  response : @protocol.Message,
  config : ServerConfig,
  signer : ResponseSigner,
) -> Bytes? {
  let encoded = match @protocol.encode_message(response) {
    Ok(value) => value
    Err(_) => return None
  }
  let bytes = match signer.sign(encoded) {
    Ok(value) => value
    Err(_) => return None
  }
  let wants_fingerprint = match config.fingerprint {
    NeverFingerprint => false
    AlwaysFingerprint => true
    MirrorRequest =>
      request.find_attribute(@protocol.attribute_fingerprint) is Some(_)
  }
  if !wants_fingerprint {
    return Some(bytes)
  }
  match @protocol.append_fingerprint(bytes[:]) {
    Ok(value) => Some(value)
    Err(_) => None
  }
}

///|
/// How a response is authenticated: not at all, or with the same integrity
/// algorithm and key that authenticated the request (§9.1.3, §9.2.4).
priv enum ResponseSigner {
  Unsigned
  ShortTermSha1(@protocol.ShortTermCredential)
  ShortTermSha256(@protocol.ShortTermCredential)
  LongTermSha1(@protocol.LongTermCredentialKey)
  LongTermSha256(@protocol.LongTermCredentialKey)
}

///|
fn ResponseSigner::sign(
  self : ResponseSigner,
  encoded : Bytes,
) -> Result[Bytes, @protocol.AuthenticationError] {
  match self {
    Unsigned => Ok(encoded)
    ShortTermSha1(credential) => credential.append_message_integrity(encoded[:])
    ShortTermSha256(credential) =>
      credential.append_message_integrity_sha256(encoded[:])
    LongTermSha1(key) => key.append_message_integrity(encoded[:])
    LongTermSha256(key) => key.append_message_integrity_sha256(encoded[:])
  }
}
