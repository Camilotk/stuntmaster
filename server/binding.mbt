///|
/// When the server appends FINGERPRINT to what it sends. RFC 8489 leaves
/// the choice to the usage (§7); a basic server may use it but must not
/// require it (§12).
pub(all) enum FingerprintPolicy {
  /// Never append FINGERPRINT.
  NeverFingerprint
  /// Append FINGERPRINT exactly when the request carried one (default).
  MirrorRequest
  /// Always append FINGERPRINT (e.g. when multiplexed with other protocols).
  AlwaysFingerprint
} derive(Eq, @debug.Debug)

///|
/// Per-server response settings. Holds no credential store and no
/// randomness; authentication is configured separately.
pub struct ServerConfig {
  software : @protocol.WireText?
  fingerprint : FingerprintPolicy
  /// Methods beyond Binding that `classify_inbound` accepts (RFC 8489 §6.3:
  /// "the method value is a supported method").
  priv methods : Array[@protocol.Method]
  /// Comprehension-required attribute types this server understands: RFC
  /// 8489's plus the usage's.
  priv known_attributes : Array[UInt]
} derive(Eq, @debug.Debug)

///|
/// `software` becomes the SOFTWARE attribute on every response (§6.3.1.1
/// says the server SHOULD add one).
///
/// `additional_methods` and `additional_known_attributes` declare what a
/// usage adds to RFC 8489 (e.g. TURN's methods and attributes); they extend
/// the RFC 8489 sets and can never remove from them. The `process_*`
/// functions here still answer Binding only: a request for another
/// declared method is classified (`classify_inbound`) for the caller's own
/// handler and dropped by them.
pub fn ServerConfig::new(
  software? : @protocol.WireText,
  fingerprint? : FingerprintPolicy = MirrorRequest,
  additional_methods? : ArrayView[@protocol.Method] = [],
  additional_known_attributes? : ArrayView[UInt] = [],
) -> ServerConfig {
  let methods : Array[@protocol.Method] = []
  for stun_method in supported_methods {
    methods.push(stun_method)
  }
  for stun_method in additional_methods {
    methods.push(stun_method)
  }
  let known_attributes : Array[UInt] = []
  for attribute_type in @protocol.rfc8489_attribute_types {
    known_attributes.push(attribute_type)
  }
  for attribute_type in additional_known_attributes {
    known_attributes.push(attribute_type)
  }
  ServerConfig::{ software, fingerprint, methods, known_attributes }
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
pub(all) enum ServerOutcome {
  /// Send these bytes back to the request's source (UDP) or on the same
  /// connection (TCP/TLS), per §6.3.1.2.
  Respond(Bytes)
  /// Send nothing.
  Drop(IgnoreReason)
} derive(Eq, @debug.Debug)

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
/// - Indications and every `Ignore` case of `classify_inbound` send nothing.
///
/// Responses keep the request's method and transaction id, carry SOFTWARE
/// when configured and FINGERPRINT per `FingerprintPolicy`. If a response
/// cannot be encoded the server falls back to a 500 (Server Error).
pub fn process_binding_request(
  datagram : BytesView,
  source : @protocol.TransportAddress,
  config : ServerConfig,
) -> ServerOutcome {
  let (request, unknown) = match accept_request(datagram, config) {
    Ok(value) => value
    Err(outcome) => return outcome
  }
  if unknown.length() > 0 {
    return unknown_attributes_response(request, unknown, config, Unsigned)
  }
  let built = @protocol.build_binding_success_response(
    request.header().transaction_id(),
    source,
    software_attributes(config),
  )
  finish_response(request, built, config, Unsigned)
}

///|
/// The intake every `process_*` entry point shares: `classify_inbound`,
/// then a 400 (Bad Request) for a request whose known attributes have
/// malformed values. On success, returns the request plus its unknown
/// comprehension-required attribute types (empty when none); `Err` holds
/// the outcome to return as is.
fn accept_request(
  datagram : BytesView,
  config : ServerConfig,
) -> Result[(@protocol.Message, Array[UInt]), ServerOutcome] {
  let (request, unknown) = match classify_inbound(datagram, config~) {
    Ignore(reason) => return Err(Drop(reason))
    ProcessIndication(_) => return Err(Drop(IndicationReceived))
    ProcessRequest(request) => (request, [])
    RejectUnknownAttributes(request, unknown) => (request, unknown)
  }
  // These processors answer Binding only. Another method the config
  // declares is for the caller's own handler (see `classify_inbound`).
  let stun_method = request.header().stun_method()
  if stun_method != @protocol.Binding {
    return Err(Drop(UnsupportedMethod(stun_method)))
  }
  if has_malformed_attribute(request) {
    Err(bad_request(request, config))
  } else {
    Ok((request, unknown))
  }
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
  unknown : Array[UInt],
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
  code : UInt,
  attributes : Array[@protocol.AttributeFrame],
  config : ServerConfig,
  signer : ResponseSigner,
) -> ServerOutcome {
  let error_code = match @protocol.ErrorCode::standard(code) {
    Ok(value) => value
    Err(_) => return Drop(ResponseEncodingFailed)
  }
  let built = @protocol.build_binding_error_response(
    request.header().transaction_id(),
    error_code,
    attributes,
  )
  finish_response(request, built, config, signer)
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
  match
    @protocol.build_binding_error_response(
      request.header().transaction_id(),
      error_code,
      [],
    ) {
    Ok(message) =>
      match encode_response(request, message, config, signer) {
        Some(bytes) => Respond(bytes)
        None => Drop(ResponseEncodingFailed)
      }
    Err(_) => Drop(ResponseEncodingFailed)
  }
}

///|
fn finish_response(
  request : @protocol.Message,
  built : Result[@protocol.Message, @protocol.BindingBuildError],
  config : ServerConfig,
  signer : ResponseSigner,
) -> ServerOutcome {
  match built {
    Err(_) => server_error(request, config, signer)
    Ok(message) =>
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
