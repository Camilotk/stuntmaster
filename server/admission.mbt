///|
/// The result of admitting one inbound datagram (`admit_request`,
/// `admit_short_term_request`, `admit_long_term_request`).
pub(all) enum Admission {
  /// A clean request of a supported method: it passed classification
  /// (RFC 8489 §6.3), carries no malformed values, is authenticated if a
  /// mechanism was required (§9.1.3, §9.2.4), and has no unknown
  /// comprehension-required attributes. Reply through it.
  Admitted(AdmittedRequest)
  /// An indication of a supported method that passed the checks the
  /// mechanism allows (§6.3.2; short-term credentials verified per §9.1.3).
  /// Indications are never answered; handle and drop it. Under the
  /// long-term mechanism indications arrive unauthenticated: "the long-term
  /// credential mechanism cannot be used to protect indications" (§9.2).
  Indication(@protocol.Message)
  /// The datagram has already been answered — or deliberately not: send this
  /// outcome as is (400/401/438/420 responses, or `Drop`).
  Answered(ServerOutcome)
}

///|
/// An admitted request together with how its responses must be signed. A
/// usage's server (e.g. TURN) handles the request and replies with
/// `respond_success`/`respond_error`; the response keeps the request's
/// method and transaction id (§5, §6.3.1.1) and is signed with the key and
/// integrity algorithm that authenticated the request (§9.1.3, §9.2.4).
pub struct AdmittedRequest {
  priv request : @protocol.Message
  priv username : String?
  priv signer : ResponseSigner
}

///|
/// The request's processing view (`Message::processing_view`, §9).
pub fn AdmittedRequest::request(self : AdmittedRequest) -> @protocol.Message {
  self.request
}

///|
/// The authenticated username — for USERHASH, the candidate it matched —
/// or `None` when no authentication was required (`admit_request`).
pub fn AdmittedRequest::username(self : AdmittedRequest) -> String? {
  self.username
}

///|
/// A success response carrying `attributes` (then SOFTWARE when configured),
/// signed and fingerprinted as the request requires. Falls back to a 500 if
/// it cannot be built.
pub fn AdmittedRequest::respond_success(
  self : AdmittedRequest,
  attributes : ArrayView[@protocol.AttributeFrame],
  config : ServerConfig,
) -> ServerOutcome {
  match reserved_response_attribute(attributes) {
    Some(attribute_type) =>
      return Drop(ReservedResponseAttribute(attribute_type))
    None => ()
  }
  let all = with_configured_software(attributes, config)
  finish_response(
    self.request,
    build_response(self.request, @protocol.SuccessResponse, all),
    config,
    self.signer,
  )
}

///|
/// An error response with ERROR-CODE `code`, then `attributes` and
/// SOFTWARE, signed as the request requires. The reason phrase is `reason`
/// when given, otherwise the standard one (empty for codes RFC 8489 does not
/// define — pass `reason` for a usage's own codes). A code outside 300–699,
/// or an over-long reason, cannot be encoded and nothing is sent.
pub fn AdmittedRequest::respond_error(
  self : AdmittedRequest,
  code : UInt32,
  attributes : ArrayView[@protocol.AttributeFrame],
  config : ServerConfig,
  reason? : @protocol.WireText,
) -> ServerOutcome {
  match reserved_response_attribute(attributes) {
    Some(attribute_type) =>
      return Drop(ReservedResponseAttribute(attribute_type))
    None => ()
  }
  let error_code = match reason {
    Some(text) => @protocol.ErrorCode::new(code, text)
    None => @protocol.ErrorCode::standard(code)
  }
  let error_code = match error_code {
    Ok(value) => value
    Err(_) => return Drop(ResponseEncodingFailed)
  }
  let all = with_configured_software(attributes, config)
  error_code_response(self.request, error_code, all, config, self.signer)
}

///|
/// The first attribute in `attributes` the server adds to responses itself:
/// the integrity attributes and FINGERPRINT (always last, §14.7), and
/// USERNAME/USERHASH, which responses must not carry (§9.1.3, §9.2.4).
fn reserved_response_attribute(
  attributes : ArrayView[@protocol.AttributeFrame],
) -> UInt32? {
  for attribute in attributes {
    let attribute_type = attribute.attribute_type()
    if attribute_type == @protocol.attribute_username ||
      attribute_type == @protocol.attribute_userhash ||
      attribute_type == @protocol.attribute_message_integrity ||
      attribute_type == @protocol.attribute_message_integrity_sha256 ||
      attribute_type == @protocol.attribute_fingerprint {
      return Some(attribute_type)
    }
  }
  None
}

///|
/// The Binding success response: XOR-MAPPED-ADDRESS of `source` (RFC 8489
/// §6.3.1.1; no legacy MAPPED-ADDRESS, §14.1).
fn AdmittedRequest::respond_binding_success(
  self : AdmittedRequest,
  source : @protocol.TransportAddress,
  config : ServerConfig,
) -> ServerOutcome {
  match
    @protocol.encode_xor_mapped_address_attribute(
      source,
      self.request.header().transaction_id(),
    ) {
    Ok(frame) => self.respond_success([frame], config)
    Err(_) => server_error(self.request, config, self.signer)
  }
}

///|
/// Admits one inbound request without authentication: classification
/// (§6.3), the 400 for malformed values, and the 420 for unknown
/// comprehension-required attributes. Any method `config` supports.
pub fn admit_request(datagram : BytesView, config : ServerConfig) -> Admission {
  match accept_request(datagram, config) {
    Err(outcome) => Answered(outcome)
    Ok(IndicationIntake(indication)) => Indication(indication)
    Ok(RequestIntake(request, unknown)) =>
      admitted_or_unknown(request, unknown, config, Unsigned, None)
  }
}

///|
/// After authentication (§6.3: unknown attributes are checked "once the
/// authentication checks are done"): a 420 — signed like any response to
/// this request — or the admitted request.
fn admitted_or_unknown(
  request : @protocol.Message,
  unknown : Array[UInt32],
  config : ServerConfig,
  signer : ResponseSigner,
  username : String?,
) -> Admission {
  if unknown.length() > 0 {
    Answered(unknown_attributes_response(request, unknown, config, signer))
  } else {
    Admitted(AdmittedRequest::{ request, username, signer, })
  }
}

///|
/// The same configuration with Binding as the only supported method, for
/// the Binding processors: any other method a usage declares is then
/// dropped as `UnsupportedMethod` before any authentication challenge is
/// issued for it.
fn ServerConfig::binding_only(self : ServerConfig) -> ServerConfig {
  ServerConfig::{ ..self, methods: [@protocol.Binding], }
}

///|
/// `attributes` followed by the configured SOFTWARE — unless the handler
/// already supplied its own, which then wins (one SOFTWARE per message).
fn with_configured_software(
  attributes : ArrayView[@protocol.AttributeFrame],
  config : ServerConfig,
) -> Array[@protocol.AttributeFrame] {
  let all = attributes.to_owned()
  if !all
    .iter()
    .any(fn(attribute) {
      attribute.attribute_type() == @protocol.attribute_software
    }) {
    all.append(software_attributes(config))
  }
  all
}

///|
/// Why `respond_try_alternate` would not build a 300.
#derive(Eq, Debug)
pub(all) enum TryAlternateError {
  /// RFC 8489 §14.8: a 300 "MUST only be sent if the request included
  /// either a USERNAME or USERHASH attribute and a valid MESSAGE-INTEGRITY
  /// or MESSAGE-INTEGRITY-SHA256 attribute; otherwise, it MUST NOT be sent
  /// and error code 400 (Bad Request) is suggested" — answer with
  /// `respond_error(400, ...)`.
  UnauthenticatedRequest
  /// §10: the 300 "MUST include at least one ALTERNATE-SERVER attribute
  /// ... of the same address family as the source IP address of the
  /// request"; `alternates` has none.
  NoAlternateOfRequestFamily
  /// An address or the response could not be encoded.
  EncodingFailed
}

///|
/// Redirects the client with a 300 (Try Alternate), RFC 8489 §10: one
/// ALTERNATE-SERVER per address in `alternates`, those of `source`'s address
/// family first (the mandatory one), then the others (the RFC suggests one
/// of the other family), each group in the given order; then
/// ALTERNATE-DOMAIN when `domain` is given — §10 requires it over TLS/DTLS
/// when the request was authenticated with MESSAGE-INTEGRITY-SHA256 and
/// the alternate server's certificate differs, which only the caller
/// knows. `source` is the request's source transport address.
///
/// The 300 is signed with the key that authenticated the request (§14.8:
/// it "MUST be protected"); an unauthenticated request cannot be
/// redirected.
pub fn AdmittedRequest::respond_try_alternate(
  self : AdmittedRequest,
  source : @protocol.TransportAddress,
  alternates : ArrayView[@protocol.TransportAddress],
  config : ServerConfig,
  domain? : @protocol.AlternateDomain,
) -> Result[ServerOutcome, TryAlternateError] {
  if self.signer is Unsigned {
    return Err(UnauthenticatedRequest)
  }
  // A dual-stack socket reports an IPv4 client as ::ffff:a.b.c.d (RFC 4291
  // §2.5.5.2): that client is IPv4.
  let is_ipv4 = (address : @protocol.TransportAddress) => {
    match address.ip() {
      Ipv4(_) => true
      Ipv6(ipv6) => {
        let bytes = ipv6.bytes()
        bytes[0:10].iter().all(b => b == b'\x00') &&
        bytes[10] == b'\xFF' &&
        bytes[11] == b'\xFF'
      }
    }
  }
  let same_family = (address : @protocol.TransportAddress) => {
    is_ipv4(address) == is_ipv4(source)
  }
  let ordered = alternates.iter().filter(same_family).to_array()
  if ordered.is_empty() {
    return Err(NoAlternateOfRequestFamily)
  }
  ordered.append(alternates.iter().filter(a => !same_family(a)).to_array())
  let attributes = []
  for address in ordered {
    match @protocol.encode_alternate_server(address) {
      Ok(frame) => attributes.push(frame)
      Err(_) => return Err(EncodingFailed)
    }
  }
  if domain is Some(domain) {
    attributes.push(@protocol.encode_alternate_domain(domain))
  }
  match self.respond_error(@protocol.error_try_alternate, attributes, config) {
    Drop(ResponseEncodingFailed) => Err(EncodingFailed)
    outcome => Ok(outcome)
  }
}
