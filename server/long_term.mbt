///|
/// Long-term credential settings for `admit_long_term_request` and
/// `process_long_term_binding_request`
/// (RFC 8489 §9.2). The server holds no credential store, clock or random
/// source: every such dependency is a caller-supplied function.
pub struct LongTermAuthentication {
  realm : String
  password_algorithms : @protocol.PasswordAlgorithms?
  username_anonymity : Bool
  usernames : Array[String]
  issue_nonce : (@protocol.TransportAddress) -> String
  nonce_is_fresh : (@protocol.WireText, @protocol.TransportAddress) -> Bool
  lookup_password : (String) -> String?
}

///|
/// - `realm`: the REALM every challenge carries and every key is derived
///   with (already OpaqueString-processed).
/// - `issue_nonce(source)`: fresh, unpredictable nonce material (the
///   *suffix*) for the client at `source` (the request's source transport
///   address). RFC 8489 §9.2.4: "The server MUST NOT choose the same NONCE
///   for two requests unless they have the same source IP address and
///   port", so the result must depend on `source` (RFC 7616 §5 suggests
///   binding the nonce to it). The server prefixes the 13-character RFC
///   8489 nonce cookie (§9.2), so the suffix must be at most 114 characters
///   (NONCE is limited to 127, §14.10); a longer one makes every challenge
///   fail with 500.
/// - `nonce_is_fresh(suffix, source)`: whether a received nonce *suffix*
///   (the cookie already checked and removed by the server) is one this
///   server issued to `source` and has not expired; `false` yields 438
///   (Stale Nonce). A nonce whose cookie does not match what this server
///   issues is stale without asking.
/// - `lookup_password`: username → (preprocessed) password, `None` if unknown.
/// - `password_algorithms`: when given, advertised in PASSWORD-ALGORITHMS
///   and the nonce cookie's "password algorithms" bit (§9.2.4).
/// - `usernames`: the candidates a USERHASH is matched against; giving any
///   enables the "username anonymity" bit (§9.2.5).
pub fn LongTermAuthentication::new(
  realm : String,
  issue_nonce : (@protocol.TransportAddress) -> String,
  nonce_is_fresh : (@protocol.WireText, @protocol.TransportAddress) -> Bool,
  lookup_password : (String) -> String?,
  password_algorithms? : @protocol.PasswordAlgorithms,
  usernames~ : Array[String] = [],
) -> LongTermAuthentication {
  LongTermAuthentication::{
    realm,
    password_algorithms,
    username_anonymity: usernames.length() > 0,
    usernames,
    issue_nonce,
    nonce_is_fresh,
    lookup_password,
  }
}

///|
/// The STUN Security Features this server advertises in its nonce cookie.
/// RFC 8489 §9.2: the cookie is always present; with no features the
/// all-zero set is encoded.
fn LongTermAuthentication::features(
  self : LongTermAuthentication,
) -> @protocol.SecurityFeatures {
  @protocol.SecurityFeatures::new(
    password_algorithms=self.password_algorithms is Some(_),
    username_anonymity=self.username_anonymity,
  )
}

///|
/// Whether a received NONCE is valid: it must start with exactly the nonce
/// cookie this server issues — a cookie whose feature bits were altered on
/// the path is how RFC 8489 §16.1.3 detects a bid-down ("the server will
/// discover that when the next authenticated transaction contains an
/// invalid nonce") — and the caller's `nonce_is_fresh` must accept the
/// suffix that follows it.
fn LongTermAuthentication::nonce_valid(
  self : LongTermAuthentication,
  nonce : @protocol.WireText,
  source : @protocol.TransportAddress,
) -> Bool {
  let cookie = @utf8.encode(self.features().nonce_cookie())
  let bytes = nonce.bytes()
  if bytes.length() < cookie.length() {
    return false
  }
  for i in 0..<cookie.length() {
    if bytes[i] != cookie[i] {
      return false
    }
  }
  match @protocol.WireText::from_bytes(bytes[cookie.length():].to_owned()) {
    Ok(suffix) => (self.nonce_is_fresh)(suffix, source)
    Err(_) => false
  }
}

///|
/// REALM, a fresh NONCE and (when configured) PASSWORD-ALGORITHMS: the
/// attributes every 401/438 challenge carries.
fn LongTermAuthentication::challenge_attributes(
  self : LongTermAuthentication,
  source : @protocol.TransportAddress,
) -> Array[@protocol.AttributeFrame]? {
  let realm = match @protocol.WireText::from_bytes(@utf8.encode(self.realm)) {
    Ok(value) => value
    Err(_) => return None
  }
  let suffix = (self.issue_nonce)(source)
  let nonce = match @protocol.build_nonce_with_cookie(self.features(), suffix) {
    Ok(value) => value
    Err(_) => return None
  }
  let attributes : Array[@protocol.AttributeFrame] = []
  for text in [@protocol.Realm(realm), @protocol.Nonce(nonce)] {
    match @protocol.encode_text_attribute(text) {
      Ok(frame) => attributes.push(frame)
      Err(_) => return None
    }
  }
  match self.password_algorithms {
    None => ()
    Some(list) =>
      match @protocol.encode_password_algorithms(list) {
        Ok(frame) => attributes.push(frame)
        Err(_) => return None
      }
  }
  Some(attributes)
}

///|
/// Processes one inbound datagram as a Binding server using the long-term
/// credential mechanism, in the order of RFC 8489 §9.2.4:
///
/// 1. No MESSAGE-INTEGRITY(-SHA256) → 401 challenge (REALM, NONCE,
///    PASSWORD-ALGORITHMS when configured).
/// 2. Integrity present but USERNAME/USERHASH, REALM or NONCE missing (or
///    both identities present, or undecodable) → 400.
/// 3. If the request's NONCE cookie carries the "password algorithms" bit:
///    neither PASSWORD-ALGORITHM(S) → MD5; otherwise both must be present,
///    PASSWORD-ALGORITHMS must equal the advertised list and
///    PASSWORD-ALGORITHM must be one of its entries → else 400. Without
///    the bit, a PASSWORD-ALGORITHM the server allows still selects the key
///    (§9.2.2) — MD5 meaning legacy processing; anything else → 400.
/// 4. Unknown USERNAME/USERHASH → 401 challenge.
/// 5. Integrity mismatch (SHA-256 preferred, never downgraded) → 401
///    challenge.
/// 6. NONCE not valid → 438 with a new challenge, signed — the request was
///    authenticated, so the client can verify it. Valid means the exact
///    cookie this server issues (so a stripped feature bit is caught,
///    §16.1.3) followed by a suffix `nonce_is_fresh` accepts.
/// 7. Unknown comprehension-required attributes → signed 420; otherwise a
///    signed success. The processing mode decides the integrity: with a
///    negotiated PASSWORD-ALGORITHM the request must carry a valid
///    MESSAGE-INTEGRITY-SHA256 and responses use it; processed as MD5,
///    responses use MESSAGE-INTEGRITY (§9.2.4). No USERNAME/USERHASH.
///
/// 400 and 401 responses are unsigned. Indications and everything
/// `classify_inbound` ignores send nothing.
pub fn process_long_term_binding_request(
  datagram : BytesView,
  source : @protocol.TransportAddress,
  config : ServerConfig,
  auth : LongTermAuthentication,
) -> ServerOutcome {
  match admit_long_term_request(datagram, source, config.binding_only(), auth) {
    Answered(outcome) => outcome
    // A Binding indication needs no processing (§6.3.2).
    Indication(_) => Drop(IndicationReceived)
    Admitted(request) => request.respond_binding_success(source, config)
  }
}

///|
/// Admits one inbound request of any method `config` supports under the
/// long-term credential mechanism, with the checks, order and error
/// responses `process_long_term_binding_request` documents (RFC 8489
/// §9.2.4). `Admitted` carries the authenticated request and its username;
/// reply through it so the response is signed per the processing mode.
pub fn admit_long_term_request(
  datagram : BytesView,
  source : @protocol.TransportAddress,
  config : ServerConfig,
  auth : LongTermAuthentication,
) -> Admission {
  let (request, unknown) = match accept_request(datagram, config) {
    Ok(RequestIntake(request, unknown)) => (request, unknown)
    // §9.2: "the long-term credential mechanism cannot be used to protect
    // indications"; they pass through unauthenticated.
    Ok(IndicationIntake(indication)) => return Indication(indication)
    Err(outcome) => return Answered(outcome)
  }
  let has_integrity = request.find_attribute(
      @protocol.attribute_message_integrity,
    )
    is Some(_) ||
    request.find_attribute(@protocol.attribute_message_integrity_sha256)
    is Some(_)
  if !has_integrity {
    return Answered(
      challenge(
        request,
        config,
        auth,
        source,
        @protocol.error_unauthenticated,
        Unsigned,
      ),
    )
  }
  let has_identity = request.find_attribute(@protocol.attribute_username)
    is Some(_) ||
    request.find_attribute(@protocol.attribute_userhash) is Some(_)
  let nonce = match request.find_attribute(@protocol.attribute_nonce) {
    Some(frame) =>
      match @protocol.decode_text_attribute(frame) {
        Ok(@protocol.Nonce(text)) => text
        _ => return Answered(bad_request(request, config))
      }
    None => return Answered(bad_request(request, config))
  }
  if !has_identity || request.find_attribute(@protocol.attribute_realm) is None {
    return Answered(bad_request(request, config))
  }
  let algorithm = match negotiated_algorithm(request, nonce, auth) {
    Ok(value) => value
    Err(_) => return Answered(bad_request(request, config))
  }
  let username = if request.find_attribute(@protocol.attribute_userhash)
    is Some(_) {
    // USERHASH (or a conflicting USERHASH + USERNAME pair) is resolved
    // against the configured candidates.
    match @protocol.identify_user(request, auth.realm, auth.usernames) {
      Ok(name) => name
      Err(@protocol.UnknownUser) =>
        return Answered(
          challenge(
            request,
            config,
            auth,
            source,
            @protocol.error_unauthenticated,
            Unsigned,
          ),
        )
      Err(_) => return Answered(bad_request(request, config))
    }
  } else {
    match request.find_attribute(@protocol.attribute_username) {
      Some(frame) =>
        match decode_username(frame) {
          Some(name) => name
          None => return Answered(bad_request(request, config))
        }
      None => return Answered(bad_request(request, config))
    }
  }
  let password = match (auth.lookup_password)(username) {
    Some(value) => value
    None =>
      return Answered(
        challenge(
          request,
          config,
          auth,
          source,
          @protocol.error_unauthenticated,
          Unsigned,
        ),
      )
  }
  let key = match algorithm {
    None =>
      @protocol.LongTermCredentialKey::from_credentials(
        username,
        auth.realm,
        password,
      )
    Some(chosen) =>
      match
        @protocol.LongTermCredentialKey::from_credentials_with_algorithm(
          username,
          auth.realm,
          password,
          chosen,
        ) {
        Ok(value) => value
        Err(_) => return Answered(bad_request(request, config))
      }
  }
  // RFC 8489 §9.2.4: the processing mode decides the integrity. With a
  // negotiated PASSWORD-ALGORITHM the request must carry a valid
  // MESSAGE-INTEGRITY-SHA256 (as the client is required to send, §9.2.5)
  // and responses use MESSAGE-INTEGRITY-SHA256; processed as MD5, the
  // request's preferred integrity is verified and responses "MUST" use
  // MESSAGE-INTEGRITY instead.
  let verified = match algorithm {
    Some(_) => key.verify_message_integrity_sha256(datagram) is Ok(_)
    None => key.verify_preferred_message_integrity(datagram) is Ok(_)
  }
  let signer = match (verified, algorithm) {
    (true, Some(_)) => LongTermSha256(key)
    (true, None) => LongTermSha1(key)
    (false, _) =>
      return Answered(
        challenge(
          request,
          config,
          auth,
          source,
          @protocol.error_unauthenticated,
          Unsigned,
        ),
      )
  }
  if !auth.nonce_valid(nonce, source) {
    return Answered(
      challenge(
        request, config, auth, source, @protocol.error_stale_nonce, signer,
      ),
    )
  }
  admitted_or_unknown(request, unknown, config, signer, Some(username))
}

///|
/// Step 3 of `process_long_term_binding_request`: `Ok(None)` means the
/// legacy MD5 processing, `Ok(Some(a))` the negotiated algorithm, `Err` a
/// 400.
fn negotiated_algorithm(
  request : @protocol.Message,
  nonce : @protocol.WireText,
  auth : LongTermAuthentication,
) -> Result[@protocol.PasswordAlgorithm?, Unit] {
  let advertised = match @protocol.parse_nonce_cookie(nonce) {
    Some(features) => features.password_algorithms()
    None => false
  }
  let list_frame = request.find_attribute(
    @protocol.attribute_password_algorithms,
  )
  let chosen_frame = request.find_attribute(
    @protocol.attribute_password_algorithm,
  )
  match (list_frame, chosen_frame) {
    (None, None) => Ok(None)
    // Without the cookie bit the §9.2.4 consistency checks don't apply, but
    // the key still follows PASSWORD-ALGORITHM (§9.2.2: MD5 is for
    // credentials "that do not use a different algorithm, as specified by
    // the PASSWORD-ALGORITHM attribute"). Undecodable, unsupported or not
    // allowed → 400. (A server that offers algorithms sets the bit, so a
    // no-bit nonce from it fails `nonce_valid` later anyway.)
    // Only an algorithm the server allows is accepted: one it offers, or MD5
    // when it offers none — and MD5 here is simply legacy processing.
    (_, Some(chosen_frame)) if !advertised =>
      match @protocol.decode_password_algorithm(chosen_frame) {
        Ok(chosen) if chosen == @protocol.PasswordAlgorithm::md5() => Ok(None)
        Ok(chosen) if supported_password_algorithm(chosen) &&
          (match auth.password_algorithms {
            Some(list) => list.entries().contains(chosen)
            None => false
          }) => Ok(Some(chosen))
        _ => Err(())
      }
    _ if !advertised => Ok(None)
    (Some(list_frame), Some(chosen_frame)) => {
      let expected = match auth.password_algorithms {
        Some(value) => value
        None => return Err(())
      }
      let list = match @protocol.decode_password_algorithms(list_frame) {
        Ok(value) => value
        Err(_) => return Err(())
      }
      let chosen = match @protocol.decode_password_algorithm(chosen_frame) {
        Ok(value) => value
        Err(_) => return Err(())
      }
      if list != expected || !list.entries().contains(chosen) {
        Err(())
      } else {
        Ok(Some(chosen))
      }
    }
    _ => Err(())
  }
}

///|
/// MD5 or SHA-256 with empty parameters (RFC 8489 §18.5.1).
fn supported_password_algorithm(
  algorithm : @protocol.PasswordAlgorithm,
) -> Bool {
  algorithm.parameters().length() == 0 &&
  (
    algorithm.algorithm() == @protocol.password_algorithm_md5 ||
    algorithm.algorithm() == @protocol.password_algorithm_sha256
  )
}

///|
/// A 401 or 438 carrying a fresh challenge; 500 if one cannot be built.
fn challenge(
  request : @protocol.Message,
  config : ServerConfig,
  auth : LongTermAuthentication,
  source : @protocol.TransportAddress,
  code : UInt32,
  signer : ResponseSigner,
) -> ServerOutcome {
  match auth.challenge_attributes(source) {
    Some(attributes) =>
      error_response(
        request,
        code,
        attributes.add(software_attributes(config)),
        config,
        signer,
      )
    None => server_error(request, config, signer)
  }
}
