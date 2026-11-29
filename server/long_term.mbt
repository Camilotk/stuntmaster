///|
/// Long-term credential settings for `process_long_term_binding_request`
/// (RFC 8489 §9.2). The server holds no credential store, clock or random
/// source: every such dependency is a caller-supplied function.
pub struct LongTermAuthentication {
  realm : String
  password_algorithms : @protocol.PasswordAlgorithms?
  username_anonymity : Bool
  usernames : Array[String]
  issue_nonce : () -> String
  nonce_is_fresh : (@protocol.WireText) -> Bool
  lookup_password : (String) -> String?
}

///|
/// - `realm`: the REALM every challenge carries and every key is derived
///   with (already OpaqueString-processed).
/// - `issue_nonce`: fresh, unpredictable per-client nonce material. The
///   server prefixes the RFC 8489 nonce cookie when it advertises features.
/// - `nonce_is_fresh`: whether a received NONCE is one this server issued
///   and has not expired; `false` yields 438 (Stale Nonce).
/// - `lookup_password`: username → (preprocessed) password, `None` if unknown.
/// - `password_algorithms`: when given, advertised in PASSWORD-ALGORITHMS
///   and the nonce cookie's "password algorithms" bit (§9.2.4).
/// - `usernames`: the candidates a USERHASH is matched against; giving any
///   enables the "username anonymity" bit (§9.2.5).
pub fn LongTermAuthentication::new(
  realm : String,
  issue_nonce : () -> String,
  nonce_is_fresh : (@protocol.WireText) -> Bool,
  lookup_password : (String) -> String?,
  password_algorithms? : @protocol.PasswordAlgorithms,
  usernames? : Array[String] = [],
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
fn LongTermAuthentication::features(
  self : LongTermAuthentication,
) -> @protocol.SecurityFeatures? {
  if self.password_algorithms is None && !self.username_anonymity {
    None
  } else {
    Some(
      @protocol.SecurityFeatures::new(
        password_algorithms=self.password_algorithms is Some(_),
        username_anonymity=self.username_anonymity,
      ),
    )
  }
}

///|
/// REALM, a fresh NONCE and (when configured) PASSWORD-ALGORITHMS: the
/// attributes every 401/438 challenge carries.
fn LongTermAuthentication::challenge_attributes(
  self : LongTermAuthentication,
) -> Array[@protocol.AttributeFrame]? {
  let realm = match @protocol.WireText::from_bytes(@utf8.encode(self.realm)) {
    Ok(value) => value
    Err(_) => return None
  }
  let suffix = (self.issue_nonce)()
  let nonce = match self.features() {
    Some(features) =>
      match @protocol.build_nonce_with_cookie(features, suffix) {
        Ok(value) => value
        Err(_) => return None
      }
    None =>
      match @protocol.WireText::from_bytes(@utf8.encode(suffix)) {
        Ok(value) => value
        Err(_) => return None
      }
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
///    PASSWORD-ALGORITHM must be one of its entries → else 400.
/// 4. Unknown USERNAME/USERHASH → 401 challenge.
/// 5. Integrity mismatch (SHA-256 preferred, never downgraded) → 401
///    challenge.
/// 6. NONCE not fresh → 438 with a new challenge, signed — the request was
///    authenticated, so the client can verify it.
/// 7. Unknown comprehension-required attributes → signed 420; otherwise a
///    signed success. Responses use the integrity algorithm the request
///    used and carry no USERNAME/USERHASH.
///
/// 400 and 401 responses are unsigned. Indications and everything
/// `classify_inbound` ignores send nothing.
pub fn process_long_term_binding_request(
  datagram : BytesView,
  source : @protocol.TransportAddress,
  config : ServerConfig,
  auth : LongTermAuthentication,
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
  if !has_integrity {
    return challenge(
      request,
      config,
      auth,
      @protocol.error_unauthenticated,
      Unsigned,
    )
  }
  let has_identity = request.find_attribute(@protocol.attribute_username)
    is Some(_) ||
    request.find_attribute(@protocol.attribute_userhash) is Some(_)
  let nonce = match request.find_attribute(@protocol.attribute_nonce) {
    Some(frame) =>
      match @protocol.decode_text_attribute(frame) {
        Ok(@protocol.Nonce(text)) => text
        _ => return bad_request(request, config)
      }
    None => return bad_request(request, config)
  }
  if !has_identity || request.find_attribute(@protocol.attribute_realm) is None {
    return bad_request(request, config)
  }
  let algorithm = match negotiated_algorithm(request, nonce, auth) {
    Ok(value) => value
    Err(_) => return bad_request(request, config)
  }
  let username = if request.find_attribute(@protocol.attribute_userhash)
    is Some(_) {
    // USERHASH (or a conflicting USERHASH + USERNAME pair) is resolved
    // against the configured candidates.
    match @protocol.identify_user(request, auth.realm, auth.usernames) {
      Ok(name) => name
      Err(@protocol.UnknownUser) =>
        return challenge(
          request,
          config,
          auth,
          @protocol.error_unauthenticated,
          Unsigned,
        )
      Err(_) => return bad_request(request, config)
    }
  } else {
    match request.find_attribute(@protocol.attribute_username) {
      Some(frame) =>
        match decode_username(frame) {
          Some(name) => name
          None => return bad_request(request, config)
        }
      None => return bad_request(request, config)
    }
  }
  let password = match (auth.lookup_password)(username) {
    Some(value) => value
    None =>
      return challenge(
        request,
        config,
        auth,
        @protocol.error_unauthenticated,
        Unsigned,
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
        Err(_) => return bad_request(request, config)
      }
  }
  let signer = match key.verify_preferred_message_integrity(datagram) {
    Ok(verified) =>
      match verified.algorithm() {
        @protocol.Sha256 => LongTermSha256(key)
        @protocol.LegacySha1 => LongTermSha1(key)
      }
    Err(_) =>
      return challenge(
        request,
        config,
        auth,
        @protocol.error_unauthenticated,
        Unsigned,
      )
  }
  if !(auth.nonce_is_fresh)(nonce) {
    return challenge(request, config, auth, @protocol.error_stale_nonce, signer)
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
/// A 401 or 438 carrying a fresh challenge; 500 if one cannot be built.
fn challenge(
  request : @protocol.Message,
  config : ServerConfig,
  auth : LongTermAuthentication,
  code : UInt,
  signer : ResponseSigner,
) -> ServerOutcome {
  match auth.challenge_attributes() {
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
