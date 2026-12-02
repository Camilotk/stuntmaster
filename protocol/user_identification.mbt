///|
/// Why `identify_user` could not name the requesting user.
#derive(Eq, @debug.Debug)
pub(all) enum UserIdentificationError {
  /// Neither USERNAME nor USERHASH is present (RFC 8489 §9.2.4: answer 400).
  MissingUserIdentity
  /// Both USERNAME and USERHASH are present; a client sends exactly one
  /// (§9.2.3), so the request is treated as malformed.
  ConflictingUserIdentity
  /// The USERNAME or USERHASH value itself failed to decode.
  InvalidUserIdentity(AttributeValueError)
  /// The identity matches none of the candidate usernames.
  UnknownUser
}

///|
/// Names the user a request claims to be, from its USERNAME or USERHASH
/// (RFC 8489 §9.2.4), among `candidates` — the usernames the caller holds
/// credentials for in `realm`. USERNAME is matched by exact UTF-8 bytes;
/// USERHASH by comparing against `Userhash::compute(candidate, realm)` for
/// every candidate in constant time, without stopping at the first match.
///
/// Pure: it holds no credential store and performs no OpaqueString
/// preprocessing, so `candidates` and `realm` must already be prepared the
/// same way the client prepared them.
pub fn identify_user(
  message : Message,
  realm : StringView,
  candidates : ArrayView[String],
) -> Result[String, UserIdentificationError] {
  let username_frame = message.find_attribute(attribute_username)
  let userhash_frame = message.find_attribute(attribute_userhash)
  match (username_frame, userhash_frame) {
    (None, None) => Err(MissingUserIdentity)
    (Some(_), Some(_)) => Err(ConflictingUserIdentity)
    (Some(frame), None) => {
      let username = match decode_text_attribute(frame) {
        Ok(Username(text)) => text.bytes()
        Ok(_) => return Err(InvalidUserIdentity(UnexpectedAttributeType))
        Err(error) => return Err(InvalidUserIdentity(error))
      }
      for candidate in candidates {
        if @utf8.encode(candidate) == username {
          return Ok(candidate)
        }
      }
      Err(UnknownUser)
    }
    (None, Some(frame)) => {
      let received = match decode_userhash(frame) {
        Ok(value) => value
        Err(error) => return Err(InvalidUserIdentity(error))
      }
      let mut found : String? = None
      for candidate in candidates {
        if received.matches(Userhash::compute(candidate, realm)) &&
          found is None {
          found = Some(candidate)
        }
      }
      match found {
        Some(candidate) => Ok(candidate)
        None => Err(UnknownUser)
      }
    }
  }
}
