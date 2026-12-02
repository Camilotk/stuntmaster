///|
#derive(Eq, @debug.Debug)
pub(all) enum SecurityAttributeOrderError {
  DuplicateMessageIntegrity
  DuplicateMessageIntegritySha256
  DuplicateFingerprint
  MessageIntegrityAfterSha256
  FingerprintNotFinal
}

///|
/// Validates integrity ordering, duplicate security attributes, and final FINGERPRINT position.
pub fn validate_security_attribute_order(
  attributes : ArrayView[AttributeFrame],
) -> Result[Unit, SecurityAttributeOrderError] {
  let mut seen_message_integrity = false
  let mut seen_message_integrity_sha256 = false
  let mut seen_fingerprint = false
  for attribute in attributes {
    let attribute_type = attribute.attribute_type
    if attribute_type == 0x8028U {
      if seen_fingerprint {
        return Err(DuplicateFingerprint)
      }
      seen_fingerprint = true
    } else {
      if seen_fingerprint {
        return Err(FingerprintNotFinal)
      }
      if attribute_type == 0x0008U {
        if seen_message_integrity {
          return Err(DuplicateMessageIntegrity)
        }
        if seen_message_integrity_sha256 {
          return Err(MessageIntegrityAfterSha256)
        }
        seen_message_integrity = true
      } else if attribute_type == 0x001CU {
        if seen_message_integrity_sha256 {
          return Err(DuplicateMessageIntegritySha256)
        }
        seen_message_integrity_sha256 = true
      }
    }
  }
  Ok(())
}

///|
fn validate_appended_security_attribute(
  attributes : ArrayView[AttributeFrame],
  attribute_type : UInt32,
) -> Result[Unit, SecurityAttributeOrderError] {
  let appended : Array[AttributeFrame] = []
  for attribute in attributes {
    appended.push(attribute)
  }
  appended.push(AttributeFrame::{ attribute_type, value: b""[:], })
  validate_security_attribute_order(appended[:])
}
