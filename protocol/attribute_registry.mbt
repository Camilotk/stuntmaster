///|
/// RFC 8489 §18.3.1 — comprehension-required attribute types (0x0000–0x7FFF).
pub let attribute_mapped_address : UInt32 = 0x0001U

///|
pub let attribute_username : UInt32 = 0x0006U

///|
pub let attribute_message_integrity : UInt32 = 0x0008U

///|
pub let attribute_error_code : UInt32 = 0x0009U

///|
pub let attribute_unknown_attributes : UInt32 = 0x000AU

///|
pub let attribute_realm : UInt32 = 0x0014U

///|
pub let attribute_nonce : UInt32 = 0x0015U

///|
pub let attribute_message_integrity_sha256 : UInt32 = 0x001CU

///|
pub let attribute_password_algorithm : UInt32 = 0x001DU

///|
pub let attribute_userhash : UInt32 = 0x001EU

///|
pub let attribute_xor_mapped_address : UInt32 = 0x0020U

///|
/// RFC 8489 §18.3.2 — comprehension-optional attribute types (0x8000–0xFFFF).
pub let attribute_password_algorithms : UInt32 = 0x8002U

///|
pub let attribute_alternate_domain : UInt32 = 0x8003U

///|
pub let attribute_software : UInt32 = 0x8022U

///|
pub let attribute_alternate_server : UInt32 = 0x8023U

///|
pub let attribute_fingerprint : UInt32 = 0x8028U

///|
/// The reserved comprehension-required attribute types an RFC 3489
/// ("classic STUN") server may put in a Binding response. RFC 5389 §12.1: a
/// client interoperating with such servers "MUST ignore any Reserved
/// comprehension-required attributes that might appear in the response. Of
/// the Reserved attributes ..., 0x0002, 0x0004, 0x0005, and 0x000B may
/// appear in Binding responses from a server compliant to RFC 3489."
/// Pass them as additional known attributes (e.g.
/// `engine.Engine::new(additional_known_attributes~)`) to talk to such
/// servers; otherwise their responses fail as unknown
/// comprehension-required.
pub let rfc3489_legacy_response_attribute_types : ReadOnlyArray[UInt32] = ReadOnlyArray::from_array([
    0x0002U, 0x0004U, 0x0005U, 0x000BU,
  ],
)

///|
/// Every attribute type RFC 8489 defines, in registry order. Useful as the
/// "known" set when an agent implements all of RFC 8489 and nothing more.
pub let rfc8489_attribute_types : ReadOnlyArray[UInt32] = ReadOnlyArray::from_array(
  [
    attribute_mapped_address, attribute_username, attribute_message_integrity, attribute_error_code,
    attribute_unknown_attributes, attribute_realm, attribute_nonce, attribute_message_integrity_sha256,
    attribute_password_algorithm, attribute_userhash, attribute_xor_mapped_address,
    attribute_password_algorithms, attribute_alternate_domain, attribute_software,
    attribute_alternate_server, attribute_fingerprint,
  ][:],
)

///|
/// RFC 8489 §14: "Attributes with type values between 0x0000 and 0x7FFF are
/// comprehension-required attributes"; an agent that does not understand one
/// must fail the message (§6.3). Types 0x8000–0xFFFF are
/// comprehension-optional and are ignored when not understood.
pub fn is_comprehension_required(attribute_type : UInt32) -> Bool {
  attribute_type < 0x8000U
}

///|
/// The comprehension-required attribute types present in `self` that are not
/// in `known`, in first-occurrence order with duplicates collapsed — exactly
/// the list an UNKNOWN-ATTRIBUTES response must carry (§6.3.1, §14.10).
/// Comprehension-optional types never appear in the result.
pub fn Message::unknown_comprehension_required(
  self : Message,
  known : ArrayView[UInt32],
) -> Array[UInt32] {
  let unknown : Array[UInt32] = []
  for attribute in self.attributes {
    let attribute_type = attribute.attribute_type
    if !is_comprehension_required(attribute_type) {
      continue
    }
    if known.contains(attribute_type) || unknown.contains(attribute_type) {
      continue
    }
    unknown.push(attribute_type)
  }
  unknown
}
