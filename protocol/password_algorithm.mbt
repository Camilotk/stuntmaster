///|
/// One password algorithm entry (RFC 8489 §14.12 / §18.5.1): a 16-bit
/// algorithm number plus opaque parameters. Both registered algorithms,
/// MD5 (0x0001) and SHA-256 (0x0002), take empty parameters.
#derive(Eq, @debug.Debug)
pub struct PasswordAlgorithm {
  algorithm : UInt32
  parameters : Bytes
}

///|
pub let password_algorithm_md5 : UInt32 = 0x0001U

///|
pub let password_algorithm_sha256 : UInt32 = 0x0002U

///|
pub fn PasswordAlgorithm::new(
  algorithm : UInt32,
  parameters : BytesView,
) -> Result[PasswordAlgorithm, AttributeValueError] {
  if algorithm > 0xFFFFU || parameters.length() > 0xFFFF {
    Err(PasswordAlgorithmOutOfRange)
  } else {
    Ok(PasswordAlgorithm::{ algorithm, parameters: parameters.to_owned(), })
  }
}

///|
pub fn PasswordAlgorithm::md5() -> PasswordAlgorithm {
  PasswordAlgorithm::{ algorithm: password_algorithm_md5, parameters: b"", }
}

///|
pub fn PasswordAlgorithm::sha256() -> PasswordAlgorithm {
  PasswordAlgorithm::{ algorithm: password_algorithm_sha256, parameters: b"", }
}

///|
pub fn PasswordAlgorithm::algorithm(self : PasswordAlgorithm) -> UInt32 {
  self.algorithm
}

///|
pub fn PasswordAlgorithm::parameters(self : PasswordAlgorithm) -> BytesView {
  self.parameters[:]
}

///|
/// Serialises `algorithm(16) length(16) parameters` with no padding.
fn PasswordAlgorithm::write_into(
  self : PasswordAlgorithm,
  output : FixedArray[Byte],
  offset : Int32,
) -> Unit {
  output[offset] = (self.algorithm >> 8).to_byte()
  output[offset + 1] = self.algorithm.to_byte()
  output[offset + 2] = (self.parameters.length() >> 8).to_byte()
  output[offset + 3] = self.parameters.length().to_byte()
  output.blit_from_bytes(
    offset + 4,
    self.parameters,
    0,
    self.parameters.length(),
  )
}

///|
/// Parses one entry at the start of `input`, returning it with the number of
/// *unpadded* bytes it occupies (`4 + parameter length`).
fn read_password_algorithm(
  input : BytesView,
) -> Result[(PasswordAlgorithm, Int32), AttributeValueError] {
  let algorithm = match read_u16(input, 0) {
    Ok(value) => value
    Err(_) => return Err(InvalidPasswordAlgorithmLength)
  }
  let parameter_length = match read_u16(input, 2) {
    Ok(value) => value.reinterpret_as_int()
    Err(_) => return Err(InvalidPasswordAlgorithmLength)
  }
  if input.length() - 4 < parameter_length {
    return Err(InvalidPasswordAlgorithmLength)
  }
  Ok(
    (
      PasswordAlgorithm::{
        algorithm,
        parameters: input[4:4 + parameter_length].to_owned(),
      },
      4 + parameter_length,
    ),
  )
}

///|
/// PASSWORD-ALGORITHM (0x001D): exactly one entry; the attribute's own
/// padding is handled by the frame layer, so the value must contain no
/// trailing bytes.
pub fn decode_password_algorithm(
  frame : AttributeFrame,
) -> Result[PasswordAlgorithm, AttributeValueError] {
  if frame.attribute_type != attribute_password_algorithm {
    return Err(UnexpectedAttributeType)
  }
  let (entry, consumed) = match read_password_algorithm(frame.value) {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  if consumed != frame.value.length() {
    return Err(InvalidPasswordAlgorithmLength)
  }
  Ok(entry)
}

///|
pub fn encode_password_algorithm(
  entry : PasswordAlgorithm,
) -> Result[AttributeFrame, EncodeError] {
  let output = FixedArray::make(4 + entry.parameters.length(), b'\x00')
  entry.write_into(output, 0)
  AttributeFrame::new(
    attribute_password_algorithm,
    Bytes::from_array(output)[:],
  )
}

///|
/// PASSWORD-ALGORITHMS (RFC 8489 §14.11): the server's ordered list of
/// acceptable algorithms. The client picks the first one it supports
/// (§9.2.5).
#derive(Eq, @debug.Debug)
pub struct PasswordAlgorithms {
  entries : ReadOnlyArray[PasswordAlgorithm]
}

///|
pub fn PasswordAlgorithms::new(
  entries : ArrayView[PasswordAlgorithm],
) -> PasswordAlgorithms {
  PasswordAlgorithms::{ entries: ReadOnlyArray::from_array(entries), }
}

///|
pub fn PasswordAlgorithms::entries(
  self : PasswordAlgorithms,
) -> ReadOnlyArray[PasswordAlgorithm] {
  self.entries
}

///|
/// Whether `algorithm` (a 16-bit number) appears in the list — the §9.2.4
/// consistency check a server applies to a request's PASSWORD-ALGORITHM.
pub fn PasswordAlgorithms::contains(
  self : PasswordAlgorithms,
  algorithm : UInt32,
) -> Bool {
  for entry in self.entries {
    if entry.algorithm == algorithm {
      return true
    }
  }
  false
}

///|
/// Decodes the list. Each entry's parameters are "padded to a 32-bit
/// boundary, in the same manner as an attribute" (§14.11); a final entry
/// whose padding the sender omitted is tolerated.
pub fn decode_password_algorithms(
  frame : AttributeFrame,
) -> Result[PasswordAlgorithms, AttributeValueError] {
  if frame.attribute_type != attribute_password_algorithms {
    return Err(UnexpectedAttributeType)
  }
  let entries : Array[PasswordAlgorithm] = []
  let mut offset = 0
  while offset < frame.value.length() {
    let (entry, consumed) = match
      read_password_algorithm(frame.value[offset:]) {
      Ok(value) => value
      Err(error) => return Err(error)
    }
    entries.push(entry)
    offset += padded_value_length(consumed)
  }
  Ok(PasswordAlgorithms::{ entries: ReadOnlyArray::from_array(entries), })
}

///|
pub fn encode_password_algorithms(
  list : PasswordAlgorithms,
) -> Result[AttributeFrame, EncodeError] {
  let mut total = 0
  for entry in list.entries {
    total += padded_value_length(4 + entry.parameters.length())
    if total > 0xFFFF {
      return Err(AttributeValueTooLong)
    }
  }
  let output = FixedArray::make(total, b'\x00')
  let mut offset = 0
  for entry in list.entries {
    entry.write_into(output, offset)
    offset += padded_value_length(4 + entry.parameters.length())
  }
  AttributeFrame::new(
    attribute_password_algorithms,
    Bytes::from_array(output)[:],
  )
}
