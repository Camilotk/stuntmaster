///|
#derive(Eq, @debug.Debug)
pub struct Ipv4Address {
  bytes : Bytes
}

///|
#derive(Eq, @debug.Debug)
pub struct Ipv6Address {
  bytes : Bytes
}

///|
#derive(Eq, @debug.Debug)
pub struct Port {
  value : UInt32
}

///|
#derive(Eq, @debug.Debug)
pub(all) enum IpAddress {
  Ipv4(Ipv4Address)
  Ipv6(Ipv6Address)
}

///|
#derive(Eq, @debug.Debug)
pub struct TransportAddress {
  ip : IpAddress
  port : Port
}

///|
#derive(Eq, @debug.Debug)
pub(all) enum AddressError {
  InvalidIpv4Length
  InvalidIpv6Length
  PortOutOfRange
  InvalidMappedAddressLength
  InvalidAddressFamily
  UnexpectedAddressAttribute
}

///|
pub fn Ipv4Address::from_bytes(
  bytes : Bytes,
) -> Result[Ipv4Address, AddressError] {
  if bytes.length() == 4 {
    Ok(Ipv4Address::{ bytes, })
  } else {
    Err(InvalidIpv4Length)
  }
}

///|
pub fn Ipv4Address::bytes(self : Ipv4Address) -> Bytes {
  self.bytes
}

///|
pub fn Ipv6Address::from_bytes(
  bytes : Bytes,
) -> Result[Ipv6Address, AddressError] {
  if bytes.length() == 16 {
    Ok(Ipv6Address::{ bytes, })
  } else {
    Err(InvalidIpv6Length)
  }
}

///|
pub fn Ipv6Address::bytes(self : Ipv6Address) -> Bytes {
  self.bytes
}

///|
pub fn Port::new(value : UInt32) -> Result[Port, AddressError] {
  if value <= 0xFFFFU {
    Ok(Port::{ value, })
  } else {
    Err(PortOutOfRange)
  }
}

///|
pub fn Port::value(self : Port) -> UInt32 {
  self.value
}

///|
pub fn TransportAddress::new(ip : IpAddress, port : Port) -> TransportAddress {
  TransportAddress::{ ip, port, }
}

///|
pub fn TransportAddress::ip(self : TransportAddress) -> IpAddress {
  self.ip
}

///|
pub fn TransportAddress::port(self : TransportAddress) -> Port {
  self.port
}

///|
pub fn decode_mapped_address(
  value : BytesView,
) -> Result[TransportAddress, AddressError] {
  if value.length() < 4 {
    return Err(InvalidMappedAddressLength)
  }
  let port = match read_u16(value, 2) {
    Ok(number) => Port::{ value: number, }
    Err(_) => return Err(InvalidMappedAddressLength)
  }
  let ip = match value[1] {
    b'\x01' => {
      if value.length() != 8 {
        return Err(InvalidMappedAddressLength)
      }
      Ipv4(Ipv4Address::{ bytes: value[4:8].to_owned(), })
    }
    b'\x02' => {
      if value.length() != 20 {
        return Err(InvalidMappedAddressLength)
      }
      Ipv6(Ipv6Address::{ bytes: value[4:20].to_owned(), })
    }
    _ => return Err(InvalidAddressFamily)
  }
  Ok(TransportAddress::{ ip, port, })
}

///|
pub fn encode_mapped_address(
  address : TransportAddress,
) -> Result[Bytes, AddressError] {
  let (family, address_bytes) = match address.ip {
    Ipv4(ipv4) => (b'\x01', ipv4.bytes)
    Ipv6(ipv6) => (b'\x02', ipv6.bytes)
  }
  let output = FixedArray::make(4 + address_bytes.length(), b'\x00')
  output[1] = family
  match write_u16(output, 2, address.port.value) {
    Ok(_) => ()
    Err(_) => return Err(PortOutOfRange)
  }
  output.blit_from_bytes(4, address_bytes, 0, address_bytes.length())
  Ok(Bytes::from_array(output))
}

///|
/// Frame-level MAPPED-ADDRESS (0x0001) decoder; rejects any other type.
pub fn decode_mapped_address_attribute(
  frame : AttributeFrame,
) -> Result[TransportAddress, AddressError] {
  if frame.attribute_type != attribute_mapped_address {
    return Err(UnexpectedAddressAttribute)
  }
  decode_mapped_address(frame.value)
}

///|
/// Frame-level MAPPED-ADDRESS (0x0001) encoder.
pub fn encode_mapped_address_attribute(
  address : TransportAddress,
) -> Result[AttributeFrame, AddressError] {
  let value = match encode_mapped_address(address) {
    Ok(bytes) => bytes
    Err(error) => return Err(error)
  }
  Ok(AttributeFrame::{
    attribute_type: attribute_mapped_address,
    value: value[:],
  })
}

///|
/// Frame-level XOR-MAPPED-ADDRESS (0x0020) decoder; rejects any other type.
pub fn decode_xor_mapped_address_attribute(
  frame : AttributeFrame,
  transaction_id : TransactionId,
) -> Result[TransportAddress, AddressError] {
  if frame.attribute_type != attribute_xor_mapped_address {
    return Err(UnexpectedAddressAttribute)
  }
  decode_xor_mapped_address(frame.value, transaction_id)
}

///|
/// Frame-level XOR-MAPPED-ADDRESS (0x0020) encoder.
pub fn encode_xor_mapped_address_attribute(
  address : TransportAddress,
  transaction_id : TransactionId,
) -> Result[AttributeFrame, AddressError] {
  let value = match encode_xor_mapped_address(address, transaction_id) {
    Ok(bytes) => bytes
    Err(error) => return Err(error)
  }
  Ok(AttributeFrame::{
    attribute_type: attribute_xor_mapped_address,
    value: value[:],
  })
}

///|
/// Encodes `address` XOR-ed against the magic cookie and `transaction_id`
/// (RFC 8489 §14.2) as an attribute of `attribute_type` — for a usage's own
/// XOR-encoded address attributes, such as TURN's XOR-PEER-ADDRESS and
/// XOR-RELAYED-ADDRESS (RFC 8656), which share XOR-MAPPED-ADDRESS's format.
pub fn encode_xor_address_attribute(
  attribute_type : UInt32,
  address : TransportAddress,
  transaction_id : TransactionId,
) -> Result[AttributeFrame, AddressError] {
  match encode_xor_mapped_address(address, transaction_id) {
    Ok(bytes) => Ok(AttributeFrame::{ attribute_type, value: bytes[:], })
    Err(error) => Err(error)
  }
}

///|
/// Decodes an XOR-encoded address attribute of `attribute_type` (see
/// `encode_xor_address_attribute`); a frame of another type is
/// `UnexpectedAddressAttribute`. Use the transaction id of the message the
/// frame came from.
pub fn decode_xor_address_attribute(
  attribute_type : UInt32,
  frame : AttributeFrame,
  transaction_id : TransactionId,
) -> Result[TransportAddress, AddressError] {
  if frame.attribute_type != attribute_type {
    return Err(UnexpectedAddressAttribute)
  }
  decode_xor_mapped_address(frame.value, transaction_id)
}

///|
pub fn decode_alternate_server(
  frame : AttributeFrame,
) -> Result[TransportAddress, AddressError] {
  if frame.attribute_type != 0x8023U {
    return Err(UnexpectedAddressAttribute)
  }
  decode_mapped_address(frame.value)
}

///|
pub fn encode_alternate_server(
  address : TransportAddress,
) -> Result[AttributeFrame, AddressError] {
  let value = match encode_mapped_address(address) {
    Ok(bytes) => bytes
    Err(error) => return Err(error)
  }
  Ok(AttributeFrame::{ attribute_type: 0x8023U, value: value[:], })
}

///|
fn xor_ipv6_bytes(
  bytes : BytesView,
  transaction_id : TransactionId,
) -> Result[Bytes, AddressError] {
  if bytes.length() != 16 {
    return Err(InvalidIpv6Length)
  }
  let mask = FixedArray::make(16, b'\x00')
  match write_u32(mask, 0, magic_cookie) {
    Ok(_) => ()
    Err(_) => return Err(InvalidIpv6Length)
  }
  mask.blit_from_bytes(4, transaction_id.bytes, 0, transaction_id_size)
  let output = FixedArray::make(16, b'\x00')
  for i = 0; i < 16; i = i + 1 {
    output[i] = (bytes[i].to_uint() ^ mask[i].to_uint()).to_byte()
  }
  Ok(Bytes::from_array(output))
}

///|
pub fn decode_xor_mapped_address(
  value : BytesView,
  transaction_id : TransactionId,
) -> Result[TransportAddress, AddressError] {
  if value.length() < 4 {
    return Err(InvalidMappedAddressLength)
  }
  let encoded_port = match read_u16(value, 2) {
    Ok(number) => number
    Err(_) => return Err(InvalidMappedAddressLength)
  }
  let ip = match value[1] {
    b'\x01' => {
      if value.length() != 8 {
        return Err(InvalidMappedAddressLength)
      }
      let encoded_ip = match read_u32(value, 4) {
        Ok(number) => number
        Err(_) => return Err(InvalidMappedAddressLength)
      }
      let ip_bytes = FixedArray::make(4, b'\x00')
      match write_u32(ip_bytes, 0, encoded_ip ^ magic_cookie) {
        Ok(_) => ()
        Err(_) => return Err(InvalidMappedAddressLength)
      }
      Ipv4(Ipv4Address::{ bytes: Bytes::from_array(ip_bytes), })
    }
    b'\x02' => {
      if value.length() != 20 {
        return Err(InvalidMappedAddressLength)
      }
      let bytes = match xor_ipv6_bytes(value[4:20], transaction_id) {
        Ok(result) => result
        Err(error) => return Err(error)
      }
      Ipv6(Ipv6Address::{ bytes, })
    }
    _ => return Err(InvalidAddressFamily)
  }
  Ok(TransportAddress::{
    ip,
    port: Port::{ value: encoded_port ^ (magic_cookie >> 16), },
  })
}

///|
pub fn encode_xor_mapped_address(
  address : TransportAddress,
  transaction_id : TransactionId,
) -> Result[Bytes, AddressError] {
  let (family, encoded_ip) = match address.ip {
    Ipv4(ip) => {
      let ip_value = match read_u32(ip.bytes[:], 0) {
        Ok(number) => number
        Err(_) => return Err(InvalidIpv4Length)
      }
      let bytes = FixedArray::make(4, b'\x00')
      match write_u32(bytes, 0, ip_value ^ magic_cookie) {
        Ok(_) => ()
        Err(_) => return Err(InvalidIpv4Length)
      }
      (b'\x01', Bytes::from_array(bytes))
    }
    Ipv6(ip) => {
      let bytes = match xor_ipv6_bytes(ip.bytes[:], transaction_id) {
        Ok(result) => result
        Err(error) => return Err(error)
      }
      (b'\x02', bytes)
    }
  }
  let output = FixedArray::make(4 + encoded_ip.length(), b'\x00')
  output[1] = family
  match write_u16(output, 2, address.port.value ^ (magic_cookie >> 16)) {
    Ok(_) => ()
    Err(_) => return Err(PortOutOfRange)
  }
  output.blit_from_bytes(4, encoded_ip, 0, encoded_ip.length())
  Ok(Bytes::from_array(output))
}
