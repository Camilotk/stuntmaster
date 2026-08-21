///|
pub struct Ipv4Address {
  bytes : Bytes
} derive(Eq, @debug.Debug)

///|
pub struct Ipv6Address {
  bytes : Bytes
} derive(Eq, @debug.Debug)

///|
pub struct Port {
  value : UInt
} derive(Eq, @debug.Debug)

///|
pub(all) enum IpAddress {
  Ipv4(Ipv4Address)
  Ipv6(Ipv6Address)
} derive(Eq, @debug.Debug)

///|
pub struct TransportAddress {
  ip : IpAddress
  port : Port
} derive(Eq, @debug.Debug)

///|
pub(all) enum AddressError {
  InvalidIpv4Length
  InvalidIpv6Length
  PortOutOfRange
  InvalidMappedAddressLength
  InvalidReservedByte
  InvalidAddressFamily
} derive(Eq, @debug.Debug)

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
pub fn Port::new(value : UInt) -> Result[Port, AddressError] {
  if value <= 0xFFFFU {
    Ok(Port::{ value, })
  } else {
    Err(PortOutOfRange)
  }
}

///|
pub fn Port::value(self : Port) -> UInt {
  self.value
}

///|
pub fn TransportAddress::new(ip : IpAddress, port : Port) -> TransportAddress {
  TransportAddress::{ ip, port }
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
  if value[0] != b'\x00' {
    return Err(InvalidReservedByte)
  }
  let port = match read_u16(value, 2) {
    Ok(number) => Port::{ value: number }
    Err(_) => return Err(InvalidMappedAddressLength)
  }
  let ip = match value[1] {
    b'\x01' => {
      if value.length() != 8 {
        return Err(InvalidMappedAddressLength)
      }
      Ipv4(Ipv4Address::{ bytes: value[4:8].to_owned() })
    }
    b'\x02' => {
      if value.length() != 20 {
        return Err(InvalidMappedAddressLength)
      }
      Ipv6(Ipv6Address::{ bytes: value[4:20].to_owned() })
    }
    _ => return Err(InvalidAddressFamily)
  }
  Ok(TransportAddress::{ ip, port })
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
