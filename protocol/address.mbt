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
