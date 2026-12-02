///|
pub struct MuxPackage {}

///|
let _mux_package : MuxPackage = MuxPackage::{ }

///|
/// RFC 7983 first-byte demultiplexing categories, plus `Unknown` for input
/// that is too short or doesn't fit any recognized range.
#derive(Eq, @debug.Debug)
pub(all) enum PacketClass {
  Stun
  Dtls
  TurnChannelData
  Rtp
  Rtcp
  Unknown
}

///|
/// Classifies an inbound datagram per RFC 7983 §7, without fully parsing the
/// underlying protocol:
///
/// - `0..3`: STUN, confirmed by the RFC 8489 magic cookie at bytes 4-7
///   (falls back to `Unknown` if the cookie is absent or the datagram is too
///   short to check it).
/// - `20..63`: DTLS content-type range.
/// - `64..79`: TURN ChannelData.
/// - `128..191`: RTP or RTCP, disambiguated by the RFC 5761 §4 RTCP packet
///   type range (200-204) in the second byte.
/// - anything else, or an empty datagram: `Unknown`.
pub fn classify(datagram : Bytes) -> PacketClass {
  if datagram.length() == 0 {
    return Unknown
  }
  let first = datagram[0].to_uint()
  if first <= 3U {
    if datagram.length() >= 8 &&
      read_u32_be(datagram, 4) == @protocol.magic_cookie {
      Stun
    } else {
      Unknown
    }
  } else if first >= 20U && first <= 63U {
    Dtls
  } else if first >= 64U && first <= 79U {
    TurnChannelData
  } else if first >= 128U && first <= 191U {
    let second = if datagram.length() >= 2 { datagram[1].to_uint() } else { 0U }
    if second >= 200U && second <= 204U {
      Rtcp
    } else {
      Rtp
    }
  } else {
    Unknown
  }
}

///|
fn read_u32_be(data : Bytes, offset : Int32) -> UInt32 {
  (data[offset].to_uint() << 24) |
  (data[offset + 1].to_uint() << 16) |
  (data[offset + 2].to_uint() << 8) |
  data[offset + 3].to_uint()
}
