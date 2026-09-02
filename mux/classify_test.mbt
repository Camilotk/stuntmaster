///|
fn stun_fixture() -> Bytes {
  // RFC 5769 short-term-credential request: valid header + magic cookie.
  b"\x00\x01\x00\x58\x21\x12\xA4\x42\xB7\xE7\xA7\x01\xBC\x34\xD6\x86\xFA\x87\xDF\xAE\x80\x22\x00\x10STUN test client\x00\x24\x00\x04\x6E\x00\x01\xFF\x80\x29\x00\x08\x93\x2F\xF9\xB1\x51\x26\x3B\x36\x00\x06\x00\x09evtj:h6vY\x20\x20\x20\x00\x08\x00\x14\x9A\xEA\xA7\x0C\xBF\xD8\xCB\x56\x78\x1E\xF2\xB5\xB2\xD3\xF2\x49\xC1\xB5\x71\xA2\x80\x28\x00\x04\xE5\x7A\x3B\xCF"
}

///|
fn dtls_fixture() -> Bytes {
  // Content type 22 (handshake) + DTLS 1.2 version (0xFE 0xFD) + stub body.
  b"\x16\xFE\xFD\x00\x00\x00\x00\x00\x00\x00"
}

///|
fn turn_channel_data_fixture() -> Bytes {
  // Channel number 0x4000 (low end of the multiplexable range) + length.
  b"\x40\x00\x00\x04\xDE\xAD\xBE\xEF"
}

///|
fn rtp_fixture() -> Bytes {
  // V=2, no padding/extension, CC=0; marker=0, PT=0 (PCMU); seq/ts/ssrc stub.
  b"\x80\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00"
}

///|
fn rtcp_fixture() -> Bytes {
  // V=2, RC=0, PT=200 (Sender Report); length + stub body.
  b"\x80\xC8\x00\x06\x00\x00\x00\x00\x00\x00\x00\x00"
}

///|
test "classifies a real STUN datagram" {
  @test.assert_eq(@mux.classify(stun_fixture()), @mux.Stun)
}

///|
test "classifies a DTLS ClientHello-shaped prefix" {
  @test.assert_eq(@mux.classify(dtls_fixture()), @mux.Dtls)
}

///|
test "classifies a TURN ChannelData header" {
  @test.assert_eq(
    @mux.classify(turn_channel_data_fixture()),
    @mux.TurnChannelData,
  )
}

///|
test "classifies an RTP header" {
  @test.assert_eq(@mux.classify(rtp_fixture()), @mux.Rtp)
}

///|
test "classifies an RTCP header" {
  @test.assert_eq(@mux.classify(rtcp_fixture()), @mux.Rtcp)
}

///|
test "empty datagram is unknown" {
  @test.assert_eq(@mux.classify(b""), @mux.Unknown)
}

///|
test "leading-byte STUN range without a matching magic cookie is unknown" {
  @test.assert_eq(
    @mux.classify(b"\x00\x01\x00\x00\x00\x00\x00\x00"),
    @mux.Unknown,
  )
}

///|
test "leading-byte STUN range too short to verify the magic cookie is unknown" {
  @test.assert_eq(@mux.classify(b"\x00\x01\x00\x00\x21\x12"), @mux.Unknown)
}

///|
test "unassigned leading byte ranges are unknown" {
  @test.assert_eq(@mux.classify(b"\x08\x00"), @mux.Unknown)
  @test.assert_eq(@mux.classify(b"\x50\x00"), @mux.Unknown)
  @test.assert_eq(@mux.classify(b"\xFF\x00"), @mux.Unknown)
}

///|
test "RTP/RTCP range with a too-short second byte defaults to RTP" {
  @test.assert_eq(@mux.classify(b"\x80"), @mux.Rtp)
}
