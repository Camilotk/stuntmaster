///|
test "protocol package can be imported" {
  let _package : @protocol.ProtocolPackage? = None
}

///|
test "fixed wire constants match RFC 8489" {
  @test.assert_eq(@protocol.header_size, 20)
  @test.assert_eq(@protocol.transaction_id_size, 12)
  @test.assert_eq(@protocol.magic_cookie, 0x2112A442U)
}

///|
test "message classes are distinct" {
  @test.assert_not_eq(@protocol.Request, @protocol.Indication)
  @test.assert_not_eq(@protocol.SuccessResponse, @protocol.ErrorResponse)
}
