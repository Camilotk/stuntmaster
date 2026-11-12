///|
test "standard error codes carry RFC 8489 section 14.8 reason phrases" {
  let expected = [
    (@protocol.error_try_alternate, 300U, "Try Alternate"),
    (@protocol.error_bad_request, 400U, "Bad Request"),
    (@protocol.error_unauthenticated, 401U, "Unauthenticated"),
    (@protocol.error_unknown_attribute, 420U, "Unknown Attribute"),
    (@protocol.error_stale_nonce, 438U, "Stale Nonce"),
    (@protocol.error_server_error, 500U, "Server Error"),
  ]
  for entry in expected {
    let (constant, number, reason) = entry
    @test.assert_eq(constant, number)
    @test.assert_eq(@protocol.standard_error_reason(number), Some(reason))
    let error_code = @protocol.ErrorCode::standard(number).unwrap()
    @test.assert_eq(error_code.code(), number)
    @test.assert_eq(error_code.reason().bytes(), @utf8.encode(reason))
    // Round trips through the wire codec.
    let frame = @protocol.encode_error_code(error_code).unwrap()
    @test.assert_eq(@protocol.decode_error_code(frame), Ok(error_code))
  }
}

///|
test "non-standard codes get an empty reason and out-of-range codes fail" {
  @test.assert_eq(@protocol.standard_error_reason(437U), None)
  let custom = @protocol.ErrorCode::standard(437U).unwrap()
  @test.assert_eq(custom.code(), 437U)
  @test.assert_eq(custom.reason().bytes().length(), 0)
  @test.assert_eq(
    @protocol.ErrorCode::standard(299U),
    Err(@protocol.InvalidErrorCode),
  )
  @test.assert_eq(
    @protocol.ErrorCode::standard(700U),
    Err(@protocol.InvalidErrorCode),
  )
}
