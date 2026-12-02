///|
fn registry_message(types : Array[UInt32]) -> @protocol.Message {
  let transaction_id = @protocol.TransactionId::from_bytes(
    b"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0A\x0B",
  ).unwrap()
  let frames : Array[@protocol.AttributeFrame] = []
  for attribute_type in types {
    frames.push(
      @protocol.AttributeFrame::new(attribute_type, b"\x00\x00\x00\x00"[:]).unwrap(),
    )
  }
  @protocol.Message::new(
    @protocol.Binding,
    @protocol.Request,
    transaction_id,
    frames[:],
  ).unwrap()
}

///|
test "comprehension-required boundary is 0x8000" {
  assert_true(@protocol.is_comprehension_required(0x0000U))
  assert_true(@protocol.is_comprehension_required(0x0001U))
  assert_true(@protocol.is_comprehension_required(0x7FFFU))
  assert_false(@protocol.is_comprehension_required(0x8000U))
  assert_false(@protocol.is_comprehension_required(0x8028U))
  assert_false(@protocol.is_comprehension_required(0xFFFFU))
}

///|
test "registry constants match RFC 8489 section 18.3" {
  @test.assert_eq(@protocol.attribute_mapped_address, 0x0001U)
  @test.assert_eq(@protocol.attribute_username, 0x0006U)
  @test.assert_eq(@protocol.attribute_message_integrity, 0x0008U)
  @test.assert_eq(@protocol.attribute_error_code, 0x0009U)
  @test.assert_eq(@protocol.attribute_unknown_attributes, 0x000AU)
  @test.assert_eq(@protocol.attribute_realm, 0x0014U)
  @test.assert_eq(@protocol.attribute_nonce, 0x0015U)
  @test.assert_eq(@protocol.attribute_message_integrity_sha256, 0x001CU)
  @test.assert_eq(@protocol.attribute_password_algorithm, 0x001DU)
  @test.assert_eq(@protocol.attribute_userhash, 0x001EU)
  @test.assert_eq(@protocol.attribute_xor_mapped_address, 0x0020U)
  @test.assert_eq(@protocol.attribute_password_algorithms, 0x8002U)
  @test.assert_eq(@protocol.attribute_alternate_domain, 0x8003U)
  @test.assert_eq(@protocol.attribute_software, 0x8022U)
  @test.assert_eq(@protocol.attribute_alternate_server, 0x8023U)
  @test.assert_eq(@protocol.attribute_fingerprint, 0x8028U)
  @test.assert_eq(@protocol.rfc8489_attribute_types.length(), 16)
  for attribute_type in @protocol.rfc8489_attribute_types {
    if attribute_type < 0x8000U {
      assert_true(@protocol.is_comprehension_required(attribute_type))
    } else {
      assert_false(@protocol.is_comprehension_required(attribute_type))
    }
  }
}

///|
test "unknown comprehension-required attributes are partitioned in order without duplicates" {
  let message = registry_message([
    0x8022U, // SOFTWARE: known, optional
     0x7FFEU, // unknown, required
     0x0001U, // MAPPED-ADDRESS: known
     0x8FFEU, // unknown, optional: must be ignored
     0x0123U, // unknown, required
     0x7FFEU, // duplicate of the first unknown
  ])
  let known = [0x0001U, 0x8022U]
  @test.assert_eq(message.unknown_comprehension_required(known[:]), [
    0x7FFEU, 0x0123U,
  ])
  @test.assert_eq(
    message.unknown_comprehension_required(@protocol.rfc8489_attribute_types[:]),
    [0x7FFEU, 0x0123U],
  )
  @test.assert_eq(
    registry_message([]).unknown_comprehension_required(known[:]),
    [],
  )
  @test.assert_eq(
    registry_message([0x0001U, 0x8022U, 0x8FFEU]).unknown_comprehension_required(
      known[:],
    ),
    [],
  )
}
