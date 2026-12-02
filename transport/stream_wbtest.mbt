///|
/// A `read` that returns `input` in `chunk`-byte pieces, then end of stream.
fn chunked_reader(input : Bytes, chunk : Int32) -> async () -> Bytes? {
  let offset = @ref.Ref::Ref(0)
  fn() {
    if offset.val >= input.length() {
      return None
    }
    let end = if offset.val + chunk > input.length() {
      input.length()
    } else {
      offset.val + chunk
    }
    let piece = input[offset.val:end].to_owned()
    offset.val = end
    Some(piece)
  }
}

///|
async fn frames_of(
  input : Bytes,
  chunk : Int32,
  framer : StreamFramer,
) -> Array[Bytes] {
  let frames = []
  read_frames(chunked_reader(input, chunk), framer, payload => {
    frames.push(payload)
  })
  frames
}

///|
/// Two Binding requests with different transaction ids, back to back.
fn two_stun_messages() -> (Bytes, Bytes) {
  let source = @engine.sequential_transaction_id_source(7)
  let encode = id => {
    let message = @protocol.Message::new(Binding, Request, id, []).unwrap()
    @protocol.encode_message(message).unwrap()
  }
  (encode(source()), encode(source()))
}

///|
async test "STUN frames are reassembled from any chunking" {
  let (first, second) = two_stun_messages()
  let stream = concat_bytes(first, second)
  for chunk in [1, 3, 19, 20, 21, 39, 40, 41, 1000] {
    let frames = frames_of(stream, chunk, stun_framer())
    assert_eq(frames, [first, second], msg="chunk \{chunk}")
  }
}

///|
async test "RFC 4571 frames are reassembled and unwrapped" {
  let stream = b"\x00\x03abc\x00\x00\x00\x01Z"
  for chunk in [1, 2, 5, 100] {
    assert_eq(
      frames_of(stream, chunk, rfc4571_framer()),
      [b"abc", b"Z"],
      msg="chunk \{chunk}",
    )
  }
}

///|
async test "frames before garbage are delivered, then the stream stops" {
  let (first, second) = two_stun_messages()
  let stream = concat_bytes(concat_bytes(first, b"\xff\xff\xff\xff"), second)
  assert_eq(frames_of(stream, 7, stun_framer()), [first])
}

///|
async test "a framer that misreports a frame stops the stream" {
  for
    bad in [
      Frame(consumed=0, payload_offset=0, payload_length=0),
      Frame(consumed=9, payload_offset=0, payload_length=1),
      Frame(consumed=2, payload_offset=1, payload_length=2),
      Frame(consumed=2, payload_offset=-1, payload_length=1),
      Frame(consumed=2, payload_offset=0, payload_length=-1),
    ] {
    let framer = StreamFramer::new(scan=_ => bad, wrap=bytes => Some(bytes))
    assert_eq(frames_of(b"12345678", 8, framer), [], msg=@debug.to_string(bad))
  }
}

///|
async test "an incomplete frame cannot buffer without bound" {
  let framer = StreamFramer::new(scan=_ => Incomplete, wrap=bytes => Some(bytes))
  let reads = @ref.Ref::Ref(0)
  read_frames(
    () => {
      reads.val += 1
      Some(Bytes::make(0x1000, 0))
    },
    framer,
    _ => fail("no frame expected"),
  )
  // Stops once the buffer passes the limit, not at end of stream.
  assert_eq(reads.val, max_pending_stream_bytes / 0x1000 + 1)
}

///|
async test "many small frames in one read are all delivered in order" {
  // 32 768 empty RFC 4571 frames (keepalives, skipped), then 1 000 one-byte
  // frames.
  let ones = Bytes::makei(3000, i => {
    match i % 3 {
      0 => b'\x00'
      1 => b'\x01'
      _ => (i / 3 % 256).to_byte()
    }
  })
  let stream = concat_bytes(Bytes::make(0x10000, 0), ones)
  let frames = frames_of(stream, 0x10000, rfc4571_framer())
  assert_eq(frames.length(), 1000)
  assert_eq(frames[999], b"\xe7")
}
