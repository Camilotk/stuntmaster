///|
/// A pool of cryptographically random transaction ids (RFC 8489 §5: "MUST be
/// cryptographically random"), read from the OS CSPRNG (`/dev/urandom`).
///
/// `@engine.TransactionIdSource` is synchronous, but reading the CSPRNG is
/// asynchronous. The pool bridges the two: `reserve` refills it
/// asynchronously so that at least the requested number of ids is
/// buffered, and `source` then hands them out synchronously. Call `reserve`
/// with the most ids the next engine call can draw before every such call;
/// `UdpAgent` does this itself.
///
/// `@tls.rand_bytes` (OpenSSL `RAND_bytes`) is `#internal` in
/// `moonbitlang/async`, so it is not used.
pub struct SecureIdPool {
  priv mut pool : Bytes
  priv mut cursor : Int32
  priv batch_ids : Int32
}

///|
/// An empty pool that reads `batch_ids` ids (at least) per refill.
pub fn SecureIdPool::new(batch_ids~ : Int32 = 256) -> SecureIdPool {
  {
    pool: b"",
    cursor: 0,
    batch_ids: if batch_ids < 1 {
      1
    } else {
      batch_ids
    },
  }
}

///|
/// How many ids `source` can hand out before the next `reserve`.
pub fn SecureIdPool::available(self : SecureIdPool) -> Int32 {
  (self.pool.length() - self.cursor) / @protocol.transaction_id_size
}

///|
/// Ensures at least `count` ids are buffered, reading from `/dev/urandom`
/// when fewer are. Raises if the CSPRNG cannot be read; it never falls back
/// to a weaker source.
pub async fn SecureIdPool::reserve(self : SecureIdPool, count : Int32) -> Unit {
  if self.available() >= count {
    return
  }
  let wanted = if count > self.batch_ids { count } else { self.batch_ids }
  let file = @fs.open("/dev/urandom", mode=ReadOnly)
  defer file.close()
  let fresh = file.read_exactly_at(
    wanted * @protocol.transaction_id_size,
    position=0L,
  )
  let rest = self.pool[self.cursor:]
  self.pool = Bytes::makei(rest.length() + fresh.length(), i => {
    if i < rest.length() {
      rest[i]
    } else {
      fresh[i - rest.length()]
    }
  })
  self.cursor = 0
}

///|
/// The synchronous id source for the engine. Drawing more ids than were
/// reserved is a programming error and aborts: there is no secure id to
/// return, and returning an insecure one would silently break RFC 8489 §5.
pub fn SecureIdPool::source(self : SecureIdPool) -> @engine.TransactionIdSource {
  fn() {
    if self.available() < 1 {
      abort(
        "SecureIdPool: drew more transaction ids than were reserved; call reserve() first",
      )
    }
    let start = self.cursor
    self.cursor = start + @protocol.transaction_id_size
    @protocol.TransactionId::from_bytes(self.pool[start:self.cursor].to_owned()).unwrap()
  }
}
