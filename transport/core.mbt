///|
/// Why a transaction did not succeed.
#derive(Eq, Debug)
pub(all) enum TransactionFailure {
  /// The engine refused to start it (see `@engine.start_transaction`).
  StartFailed(@engine.StartTransactionError)
  /// The engine ended it with an error: an error response, an integrity
  /// violation, a malformed response, a send failure or a closed connection
  /// (`TransportFailure`), ...
  Failed(@engine.ProtocolErrorReason)
  /// No usable response before the retransmission policy ran out (RFC 8489
  /// §6.2.1, or Ti over a reliable transport, §6.2.2).
  TimedOut
  /// A request (or its challenge retry) of `size` bytes exceeded the UDP
  /// size limit `limit` (RFC 8489 §6.1) and was not sent.
  Oversized(size~ : Int32, limit~ : Int32)
}

///|
priv enum Outcome {
  Succeeded(Response)
  Ended(TransactionFailure)
}

///|
/// The most transaction ids one `@engine.start_transaction` call draws: the
/// request's own id plus one per possible challenge retry.
let ids_per_transaction : Int32 = 1 +
  @engine.default_max_challenge_retries +
  @engine.default_max_stale_nonce_retries

///|
/// The user's handlers for inbound traffic, shared by every transport.
priv struct Handlers {
  on_request : (async (Datagram) -> @server.ServerOutcome)?
  on_indication : (async (@protocol.Message, Datagram) -> Unit)?
  on_other : (async (Datagram) -> Unit)?
}

///|
/// The transport-independent driver of one `@engine.Engine`: received
/// messages and fired timers become `Event`s, and the `Effect`s it returns
/// become sends, timers and completed transactions. `UdpAgent` and
/// `StreamConnection` differ only in how they send (`send`, `reply`) and
/// receive; everything about the engine lives here.
priv struct Core {
  engine : @engine.Engine
  ids : SecureIdPool
  spawn : (async () -> Unit) -> @async.Task[Unit]
  timers : Array[(@engine.TimerId, @async.Task[Unit])]
  waiters : Array[(@protocol.TransactionId, @async.Queue[Outcome])]
  handlers : Handlers
  local_address : @protocol.TransportAddress
  reliability : @engine.TransportReliability
  /// Sends a message the engine produced. Raises when it cannot be sent.
  send : async (Bytes, @protocol.TransportAddress) -> Unit
  /// Sends a server response back the way `request` came (RFC 8489
  /// §6.3.13).
  reply : async (Bytes, Datagram) -> Unit
  /// The SOFTWARE attribute added to every request (RFC 8489 §6.1.2), if
  /// configured.
  software : @protocol.AttributeFrame?
  /// At most this many transactions to one destination at a time (RFC
  /// 8489 §6.2); `None`: no limit.
  max_outstanding : Int32?
  /// Slots per destination, when limited.
  outstanding : Array[(@protocol.TransportAddress, Slots)]
  /// RTO estimates per server IP (RFC 8489 §6.2.1), for transports that
  /// retransmit (UDP); `None` on streams, which wait Ti instead.
  rto : @engine.RtoCache?
  /// When each pending transaction was first sent and how many requests it
  /// has sent, for RTT samples (Karn: only single-send transactions count).
  send_log : Array[(@protocol.TransactionId, Int64, Int32)]
  /// Long-term sessions by server and username (RFC 8489 §9.2.3.2: the
  /// client SHOULD cache them), so only the first request to a server pays
  /// the 401 round trip.
  sessions : Array[(@protocol.TransportAddress, @engine.LongTermSession)]
  /// Whether cookie-less RFC 3489 Binding requests go to `on_request`
  /// (otherwise they are not STUN to this agent, and go to `on_other`).
  accept_rfc3489 : Bool
  /// Set once the transport is gone (a closed stream): new transactions
  /// fail at once instead of waiting for a timeout.
  mut closed : Bool
}

///|
fn Core::new(
  spawn : (async () -> Unit) -> @async.Task[Unit],
  handlers : Handlers,
  local_address : @protocol.TransportAddress,
  reliability : @engine.TransportReliability,
  send : async (Bytes, @protocol.TransportAddress) -> Unit,
  reply : async (Bytes, Datagram) -> Unit,
  new_engine : () -> @engine.Engine,
  software : @protocol.WireText?,
  max_outstanding : Int32?,
  accept_rfc3489~ : Bool = false,
) -> Core {
  {
    accept_rfc3489,
    sessions: [],
    rto: if reliability is Unreliable {
      Some(@engine.RtoCache::new())
    } else {
      None
    },
    send_log: [],
    max_outstanding,
    outstanding: [],
    // A `WireText` is already within SOFTWARE's limits, so this encodes.
    software: software.map(text => {
      @protocol.encode_text_attribute(Software(text)).unwrap()
    }),
    engine: new_engine(),
    ids: SecureIdPool::new(),
    spawn,
    timers: [],
    waiters: [],
    handlers,
    local_address,
    reliability,
    send,
    reply,
    closed: false,
  }
}

///|
/// Runs a transaction, following authenticated 300 (Try Alternate)
/// redirects when `follow_redirects` (RFC 8489 §10): the request is
/// retried, with the same credentials, at the first alternate of an address
/// family this agent can reach — unless the request already went there in
/// the last five minutes (`@engine.RedirectHistory`), which ends it with
/// the 300's failure.
async fn Core::request(
  self : Core,
  destination : @protocol.TransportAddress,
  stun_method : @protocol.Method,
  attributes : ArrayView[@protocol.AttributeFrame],
  policy : @engine.RetransmissionPolicy?,
  credential : @engine.CredentialConfig,
  fingerprint : Bool,
  follow_redirects~ : Bool = false,
  resend_on_server_error~ : Int32 = 0,
) -> Result[Response, TransactionFailure] {
  let history = @engine.RedirectHistory::new()
  let mut destination = destination
  let mut resends = 0
  while true {
    history.record(destination, now_ms=@async.now())
    let outcome = self.request_once(
      destination, stun_method, attributes, policy, credential, fingerprint,
    )
    // RFC 8489 §6.3.4: a 5xx MAY be resent, a limited number of times.
    if outcome is Err(Failed(ServerError(code, _))) &&
      code.code() >= 500 &&
      code.code() <= 599 &&
      resends < resend_on_server_error {
      resends += 1
      continue
    }
    guard follow_redirects &&
      outcome is Err(Failed(TryAlternate(alternate))) &&
      alternate
      .addresses()
      .iter()
      .find_first(address => same_family(address, self.local_address))
      is Some(next) &&
      history.may_follow(next, now_ms=@async.now()) else {
      return outcome
    }
    destination = next
  }
  panic()
}

///|
fn same_family(
  a : @protocol.TransportAddress,
  b : @protocol.TransportAddress,
) -> Bool {
  match (a.ip(), b.ip()) {
    (Ipv4(_), Ipv4(_)) | (Ipv6(_), Ipv6(_)) => true
    _ => false
  }
}

///|
async fn Core::request_once(
  self : Core,
  destination : @protocol.TransportAddress,
  stun_method : @protocol.Method,
  attributes : ArrayView[@protocol.AttributeFrame],
  policy : @engine.RetransmissionPolicy?,
  credential : @engine.CredentialConfig,
  fingerprint : Bool,
) -> Result[Response, TransactionFailure] {
  if self.closed {
    return Err(Failed(TransportFailure))
  }
  let attributes = with_software(attributes, self.software)
  // A usage that requires FINGERPRINT on receipt uses it when sending too:
  // a server mirroring the request's FINGERPRINT would otherwise answer
  // without one, and every answer would be discarded.
  let fingerprint = fingerprint || self.engine.requires_fingerprint()
  self.take_slot(destination)
  defer self.give_back_slot(destination)
  let session = self.session_for(destination, credential)
  // Without an explicit policy, the schedule follows the RTO learned for
  // this server (RFC 8489 §6.2.1).
  let policy = match (policy, self.rto) {
    (Some(policy), _) => policy
    (None, Some(cache)) =>
      @engine.RetransmissionPolicy::from_rto(
        cache.rto_ms(destination, now_ms=@async.now()),
      )
    (None, None) => @engine.default_retransmission_policy
  }
  self.ids.reserve(ids_per_transaction)
  // The transport may have closed while the CSPRNG was being read.
  if self.closed {
    return Err(Failed(TransportFailure))
  }
  let (handle, effects) = match
    @engine.start_transaction(
      self.engine,
      self.ids.source(),
      destination,
      stun_method,
      attributes,
      policy,
      credential,
      reliability=self.reliability,
      fingerprint~,
      session?,
    ) {
    Ok(started) => started
    Err(error) => return Err(StartFailed(error))
  }
  let id = handle.transaction_id()
  let queue : @async.Queue[Outcome] = @async.Queue(kind=Unbounded)
  self.waiters.push((id, queue))
  defer self.abandon(id)
  self.apply(effects, None, Some(id))
  match queue.get() {
    Succeeded(response) => Ok(response)
    Ended(failure) => Err(failure)
  }
}

///|
/// One destination's outstanding-transaction slots: how many are taken, and
/// who is waiting for one, oldest first.
priv struct Slots {
  mut in_use : Int32
  waiting : Array[@async.Queue[Unit]]
}

///|
fn Core::slots_for(
  self : Core,
  destination : @protocol.TransportAddress,
) -> Slots {
  for entry in self.outstanding {
    if entry.0 == destination {
      return entry.1
    }
  }
  let slots = Slots::{ in_use: 0, waiting: [], }
  self.outstanding.push((destination, slots))
  slots
}

///|
/// Waits until a transaction to `destination` may start (RFC 8489 §6.2's
/// outstanding limit) and takes a slot. Waiters are served first come,
/// first served: a freed slot is handed to the oldest one.
async fn Core::take_slot(
  self : Core,
  destination : @protocol.TransportAddress,
) -> Unit {
  guard self.max_outstanding is Some(limit) else { return }
  let slots = self.slots_for(destination)
  if slots.in_use < limit && slots.waiting.is_empty() {
    slots.in_use += 1
    return
  }
  let ticket : @async.Queue[Unit] = @async.Queue(kind=Unbounded)
  slots.waiting.push(ticket)
  let mut granted = false
  defer (if !granted {
    // Cancelled while waiting: leave the line, and pass on a slot that
    // was handed over just before.
    slots.waiting.retain(waiting => !physical_equal(waiting, ticket))
    if (ticket.try_get() catch { _ => None }) is Some(_) {
      self.give_back_slot(destination)
    }
  })
  ticket.get()
  granted = true
}

///|
/// Gives a slot back: to the oldest waiter if there is one (the count does
/// not change), otherwise to the pool.
fn Core::give_back_slot(
  self : Core,
  destination : @protocol.TransportAddress,
) -> Unit {
  guard self.max_outstanding is Some(_) else { return }
  let slots = self.slots_for(destination)
  if slots.waiting.is_empty() {
    slots.in_use -= 1
    if slots.in_use <= 0 {
      self.outstanding.retain(entry => entry.0 != destination)
    }
  } else {
    let next = slots.waiting.remove(0)
    // An unbounded queue never refuses an item.
    let _ = next.try_put(()) catch { _ => false }
  }
}

///|
/// `attributes` plus the configured SOFTWARE, unless the caller already
/// supplies one.
fn with_software(
  attributes : ArrayView[@protocol.AttributeFrame],
  software : @protocol.AttributeFrame?,
) -> ArrayView[@protocol.AttributeFrame] {
  match software {
    Some(frame) if !attributes
      .iter()
      .any(a => a.attribute_type() == @protocol.attribute_software) => {
      let all = attributes.to_owned()
      all.push(frame)
      all[:]
    }
    _ => attributes
  }
}

///|
async fn Core::binding(
  self : Core,
  server : @protocol.TransportAddress,
  policy : @engine.RetransmissionPolicy?,
  credential : @engine.CredentialConfig,
  fingerprint : Bool,
  follow_redirects~ : Bool = false,
  resend_on_server_error~ : Int32 = 0,
) -> Result[BindingResult, BindingFailure] {
  match
    self.request(
      server,
      Binding,
      [],
      policy,
      credential,
      fingerprint,
      follow_redirects~,
      resend_on_server_error~,
    ) {
    Err(failure) => Err(Transaction(failure))
    Ok(response) => {
      let message = response.message
      // XOR-MAPPED-ADDRESS is keyed on the id the response carries, which
      // after a challenge retry is not the transaction's logical id.
      match
        @engine.extract_mapped_address(
          message.header().transaction_id(),
          message,
        ) {
        Ok(mapped_address) => Ok(BindingResult::{ mapped_address, response, })
        Err(error) => Err(MappedAddress(error))
      }
    }
  }
}

///|
async fn Core::indicate(
  self : Core,
  destination : @protocol.TransportAddress,
  stun_method : @protocol.Method,
  attributes : ArrayView[@protocol.AttributeFrame],
  credential : @engine.CredentialConfig,
  fingerprint : Bool,
) -> Result[Unit, @engine.StartTransactionError] {
  let fingerprint = fingerprint || self.engine.requires_fingerprint()
  for attribute in attributes {
    if @engine.is_engine_owned_attribute(attribute.attribute_type()) {
      return Err(ReservedAttribute(attribute.attribute_type()))
    }
  }
  self.ids.reserve(1)
  let built = match credential {
    NoCredential =>
      match
        @engine.send_indication(
          self.ids.source(),
          destination,
          stun_method,
          attributes,
        ) {
        Ok(effects) if fingerprint => with_fingerprint(effects)
        Ok(effects) => Ok(effects)
        Err(error) => Err(EncodeFailed(error))
      }
    ShortTermWithUsername(username, password) =>
      @engine.send_short_term_indication(
        self.ids.source(),
        destination,
        stun_method,
        attributes,
        username,
        password,
        fingerprint~,
      )
    // RFC 8489 §9.2: "the long-term credential mechanism cannot be used to
    // protect indications"; §9.1.2 needs a USERNAME.
    LongTerm(_, _) | ShortTerm(_) =>
      raise InvalidAgentConfig(
        "an indication can only be protected by a short-term credential with a username (RFC 8489 §9.1.2, §9.2)",
      )
  }
  match built {
    Err(error) => Err(error)
    Ok(effects) => {
      for effect in effects {
        if effect is SendDatagram(bytes, to) {
          (self.send)(bytes, to)
        }
      }
      Ok(())
    }
  }
}

///|
/// Appends FINGERPRINT to the datagrams an unsigned indication produced.
fn with_fingerprint(
  effects : Array[@engine.Effect],
) -> Result[Array[@engine.Effect], @engine.StartTransactionError] {
  let result = []
  for effect in effects {
    match effect {
      SendDatagram(bytes, to) =>
        match @protocol.append_fingerprint(bytes[:]) {
          Ok(with_fingerprint) =>
            result.push(@engine.SendDatagram(with_fingerprint, to))
          Err(error) => return Err(FingerprintFailed(error))
        }
      other => result.push(other)
    }
  }
  Ok(result)
}

///|
/// Routes one received message (a datagram, or a frame cut from a stream):
/// - not STUN (no valid STUN header with the magic cookie) → `on_other`;
/// - a request → `on_request`, whose `Respond` goes back the way it came;
/// - an indication or response → the engine.
async fn Core::dispatch_inbound(self : Core, datagram : Datagram) -> Unit {
  match @protocol.decode_header(datagram.data[:]) {
    // RFC 3489 has no FINGERPRINT: an agent requiring one cannot take it.
    // Without a request handler it is just non-STUN traffic (`on_other`).
    Err(_) if self.accept_rfc3489 &&
      !self.engine.requires_fingerprint() &&
      self.handlers.on_request is Some(handler) &&
      @server.is_rfc3489_binding_request(datagram.data[:]) =>
      self.run_handler(() => {
        if handler(datagram) is Respond(response) {
          (self.reply)(response, datagram)
        }
      })
    Err(_) =>
      if self.handlers.on_other is Some(handler) {
        self.run_handler(() => handler(datagram))
      }
    // The usage's FINGERPRINT requirement (§7) covers requests too, which
    // never pass through the engine.
    Ok(_) if self.engine.requires_fingerprint() &&
      !(@protocol.verify_fingerprint(datagram.data[:]) is Ok(_)) => ()
    Ok(header) if header.message_class() == @protocol.Request =>
      if self.handlers.on_request is Some(handler) {
        self.run_handler(() => {
          if handler(datagram) is Respond(response) {
            (self.reply)(response, datagram)
          }
        })
      }
    Ok(_) => {
      let effects = self.engine.handle(MessageReceived(datagram.data))
      let driving = transaction_of(effects)
      if effects.iter().any(effect => effect is SendDatagram(_, _)) {
        // A response can make the engine send (a challenge retry). On a
        // stream that write may block until the peer reads; it must not
        // stop this loop from reading, or both sides can stall.
        let _ = (self.spawn)(() => self.apply(effects, Some(datagram), driving))
      } else {
        self.apply(effects, Some(datagram), driving)
      }
    }
  }
}

///|
/// Runs a user handler in its own task, dropping any error it raises
/// (cancellation is not an error and still propagates). Handlers never run
/// inside the receive loop: one that sends a transaction on this same agent
/// (an ICE triggered check, a TURN server talking upstream) must not stop
/// the loop from reading that transaction's response.
fn Core::run_handler(self : Core, action : async () -> Unit) -> Unit {
  let _ = (self.spawn)(() => action() catch { _ => () })
}

///|
/// The transport is gone (RFC 8489 §6.2.7: a connection failure fails
/// in-progress transactions): fails every waiting transaction with
/// `TransportFailure` and makes new ones fail at once. Synchronous, so it
/// also runs from a `defer` when the receive loop is cancelled.
fn Core::shut_down(self : Core) -> Unit {
  self.closed = true
  let waiting = self.waiters.map(entry => entry.0)
  for id in waiting {
    // The engine's answer is only timer cancellations and the failure
    // itself, which `resolve` covers.
    let _ = self.engine.handle(TransportFailed(id))
    self.resolve(id, Ended(Failed(TransportFailure)))
  }
}

///|
/// The transaction a batch of effects belongs to, for attributing a send
/// failure. A batch from one event concerns at most one transaction.
fn transaction_of(effects : Array[@engine.Effect]) -> @protocol.TransactionId? {
  for effect in effects {
    match effect {
      ScheduleTimer(timer, _) | CancelTimer(timer) =>
        return Some(timer.transaction_id())
      EmitSuccess(id, _) | EmitProtocolError(id, _) | EmitTimeout(id) =>
        return Some(id)
      SendDatagram(_, _) | EmitIndication(_) => ()
    }
  }
  None
}

///|
/// Carries out the engine's effects. `received` is the message that caused
/// them, if any; `driving` is the transaction they belong to, if known, so
/// a failed send can end it (RFC 8489 §6.2.5, §6.2.7).
async fn Core::apply(
  self : Core,
  effects : Array[@engine.Effect],
  received : Datagram?,
  driving : @protocol.TransactionId?,
) -> Unit {
  for effect in effects {
    match effect {
      SendDatagram(bytes, destination) => {
        let failure : TransactionFailure? = try {
          (self.send)(bytes, destination)
          None
        } catch {
          OversizedMessage(size~, limit~) => Some(Oversized(size~, limit~))
          _ => Some(Failed(TransportFailure))
        }
        if failure is None && driving is Some(id) {
          self.note_send(id)
        }
        if failure is Some(failure) && driving is Some(id) {
          // The engine ends the transaction as a transport failure; the
          // caller gets the more precise reason first.
          let effects = self.engine.handle(TransportFailed(id))
          self.resolve(id, Ended(failure))
          self.apply(effects, None, None)
        }
      }
      ScheduleTimer(timer, delay) => {
        // The transaction may have finished while this batch was being
        // carried out (a response arriving during an awaited send).
        if self.engine.transactions().find(timer.transaction_id()) is None {
          continue
        }
        let task = (self.spawn)(() => {
          @async.sleep(delay)
          self.forget_timer(timer)
          let id = timer.transaction_id()
          self.apply(self.engine.handle(TimerFired(timer)), None, Some(id))
        })
        self.timers.push((timer, task))
      }
      CancelTimer(timer) => self.cancel_timer(timer)
      EmitSuccess(id, message) => {
        let (source, local_address) = match received {
          Some(datagram) => (datagram.source, datagram.local_address)
          // The engine only succeeds a transaction on a received response.
          None => (self.local_address, self.local_address)
        }
        self.resolve(
          id,
          Succeeded(Response::{ message, source, local_address, }),
        )
      }
      EmitProtocolError(id, reason) => self.resolve(id, Ended(Failed(reason)))
      EmitTimeout(id) => self.resolve(id, Ended(TimedOut))
      EmitIndication(message) =>
        if self.handlers.on_indication is Some(handler) &&
          received is Some(datagram) {
          self.run_handler(() => handler(message, datagram))
        }
    }
  }
}

///|
fn Core::forget_timer(self : Core, timer : @engine.TimerId) -> Unit {
  self.timers.retain(entry => entry.0 != timer)
}

///|
fn Core::cancel_timer(self : Core, timer : @engine.TimerId) -> Unit {
  for entry in self.timers {
    if entry.0 == timer {
      entry.1.cancel()
    }
  }
  self.forget_timer(timer)
}

///|
/// Cancels every timer of transaction `id`.
fn Core::cancel_timers_of(self : Core, id : @protocol.TransactionId) -> Unit {
  for entry in self.timers {
    if entry.0.transaction_id() == id {
      entry.1.cancel()
    }
  }
  self.timers.retain(entry => entry.0.transaction_id() != id)
}

///|
/// Hands a finished transaction's outcome to its waiting caller, and drops
/// the transaction. The engine keeps finished transactions in its map;
/// a long-running driver must remove them or the map grows without bound.
fn Core::resolve(
  self : Core,
  id : @protocol.TransactionId,
  outcome : Outcome,
) -> Unit {
  for entry in self.waiters {
    if entry.0 == id {
      // An unbounded queue never refuses an item.
      let _ = entry.1.try_put(outcome) catch { _ => false }
    }
  }
  self.waiters.retain(entry => entry.0 != id)
  self.cancel_timers_of(id)
  self.remember_session(id, outcome)
  self.learn_rto(id, outcome)
  self.engine.transactions().remove(id)
}

///|
fn Core::note_send(self : Core, id : @protocol.TransactionId) -> Unit {
  for i, entry in self.send_log {
    if entry.0 == id {
      self.send_log[i] = (id, entry.1, entry.2 + 1)
      return
    }
  }
  self.send_log.push((id, @async.now(), 1))
}

///|
/// Feeds a finished transaction into the server's RTO estimate: the round
/// trip of a success, unless more than one request went out (Karn's
/// algorithm, RFC 8489 §6.2.1); a back-off for a timeout.
fn Core::learn_rto(
  self : Core,
  id : @protocol.TransactionId,
  outcome : Outcome,
) -> Unit {
  let entry = self.send_log.iter().find_first(entry => entry.0 == id)
  self.send_log.retain(entry => entry.0 != id)
  guard self.rto is Some(cache) &&
    entry is Some((_, first_sent, sends)) &&
    self.engine.transactions().find(id) is Some(transaction) else {
    return
  }
  let now = @async.now()
  match outcome {
    Succeeded(_) =>
      cache.record(
        transaction.destination(),
        (now - first_sent).to_int(),
        retransmitted=sends > 1,
        now_ms=now,
      )
    // A whole-transaction timeout is not an RTT sample, and the transaction
    // already backed off across its retransmissions; doubling the cached
    // RTO too would compound over an outage (each later request waiting
    // far longer than Ti).
    Ended(_) => ()
  }
}

///|
/// The RTO the next transaction to `destination` would start with.
fn Core::rto_ms(self : Core, destination : @protocol.TransportAddress) -> Int32 {
  match self.rto {
    Some(cache) => cache.peek_rto_ms(destination, now_ms=@async.now())
    None => @engine.default_initial_rto_ms
  }
}

///|
/// The cached session for `credential` at `destination`, if any.
fn Core::session_for(
  self : Core,
  destination : @protocol.TransportAddress,
  credential : @engine.CredentialConfig,
) -> @engine.LongTermSession? {
  guard credential is LongTerm(username, _) else { return None }
  for entry in self.sessions {
    if entry.0 == destination && entry.1.username() == username {
      return Some(entry.1)
    }
  }
  None
}

///|
/// Keeps the session a long-term transaction ended with: the newest one
/// after a success (a 438 may have replaced the nonce), none after
/// `AuthenticationFailed` (the credentials or the server's state changed,
/// so the next request starts over with a bare first request, §9.2.3.1).
fn Core::remember_session(
  self : Core,
  id : @protocol.TransactionId,
  outcome : Outcome,
) -> Unit {
  guard self.engine.transactions().find(id) is Some(transaction) &&
    transaction.credential is LongTerm(username, _) else {
    return
  }
  let destination = transaction.destination()
  let established = match outcome {
    Succeeded(_) => self.engine.long_term_session(id)
    // Any failure may mean the session no longer matches the server (a
    // restart, a new realm or algorithm policy, a lost nonce) — and an
    // unsigned challenge to a session-signed request is untrusted, so the
    // transaction cannot recover on its own. Drop it: the next request
    // starts over with a bare first request (RFC 8489 §9.2.3.1), at worst
    // one extra round trip.
    Ended(_) => None
  }
  self.sessions.retain(entry => {
    !(entry.0 == destination && entry.1.username() == username)
  })
  if established is Some(session) {
    self.sessions.push((destination, session))
  }
}

///|
/// Cleans up after `request` returns or is cancelled. A transaction that is
/// still waiting is cancelled in the engine.
fn Core::abandon(self : Core, id : @protocol.TransactionId) -> Unit {
  let waiting = self.waiters.iter().any(entry => entry.0 == id)
  if waiting {
    self.waiters.retain(entry => entry.0 != id)
    // Cancelling produces only timer cancellations; no I/O is needed.
    let _ = self.engine.handle(TransactionCancelled(id))
    self.cancel_timers_of(id)
    self.send_log.retain(entry => entry.0 != id)
    self.engine.transactions().remove(id)
  }
}
