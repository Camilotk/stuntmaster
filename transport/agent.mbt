///|
/// Why a transaction started through `UdpAgent::request` did not succeed.
#derive(Eq, Debug)
pub(all) enum TransactionFailure {
  /// The engine refused to start it (see `@engine.start_transaction`).
  StartFailed(@engine.StartTransactionError)
  /// The engine ended it with an error: an error response, an integrity
  /// violation, a malformed response, a send failure, ...
  Failed(@engine.ProtocolErrorReason)
  /// No usable response before the retransmission policy ran out (RFC 8489
  /// §6.2.1).
  TimedOut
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
/// A STUN agent on one UDP socket: client transactions, a server request
/// handler and non-STUN pass-through all share the socket, as ICE (checks
/// sent and answered on one socket) and TURN (ChannelData beside STUN)
/// require.
///
/// It drives the pure `@engine.Engine`: received datagrams and fired timers
/// become `Event`s, and the `Effect`s it returns become socket sends, timers
/// and completed transactions. All I/O, time and randomness live here.
///
/// Created only by `with_udp_agent`, which scopes its socket and background
/// tasks.
pub struct UdpAgent {
  priv socket : @socket.UdpServer
  priv local_address : @protocol.TransportAddress
  priv engine : @engine.Engine
  priv ids : SecureIdPool
  priv spawn : (async () -> Unit) -> @async.Task[Unit]
  priv timers : Array[(@engine.TimerId, @async.Task[Unit])]
  priv waiters : Array[(@protocol.TransactionId, @async.Queue[Outcome])]
  priv on_request : (async (Datagram) -> @server.ServerOutcome)?
  priv on_indication : (async (@protocol.Message, Datagram) -> Unit)?
  priv on_other : (async (Datagram) -> Unit)?
}

///|
/// Binds a UDP socket to `local_address` and runs `f` with an agent on it. The
/// receive loop and retransmission timers run in the background until `f`
/// returns; then they are cancelled and the socket is closed.
///
/// Inbound datagrams are dispatched by kind:
/// - not STUN (no valid STUN header with the magic cookie) → `on_other`,
///   so another protocol can share the socket (TURN ChannelData, ...);
/// - a STUN request → `on_request`. A `Respond` outcome is sent back to the
///   request's source on this socket (RFC 8489 §6.3.13). Without a handler,
///   requests are dropped;
/// - a STUN indication → validated by the engine, then `on_indication`;
/// - a STUN response → the engine. A response matching no transaction
///   started on this agent is dropped.
///
/// An error a handler raises is dropped with the datagram that caused it,
/// so one bad datagram cannot stop the agent. Cancellation still propagates.
///
/// `additional_known_attributes` declares the usage's comprehension-required
/// attributes, as for `@engine.Engine::new`. An IPv6 `local_address` is bound
/// IPv6-only, so IPv4 peers are never reported as v4-mapped IPv6 addresses.
pub async fn[X] with_udp_agent(
  local_address : @protocol.TransportAddress,
  f : async (UdpAgent) -> X,
  on_request? : async (Datagram) -> @server.ServerOutcome,
  on_indication? : async (@protocol.Message, Datagram) -> Unit,
  on_other? : async (Datagram) -> Unit,
  additional_known_attributes? : ArrayView[UInt32],
) -> X {
  let socket = @socket.UdpServer(
    to_socket_addr(local_address),
    dual_stack=false,
  )
  @async.with_task_group(group => {
    group.add_defer(() => socket.close())
    let agent = UdpAgent::{
      socket,
      local_address: from_socket_addr(socket.addr),
      engine: @engine.Engine::new(additional_known_attributes?),
      ids: SecureIdPool::new(),
      spawn: task => group.spawn(task, no_wait=true, allow_failure=true),
      timers: [],
      waiters: [],
      on_request,
      on_indication,
      on_other,
    }
    group.spawn_bg(() => agent.receive_loop(), no_wait=true)
    f(agent)
  })
}

///|
/// The address the socket is bound to, with the port the OS chose when
/// `local_address` asked for port 0.
pub fn UdpAgent::local_address(self : UdpAgent) -> @protocol.TransportAddress {
  self.local_address
}

///|
/// Runs one client transaction of any method (RFC 8489 §6.2.1 over UDP) and
/// waits for its outcome. Credentials, challenge retries with fresh
/// transaction ids, FINGERPRINT and retransmissions are the engine's (see
/// `@engine.start_transaction`); transaction ids come from the OS CSPRNG.
///
/// If the caller is cancelled while waiting, the transaction is cancelled
/// with it.
pub async fn UdpAgent::request(
  self : UdpAgent,
  destination : @protocol.TransportAddress,
  stun_method : @protocol.Method,
  attributes : ArrayView[@protocol.AttributeFrame],
  policy~ : @engine.RetransmissionPolicy = @engine.default_retransmission_policy,
  credential~ : @engine.CredentialConfig = NoCredential,
  fingerprint~ : Bool = false,
) -> Result[Response, TransactionFailure] {
  self.ids.reserve(ids_per_transaction)
  let (handle, effects) = match
    @engine.start_transaction(
      self.engine,
      self.ids.source(),
      destination,
      stun_method,
      attributes,
      policy,
      credential,
      reliability=Unreliable,
      fingerprint~,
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
/// A Binding transaction that succeeded, with its decoded
/// XOR-MAPPED-ADDRESS (or MAPPED-ADDRESS).
#derive(Debug)
pub struct BindingResult {
  mapped_address : @protocol.TransportAddress
  response : Response
}

///|
/// The server-reflexive transport address the server saw.
pub fn BindingResult::mapped_address(
  self : BindingResult,
) -> @protocol.TransportAddress {
  self.mapped_address
}

///|
pub fn BindingResult::response(self : BindingResult) -> Response {
  self.response
}

///|
/// Why a Binding transaction yielded no mapped address.
#derive(Eq, Debug)
pub(all) enum BindingFailure {
  Transaction(TransactionFailure)
  /// The success response carried no usable mapped address.
  MappedAddress(@engine.MappedAddressError)
}

///|
/// Runs a Binding transaction against `server` and decodes the mapped
/// address from the response.
pub async fn UdpAgent::binding(
  self : UdpAgent,
  server : @protocol.TransportAddress,
  policy~ : @engine.RetransmissionPolicy = @engine.default_retransmission_policy,
  credential~ : @engine.CredentialConfig = NoCredential,
  fingerprint~ : Bool = false,
) -> Result[BindingResult, BindingFailure] {
  match self.request(server, Binding, [], policy~, credential~, fingerprint~) {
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
/// One call that discovers this host's server-reflexive address: binds an
/// ephemeral UDP socket of `server`'s address family, runs one Binding
/// transaction and closes the socket. Raises only if the socket cannot be
/// opened.
pub async fn query_mapped_address(
  server : @protocol.TransportAddress,
  policy~ : @engine.RetransmissionPolicy = @engine.default_retransmission_policy,
  credential~ : @engine.CredentialConfig = NoCredential,
  fingerprint~ : Bool = false,
) -> Result[@protocol.TransportAddress, BindingFailure] {
  let wildcard : @protocol.IpAddress = match server.ip() {
    Ipv4(_) =>
      Ipv4(@protocol.Ipv4Address::from_bytes(b"\x00\x00\x00\x00").unwrap())
    Ipv6(_) =>
      Ipv6(@protocol.Ipv6Address::from_bytes(Bytes::make(16, 0)).unwrap())
  }
  let local_address = @protocol.TransportAddress::new(
    wildcard,
    @protocol.Port::new(0).unwrap(),
  )
  with_udp_agent(local_address, agent => {
    agent
    .binding(server, policy~, credential~, fingerprint~)
    .map(result => result.mapped_address)
  })
}

///|
/// Sends one indication (RFC 8489 §6.2: never retransmitted, no response).
/// Raises if the datagram cannot be sent.
pub async fn UdpAgent::indicate(
  self : UdpAgent,
  destination : @protocol.TransportAddress,
  stun_method : @protocol.Method,
  attributes : ArrayView[@protocol.AttributeFrame],
) -> Result[Unit, @protocol.EncodeError] {
  self.ids.reserve(1)
  match
    @engine.send_indication(
      self.ids.source(),
      destination,
      stun_method,
      attributes,
    ) {
    Err(error) => Err(error)
    Ok(effects) => {
      for effect in effects {
        if effect is SendDatagram(bytes, to) {
          self.socket.sendto(bytes, to_socket_addr(to))
        }
      }
      Ok(())
    }
  }
}

///|
/// Sends bytes as they are, for traffic that shares the socket with STUN
/// (TURN ChannelData, application data, ...). Raises if the datagram cannot
/// be sent.
pub async fn UdpAgent::send_raw(
  self : UdpAgent,
  data : Bytes,
  destination : @protocol.TransportAddress,
) -> Unit {
  self.socket.sendto(data, to_socket_addr(destination))
}

///|
/// A request handler that answers Binding requests with
/// `@server.process_binding_request` (no authentication).
pub fn binding_responder(
  config : @server.ServerConfig,
) -> async (Datagram) -> @server.ServerOutcome {
  fn(datagram) {
    @server.process_binding_request(datagram.data[:], datagram.source, config)
  }
}

///|
/// The largest UDP payload: 65 535 − the 8-byte UDP header. (IPv4's own
/// header caps it at 65 507 there; IPv6's does not count against it.)
let max_udp_payload : Int32 = 65527

///|
/// Pause after a failed receive, so an error that recurs on every read
/// cannot spin the receive loop and starve the agent's other tasks.
let receive_error_backoff_ms : Int32 = 10

///|
async fn UdpAgent::receive_loop(self : UdpAgent) -> Unit {
  let buffer = FixedArray::make(max_udp_payload, b'\x00')
  while true {
    // A transient socket error (e.g. an ICMP error reported on the next
    // read) concerns one earlier datagram; keep serving the socket.
    let (length, from) = self.socket.recvfrom(buffer) catch {
      _ => {
        @async.sleep(receive_error_backoff_ms)
        continue
      }
    }
    let source = from_socket_addr(from) catch { _ => continue }
    let datagram = Datagram::{
      data: Bytes::from_array(buffer[0:length]),
      source,
      local_address: self.local_address,
      protocol: Udp,
      reply_to: from,
    }
    self.dispatch_inbound(datagram)
  }
}

///|
async fn UdpAgent::dispatch_inbound(
  self : UdpAgent,
  datagram : Datagram,
) -> Unit {
  match @protocol.decode_header(datagram.data[:]) {
    Err(_) =>
      if self.on_other is Some(handler) {
        self.run_handler(() => handler(datagram))
      }
    Ok(header) if header.message_class() == @protocol.Request =>
      if self.on_request is Some(handler) {
        self.run_handler(() => {
          if handler(datagram) is Respond(response) {
            self.socket.sendto(response, datagram.reply_to)
          }
        })
      }
    Ok(_) => {
      let effects = self.engine.handle(MessageReceived(datagram.data))
      self.apply(effects, Some(datagram), transaction_of(effects))
    }
  }
}

///|
/// Runs a user handler in its own task, dropping any error it raises
/// (cancellation is not an error and still propagates). Handlers never run
/// inside the receive loop: one that sends a transaction on this same agent
/// (an ICE triggered check, a TURN server talking upstream) must not stop
/// the loop from reading that transaction's response.
fn UdpAgent::run_handler(self : UdpAgent, action : async () -> Unit) -> Unit {
  let _ = (self.spawn)(() => action() catch { _ => () })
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
/// Carries out the engine's effects. `received` is the datagram that caused
/// them, if any; `driving` is the transaction they belong to, if known, so
/// a failed send can end it (RFC 8489 §6.2.5).
async fn UdpAgent::apply(
  self : UdpAgent,
  effects : Array[@engine.Effect],
  received : Datagram?,
  driving : @protocol.TransactionId?,
) -> Unit {
  for effect in effects {
    match effect {
      SendDatagram(bytes, destination) => {
        let sent = try {
          self.socket.sendto(bytes, to_socket_addr(destination))
          true
        } catch {
          _ => false
        }
        if !sent && driving is Some(id) {
          self.apply(self.engine.handle(TransportFailed(id)), None, None)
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
        if self.on_indication is Some(handler) && received is Some(datagram) {
          self.run_handler(() => handler(message, datagram))
        }
    }
  }
}

///|
fn UdpAgent::forget_timer(self : UdpAgent, timer : @engine.TimerId) -> Unit {
  self.timers.retain(entry => entry.0 != timer)
}

///|
fn UdpAgent::cancel_timer(self : UdpAgent, timer : @engine.TimerId) -> Unit {
  for entry in self.timers {
    if entry.0 == timer {
      entry.1.cancel()
    }
  }
  self.forget_timer(timer)
}

///|
/// Cancels every timer of transaction `id`.
fn UdpAgent::cancel_timers_of(
  self : UdpAgent,
  id : @protocol.TransactionId,
) -> Unit {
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
/// a long-running agent must remove them or the map grows without bound.
fn UdpAgent::resolve(
  self : UdpAgent,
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
  self.engine.transactions().remove(id)
}

///|
/// Cleans up after `request` returns or is cancelled. A transaction that is
/// still waiting is cancelled in the engine.
fn UdpAgent::abandon(self : UdpAgent, id : @protocol.TransactionId) -> Unit {
  let waiting = self.waiters.iter().any(entry => entry.0 == id)
  if waiting {
    self.waiters.retain(entry => entry.0 != id)
    // Cancelling produces only timer cancellations; no I/O is needed.
    let _ = self.engine.handle(TransactionCancelled(id))
    self.cancel_timers_of(id)
    self.engine.transactions().remove(id)
  }
}
