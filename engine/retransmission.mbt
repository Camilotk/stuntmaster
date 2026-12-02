///|
/// RFC 8489 §6.2.1-style retransmission schedule. Fully configurable so
/// callers can override it (e.g. for faster tests), but the default follows
/// the RFC's own recommended constants.
///
/// `max_retransmits` is the number of retransmissions *after* the initial
/// send (RFC's `Rc - 1`, i.e. `Rc` total requests transmitted).
/// `final_timeout_ms` is the quiet period after the last retransmission
/// before giving up (RFC's `Rm * RTO`).
#derive(Eq, @debug.Debug)
pub struct RetransmissionPolicy {
  initial_interval_ms : Duration
  max_retransmits : Int32
  final_timeout_ms : Duration
}

///|
pub fn RetransmissionPolicy::new(
  initial_interval_ms : Duration,
  max_retransmits : Int32,
  final_timeout_ms : Duration,
) -> RetransmissionPolicy {
  RetransmissionPolicy::{
    initial_interval_ms,
    max_retransmits,
    final_timeout_ms,
  }
}

///|
/// RFC 8489 defaults: RTO = 500ms, Rc = 7 total requests (six
/// retransmissions after the initial send, doubling: 500, 1000, 2000, 4000,
/// 8000, 16000ms), then Rm * RTO = 8000ms of silence before timing out.
/// Total worst-case duration: 39.5s, matching the RFC's own example.
pub let default_retransmission_policy : RetransmissionPolicy = RetransmissionPolicy::{
  initial_interval_ms: 500,
  max_retransmits: 6,
  final_timeout_ms: 8000,
}

///|
/// RFC 8489 §6.2.2: over a reliable transport (TCP, TLS-over-TCP) the client
/// sends the request once — retransmission is the transport's job — and
/// fails the transaction if no response arrives within Ti = 39.5s.
pub let reliable_transport_policy : RetransmissionPolicy = RetransmissionPolicy::{
  initial_interval_ms: 39500,
  max_retransmits: 0,
  final_timeout_ms: 39500,
}

///|
/// The wait to schedule after the `sends_so_far`-th transmission
/// (`sends_so_far = 0` immediately after the initial send). Doubles the
/// initial interval for each retransmission budget still available, then
/// switches to the fixed final quiet period once the budget is exhausted.
fn RetransmissionPolicy::wait_after(
  self : RetransmissionPolicy,
  sends_so_far : Int32,
) -> Duration {
  if sends_so_far >= self.max_retransmits {
    self.final_timeout_ms
  } else {
    let mut interval = self.initial_interval_ms
    for _i = 0; _i < sends_so_far; _i = _i + 1 {
      // Stop doubling once another doubling could overflow `Int`; a
      // caller-supplied policy with an unusually large `max_retransmits`
      // then just waits at this (still enormous) interval instead of
      // wrapping to a garbage/negative duration.
      if interval > 1073741823 {
        break
      }
      interval = interval * 2
    }
    interval
  }
}

///|
/// Sends the initial datagram for a freshly inserted transaction and
/// schedules its first retransmission timer.
pub fn start_transmission(transaction : Transaction) -> Array[Effect] {
  let interval = transaction.policy.wait_after(0)
  [
    SendDatagram(transaction.request, transaction.destination),
    transaction.schedule_timer(interval),
  ]
}

///|
/// Reacts to a timer firing for `timer_id`. No-ops (no effects, no
/// mutation) when the transaction is unknown, already finished, or the
/// timer is stale (see `timer_guard.mbt`'s generation guard). Otherwise either
/// retransmits and reschedules, or — once the retransmission budget is
/// exhausted — emits the timeout and transitions the transaction to
/// `Failed`.
fn Engine::handle_timer_fired(
  self : Engine,
  timer_id : TimerId,
) -> Array[Effect] {
  match self.transactions.find(timer_id.transaction_id()) {
    None => []
    Some(transaction) =>
      if transaction.state != Pending {
        []
      } else if !transaction.is_current_generation(timer_id) {
        []
      } else if transaction.retransmit_count >=
        transaction.policy.max_retransmits {
        transaction.state = Failed
        // RFC 8489 §9.1.4/§9.2.5: "If all the responses received are
        // discarded, then instead of signaling a timeout ... signal that
        // the integrity protection was violated." Any accepted response
        // completes, fails or restarts the attempt, so reaching the timeout
        // with a discarded one on record means every response this attempt
        // received was discarded. (Responses the §9.2.5 ignore rules drop
        // count as never received, so they do not set the flag.)
        if transaction.authentication_rejection_seen {
          // An unsigned 401 rejected the credentials and nothing better
          // arrived (see `maybe_retry_challenge`).
          [EmitProtocolError(transaction.transaction_id, AuthenticationFailed)]
        } else if transaction.integrity_failure_seen {
          [EmitProtocolError(transaction.transaction_id, IntegrityViolation)]
        } else {
          [EmitTimeout(transaction.transaction_id)]
        }
      } else {
        transaction.retransmit_count = transaction.retransmit_count + 1
        let interval = transaction.policy.wait_after(
          transaction.retransmit_count,
        )
        [
          SendDatagram(transaction.request, transaction.destination),
          transaction.schedule_timer(interval),
        ]
      }
  }
}
