///|
/// Schedules a fresh timer for this transaction, bumping its generation
/// first so that whatever timer was previously outstanding (if any) is
/// immediately superseded.
///
/// The generation is bumped on *every* schedule, not just on
/// completion/cancellation, because a transaction can supersede its own
/// outstanding retransmission timer while staying `Pending` the whole
/// time — most notably a long-term-credential challenge retry
/// (`authenticated_binding.mbt`), which sends a new request and schedules a
/// new timer without ever leaving `Pending`. A `state != Pending` check
/// alone would not catch a stale timer from *before* that retry.
pub fn Transaction::schedule_timer(
  self : Transaction,
  interval : Duration,
) -> Effect {
  self.generation = self.generation + 1
  let timer_id = TimerId::{
    transaction_id: self.transaction_id,
    generation: self.generation,
  }
  self.current_timer = Some(timer_id)
  ScheduleTimer(timer_id, interval)
}

///|
/// Whether `timer_id` was scheduled under this transaction's current
/// generation. A late `Event::TimerFired` carrying a stale generation must
/// be dropped — no effects, no mutation.
pub fn Transaction::is_current_generation(
  self : Transaction,
  timer_id : TimerId,
) -> Bool {
  timer_id.generation == self.generation
}

///|
/// Bumps the generation (invalidating any outstanding timer) and, if a
/// timer is currently tracked, emits the `CancelTimer` effect for it.
///
/// Cancelling the real timer is an optimization only: even if a transport
/// driver cannot cancel it, the generation bump makes the eventual late
/// `TimerFired` a no-op via `is_current_generation`.
pub fn Transaction::cancel_current_timer(self : Transaction) -> Array[Effect] {
  self.generation = self.generation + 1
  match self.current_timer {
    Some(timer_id) => {
      self.current_timer = None
      [CancelTimer(timer_id)]
    }
    None => []
  }
}
