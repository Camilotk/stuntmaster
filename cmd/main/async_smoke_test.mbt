///|
/// Proves `moonbitlang/async`'s native event loop can be started and an
/// async function awaited, ahead of the transport packages (Phase 11+) that
/// will drive real `engine` effects through it. No behavioral code lives
/// here yet — `cmd/main` stays reserved for the future CLI entry point.
async test "async runtime starts and awaits a sleep" {
  let before = @async.now()
  @async.sleep(10)
  let after = @async.now()
  assert_true(after >= before)
}

///|
async test "async runtime awaits a spawned task's result" {
  let result = @async.with_task_group(root => {
    let task = root.spawn(() => {
      @async.sleep(10)
      42
    })
    task.wait()
  })
  assert_eq(result, 42)
}
