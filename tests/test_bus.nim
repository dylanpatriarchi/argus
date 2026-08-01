## Unit tests for the event bus, including the concurrency it exists for.

import std/[unittest, os, tables]
import argus/[types, bus]

proc ev(pid: int): Event =
  initEvent(aProcessStart, initActor(pid, exe = "/usr/bin/bash",
                                     cmdline = @["bash", "-i"]),
            host = "h", raw = {"n": $pid}.toTable)

suite "publishing and draining":

  test "events come back in the order they went in":
    let b = newEventBus()
    for i in 1 .. 5:
      check b.publish(ev(i))
    let got = b.drain()
    check got.len == 5
    for i in 0 ..< 5:
      check got[i].actor.pid == i + 1

  test "draining empties the bus":
    let b = newEventBus()
    discard b.publish(ev(1))
    check b.pending == 1
    discard b.drain()
    check b.pending == 0
    check b.drain().len == 0

  test "a drain limit bounds how much work one detection pass takes":
    let b = newEventBus()
    for i in 1 .. 10:
      discard b.publish(ev(i))
    check b.drain(3).len == 3
    check b.pending == 7

  test "a limit larger than the queue just takes everything":
    let b = newEventBus()
    discard b.publish(ev(1))
    check b.drain(100).len == 1

  test "the payload survives intact":
    let b = newEventBus()
    discard b.publish(ev(42))
    let got = b.drain()[0]
    check got.actor.cmdline == @["bash", "-i"]
    check got.raw["n"] == "42"

suite "backpressure":

  test "publishing past capacity drops rather than blocking":
    # A collector reading kernel telemetry must never wait on rule evaluation.
    let b = newEventBus(capacity = 3)
    for i in 1 .. 5:
      discard b.publish(ev(i))
    check b.pending == 3
    check b.dropped == 2

  test "publish reports the drop to its caller":
    let b = newEventBus(capacity = 1)
    check b.publish(ev(1))
    check not b.publish(ev(2))

  test "the oldest events are kept, so a burst does not erase history":
    let b = newEventBus(capacity = 2)
    for i in 1 .. 5:
      discard b.publish(ev(i))
    let got = b.drain()
    check got[0].actor.pid == 1
    check got[1].actor.pid == 2

  test "space frees up once the engine drains":
    let b = newEventBus(capacity = 2)
    discard b.publish(ev(1))
    discard b.publish(ev(2))
    check not b.publish(ev(3))
    discard b.drain()
    check b.publish(ev(4))

  test "drops are counted, never silent":
    let b = newEventBus(capacity = 1)
    for i in 1 .. 10:
      discard b.publish(ev(i))
    check b.dropped == 9
    check b.published == 1

  test "stats can be reset":
    let b = newEventBus(capacity = 1)
    for i in 1 .. 3: discard b.publish(ev(i))
    b.resetStats()
    check b.dropped == 0
    check b.published == 0

  test "a bus needs a positive capacity":
    expect AssertionDefect:
      discard newEventBus(capacity = 0)

suite "closing":

  test "a closed bus accepts nothing":
    let b = newEventBus()
    b.close()
    check not b.publish(ev(1))
    check b.isClosed

  test "already-queued events survive a close, so shutdown loses nothing":
    let b = newEventBus()
    discard b.publish(ev(1))
    b.close()
    check b.drain().len == 1

  test "a rejected publish after close is counted as a drop":
    let b = newEventBus()
    b.close()
    discard b.publish(ev(1))
    check b.dropped == 1

  test "reopen resumes acceptance":
    let b = newEventBus()
    b.close()
    b.reopen()
    check b.publish(ev(1))

# ---------------------------------------------------------------------------
# Concurrency — the reason the bus exists at all
# ---------------------------------------------------------------------------

type ProducerArgs = tuple[bus: pointer, count: int, base: int]

proc producer(args: ProducerArgs) {.thread.} =
  {.cast(gcsafe).}:
    let b {.cursor.} = fromHandle(args.bus)
    for i in 0 ..< args.count:
      discard b.publish(ev(args.base + i))

suite "concurrent producers":

  test "a producer thread and a draining consumer lose nothing":
    const Count = 20_000
    let b = newEventBus(capacity = Count * 2)
    var t: Thread[ProducerArgs]
    createThread(t, producer, (b.handle, Count, 0))

    var received = 0
    while received < Count:
      received += b.drain().len
    joinThread(t)
    received += b.drain().len

    check received == Count
    check b.dropped == 0

  test "several producer threads interleave safely":
    const PerThread = 5_000
    let b = newEventBus(capacity = PerThread * 8)
    var threads: array[3, Thread[ProducerArgs]]
    for i in 0 .. 2:
      createThread(threads[i], producer, (b.handle, PerThread, i * PerThread))
    for i in 0 .. 2:
      joinThread(threads[i])

    let got = b.drain()
    check got.len == PerThread * 3
    check b.dropped == 0
    # Every event is intact: no torn strings, no lost sequence fields.
    for e in got:
      check e.actor.cmdline == @["bash", "-i"]
      check e.raw["n"] == $e.actor.pid

  test "a full bus under concurrent load drops but never corrupts":
    const Count = 5_000
    let b = newEventBus(capacity = 64)
    var t: Thread[ProducerArgs]
    createThread(t, producer, (b.handle, Count, 0))
    var received = 0
    for _ in 0 ..< 200:
      for e in b.drain():
        check e.raw["n"] == $e.actor.pid
        inc received
    joinThread(t)
    for e in b.drain():
      inc received
    check received + b.dropped == Count
