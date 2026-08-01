## Argus — the event bus.
##
## A bounded, lock-protected queue between collectors and the detection engine.
## Collectors push; the engine drains.
##
## **Why bounded, and why it drops.** A collector reading kernel telemetry must
## never wait on a rule evaluation. If detection falls behind, the honest
## options are to drop events or to grow without limit until the process is
## killed — and a monitor that OOMs the host it was watching has done more harm
## than the events it missed. So the queue has a ceiling, drops the newest
## event past it, and counts every drop so the loss is reported rather than
## hidden. Silent loss is the one outcome that is not acceptable.

import std/[locks, deques]
import ./types

type
  EventBus* = ref object
    lock: Lock
    queue: Deque[Event]
    capacity: int
    droppedCount: int
    publishedCount: int
    closedFlag: bool

const DefaultCapacity* = 8192

proc newEventBus*(capacity = DefaultCapacity): EventBus =
  ## Create a bus. `capacity` is the maximum number of undrained events.
  doAssert capacity > 0, "an event bus needs a positive capacity"
  result = EventBus(queue: initDeque[Event](), capacity: capacity)
  initLock result.lock

proc publish*(b: EventBus; ev: sink Event): bool {.discardable.} =
  ## Offer an event to the bus. Returns false if it was dropped — because the
  ## queue was full, or because the bus is closed.
  ##
  ## Never blocks beyond the lock itself, which is held only long enough to
  ## push.
  withLock b.lock:
    if b.closedFlag or b.queue.len >= b.capacity:
      inc b.droppedCount
      return false
    b.queue.addLast(ev)
    inc b.publishedCount
    return true

proc drain*(b: EventBus; maxEvents = 0): seq[Event] =
  ## Take events off the bus, oldest first. `maxEvents <= 0` takes everything
  ## currently queued; a positive limit lets a caller bound how much work one
  ## detection pass does.
  withLock b.lock:
    let limit = if maxEvents <= 0: b.queue.len else: min(maxEvents, b.queue.len)
    for _ in 0 ..< limit:
      result.add b.queue.popFirst()

proc pending*(b: EventBus): int =
  ## How many events are waiting.
  withLock b.lock:
    result = b.queue.len

proc dropped*(b: EventBus): int =
  ## How many events were lost to backpressure. Report this; do not hide it.
  withLock b.lock:
    result = b.droppedCount

proc published*(b: EventBus): int =
  withLock b.lock:
    result = b.publishedCount

proc capacityOf*(b: EventBus): int =
  b.capacity

proc close*(b: EventBus) =
  ## Stop accepting events. Already-queued events can still be drained, so a
  ## clean shutdown does not throw away what was already collected.
  withLock b.lock:
    b.closedFlag = true

proc isClosed*(b: EventBus): bool =
  withLock b.lock:
    result = b.closedFlag

proc reopen*(b: EventBus) =
  ## Undo `close`. Only useful in tests and when restarting collection.
  withLock b.lock:
    b.closedFlag = false

proc resetStats*(b: EventBus) =
  withLock b.lock:
    b.droppedCount = 0
    b.publishedCount = 0

# ---------------------------------------------------------------------------
# Crossing a thread boundary
# ---------------------------------------------------------------------------
#
# `createThread` will not accept an argument containing a GC'd reference, so a
# collector thread receives the bus as an opaque pointer and casts it back.
#
# The recovered reference MUST be bound to a `{.cursor.}` variable:
#
#     let b {.cursor.} = fromHandle(args.bus)
#
# A plain `let` would be an owning reference that was never incremented — the
# cast does not touch the refcount — so ORC would decrement it when the thread
# scope ends. That over-decrement frees the bus out from under its real owner
# and corrupts the heap, with the crash landing somewhere unrelated much later.
# A cursor is non-owning and does no refcounting at all, which is exactly
# right: the collector that spawned the thread holds the real reference for as
# long as the thread runs, and every field access goes through the lock.
#
# `fromHandle` is a template rather than a proc so the cast happens directly at
# the binding site, leaving no owning temporary in between.

proc handle*(b: EventBus): pointer =
  ## An opaque handle to pass to a collector thread. The caller must keep the
  ## bus alive for at least as long as that thread runs.
  cast[pointer](b)

template fromHandle*(p: pointer): EventBus =
  ## Recover the bus inside a collector thread. Bind the result to a
  ## `{.cursor.}` variable — see the note above.
  cast[EventBus](p)
