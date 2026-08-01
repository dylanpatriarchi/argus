## Argus — the process collector (Linux).
##
## Polls a `/proc`-shaped tree and turns the difference between consecutive
## snapshots into `process_start` and `process_exit` events.
##
## **Why polling.** The netlink proc connector delivers every fork and exec
## with no gaps, but it needs `CAP_NET_ADMIN` and a good deal of struct
## marshalling. Polling needs no privilege beyond reading `/proc`, is a few
## dozen lines, and is honest about its one real limitation: a process that
## starts and exits between two scans is never seen. For a project whose
## purpose is to teach the pipeline, that trade is the right one — and the
## interface is the same either way, so a netlink collector can be dropped in
## later without the engine noticing. See docs/design.md.
##
## The tree root is a parameter rather than a hard-coded `/proc`, so the exact
## code path that runs in production also runs against a fixture directory in
## the tests.

import std/[os, times, tables, atomics, algorithm]
import ../[types, bus, collector]
import ./procfs

when defined(posix):
  from std/posix import getpwuid, Uid

type
  ProcessCollector* = ref object of Collector
    root*: string           ## the `/proc` tree to read
    interval*: Duration     ## time between scans
    emitInitial*: bool      ## emit a start event for processes already running
    host: string
    previous: OrderedTable[int, ProcSnapshot]
    primed: bool ## whether `previous` is a real baseline rather than "no scan yet"
    busRef: EventBus ## held so the bus cannot be freed while the thread uses it
    stopFlag: Atomic[bool]
    thread: Thread[tuple[collector: pointer, bus: pointer]]
    threaded: bool

const
  DefaultProcRoot* = "/proc"
  DefaultInterval* = initDuration(milliseconds = 750)
  StopCheckSlice = 50 ## ms between stop-flag checks while sleeping

# ---------------------------------------------------------------------------
# uid -> user name
# ---------------------------------------------------------------------------

var userCache {.threadvar.}: Table[int, string]

proc lookupUser*(uid: int): string {.gcsafe, raises: [].} =
  ## Resolve a uid to an account name, cached per thread.
  ##
  ## Read-only: this consults the password database, it does not modify it.
  ## An unresolvable uid yields "" rather than a guess — rules can then tell
  ## "no such account" from "account named 0".
  if uid < 0:
    return ""
  {.cast(gcsafe).}:
    if userCache.len == 0:
      userCache = initTable[int, string]()
    if userCache.hasKey(uid):
      return userCache.getOrDefault(uid, "")
    var name = ""
    when defined(posix):
      try:
        let pw = getpwuid(Uid(uid))
        if pw != nil and pw.pw_name != nil:
          name = $pw.pw_name
      except CatchableError:
        name = ""
    userCache[uid] = name
    name

# ---------------------------------------------------------------------------
# Snapshot diffing — pure, and where the actual detection value lives
# ---------------------------------------------------------------------------

proc toActor(snap: ProcSnapshot; parentExe: string): Actor =
  initActor(pid = snap.pid, ppid = snap.ppid, exe = snap.exe,
            cmdline = snap.cmdline, uid = snap.uid, user = snap.user,
            parentExe = parentExe)

proc processEvent(snap: ProcSnapshot; action: EventAction;
                  parents: OrderedTable[int, ProcSnapshot];
                  host: string; stamp: times.Time): Event =
  var raw = {"source": "procfs-poll"}.toTable
  if snap.comm.len > 0:
    raw["comm"] = snap.comm
  if snap.startTicks > 0:
    raw["start_ticks"] = $snap.startTicks
  if snap.exe.len > 0 and not snap.exeFromLink:
    # argv[0] is controlled by the process itself. When it is all we have, say
    # so, so a rule author is not misled into trusting it as the real path.
    #
    # This reads the flag the reader set rather than comparing `exe` to
    # `cmdline[0]`: those are equal whenever a program is invoked by absolute
    # path, so the comparison flagged perfectly trustworthy paths as
    # attacker-controlled and silently suppressed every rule that excludes
    # them.
    raw["exe_source"] = "argv0"
  initEvent(action = action,
            actor = toActor(snap, exeOf(parents, snap.ppid)),
            host = host, timestamp = stamp, raw = raw)

proc snapshotEvents*(prev, cur: OrderedTable[int, ProcSnapshot];
                     host: string; stamp: times.Time): seq[Event] =
  ## The events implied by moving from one snapshot to the next.
  ##
  ## Pid reuse is handled explicitly: if a pid is present in both scans but its
  ## kernel start time changed, it is not the same process, and pretending
  ## otherwise would attribute a new process's actions to a dead one. That case
  ## emits an exit followed by a start.
  var pids: seq[int]
  for pid in prev.keys:
    pids.add pid
  for pid in cur.keys:
    if not prev.hasKey(pid):
      pids.add pid
  # `prev` and `cur` are already pid-ordered, so a merge keeps the output
  # deterministic without a sort.
  pids.sort(system.cmp)

  for pid in pids:
    let inPrev = prev.hasKey(pid)
    let inCur = cur.hasKey(pid)
    if inPrev and inCur:
      let before = prev[pid]
      let after = cur[pid]
      if before.startTicks != 0 and after.startTicks != 0 and
         before.startTicks != after.startTicks:
        result.add processEvent(before, aProcessExit, prev, host, stamp)
        result.add processEvent(after, aProcessStart, cur, host, stamp)
    elif inCur:
      result.add processEvent(cur[pid], aProcessStart, cur, host, stamp)
    else:
      result.add processEvent(prev[pid], aProcessExit, prev, host, stamp)

# ---------------------------------------------------------------------------
# The collector
# ---------------------------------------------------------------------------

proc newProcessCollector*(root = DefaultProcRoot; interval = DefaultInterval;
                          emitInitial = false; host = ""): ProcessCollector =
  ## Create a process collector.
  ##
  ## `emitInitial` is off by default: emitting a `process_start` for every
  ## process that was already running would bury the events that mean
  ## something under a snapshot of the machine's steady state.
  result = ProcessCollector(
    name: "process", root: root, interval: interval, emitInitial: emitInitial,
    host: if host.len > 0: host else: defaultHost(),
    previous: initOrderedTable[int, ProcSnapshot]())

method available*(c: ProcessCollector): bool =
  dirExists(c.root) and listPids(c.root).len > 0

method unavailableReason*(c: ProcessCollector): string =
  if not dirExists(c.root):
    "no " & c.root & " on this system; the process collector needs a Linux-style procfs"
  else:
    c.root & " exists but contains no process entries"

method privileges*(c: ProcessCollector): seq[Privilege] =
  @[
    privilege("read " & c.root,
              "enumerate running processes and read their pid, ppid and uid"),
    privilege("read " & c.root & "/<pid>/exe (root or CAP_SYS_PTRACE for other users' processes)",
              "resolve the real executable path; without it Argus falls back to argv[0], " &
              "which the process itself controls and can therefore lie about",
              optional = true),
    privilege("read " & c.root & "/<pid>/cmdline",
              "record the command line; may contain personal data, so narrow it in config " &
              "if that matters for your host",
              optional = true),
  ]

method describe*(c: ProcessCollector): string =
  "process — polls " & c.root & " every " &
    $c.interval.inMilliseconds & "ms (misses processes shorter-lived than that)"

proc scan(c: ProcessCollector): OrderedTable[int, ProcSnapshot] =
  scanProcesses(c.root, lookupUser)

proc pollOnce*(c: ProcessCollector; b: EventBus): int {.discardable.} =
  ## Take one scan and publish whatever changed. Returns the number of events
  ## published.
  ##
  ## Public because it is how the tests drive the collector, and how a
  ## single-threaded embedder can drive it without a thread at all.
  let cur = c.scan()
  let stamp = getTime()
  var published = 0
  if not c.primed:
    # The first scan establishes a baseline; it is not a burst of activity.
    # Tracked with a flag rather than by testing whether `previous` is empty,
    # so that a genuinely empty tree is not mistaken for "no scan yet".
    c.primed = true
    if not c.emitInitial:
      c.previous = cur
      return 0
  for ev in snapshotEvents(c.previous, cur, c.host, stamp):
    if b.publish(ev):
      inc published
  c.previous = cur
  published

proc primeBaseline*(c: ProcessCollector) =
  ## Record the currently running processes without emitting anything.
  c.previous = c.scan()
  c.primed = true

proc collectLoop(args: tuple[collector: pointer, bus: pointer]) {.thread.} =
  {.cast(gcsafe).}:
    # Both must be cursors: the casts do not touch the refcount, so an owning
    # binding would be decremented when this scope ends and free objects the
    # main thread still holds. See the note in bus.nim.
    let c {.cursor.} = cast[ProcessCollector](args.collector)
    let b {.cursor.} = fromHandle(args.bus)
    if not c.primed and not c.emitInitial:
      # Take the baseline immediately rather than one interval in, so activity
      # during the first interval is still reported as a change. A baseline the
      # caller already took explicitly wins — otherwise anything that happened
      # between `primeBaseline` and `start` would be silently absorbed into it.
      c.primeBaseline()
    while not c.stopFlag.load():
      # Sleep in slices so `stop` is responsive even with a long interval.
      var remaining = c.interval.inMilliseconds.int
      while remaining > 0 and not c.stopFlag.load():
        let slice = min(StopCheckSlice, remaining)
        sleep(slice)
        remaining -= slice
      if c.stopFlag.load():
        break
      try:
        discard c.pollOnce(b)
      except CatchableError:
        # A scan can fail transiently — /proc entries disappear constantly.
        # Losing one scan is not a reason to stop collecting.
        discard

method start*(c: ProcessCollector; b: EventBus) =
  if c.running:
    return
  if not c.available:
    raise newException(CollectorError, c.name & ": " & c.unavailableReason())
  c.stopFlag.store(false)
  c.busRef = b # keeps the bus alive for the thread, which only holds a cursor
  c.running = true
  c.threaded = true
  createThread(c.thread, collectLoop, (cast[pointer](c), b.handle))

method stop*(c: ProcessCollector) =
  if not c.running:
    return
  c.stopFlag.store(true)
  if c.threaded:
    joinThread(c.thread)
    c.threaded = false
  c.busRef = nil
  c.running = false
