## Unit tests for the collector interface and the process collector.
##
## The process collector reads a `/proc`-shaped tree whose root is a parameter,
## so these tests drive the real code path against a fixture directory. They
## observe no actual processes on the machine running them.

import std/[unittest, os, times, tables, strutils, options, tempfiles]
import argus/[types, alert, bus, collector, ruleload, engine]
import argus/collectors/[procfs, process]

# ---------------------------------------------------------------------------
# Fixture tree
# ---------------------------------------------------------------------------

proc statLine(pid: int; comm: string; ppid, startTicks: int): string =
  var fields = @[$pid, "(" & comm & ")", "S", $ppid]
  for _ in 5 .. 21: fields.add "0"
  fields.add $startTicks
  fields.add "0"
  fields.join(" ")

proc writeProc(root: string; pid: int; comm: string; ppid: int;
               cmdline: seq[string]; uid = 0; startTicks = 1000) =
  let dir = root / $pid
  createDir(dir)
  writeFile(dir / "stat", statLine(pid, comm, ppid, startTicks) & "\n")
  writeFile(dir / "status",
    "Name:\t" & comm & "\nPPid:\t" & $ppid & "\nUid:\t" & $uid & "\t" & $uid &
    "\t" & $uid & "\t" & $uid & "\n")
  writeFile(dir / "cmdline", cmdline.join("\0") & "\0")

proc removeProc(root: string; pid: int) =
  removeDir(root / $pid)

proc snap(pid, ppid: int; exe: string; ticks = 1000): ProcSnapshot =
  ProcSnapshot(pid: pid, ppid: ppid, uid: 0, exe: exe, comm: exe.extractFilename,
               cmdline: @[exe], startTicks: uint64(ticks))

proc table(snaps: varargs[ProcSnapshot]): OrderedTable[int, ProcSnapshot] =
  result = initOrderedTable[int, ProcSnapshot]()
  for s in snaps:
    result[s.pid] = s

let stamp = parseTimestamp("2026-08-01T10:15:32.412Z")

# ---------------------------------------------------------------------------

suite "the collector interface":

  test "the base collector refuses to pretend it collected anything":
    let c = Collector(name: "abstract")
    expect CollectorError:
      c.start(newEventBus())

  test "the base collector is unavailable and needs nothing":
    let c = Collector(name: "abstract")
    check not c.available
    check c.privileges().len == 0
    check c.describe() == "abstract"

  test "stopping an unstarted collector is harmless":
    Collector(name: "abstract").stop()

suite "collector sets":

  setup:
    let root = createTempDir("argus-proc-", "")
    writeProc(root, 1, "init", 0, @["/sbin/init"])
  teardown:
    removeDir(root)

  test "starting reports every collector it could not start":
    let s = newCollectorSet(Collector(name: "nope"),
                            newProcessCollector(root = root / "absent"))
    let problems = s.startAll(newEventBus())
    check problems.len == 2
    check "nope" in problems[0]

  test "an available collector starts and an unavailable one is reported":
    let good = newProcessCollector(root = root)
    let s = newCollectorSet(good, newProcessCollector(root = root / "absent"))
    let problems = s.startAll(newEventBus())
    check problems.len == 1
    check good.running
    s.stopAll()
    check not good.running

  test "availableCollectors filters":
    let s = newCollectorSet(newProcessCollector(root = root),
                            newProcessCollector(root = root / "absent"))
    check s.availableCollectors().len == 1
    check s.len == 2

  test "stopping tolerates a collector that was never started":
    newCollectorSet(Collector(name: "nope"),
                    newProcessCollector(root = root)).stopAll()

  test "the privilege report says what each collector needs and why":
    let s = newCollectorSet(newProcessCollector(root = root))
    let report = s.privilegeReport()
    check "available" in report
    check "privilege:" in report
    check "for:" in report
    check root in report

  test "an unavailable collector's report says why":
    let s = newCollectorSet(newProcessCollector(root = root / "absent"))
    let report = s.privilegeReport()
    check "unavailable" in report
    check "reason:" in report

suite "process collector availability":

  setup:
    let root = createTempDir("argus-proc-", "")
  teardown:
    removeDir(root)

  test "a tree with processes is available":
    writeProc(root, 1, "init", 0, @["/sbin/init"])
    check newProcessCollector(root = root).available

  test "a missing tree is unavailable, and says so in words a user can act on":
    let c = newProcessCollector(root = root / "absent")
    check not c.available
    check "procfs" in c.unavailableReason()

  test "an empty tree is unavailable and distinguishes itself from a missing one":
    let c = newProcessCollector(root = root)
    check not c.available
    check "no process entries" in c.unavailableReason()

  test "starting an unavailable collector raises rather than collecting nothing":
    expect CollectorError:
      newProcessCollector(root = root / "absent").start(newEventBus())

  test "the declared privileges name the tree and explain the argv[0] fallback":
    let privs = newProcessCollector(root = root).privileges()
    check privs.len == 3
    check privs[0].what.contains(root)
    check not privs[0].optional
    var mentionsArgv0 = false
    for p in privs:
      if "argv[0]" in p.why: mentionsArgv0 = true
    check mentionsArgv0

  test "describe is honest about what polling misses":
    let d = newProcessCollector(root = root,
                                interval = initDuration(milliseconds = 500)).describe()
    check "500ms" in d
    check "misses" in d

suite "diffing two snapshots":

  test "a new pid is a start":
    let events = snapshotEvents(table(snap(1, 0, "/sbin/init")),
                                table(snap(1, 0, "/sbin/init"),
                                      snap(50, 1, "/usr/bin/bash")),
                                "h", stamp)
    check events.len == 1
    check events[0].action == aProcessStart
    check events[0].actor.pid == 50
    check events[0].actor.exe == "/usr/bin/bash"

  test "a vanished pid is an exit":
    let events = snapshotEvents(table(snap(1, 0, "/sbin/init"),
                                      snap(50, 1, "/usr/bin/bash")),
                                table(snap(1, 0, "/sbin/init")),
                                "h", stamp)
    check events.len == 1
    check events[0].action == aProcessExit
    check events[0].actor.pid == 50

  test "an unchanged process produces nothing":
    let t = table(snap(1, 0, "/sbin/init"), snap(50, 1, "/usr/bin/bash"))
    check snapshotEvents(t, t, "h", stamp).len == 0

  test "the parent's executable is filled in, which is what parent rules need":
    let events = snapshotEvents(table(snap(1240, 1, "/usr/sbin/nginx")),
                                table(snap(1240, 1, "/usr/sbin/nginx"),
                                      snap(4711, 1240, "/usr/bin/bash")),
                                "h", stamp)
    check events[0].actor.parentExe == "/usr/sbin/nginx"

  test "an unknown parent leaves parentExe empty rather than guessing":
    let events = snapshotEvents(initOrderedTable[int, ProcSnapshot](),
                                table(snap(4711, 9999, "/usr/bin/bash")),
                                "h", stamp)
    check events[0].actor.parentExe == ""

  test "a reused pid is an exit followed by a start, not a silent substitution":
    # Same pid, different kernel start time: a different process. Treating it
    # as continuous would attribute the new process's actions to a dead one.
    let events = snapshotEvents(table(snap(50, 1, "/usr/bin/bash", ticks = 100)),
                                table(snap(50, 1, "/usr/bin/nc", ticks = 200)),
                                "h", stamp)
    check events.len == 2
    check events[0].action == aProcessExit
    check events[0].actor.exe == "/usr/bin/bash"
    check events[1].action == aProcessStart
    check events[1].actor.exe == "/usr/bin/nc"

  test "a missing start time does not fabricate a pid reuse":
    let events = snapshotEvents(table(snap(50, 1, "/usr/bin/bash", ticks = 0)),
                                table(snap(50, 1, "/usr/bin/nc", ticks = 0)),
                                "h", stamp)
    check events.len == 0

  test "output is deterministic and ordered by pid":
    let events = snapshotEvents(initOrderedTable[int, ProcSnapshot](),
                                table(snap(300, 1, "/c"), snap(100, 1, "/a"),
                                      snap(200, 1, "/b")),
                                "h", stamp)
    check events.len == 3
    check events[0].actor.pid == 100
    check events[1].actor.pid == 200
    check events[2].actor.pid == 300

  test "events are normalized and stamped as asked":
    let events = snapshotEvents(initOrderedTable[int, ProcSnapshot](),
                                table(snap(50, 1, "/usr/bin/bash")), "web-01", stamp)
    check events[0].category == ecProcess
    check events[0].host == "web-01"
    check formatTimestamp(events[0].timestamp) == "2026-08-01T10:15:32.412Z"
    check events[0].raw["source"] == "procfs-poll"
    check events[0].target.kind == tkNone

  test "an exe that came only from argv[0] is flagged as untrustworthy":
    # argv[0] is set by the process itself, so a rule author must be able to
    # tell it apart from a real /proc/<pid>/exe link.
    let events = snapshotEvents(initOrderedTable[int, ProcSnapshot](),
                                table(snap(50, 1, "/usr/bin/bash")), "h", stamp)
    check events[0].raw["exe_source"] == "argv0"

  test "an exe read from the kernel symlink is NOT flagged, even if it equals argv[0]":
    # The two are identical whenever a program is invoked by absolute path.
    # Flagging that case suppressed every rule written to exclude
    # argv[0]-derived paths — silently, which is the worst way to fail.
    var s = snap(50, 1, "/tmp/staged-sleep")
    s.exeFromLink = true
    let events = snapshotEvents(initOrderedTable[int, ProcSnapshot](),
                                table(s), "h", stamp)
    check events[0].actor.exe == events[0].actor.cmdline[0]
    check not events[0].raw.hasKey("exe_source")

suite "polling a tree":

  setup:
    let root = createTempDir("argus-proc-", "")
    writeProc(root, 1, "init", 0, @["/sbin/init"])
    writeProc(root, 1240, "nginx", 1, @["/usr/sbin/nginx"])
    let b = newEventBus()
    let c = newProcessCollector(root = root, host = "web-01")
  teardown:
    removeDir(root)

  test "the first poll establishes a baseline and reports no activity":
    # Otherwise every already-running process would look like it just started.
    check c.pollOnce(b) == 0
    check b.pending == 0

  test "a process appearing after the baseline is a start":
    discard c.pollOnce(b)
    writeProc(root, 4711, "bash", 1240, @["/usr/bin/bash", "-i"], uid = 33)
    check c.pollOnce(b) == 1
    let events = b.drain()
    check events[0].action == aProcessStart
    check events[0].actor.pid == 4711
    check events[0].actor.cmdline == @["/usr/bin/bash", "-i"]
    check events[0].actor.uid == 33
    check events[0].actor.parentExe == "/usr/sbin/nginx"

  test "a process disappearing is an exit":
    discard c.pollOnce(b)
    removeProc(root, 1240)
    check c.pollOnce(b) == 1
    check b.drain()[0].action == aProcessExit

  test "a quiet interval produces nothing":
    discard c.pollOnce(b)
    check c.pollOnce(b) == 0

  test "emitInitial reports what was already running":
    let initial = newProcessCollector(root = root, emitInitial = true, host = "h")
    check initial.pollOnce(b) == 2
    for e in b.drain():
      check e.action == aProcessStart

  test "priming explicitly suppresses the initial burst":
    let primed = newProcessCollector(root = root, emitInitial = true, host = "h")
    primed.primeBaseline()
    check primed.pollOnce(b) == 0

  test "a full bus drops rather than blocking the scan":
    let tiny = newEventBus(capacity = 1)
    discard c.pollOnce(tiny)
    for pid in 5000 .. 5004:
      writeProc(root, pid, "bash", 1, @["/usr/bin/bash"])
    check c.pollOnce(tiny) == 1
    check tiny.dropped == 4

suite "running the collector in its own thread":

  setup:
    let root = createTempDir("argus-proc-", "")
    writeProc(root, 1, "init", 0, @["/sbin/init"])
  teardown:
    removeDir(root)

  test "a started collector picks up a new process without blocking the caller":
    let b = newEventBus()
    let c = newProcessCollector(root = root, host = "web-01",
                                interval = initDuration(milliseconds = 20))
    # Prime before starting, so the baseline cannot race with the fixture
    # appearing and quietly absorb it.
    c.primeBaseline()
    c.start(b)
    check c.running

    writeProc(root, 4711, "bash", 1, @["/usr/bin/bash", "-i"])
    var events: seq[Event]
    for _ in 0 ..< 200: # up to ~2s, far longer than needed
      events.add b.drain()
      if events.len > 0: break
      sleep(10)
    c.stop()
    check not c.running

    check events.len >= 1
    check events[0].action == aProcessStart
    check events[0].actor.pid == 4711

  test "starting twice is a no-op rather than a second thread":
    let b = newEventBus()
    let c = newProcessCollector(root = root,
                                interval = initDuration(milliseconds = 20))
    c.start(b)
    c.start(b)
    c.stop()
    check not c.running

  test "stopping twice is harmless":
    let b = newEventBus()
    let c = newProcessCollector(root = root,
                                interval = initDuration(milliseconds = 20))
    c.start(b)
    c.stop()
    c.stop()

  test "stop returns promptly even with a long poll interval":
    # The loop sleeps in slices so shutdown does not wait out a whole interval.
    let b = newEventBus()
    let c = newProcessCollector(root = root, interval = initDuration(seconds = 30))
    c.start(b)
    let began = getTime()
    c.stop()
    check (getTime() - began).inMilliseconds < 2000

suite "collector into the engine":

  setup:
    let root = createTempDir("argus-proc-", "")
    writeProc(root, 1240, "nginx", 1, @["/usr/sbin/nginx"])
  teardown:
    removeDir(root)

  test "a collected event flows through the bus into a rule and out as an alert":
    let rules = loadRules("""
rules:
  - id: PIPE-1
    name: Shell spawned by a web server
    severity: high
    attack: { tactic: execution, technique: T1059.004 }
    when: { action: process_start }
    match:
      all:
        - { field: actor.exe, op: basename_in, values: [bash] }
        - { field: actor.parentExe, op: basename_in, values: [nginx] }
""", "<test>")

    let b = newEventBus()
    let c = newProcessCollector(root = root, host = "web-01")
    discard c.pollOnce(b) # baseline
    writeProc(root, 4711, "bash", 1240, @["/usr/bin/bash", "-i"], uid = 33)
    discard c.pollOnce(b)

    let alerts = newEngine(rules).processAll(b.drain())
    check alerts.len == 1
    check alerts[0].ruleId == "PIPE-1"
    check alerts[0].severity == sevHigh
    check alerts[0].events[0].actor.pid == 4711
    check alerts[0].host == "web-01"

  test "an unrelated process raises nothing":
    let rules = loadRules("""
rules:
  - id: PIPE-1
    name: n
    severity: high
    when: { action: process_start }
    match: { field: actor.exe, op: basename_in, values: [bash] }
""", "<test>")
    let b = newEventBus()
    let c = newProcessCollector(root = root, host = "h")
    discard c.pollOnce(b)
    writeProc(root, 4712, "vim", 1240, @["/usr/bin/vim"])
    discard c.pollOnce(b)
    check newEngine(rules).processAll(b.drain()).len == 0

suite "resolving user names":

  test "an unresolvable uid yields empty rather than a guess":
    check lookupUser(-1) == ""
    check lookupUser(999_999) == ""

  test "uid 0 resolves on any POSIX host":
    check lookupUser(0).len > 0

  test "repeated lookups are consistent":
    check lookupUser(0) == lookupUser(0)
