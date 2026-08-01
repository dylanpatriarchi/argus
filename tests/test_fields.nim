## Unit tests for field path resolution.

import std/[unittest, tables]
import argus/[types, fields]

let ts = parseTimestamp("2026-08-01T10:15:32.412Z")

proc procEvent(): Event =
  initEvent(aProcessStart,
            initActor(4711, ppid = 1240, exe = "/usr/bin/bash",
                      cmdline = @["bash", "-c", "id"], uid = 33,
                      user = "www-data", parentExe = "/usr/sbin/nginx"),
            host = "web-01", timestamp = ts, id = "e1",
            raw = {"source": "netlink"}.toTable)

proc fileEvent(): Event =
  initEvent(aFileRename, initActor(1, uid = 0),
            fileTarget("/etc/a", "/etc/b"), host = "web-01", timestamp = ts)

proc netEvent(): Event =
  initEvent(aNetListen, initActor(1),
            networkTarget("tcp", "", 0, "0.0.0.0", 80, "listen"),
            host = "web-01", timestamp = ts)

proc connectEvent(): Event =
  initEvent(aNetConnect, initActor(4711),
            networkTarget("tcp", "203.0.113.10", 4444, "10.0.2.15", 51234),
            host = "web-01", timestamp = ts)

proc procTargetEvent(): Event =
  initEvent(aProcessExit, initActor(1), processTarget(4711, "/usr/bin/bash"),
            host = "web-01", timestamp = ts)

suite "top-level fields":

  test "identity and classification resolve as strings":
    let ev = procEvent()
    check $getField(ev, "id") == "e1"
    check $getField(ev, "host") == "web-01"
    check $getField(ev, "category") == "process"
    check $getField(ev, "action") == "process_start"

  test "the timestamp resolves in the wire format":
    check $getField(procEvent(), "timestamp") == "2026-08-01T10:15:32.412Z"

suite "actor fields":

  test "integers resolve as integers, not text":
    let v = getField(procEvent(), "actor.pid")
    check v.kind == fkInt
    check v.num == 4711

  test "strings resolve as strings":
    check getField(procEvent(), "actor.exe").str == "/usr/bin/bash"
    check getField(procEvent(), "actor.parentExe").str == "/usr/sbin/nginx"
    check getField(procEvent(), "actor.user").str == "www-data"

  test "the command line resolves as a list":
    let v = getField(procEvent(), "actor.cmdline")
    check v.kind == fkStringList
    check v.list == @["bash", "-c", "id"]

  test "cmdlineText joins argv for whole-line matching":
    check getField(procEvent(), "actor.cmdlineText").str == "bash -c id"

  test "uid 0 is a value, not an absence":
    let v = getField(fileEvent(), "actor.uid")
    check not v.isAbsent
    check v.num == 0

suite "absence":

  test "an unreadable string field is absent, not empty":
    let ev = initEvent(aProcessStart, initActor(5), host = "h")
    check getField(ev, "actor.exe").isAbsent
    check getField(ev, "actor.user").isAbsent

  test "an unknown integer field is absent":
    let ev = initEvent(aProcessStart, initActor(5), host = "h")
    check getField(ev, "actor.ppid").isAbsent
    check getField(ev, "actor.uid").isAbsent

  test "an empty command line is absent":
    check getField(initEvent(aProcessExit, initActor(1), host = "h"),
                   "actor.cmdline").isAbsent

  test "a field of the wrong target kind is absent":
    # This is what lets rules skip defensive category guards.
    check getField(netEvent(), "target.path").isAbsent
    check getField(fileEvent(), "target.remotePort").isAbsent
    check getField(procEvent(), "target.path").isAbsent
    check getField(fileEvent(), "target.targetPid").isAbsent

  test "an unknown path is absent rather than an error":
    check getField(procEvent(), "actor.exee").isAbsent
    check getField(procEvent(), "nonsense").isAbsent

suite "target fields":

  test "file targets":
    check getField(fileEvent(), "target.path").str == "/etc/a"
    check getField(fileEvent(), "target.newPath").str == "/etc/b"
    check $getField(fileEvent(), "target.kind") == "file"

  test "network targets":
    let ev = netEvent()
    check getField(ev, "target.protocol").str == "tcp"
    check getField(ev, "target.localAddr").str == "0.0.0.0"
    check getField(ev, "target.direction").str == "listen"

  test "port 0 on a listening socket is a value, not an absence":
    # Ports use a different unknown convention from ids; 0 is meaningful.
    let v = getField(netEvent(), "target.remotePort")
    check not v.isAbsent
    check v.num == 0

  test "process targets":
    check getField(procTargetEvent(), "target.targetPid").num == 4711
    check getField(procTargetEvent(), "target.targetExe").str == "/usr/bin/bash"

suite "raw metadata":

  test "a present raw key resolves":
    check getField(procEvent(), "raw.source").str == "netlink"

  test "a missing raw key is absent":
    check getField(procEvent(), "raw.nope").isAbsent

  test "an event with no raw metadata resolves every raw key to absent":
    check getField(fileEvent(), "raw.source").isAbsent

suite "field name validation":

  test "documented paths are accepted":
    for path in KnownFields:
      check isKnownField(path)

  test "any raw key is accepted":
    check isKnownField("raw.source")
    check isKnownField("raw.anything_at_all")

  test "a bare 'raw.' prefix is not a field":
    check not isKnownField("raw.")
    check not isKnownField("raw")

  test "a typo is rejected, so a rule fails to load instead of never firing":
    check not isKnownField("actor.exee")
    check not isKnownField("actor.executable")
    check not isKnownField("")

  test "every documented path actually resolves against some event":
    # Guards against KnownFields and getField drifting apart.
    let events = @[procEvent(), fileEvent(), netEvent(), connectEvent(),
                    procTargetEvent()]
    for path in KnownFields:
      var resolved = false
      for ev in events:
        if not getField(ev, path).isAbsent:
          resolved = true
          break
      check (path, resolved) == (path, true)

suite "join keys":

  test "a key is built from the named fields":
    check joinKey(procEvent(), @["actor.pid"]) == "4711"
    check joinKey(procEvent(), @["actor.pid", "host"]).len > 0

  test "two events agreeing on the join fields produce the same key":
    check joinKey(procEvent(), @["actor.pid", "host"]) ==
          joinKey(procEvent(), @["actor.pid", "host"])

  test "an absent component makes the key empty — no agreement is possible":
    check joinKey(netEvent(), @["actor.pid", "target.path"]) == ""

  test "an empty field list yields an empty key":
    check joinKey(procEvent(), @[]) == ""
