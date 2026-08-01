## Unit tests for the normalized event model.

import std/[unittest, times, tables]
import argus/types

suite "category / action consistency":

  test "every action maps to exactly one category":
    check categoryOf(aProcessStart) == ecProcess
    check categoryOf(aProcessExit) == ecProcess
    check categoryOf(aFileCreate) == ecFile
    check categoryOf(aFileRename) == ecFile
    check categoryOf(aNetConnect) == ecNetwork
    check categoryOf(aNetAccept) == ecNetwork

  test "initEvent derives the category rather than trusting a caller":
    let ev = initEvent(aFileDelete, initActor(1), fileTarget("/etc/passwd"),
                       host = "h")
    check ev.category == ecFile
    check ev.action == aFileDelete

  test "enums render as their wire names":
    check $ecNetwork == "network"
    check $aProcessStart == "process_start"
    check $tkFile == "file"

suite "actors":

  test "unspecified fields stay explicitly unknown":
    let a = initActor(pid = 42)
    check a.pid == 42
    check a.ppid == UnknownId
    check a.uid == UnknownId
    check a.exe == ""
    check a.cmdline.len == 0

  test "unknown is distinguishable from zero":
    # uid 0 is root, which is very much not "we could not read the uid".
    check initActor(1, uid = 0).uid == 0
    check initActor(1).uid != 0

suite "targets":

  test "a file target carries paths and a rename destination":
    let t = fileTarget("/tmp/a", "/tmp/b")
    check t.kind == tkFile
    check t.path == "/tmp/a"
    check t.newPath == "/tmp/b"

  test "a network target defaults to outbound":
    let t = networkTarget("tcp", "203.0.113.10", 4444)
    check t.kind == tkNetwork
    check t.direction == "outbound"
    check t.remotePort == 4444
    check t.localPort == 0

  test "a process target names the process acted upon":
    let t = processTarget(99, "/usr/bin/gdb")
    check t.kind == tkProcess
    check t.targetPid == 99

  test "the default target is none":
    check noTarget().kind == tkNone
    check initEvent(aProcessExit, initActor(1), host = "h").target.kind == tkNone

suite "timestamps":

  test "sub-millisecond precision is dropped so JSON round-trips exactly":
    let t = initTime(1_754_042_132, 412_987_654)
    check truncateToMillis(t).nanosecond == 412_000_000
    check truncateToMillis(t).toUnix == 1_754_042_132

  test "events are stamped at millisecond precision on construction":
    let ev = initEvent(aProcessStart, initActor(1), host = "h",
                       timestamp = initTime(1_754_042_132, 999_999_999))
    check ev.timestamp.nanosecond == 999_000_000

  test "format and parse are inverses":
    let s = "2026-08-01T10:15:32.412Z"
    check formatTimestamp(parseTimestamp(s)) == s

  test "timestamps are rendered in UTC regardless of the local zone":
    # 1754042132 == 2025-08-01T09:55:32Z; this machine's local zone is not UTC,
    # so a naive implementation would render a shifted wall-clock time.
    check formatTimestamp(initTime(1_754_042_132, 0)) == "2025-08-01T09:55:32.000Z"

  test "a malformed timestamp raises rather than defaulting":
    expect TimeParseError:
      discard parseTimestamp("yesterday")

suite "identity and host defaults":

  test "generated event ids are unique":
    check newEventId() != newEventId()

  test "an explicit id and host win over the defaults":
    let ev = initEvent(aProcessStart, initActor(1), host = "recorded-host",
                       id = "fixed-id")
    check ev.id == "fixed-id"
    check ev.host == "recorded-host"

suite "display helpers":

  test "baseName takes the last POSIX path component":
    check baseName("/usr/bin/bash") == "bash"
    check baseName("bash") == "bash"
    check baseName("/") == ""
    check baseName("") == ""

  test "renderCmdline leaves simple arguments alone":
    check renderCmdline(@["bash", "-i"]) == "bash -i"
    check renderCmdline(@["/usr/bin/curl", "https://example.com/a?b=c"]) ==
      "/usr/bin/curl 'https://example.com/a?b=c'"

  test "renderCmdline quotes arguments that would otherwise be ambiguous":
    check renderCmdline(@["sh", "-c", "echo hi"]) == "sh -c 'echo hi'"
    check renderCmdline(@["x", ""]) == "x ''"
    check renderCmdline(@["it's"]) == """'it'\''s'"""

  test "summary describes each target kind":
    let actor = initActor(4711, exe = "/usr/bin/bash")
    check summary(initEvent(aProcessStart, actor, host = "h")) ==
      "process_start /usr/bin/bash (pid 4711)"
    check summary(initEvent(aFileRename, actor, fileTarget("/a", "/b"), host = "h")) ==
      "file_rename /a -> /b"
    check summary(initEvent(aNetConnect, actor,
                            networkTarget("tcp", "10.0.0.1", 443), host = "h")) ==
      "net_connect tcp 10.0.0.1:443"
    check summary(initEvent(aProcessExit, initActor(1), processTarget(7, "/bin/ls"),
                            host = "h")) == "process_exit pid 7 /bin/ls"

  test "summary tolerates an unreadable executable":
    check summary(initEvent(aProcessStart, initActor(5), host = "h")) ==
      "process_start <unknown> (pid 5)"

suite "raw metadata":

  test "raw keys come back sorted, so output is deterministic":
    let ev = initEvent(aProcessStart, initActor(1), host = "h",
                       raw = {"zulu": "1", "alpha": "2", "mike": "3"}.toTable)
    check ev.sortedRawKeys == @["alpha", "mike", "zulu"]

  test "raw defaults to empty":
    check initEvent(aProcessStart, initActor(1), host = "h").raw.len == 0
