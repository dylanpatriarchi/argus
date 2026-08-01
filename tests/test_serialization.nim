## Unit tests for the JSON wire format.
##
## The wire format is a published contract: sinks emit it, recorded traces are
## written in it, and replay tests read it back. These tests pin it down.

import std/[unittest, json, tables, os, times, strutils, tempfiles]
import argus/[types, alert, serialization]

const TracePath = currentSourcePath().parentDir / "data" / "sample_trace.jsonl"

let ts = parseTimestamp("2026-08-01T10:15:32.412Z")

proc processEvent(): Event =
  initEvent(aProcessStart,
            initActor(4711, ppid = 1240, exe = "/usr/bin/bash",
                      cmdline = @["bash", "-i"], uid = 33, user = "www-data",
                      parentExe = "/usr/sbin/nginx"),
            host = "web-01", timestamp = ts, id = "e1",
            raw = {"source": "netlink"}.toTable)

proc fileEvent(): Event =
  initEvent(aFileRename, initActor(4820, uid = 0, user = "root"),
            fileTarget("/etc/apt/sources.list.dpkg-new", "/etc/apt/sources.list"),
            host = "web-01", timestamp = ts, id = "e2")

proc networkEvent(): Event =
  initEvent(aNetConnect, initActor(4711, exe = "/usr/bin/bash"),
            networkTarget("tcp", "203.0.113.10", 4444, "10.0.2.15", 51234),
            host = "web-01", timestamp = ts, id = "e3")

proc processTargetEvent(): Event =
  initEvent(aProcessExit, initActor(1), processTarget(4711, "/usr/bin/bash"),
            host = "web-01", timestamp = ts, id = "e4")

suite "event round trip":

  test "a process event survives a round trip unchanged":
    let ev = processEvent()
    check parseEvent(toJsonLine(ev)) == ev

  test "a file event survives a round trip unchanged":
    let ev = fileEvent()
    let back = parseEvent(toJsonLine(ev))
    check back == ev
    check back.target.newPath == "/etc/apt/sources.list"

  test "a network event survives a round trip unchanged":
    let ev = networkEvent()
    let back = parseEvent(toJsonLine(ev))
    check back == ev
    check back.target.remotePort == 4444

  test "a process-target event survives a round trip unchanged":
    check parseEvent(toJsonLine(processTargetEvent())) == processTargetEvent()

  test "an event with no target survives a round trip":
    let ev = initEvent(aProcessExit, initActor(1), host = "h", id = "e5")
    check parseEvent(toJsonLine(ev)).target.kind == tkNone

suite "wire format shape":

  test "the top-level keys are the documented ones":
    let n = toJson(processEvent())
    for key in ["id", "timestamp", "host", "category", "action", "actor",
                "target", "raw"]:
      check n.hasKey(key)

  test "enums are serialized as their wire names, not their ordinals":
    let n = toJson(processEvent())
    check n["category"].getStr == "process"
    check n["action"].getStr == "process_start"
    check n["target"]["kind"].getStr == "none"

  test "the timestamp is RFC 3339 in UTC with milliseconds":
    check toJson(processEvent())["timestamp"].getStr == "2026-08-01T10:15:32.412Z"

  test "a target only carries the fields of its own kind":
    let fileTargetJson = toJson(fileEvent())["target"]
    check fileTargetJson.hasKey("path")
    check not fileTargetJson.hasKey("remotePort")
    let netTargetJson = toJson(networkEvent())["target"]
    check netTargetJson.hasKey("remotePort")
    check not netTargetJson.hasKey("path")

  test "output is deterministic regardless of raw-map insertion order":
    var a = initTable[string, string]()
    a["zulu"] = "1"; a["alpha"] = "2"; a["mike"] = "3"
    var b = initTable[string, string]()
    b["mike"] = "3"; b["zulu"] = "1"; b["alpha"] = "2"
    let evA = initEvent(aProcessStart, initActor(1), host = "h", timestamp = ts,
                        id = "same", raw = a)
    let evB = initEvent(aProcessStart, initActor(1), host = "h", timestamp = ts,
                        id = "same", raw = b)
    check toJsonLine(evA) == toJsonLine(evB)

suite "parsing is defensive":

  test "the category is re-derived, so a doctored document cannot lie":
    var n = toJson(processEvent())
    n["category"] = %"network" # inconsistent with action=process_start
    check parseEvent(n).category == ecProcess

  test "an unknown action is rejected":
    var n = toJson(processEvent())
    n["action"] = %"process_teleport"
    expect EventParseError:
      discard parseEvent(n)

  test "a missing action is rejected":
    var n = toJson(processEvent())
    n.delete("action")
    expect EventParseError:
      discard parseEvent(n)

  test "a malformed timestamp is rejected with the expected format in the message":
    var n = toJson(processEvent())
    n["timestamp"] = %"2026-08-01 10:15:32"
    try:
      discard parseEvent(n)
      check false
    except EventParseError as e:
      check "timestamp" in e.msg

  test "invalid JSON is rejected":
    expect EventParseError:
      discard parseEvent("{not json")

  test "a non-object document is rejected":
    expect EventParseError:
      discard parseEvent("[1, 2, 3]")

  test "an unknown target kind is rejected":
    var n = toJson(processEvent())
    n["target"] = %*{"kind": "quantum"}
    expect EventParseError:
      discard parseEvent(n)

  test "missing optional fields fall back to explicit unknowns":
    let ev = parseEvent("""{"timestamp":"2026-08-01T10:15:32.412Z","action":"process_exit"}""")
    check ev.actor.pid == UnknownId
    check ev.actor.uid == UnknownId
    check ev.host == ""
    check ev.target.kind == tkNone

suite "alert round trip":

  test "an alert survives a round trip with its evidence":
    let a = initAlert("ARG-PROC-001", "Shell from web server", sevHigh,
                      @[processEvent(), networkEvent()],
                      description = "A web server spawned a shell.",
                      attack = AttackRef(tactic: "execution", technique: "T1059.004"),
                      timestamp = ts, id = "a1",
                      fields = {"score": "9"}.toTable)
    let back = parseAlert(toJsonLine(a))
    check back == a
    check back.events.len == 2
    check back.attack.technique == "T1059.004"

  test "the ATT&CK URL is derived on output for consumers downstream":
    let a = initAlert("R", "n", sevLow, @[],
                      attack = AttackRef(technique: "T1059.004"))
    check toJson(a)["attack"]["url"].getStr ==
      "https://attack.mitre.org/techniques/T1059/004/"

  test "the rule identity is nested under 'rule' for SIEM field mapping":
    let n = toJson(initAlert("ARG-X", "name here", sevMedium, @[]))
    check n["rule"]["id"].getStr == "ARG-X"
    check n["rule"]["name"].getStr == "name here"

  test "an unknown severity in a stored alert is rejected":
    var n = toJson(initAlert("R", "n", sevLow, @[]))
    n["severity"] = %"apocalyptic"
    expect EventParseError:
      discard parseAlert(n)

suite "traces":

  test "the shipped sample trace loads":
    let events = loadTrace(TracePath)
    check events.len == 10
    check events[0].host == "web-01"
    check events[3].action == aProcessStart
    check events[3].actor.parentExe == "/usr/sbin/nginx"

  test "the sample trace is chronologically ordered":
    let events = loadTrace(TracePath)
    for i in 1 ..< events.len:
      check events[i - 1].timestamp <= events[i].timestamp

  test "comments and blank lines are ignored":
    let content = """
# a comment

{"timestamp":"2026-08-01T10:15:32.412Z","action":"process_exit","id":"x"}

   # an indented comment
"""
    var n = 0
    for _ in parseTrace(content):
      inc n
    check n == 1

  test "a bad line is reported with its line number":
    let content = "# header\n" & toJsonLine(processEvent()) & "\n{oops\n"
    try:
      for _ in parseTrace(content):
        discard
      check false
    except EventParseError as e:
      check "line 3" in e.msg

  test "saving and loading a trace is lossless":
    let dir = createTempDir("argus-test-", "")
    defer: removeDir(dir)
    let path = dir / "trace.jsonl"
    let original = @[processEvent(), fileEvent(), networkEvent()]
    saveTrace(path, original)
    check loadTrace(path) == original
