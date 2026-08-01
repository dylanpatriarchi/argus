## Unit tests for the alert sinks.

import std/[unittest, os, tables, strutils, tempfiles]
import argus/[types, alert, serialization, sink, sinks]

let ts = parseTimestamp("2026-08-01T10:15:32.412Z")

proc shellEvent(): Event =
  initEvent(aProcessStart,
            initActor(4711, ppid = 1240, exe = "/usr/bin/bash",
                      cmdline = @["bash", "-i"], uid = 33, user = "www-data",
                      parentExe = "/usr/sbin/nginx"),
            host = "web-01", timestamp = ts, id = "e1")

proc alertOf(severity: Severity; ruleId = "ARG-TEST-001"): Alert =
  initAlert(ruleId, "Test rule", severity, @[shellEvent()],
            host = "web-01", timestamp = ts, id = "a-" & ruleId)

type FailingSink = ref object of Sink
method emit(s: FailingSink; a: Alert) =
  raise newException(IOError, "disk on fire")

suite "the sink interface":

  test "the base sink refuses to pretend it delivered anything":
    let s = Sink(name: "abstract")
    expect CatchableError:
      s.emit(alertOf(sevHigh))

  test "closing the base sink is a no-op, not an error":
    Sink(name: "abstract").close()

suite "memory sink":

  test "it captures alerts in order":
    let s = newMemorySink()
    s.submit(alertOf(sevLow, "R1"))
    s.submit(alertOf(sevHigh, "R2"))
    check s.len == 2
    check s.ruleIds == @["R1", "R2"]

  test "clear empties it":
    let s = newMemorySink()
    s.submit(alertOf(sevLow))
    s.clear()
    check s.len == 0

suite "severity floor":

  test "alerts below the floor are dropped":
    let s = newMemorySink(minSeverity = sevHigh)
    for sev in [sevInfo, sevLow, sevMedium, sevHigh, sevCritical]:
      s.submit(alertOf(sev, "R-" & $sev))
    check s.ruleIds == @["R-high", "R-critical"]

  test "the default floor lets everything through":
    let s = newMemorySink()
    s.submit(alertOf(sevInfo))
    check s.len == 1

  test "emit bypasses the floor — submit is the filtering entry point":
    let s = newMemorySink(minSeverity = sevCritical)
    s.emit(alertOf(sevInfo))
    check s.len == 1

suite "sink groups":

  test "an alert fans out to every sink":
    let a = newMemorySink()
    let b = newMemorySink()
    let g = newSinkGroup(a, b)
    g.submit(alertOf(sevHigh))
    check a.len == 1
    check b.len == 1

  test "each sink keeps its own severity floor":
    let noisy = newMemorySink(minSeverity = sevInfo)
    let quiet = newMemorySink(minSeverity = sevCritical)
    newSinkGroup(noisy, quiet).submit(alertOf(sevMedium))
    check noisy.len == 1
    check quiet.len == 0

  test "one failing sink does not silence the others":
    # A full disk on the file sink must not cost you the console alert.
    let survivor = newMemorySink()
    let g = newSinkGroup(FailingSink(name: "broken"), survivor)
    expect SinkError:
      g.submit(alertOf(sevHigh))
    check survivor.len == 1

  test "the raised error names every sink that failed":
    let g = newSinkGroup(FailingSink(name: "broken-a"),
                         FailingSink(name: "broken-b"))
    try:
      g.submit(alertOf(sevHigh))
      check false
    except SinkError as e:
      check "broken-a" in e.msg
      check "broken-b" in e.msg
      check "disk on fire" in e.msg

  test "closing a group tolerates an individual sink failing":
    let survivor = newMemorySink()
    newSinkGroup(FailingSink(name: "broken"), survivor).close()

  test "sinks can be added after construction":
    let g = newSinkGroup()
    let s = newMemorySink()
    g.add s
    g.submit(alertOf(sevHigh))
    check s.len == 1

suite "json sink":

  setup:
    let dir = createTempDir("argus-test-", "")
  teardown:
    removeDir(dir)

  test "it writes one parseable JSON object per line":
    let path = dir / "alerts.jsonl"
    let s = newJsonFileSink(path)
    s.submit(alertOf(sevHigh, "R1"))
    s.submit(alertOf(sevCritical, "R2"))
    s.close()
    let lines = readFile(path).strip().splitLines()
    check lines.len == 2
    check parseAlert(lines[0]).ruleId == "R1"
    check parseAlert(lines[1]).ruleId == "R2"

  test "an alert survives the file round trip with its evidence":
    let path = dir / "alerts.jsonl"
    let original = alertOf(sevHigh)
    let s = newJsonFileSink(path)
    s.submit(original)
    s.close()
    check parseAlert(readFile(path).strip()) == original

  test "it appends by default, so a restart does not discard history":
    let path = dir / "alerts.jsonl"
    var s = newJsonFileSink(path)
    s.submit(alertOf(sevHigh, "R1"))
    s.close()
    s = newJsonFileSink(path)
    s.submit(alertOf(sevHigh, "R2"))
    s.close()
    check readFile(path).strip().splitLines().len == 2

  test "append can be turned off to start a fresh file":
    let path = dir / "alerts.jsonl"
    var s = newJsonFileSink(path)
    s.submit(alertOf(sevHigh, "R1"))
    s.close()
    s = newJsonFileSink(path, append = false)
    s.submit(alertOf(sevHigh, "R2"))
    s.close()
    let lines = readFile(path).strip().splitLines()
    check lines.len == 1
    check parseAlert(lines[0]).ruleId == "R2"

  test "missing parent directories are created":
    let path = dir / "nested" / "deeper" / "alerts.jsonl"
    let s = newJsonFileSink(path)
    s.submit(alertOf(sevHigh))
    s.close()
    check fileExists(path)

  test "writing to a closed sink raises rather than silently dropping":
    let s = newJsonFileSink(dir / "alerts.jsonl")
    s.close()
    expect IOError:
      s.submit(alertOf(sevHigh))

  test "closing twice is harmless":
    let s = newJsonFileSink(dir / "alerts.jsonl")
    s.close()
    s.close()

  test "an unopenable destination fails at construction, not at first alert":
    expect CatchableError:
      # The path names a directory, which cannot be opened as a file.
      discard newJsonFileSink(dir)

suite "console rendering":

  test "a minimal alert renders to exactly the expected text":
    let a = initAlert("R-1", "A rule name", sevLow, @[], host = "web-01",
                      timestamp = ts, id = "a1")
    check render(a) ==
      "[LOW] R-1  A rule name\n" &
      "    when   2026-08-01T10:15:32.412Z  host   web-01\n"

  test "severity is upper-cased and leads the line":
    check render(alertOf(sevCritical)).startsWith("[CRITICAL] ")
    check render(alertOf(sevInfo)).startsWith("[INFO] ")

  test "the ATT&CK technique, tactic and URL are all shown":
    let a = initAlert("R", "n", sevHigh, @[], host = "h", timestamp = ts,
                      attack = AttackRef(tactic: "execution", technique: "T1059.004"))
    let text = render(a)
    check "T1059.004" in text
    check "execution" in text
    check "https://attack.mitre.org/techniques/T1059/004/" in text

  test "an unmapped rule shows no attack line at all":
    let a = initAlert("R", "n", sevHigh, @[], host = "h", timestamp = ts)
    check "attack" notin render(a)

  test "a folded description is reflowed instead of inheriting YAML wrapping":
    let a = initAlert("R", "n", sevHigh, @[], host = "h", timestamp = ts,
                      description = "first line\n  second line\n\n  third line")
    let text = render(a)
    check "first line second line third line" in text

  test "evidence shows the actor, its parent and its command line":
    let text = render(alertOf(sevHigh))
    check "evidence" in text
    check "process_start /usr/bin/bash (pid 4711)" in text
    check "cmdline bash -i" in text
    check "/usr/sbin/nginx (pid 1240)" in text
    check "www-data (uid 33)" in text

  test "context fields are shown and sorted":
    let a = initAlert("R", "n", sevHigh, @[], host = "h", timestamp = ts,
                      fields = {"zeta": "last", "alpha": "first"}.toTable)
    let text = render(a)
    check text.find("alpha") < text.find("zeta")

  test "long evidence is truncated with an honest count":
    var events: seq[Event]
    for i in 0 .. 9:
      events.add shellEvent()
    let a = initAlert("R", "n", sevHigh, events, host = "h", timestamp = ts)
    check "… and 8 more event(s)" in render(a, maxEvents = 2)

  test "truncation can be disabled":
    var events: seq[Event]
    for i in 0 .. 9:
      events.add shellEvent()
    let a = initAlert("R", "n", sevHigh, events, host = "h", timestamp = ts)
    check "more event(s)" notin render(a, maxEvents = 0)

  test "rendering without color emits no escape sequences":
    check "\e[" notin render(alertOf(sevCritical))

  test "rendering with color emits them":
    check "\e[" in render(alertOf(sevCritical), color = true)

  test "a console sink writing to a file gets no color":
    # isatty is false for a regular file, so the request for color is refused.
    let dir = createTempDir("argus-test-", "")
    defer: removeDir(dir)
    let path = dir / "console.txt"
    var f: File
    check f.open(path, fmWrite)
    let s = newConsoleSink(f, color = true)
    s.submit(alertOf(sevCritical))
    s.close()
    f.close()
    check "\e[" notin readFile(path)
