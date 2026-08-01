## Argus — a minimal, educational EDR / endpoint monitor.
##
## **This is a teaching implementation, not a production security control.**
## It is read-only and defensive by construction: Argus observes process, file
## and network activity, normalizes it, and matches rules against it. It never
## injects into, tampers with, hides from, or modifies another process.
##
## `import argus` gives you the whole public surface: the normalized `Event`
## model, the `Alert` model, JSON serialization, and the alert sinks.
##
## See `docs/design.md` for the event schema, the collector interface and the
## rule format.

import ./argus/[types, alert, serialization, sinks]
export types, alert, serialization, sinks

const
  ArgusVersion* = "0.1.0"
  ArgusDisclaimer* = """
Argus is an EDUCATIONAL project. It demonstrates how endpoint detection works;
it is not a production EDR and must not be relied on as a security control.
It is read-only: it observes and reports, and never modifies other processes."""

when isMainModule:
  import std/[os, strutils, tables, times]

  proc demoAlert(): Alert =
    ## A realistic-looking but entirely synthetic alert, so the sinks can be
    ## seen working before any collector exists. No host activity is observed
    ## to produce it.
    let host = "argus-demo"
    let base = parseTimestamp("2026-08-01T10:15:32.412Z")
    let shell = initEvent(
      action = aProcessStart,
      actor = initActor(pid = 4711, ppid = 1240, exe = "/usr/bin/bash",
                        cmdline = @["bash", "-i"], uid = 33, user = "www-data",
                        parentExe = "/usr/sbin/nginx"),
      host = host, timestamp = base, id = "demo-event-0001",
      raw = {"source": "synthetic"}.toTable)
    let egress = initEvent(
      action = aNetConnect,
      actor = initActor(pid = 4711, ppid = 1240, exe = "/usr/bin/bash",
                        cmdline = @["bash", "-i"], uid = 33, user = "www-data",
                        parentExe = "/usr/sbin/nginx"),
      target = networkTarget(protocol = "tcp", remoteAddr = "203.0.113.10",
                             remotePort = 4444, localAddr = "10.0.2.15",
                             localPort = 51234),
      host = host, timestamp = base + initDuration(seconds = 3),
      id = "demo-event-0002", raw = {"source": "synthetic"}.toTable)
    initAlert(
      ruleId = "ARG-DEMO-001",
      ruleName = "Interactive shell spawned by a web server, then outbound connection",
      severity = sevCritical,
      description = "Synthetic demonstration alert. A web server process " &
        "spawned an interactive shell which then connected outbound to an " &
        "unusual port — the classic shape of post-exploitation command and control.",
      attack = AttackRef(tactic: "execution", technique: "T1059.004"),
      events = @[shell, egress],
      timestamp = base + initDuration(seconds = 3, milliseconds = 100),
      id = "demo-alert-0001",
      fields = {"pipeline": "milestone-1 (sinks only, no engine yet)"}.toTable)

  proc printUsage() =
    echo """argus """ & ArgusVersion & """ — educational endpoint monitor

usage:
  argus version            print version and the project's scope disclaimer
  argus demo               emit a synthetic alert through the console and JSON sinks
  argus check-trace FILE   validate a recorded JSONL event trace and summarize it

Milestone 1 ships the event model and the alert sinks. Collectors and the rule
engine arrive in later milestones; see docs/design.md.
"""

  proc cmdDemo() =
    let alert = demoAlert()
    stdout.write "── console sink " & "─".repeat(56) & "\n"
    let console = newConsoleSink(minSeverity = sevInfo)
    console.submit(alert)
    stdout.write "\n── json sink (one line per alert, SIEM-facing) " & "─".repeat(25) & "\n"
    let json = newJsonStdoutSink(minSeverity = sevInfo)
    json.submit(alert)
    newSinkGroup(console, json).close()

  proc cmdCheckTrace(path: string) =
    if not fileExists(path):
      stderr.write "no such trace file: " & path & "\n"
      quit 2
    var events: seq[Event]
    try:
      events = loadTrace(path)
    except EventParseError as e:
      stderr.write "invalid trace: " & e.msg & "\n"
      quit 1
    var perCategory = initCountTable[EventCategory]()
    for ev in events:
      perCategory.inc ev.category
    echo path, ": ", events.len, " event(s)"
    for c in EventCategory:
      if perCategory.getOrDefault(c) > 0:
        echo "  ", ($c).alignLeft(10), perCategory[c]
    if events.len > 0:
      echo "  span      ", formatTimestamp(events[0].timestamp), " .. ",
           formatTimestamp(events[^1].timestamp)

  let args = commandLineParams()
  if args.len == 0:
    printUsage()
    quit 0
  case args[0]
  of "version", "--version", "-v":
    echo "argus ", ArgusVersion
    echo ArgusDisclaimer
  of "demo":
    cmdDemo()
  of "check-trace":
    if args.len < 2:
      stderr.write "check-trace needs a file path\n"
      quit 2
    cmdCheckTrace(args[1])
  of "help", "--help", "-h":
    printUsage()
  else:
    stderr.write "unknown command: " & args[0] & "\n\n"
    printUsage()
    quit 2
