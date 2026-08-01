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

import ./argus/[types, alert, serialization, sinks,
                fields, patterns, rule, matcher, ruleload, engine, correlation,
                bus, collectors, config, runner]
export types, alert, serialization, sinks
export fields, patterns, rule, matcher, ruleload, engine, correlation
export bus, collectors, config, runner

const
  ArgusVersion* = "0.1.0"
  ArgusDisclaimer* = """
Argus is an EDUCATIONAL project. It demonstrates how endpoint detection works;
it is not a production EDR and must not be relied on as a security control.
It is read-only: it observes and reports, and never modifies other processes."""

when isMainModule:
  import std/[os, strutils, tables, times, atomics]

  var stopRequested: Atomic[bool]
    ## Set by the Ctrl-C handler; the run loop checks it between drains so a
    ## shutdown still flushes what was already collected.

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
  argus version               print version and the project's scope disclaimer
  argus demo                  emit a synthetic alert through the console and JSON sinks
  argus check-trace FILE      validate a recorded JSONL event trace and summarize it
  argus rules PATH            load a rule file or directory and list what it contains
  argus replay TRACE RULES    run a recorded trace through a rule pack
  argus doctor [--config F]   report which collectors can run here, and what they need
  argus config [--config F]   show the effective configuration and where it came from
  argus run [--config F]      watch this host  [--rules P] [--duration N] [--json P]

Argus is read-only. It observes and reports; it never modifies another process.
See docs/design.md for the event schema, collector interface and rule format.
"""

  proc flagValue(args: seq[string]; name: string; default = ""): string =
    ## `--name value` or `--name=value`.
    result = default
    for i, a in args:
      if a == "--" & name and i + 1 < args.len:
        return args[i + 1]
      if a.startsWith("--" & name & "="):
        return a[(name.len + 3) .. ^1]

  proc loadConfigOr(args: seq[string]): tuple[config: Config, source: string] =
    try:
      loadConfig(flagValue(args, "config"))
    except ConfigError as e:
      stderr.write "config error: " & e.msg & "\n"
      quit 1

  proc applyOverrides(c: var Config; args: seq[string]) =
    ## Command-line flags win over the file, so a one-off run needs no edit.
    let rules = flagValue(args, "rules")
    if rules.len > 0:
      c.rulesPath = rules
    let jsonPath = flagValue(args, "json")
    if jsonPath.len > 0:
      c.json.enabled = true
      c.json.path = jsonPath

  proc allCollectors(c: Config): CollectorSet =
    buildCollectors(c)

  proc cmdDoctor(args: seq[string]) =
    ## Report what Argus can and cannot see on this host, before collecting
    ## anything. Being honest about missing coverage matters more than looking
    ## capable.
    let (cfg, source) = loadConfigOr(args)
    echo "argus ", ArgusVersion, " — collector report for ", defaultHost()
    echo "config: ", source
    echo ""
    let set = allCollectors(cfg)
    echo set.privilegeReport()
    echo ""
    let usable = set.availableCollectors()
    if usable.len == 0:
      echo "No collectors can run here. Argus would observe nothing."
    else:
      echo $usable.len, " of ", $set.len, " collector(s) can run here:"
      for c in usable:
        echo "  ", c.describe()

  proc cmdConfig(args: seq[string]) =
    var (cfg, source) = loadConfigOr(args)
    applyOverrides(cfg, args)
    echo "source: ", source
    echo cfg.summary()

  proc cmdRun(args: seq[string]) =
    var (cfg, source) = loadConfigOr(args)
    applyOverrides(cfg, args)

    var duration = DurationZero
    let durationText = flagValue(args, "duration")
    if durationText.len > 0:
      try:
        duration = parseDurationText(durationText, "--duration")
      except ConfigError as e:
        stderr.write e.msg & "\n"
        quit 2

    var runner: Runner
    try:
      runner = newRunner(cfg)
    except RuleLoadError as e:
      # Refuse to start rather than run with silently fewer detections.
      stderr.write "rule error: " & e.msg & "\n"
      quit 1
    except IOError as e:
      stderr.write "sink error: " & e.msg & "\n"
      quit 1

    stderr.write "argus " & ArgusVersion & " — read-only endpoint monitor (educational)\n"
    stderr.write "config:     " & source & "\n"

    setControlCHook(proc () {.noconv.} = stopRequested.store(true))
    let stats = runner.run(
      duration,
      shouldStop = proc (): bool = stopRequested.load(),
      onStarted = proc (r: Runner) =
        stderr.write r.startupReport() & "\n" &
          (if duration == DurationZero: "Watching. Ctrl-C to stop.\n"
           else: "Watching for " & $duration.inSeconds & "s.\n") & "\n")

    stderr.write "\n" & runner.engine.stats.summary() & "\n"
    stderr.write stats.summary() & "\n"
    let corr = runner.engine.correlationSummary()
    if corr.len > 0:
      stderr.write corr & "\n"

  proc cmdRules(path: string) =
    var rules: RuleSet
    try:
      rules = if dirExists(path): loadRuleDir(path) else: loadRuleFile(path)
    except RuleLoadError as e:
      stderr.write "rule error: " & e.msg & "\n"
      quit 1
    echo path, ": ", rules.len, " rule(s)"
    for r in rules.rules:
      echo "  ", r.describe()
      echo "      fields: ", r.referencedFields().join(", ")

  proc cmdReplay(tracePath, rulesPath: string) =
    var rules: RuleSet
    try:
      rules = if dirExists(rulesPath): loadRuleDir(rulesPath)
              else: loadRuleFile(rulesPath)
    except RuleLoadError as e:
      stderr.write "rule error: " & e.msg & "\n"
      quit 1
    var events: seq[Event]
    try:
      events = loadTrace(tracePath)
    except EventParseError as e:
      stderr.write "invalid trace: " & e.msg & "\n"
      quit 1

    let engine = newEngine(rules)
    let console = newConsoleSink()
    for alert in engine.processAll(events):
      console.submit(alert)
    console.close()
    stderr.write "\n" & engine.stats.summary() & "\n"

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
  of "rules":
    if args.len < 2:
      stderr.write "rules needs a rule file or directory\n"
      quit 2
    cmdRules(args[1])
  of "replay":
    if args.len < 3:
      stderr.write "replay needs a trace file and a rule file or directory\n"
      quit 2
    cmdReplay(args[1], args[2])
  of "doctor":
    cmdDoctor(args)
  of "config":
    cmdConfig(args)
  of "run":
    cmdRun(args)
  of "help", "--help", "-h":
    printUsage()
  else:
    stderr.write "unknown command: " & args[0] & "\n\n"
    printUsage()
    quit 2
