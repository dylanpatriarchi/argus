## Argus — wiring the pipeline together and running it.
##
## This is the only module that knows about all five stages at once:
##
##     collectors -> normalizer -> event bus -> rule engine -> alert sinks
##
## Everything it does is assembly. The decisions live in `config.nim`, the
## detection lives in `engine.nim`, and the platform knowledge lives in the
## collectors — keeping them apart is what lets each be tested on its own.

import std/[os, times, strutils]
import ./[types, alert, bus, collector, config, rule, ruleload, engine, sink, sinks]
import ./collectors/[process, filewatch, network]

type
  Runner* = ref object
    config*: Config
    rules*: RuleSet
    bus*: EventBus
    engine*: Engine
    collectors*: CollectorSet
    sinks*: SinkGroup
    problems*: seq[string] ## collectors that could not start, verbatim

  RunStats* = object
    eventsProcessed*: int
    alertsRaised*: int
    eventsDropped*: int
    sinkFailures*: int
    duration*: Duration

# ---------------------------------------------------------------------------
# Assembly
# ---------------------------------------------------------------------------

proc buildCollectors*(c: Config): CollectorSet =
  ## Construct the collectors the configuration asks for.
  ##
  ## Disabled collectors are not constructed at all rather than constructed and
  ## skipped, so `argus doctor` and the startup report never mention something
  ## the operator turned off as though it were missing.
  result = newCollectorSet()
  if c.process.enabled:
    result.add newProcessCollector(root = c.process.procRoot,
                                   interval = c.process.interval,
                                   emitInitial = c.process.emitInitial,
                                   host = c.host)
  if c.file.enabled:
    result.add newFileCollector(paths = c.file.paths,
                                recursive = c.file.recursive,
                                interval = c.file.interval,
                                maxEntries = c.file.maxEntries,
                                host = c.host)
  if c.network.enabled:
    result.add newNetworkCollector(procRoot = c.network.procRoot,
                                   netDir = c.network.netRoot,
                                   interval = c.network.interval,
                                   host = c.host)

proc buildSinks*(c: Config): SinkGroup =
  ## Construct the alert sinks the configuration asks for.
  result = newSinkGroup()
  if c.console.enabled:
    result.add newConsoleSink(minSeverity = c.console.minSeverity,
                              color = c.console.color,
                              maxEvents = c.console.maxEvents)
  if c.json.enabled:
    if c.json.path.len > 0:
      result.add newJsonFileSink(c.json.path, minSeverity = c.json.minSeverity,
                                 append = c.json.append)
    else:
      result.add newJsonStdoutSink(minSeverity = c.json.minSeverity)

proc newRunner*(c: Config): Runner =
  ## Load rules and assemble the pipeline. Raises `RuleLoadError` if the rule
  ## pack is bad — before any collector starts, so a typo in a rule never
  ## leaves Argus running with silently fewer detections than you think.
  let rules =
    if dirExists(c.rulesPath): loadRuleDir(c.rulesPath)
    else: loadRuleFile(c.rulesPath)
  Runner(config: c,
         rules: rules,
         bus: newEventBus(c.busCapacity),
         engine: newEngine(rules),
         collectors: buildCollectors(c),
         sinks: buildSinks(c))

# ---------------------------------------------------------------------------
# Running
# ---------------------------------------------------------------------------

proc drainOnce*(r: Runner): tuple[events, alerts, sinkFailures: int] =
  ## Take whatever is queued, run it past the rules, and deliver the alerts.
  ##
  ## A sink that fails is counted and reported, never allowed to stop
  ## detection: losing the ability to write an alert file is not a reason to
  ## stop noticing things.
  let events = r.bus.drain()
  if events.len == 0:
    return (0, 0, 0)
  var alerts = 0
  var failures = 0
  for alert in r.engine.processAll(events):
    inc alerts
    try:
      r.sinks.submit(alert)
    except SinkError as e:
      inc failures
      stderr.write "argus: " & e.msg & "\n"
  (events.len, alerts, failures)

proc startupReport*(r: Runner): string =
  ## What Argus is about to do, stated before it does it.
  var lines: seq[string]
  lines.add "rules:      " & $r.rules.len & " loaded from " & r.config.rulesPath
  let usable = r.collectors.availableCollectors()
  lines.add "collectors: " & $usable.len & " of " & $r.collectors.len & " running"
  for c in usable:
    lines.add "    " & c.describe()
  for p in r.problems:
    lines.add "    NOT running — " & p
  if usable.len == 0:
    lines.add "    Argus is observing nothing on this host."
  lines.join("\n")

proc run*(r: Runner; duration = DurationZero;
          shouldStop: proc (): bool {.gcsafe.} = nil;
          onStarted: proc (r: Runner) {.gcsafe.} = nil;
          pollInterval = initDuration(milliseconds = 100)): RunStats =
  ## Start collecting and keep matching until `duration` elapses or
  ## `shouldStop` returns true. A zero duration means run until stopped.
  ##
  ## The loop drains and detects; the collectors fill the bus from their own
  ## threads. That separation is the reason a slow rule pack cannot make a
  ## collector miss an event — it can only make the bus drop, which is counted
  ## and reported rather than hidden.
  r.problems = r.collectors.startAll(r.bus)
  # Report what is actually running before the first event, not afterwards:
  # a user needs to know a collector failed while there is still time to act.
  if onStarted != nil:
    onStarted(r)
  let began = getTime()
  var stats = RunStats()

  try:
    while true:
      if duration != DurationZero and getTime() - began >= duration:
        break
      if shouldStop != nil and shouldStop():
        break
      let (events, alerts, failures) = r.drainOnce()
      stats.eventsProcessed += events
      stats.alertsRaised += alerts
      stats.sinkFailures += failures
      if events == 0:
        sleep(pollInterval.inMilliseconds.int)
  finally:
    # Stop collecting first, then drain what is already queued: a clean
    # shutdown should report the events it collected, not discard them.
    r.collectors.stopAll()
    r.bus.close()
    let (events, alerts, failures) = r.drainOnce()
    stats.eventsProcessed += events
    stats.alertsRaised += alerts
    stats.sinkFailures += failures
    r.sinks.close()

  stats.eventsDropped = r.bus.dropped
  stats.duration = getTime() - began
  stats

proc summary*(s: RunStats): string =
  ## The honest account of a run, including what was lost.
  var lines = @[
    "ran for " & $s.duration.inSeconds & "s",
    "events processed: " & $s.eventsProcessed,
    "alerts raised:    " & $s.alertsRaised,
  ]
  if s.eventsDropped > 0:
    lines.add "events DROPPED:   " & $s.eventsDropped &
      "  (the bus filled; raise bus.capacity or widen the collector intervals)"
  if s.sinkFailures > 0:
    lines.add "sink failures:    " & $s.sinkFailures
  lines.join("\n")
