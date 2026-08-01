## Tests for pipeline assembly and the run loop.
##
## This is the seam where a mistake is invisible until production: a collector
## silently not constructed, a sink silently not attached, a shutdown that
## discards what was already collected. All three are asserted here.

import std/[unittest, os, times, strutils, tempfiles]
import argus/[types, alert, bus, collector, config, rule, ruleload, engine,
              sink, sinks, runner]

const MinimalRules = """
rules:
  - id: T-1
    name: Any process start
    severity: high
    description: A test rule.
    attack: { tactic: execution, technique: T1059 }
    when: { action: process_start }
"""

proc withRules(dir: string; body: string = MinimalRules): string =
  let path = dir / "rules.yaml"
  writeFile(path, body)
  path

proc baseConfig(rulesPath: string): Config =
  result = defaultConfig()
  result.rulesPath = rulesPath
  result.host = "test-host"
  # Nothing in this suite should touch the real host.
  result.process.enabled = false
  result.file.enabled = false
  result.network.enabled = false
  result.console.enabled = false
  result.json.enabled = false

proc ev(pid: int): Event =
  initEvent(aProcessStart, initActor(pid, exe = "/usr/bin/bash"),
            host = "test-host")

suite "building collectors from configuration":

  setup:
    let dir = createTempDir("argus-runner-", "")
  teardown:
    removeDir(dir)

  test "a disabled collector is not constructed at all":
    # Constructing it and skipping it would make `doctor` report something the
    # operator deliberately turned off as though it were missing.
    var c = baseConfig(withRules(dir))
    check buildCollectors(c).len == 0

  test "each enabled collector is constructed once":
    var c = baseConfig(withRules(dir))
    c.process.enabled = true
    check buildCollectors(c).len == 1
    c.file.enabled = true
    c.file.paths = @[dir]
    check buildCollectors(c).len == 2
    c.network.enabled = true
    check buildCollectors(c).len == 3

  test "the configured process root is honoured, not the real /proc":
    var c = baseConfig(withRules(dir))
    c.process.enabled = true
    c.process.procRoot = dir / "fake-proc"
    let set = buildCollectors(c)
    check not set.collectors[0].available
    check (dir / "fake-proc") in set.collectors[0].unavailableReason()

suite "building sinks from configuration":

  setup:
    let dir = createTempDir("argus-runner-", "")
  teardown:
    removeDir(dir)

  test "no sinks when both are disabled":
    check buildSinks(baseConfig(withRules(dir))).sinks.len == 0

  test "the console sink is attached when enabled":
    var c = baseConfig(withRules(dir))
    c.console.enabled = true
    check buildSinks(c).sinks.len == 1

  test "a JSON file sink writes where configured":
    var c = baseConfig(withRules(dir))
    c.json.enabled = true
    c.json.path = dir / "alerts.jsonl"
    let g = buildSinks(c)
    g.submit(initAlert("R", "n", sevHigh, @[ev(1)]))
    g.close()
    check fileExists(dir / "alerts.jsonl")
    check "R" in readFile(dir / "alerts.jsonl")

  test "an empty JSON path means stdout, not a file called ''":
    var c = baseConfig(withRules(dir))
    c.json.enabled = true
    c.json.path = ""
    check buildSinks(c).sinks.len == 1
    check not fileExists("")

suite "assembling a runner":

  setup:
    let dir = createTempDir("argus-runner-", "")
  teardown:
    removeDir(dir)

  test "rules are loaded up front":
    let r = newRunner(baseConfig(withRules(dir)))
    check r.rules.len == 1
    check r.engine != nil
    check r.bus.capacityOf == defaultConfig().busCapacity

  test "a rule directory is accepted as well as a file":
    discard withRules(dir)
    var c = baseConfig(dir)
    check newRunner(c).rules.len == 1

  test "a bad rule pack refuses to build, rather than running with fewer rules":
    # Starting anyway would leave Argus quietly less capable than you think.
    let path = dir / "rules.yaml"
    writeFile(path, "rules:\n  - { id: A, name: n, severity: low, match: { field: nope.nope, op: exists } }")
    expect RuleLoadError:
      discard newRunner(baseConfig(path))

  test "a missing rule path is reported":
    expect RuleLoadError:
      discard newRunner(baseConfig(dir / "absent.yaml"))

  test "the configured bus capacity is used":
    var c = baseConfig(withRules(dir))
    c.busCapacity = 7
    check newRunner(c).bus.capacityOf == 7

suite "draining and detecting":

  setup:
    let dir = createTempDir("argus-runner-", "")
    var cfg = baseConfig(withRules(dir))
    let runner = newRunner(cfg)
    let captured = newMemorySink()
    runner.sinks.add captured
  teardown:
    removeDir(dir)

  test "an event on the bus becomes an alert in the sink":
    discard runner.bus.publish(ev(1))
    let (events, alerts, failures) = runner.drainOnce()
    check events == 1
    check alerts == 1
    check failures == 0
    check captured.ruleIds == @["T-1"]

  test "an empty bus is a no-op":
    check runner.drainOnce() == (0, 0, 0)

  test "events are processed in order":
    for i in 1 .. 3:
      discard runner.bus.publish(ev(i))
    discard runner.drainOnce()
    check captured.len == 3
    check captured.alerts[0].events[0].actor.pid == 1
    check captured.alerts[2].events[0].actor.pid == 3

  test "a failing sink is counted but does not stop detection":
    # Losing the ability to write an alert file is not a reason to stop
    # noticing things.
    type FailingSink = ref object of Sink
    runner.sinks.add FailingSink(name: "broken")
    discard runner.bus.publish(ev(1))
    let (events, alerts, failures) = runner.drainOnce()
    check events == 1
    check alerts == 1
    check failures == 1
    check captured.len == 1 # the working sink still got it

suite "the run loop":

  setup:
    let dir = createTempDir("argus-runner-", "")
    var cfg = baseConfig(withRules(dir))
    let runner = newRunner(cfg)
    let captured = newMemorySink()
    runner.sinks.add captured
  teardown:
    removeDir(dir)

  test "a bounded run returns after roughly its duration":
    let began = getTime()
    let stats = runner.run(initDuration(milliseconds = 300))
    let elapsed = getTime() - began
    check elapsed >= initDuration(milliseconds = 250)
    check elapsed < initDuration(seconds = 5)
    check stats.duration > DurationZero

  test "shouldStop ends the run promptly":
    var calls = 0
    discard runner.run(DurationZero, shouldStop = proc (): bool =
      inc calls
      calls > 2)
    check calls > 2

  test "onStarted fires before any event is processed":
    var reportedAt = -1
    discard runner.run(initDuration(milliseconds = 150),
                       onStarted = proc (r: Runner) = reportedAt = 0)
    check reportedAt == 0

  test "events queued before shutdown are still processed":
    # A clean shutdown should report what it collected, not discard it.
    discard runner.bus.publish(ev(1))
    discard runner.bus.publish(ev(2))
    let stats = runner.run(DurationZero, shouldStop = proc (): bool = true)
    check stats.eventsProcessed == 2
    check stats.alertsRaised == 2
    check captured.len == 2

  test "bus drops are surfaced in the stats, never swallowed":
    var c = baseConfig(withRules(dir))
    c.busCapacity = 2
    let small = newRunner(c)
    small.sinks.add newMemorySink()
    for i in 1 .. 10:
      discard small.bus.publish(ev(i))
    let stats = small.run(DurationZero, shouldStop = proc (): bool = true)
    check stats.eventsDropped == 8
    check "DROPPED" in stats.summary()

  test "a clean run does not mention drops":
    discard runner.bus.publish(ev(1))
    let stats = runner.run(DurationZero, shouldStop = proc (): bool = true)
    check "DROPPED" notin stats.summary()

  test "the summary reports what happened":
    discard runner.bus.publish(ev(1))
    let s = runner.run(DurationZero, shouldStop = proc (): bool = true).summary()
    check "events processed: 1" in s
    check "alerts raised:    1" in s

suite "the startup report":

  setup:
    let dir = createTempDir("argus-runner-", "")
  teardown:
    removeDir(dir)

  test "it states the rule count and where they came from":
    let path = withRules(dir)
    let report = newRunner(baseConfig(path)).startupReport()
    check "1 loaded from" in report
    check path in report

  test "it says plainly when nothing is being observed":
    # The failure mode that matters: looking healthy while collecting nothing.
    check "observing nothing" in newRunner(baseConfig(withRules(dir))).startupReport()

  test "a collector that could not start is named, not omitted":
    var c = baseConfig(withRules(dir))
    c.process.enabled = true
    c.process.procRoot = dir / "fake-proc"
    let r = newRunner(c)
    discard r.run(DurationZero, shouldStop = proc (): bool = true)
    let report = r.startupReport()
    check "NOT running" in report
    check "process" in report
