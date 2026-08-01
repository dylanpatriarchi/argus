## Replay tests for the detection engine.
##
## Rules are exercised by pushing a recorded trace through the engine, so the
## suite is deterministic and provokes no activity on the machine running it.
## That is the whole reason the event model is normalized and serializable.

import std/[unittest, os, strutils, tables]
import argus/[types, alert, rule, ruleload, engine, serialization, sinks]

const
  DataDir = currentSourcePath().parentDir / "data"
  TracePath = DataDir / "sample_trace.jsonl"
  RulesPath = DataDir / "rules_replay.yaml"

proc freshEngine(): Engine =
  newEngine(loadRuleFile(RulesPath))

suite "replaying the sample trace":

  test "exactly the expected rules fire, in event order":
    let alerts = freshEngine().replayFile(TracePath)
    var ids: seq[string]
    for a in alerts:
      ids.add a.ruleId
    check ids == @["TEST-SHELL", "TEST-ETC-WRITE", "TEST-ODD-PORT"]

  test "a rule whose condition the trace never satisfies stays silent":
    let alerts = freshEngine().replayFile(TracePath)
    for a in alerts:
      check a.ruleId != "TEST-NEVER"

  test "a disabled rule stays silent even though it would match":
    let alerts = freshEngine().replayFile(TracePath)
    for a in alerts:
      check a.ruleId != "TEST-DISABLED"

  test "benign package-manager activity does not trip the /etc rule":
    # Three file events touch /etc in the trace; only the one from bash should
    # alert. Getting this wrong is how a rule pack becomes noise.
    let alerts = freshEngine().replayFile(TracePath)
    var etcAlerts: seq[Alert]
    for a in alerts:
      if a.ruleId == "TEST-ETC-WRITE":
        etcAlerts.add a
    check etcAlerts.len == 1
    check etcAlerts[0].events[0].target.path == "/etc/cron.d/update"

  test "a listening socket is not an outbound connection":
    let alerts = freshEngine().replayFile(TracePath)
    for a in alerts:
      if a.ruleId == "TEST-ODD-PORT":
        check a.events[0].action == aNetConnect

  test "replaying twice gives byte-identical alerts":
    # Determinism is what makes a replay test worth writing.
    let first = freshEngine().replayFile(TracePath)
    let second = freshEngine().replayFile(TracePath)
    check first.len == second.len
    for i in 0 ..< first.len:
      # Ids are freshly generated per alert; everything else must match.
      check toJsonLine(first[i]).replace(first[i].id, "ID") ==
            toJsonLine(second[i]).replace(second[i].id, "ID")

suite "what an alert carries":

  test "the rule identity and severity come from the rule":
    let alerts = freshEngine().replayFile(TracePath)
    check alerts[0].ruleId == "TEST-SHELL"
    check alerts[0].ruleName == "Interactive shell spawned by a web server"
    check alerts[0].severity == sevHigh

  test "the ATT&CK mapping is on every alert":
    for a in freshEngine().replayFile(TracePath):
      check a.attack.technique.len > 0
      check a.attack.tactic.len > 0
      check attackUrl(a.attack).len > 0

  test "the description survives loading":
    let alerts = freshEngine().replayFile(TracePath)
    check "web server process spawned a shell" in alerts[0].description

  test "the triggering event is attached as evidence":
    let alerts = freshEngine().replayFile(TracePath)
    check alerts[0].events.len == 1
    check alerts[0].events[0].id == "trace-0004"
    check alerts[0].events[0].actor.exe == "/usr/bin/bash"

  test "the alert is timestamped from the event, not the wall clock":
    # Otherwise a replayed trace would not reproduce the alerts it recorded.
    let alerts = freshEngine().replayFile(TracePath)
    check formatTimestamp(alerts[0].timestamp) == "2026-08-01T10:15:32.412Z"

  test "the alert inherits the host the trace was recorded on":
    check freshEngine().replayFile(TracePath)[0].host == "web-01"

suite "engine statistics":

  test "events and alerts are counted":
    let e = freshEngine()
    discard e.replayFile(TracePath)
    check e.stats.eventsSeen == 10
    check e.stats.alertsRaised == 3

  test "counts are broken down per rule":
    let e = freshEngine()
    discard e.replayFile(TracePath)
    check e.stats.perRule["TEST-SHELL"] == 1
    check e.stats.perRule.getOrDefault("TEST-NEVER") == 0

  test "the summary mentions the rules that fired":
    let e = freshEngine()
    discard e.replayFile(TracePath)
    let s = e.stats.summary()
    check "events: 10" in s
    check "TEST-SHELL: 1" in s

  test "reset clears the counters so one engine can replay several traces":
    let e = freshEngine()
    discard e.replayFile(TracePath)
    e.reset()
    check e.stats.eventsSeen == 0
    check e.stats.alertsRaised == 0

suite "the engine on its own":

  test "an empty rule set raises nothing":
    let e = newEngine(newRuleSet(@[]))
    check e.replayFile(TracePath).len == 0
    check e.stats.eventsSeen == 10

  test "processing one event at a time gives the same result as a batch":
    let batch = freshEngine().replayFile(TracePath)
    let e = freshEngine()
    var incremental: seq[Alert]
    for ev in loadTrace(TracePath):
      incremental.add e.process(ev)
    check incremental.len == batch.len

  test "alerts come out in rule order when several match one event":
    let rules = loadRules("""
rules:
  - { id: FIRST, name: n, severity: low, when: { category: process } }
  - { id: SECOND, name: n, severity: low, when: { category: process } }
""", "<test>")
    let ev = initEvent(aProcessStart, initActor(1), host = "h")
    let alerts = newEngine(rules).process(ev)
    check alerts.len == 2
    check alerts[0].ruleId == "FIRST"
    check alerts[1].ruleId == "SECOND"

  test "a correlation rule the trace never completes raises nothing":
    # The trace contains no net_accept, so the chain cannot finish.
    #
    # This test previously used `{ category: network }` for the second step,
    # back when correlation was inert and any pair of steps was equally
    # unreachable. Now that milestone 6 has wired correlation up, that rule
    # genuinely completes on this trace — twice — and the assertion was
    # testing nothing. Narrowing the step keeps the intent: an incomplete
    # chain must stay silent. Completed chains are covered in
    # tests/test_correlation.nim.
    let rules = loadRules("""
rules:
  - id: C
    name: n
    type: correlation
    severity: low
    window: 60s
    sequence:
      - { when: { category: process } }
      - { when: { action: net_accept } }
""", "<test>")
    check newEngine(rules).replayFile(TracePath).len == 0

suite "engine into sinks":

  test "replayed alerts flow through a sink group":
    let memory = newMemorySink()
    let group = newSinkGroup(memory)
    for a in freshEngine().replayFile(TracePath):
      group.submit(a)
    check memory.ruleIds == @["TEST-SHELL", "TEST-ETC-WRITE", "TEST-ODD-PORT"]

  test "a severity floor filters replayed alerts":
    let memory = newMemorySink(minSeverity = sevHigh)
    for a in freshEngine().replayFile(TracePath):
      memory.submit(a)
    check memory.ruleIds == @["TEST-SHELL", "TEST-ODD-PORT"]
