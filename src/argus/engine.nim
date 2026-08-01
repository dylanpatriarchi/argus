## Argus — the detection engine.
##
## Feed it normalized events; get alerts. The engine holds no platform
## knowledge and does no I/O, which is exactly what makes rules testable by
## replaying a recorded trace instead of provoking real activity on a host.

import std/[tables, times, strutils]
import ./[types, alert, rule, matcher, serialization]

type
  EngineStats* = object
    eventsSeen*: int
    alertsRaised*: int
    perRule*: CountTable[string]

  Engine* = ref object
    rules*: RuleSet
    stats*: EngineStats

proc newEngine*(rules: RuleSet): Engine =
  Engine(rules: rules, stats: EngineStats(perRule: initCountTable[string]()))

proc buildAlert*(r: Rule; events: seq[Event]): Alert =
  ## Turn a fired rule and its evidence into an alert.
  ##
  ## The alert is timestamped from the *last* contributing event rather than
  ## from the wall clock, so a replayed trace produces the same alerts it would
  ## have produced live — which is the entire point of replay testing.
  let stamp = if events.len > 0: events[^1].timestamp else: getTime()
  initAlert(ruleId = r.id, ruleName = r.name, severity = r.severity,
            events = events, description = r.description, attack = r.attack,
            timestamp = stamp)

proc record(e: Engine; alerts: var seq[Alert]; a: Alert) =
  alerts.add a
  inc e.stats.alertsRaised
  e.stats.perRule.inc a.ruleId

proc process*(e: Engine; ev: Event): seq[Alert] =
  ## Run one event past every rule. Returns the alerts it raised, in rule
  ## order, so output is reproducible across runs.
  inc e.stats.eventsSeen
  for r in e.rules.rules:
    if not r.enabled:
      continue
    case r.kind
    of rkSingle:
      if r.prefilter.matches(ev) and evaluate(r.match, ev):
        e.record(result, buildAlert(r, @[ev]))
    of rkCorrelation:
      discard # milestone 6

proc processAll*(e: Engine; events: openArray[Event]): seq[Alert] =
  ## Run a whole trace through, in order.
  for ev in events:
    result.add e.process(ev)

proc replayFile*(e: Engine; path: string): seq[Alert] =
  ## Replay a recorded JSONL trace. The deterministic way to exercise rules.
  e.processAll(loadTrace(path))

proc reset*(e: Engine) =
  ## Clear statistics and any accumulated state, so one engine can replay
  ## several traces independently.
  e.stats = EngineStats(perRule: initCountTable[string]())

func summary*(s: EngineStats): string =
  var lines = @["events: " & $s.eventsSeen & "   alerts: " & $s.alertsRaised]
  var byRule = s.perRule
  byRule.sort()
  for ruleId, count in byRule:
    lines.add "  " & ruleId & ": " & $count
  lines.join("\n")
