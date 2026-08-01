## Argus — the detection engine.
##
## Feed it normalized events; get alerts. The engine holds no platform
## knowledge and does no I/O, which is exactly what makes rules testable by
## replaying a recorded trace instead of provoking real activity on a host.

import std/[tables, times, strutils]
import ./[types, alert, rule, matcher, correlation, serialization]
export correlation

type
  EngineStats* = object
    eventsSeen*: int
    alertsRaised*: int
    perRule*: CountTable[string]

  Engine* = ref object
    rules*: RuleSet
    stats*: EngineStats
    maxPartials: int
    correlations: seq[CorrelationState]
      ## Positionally parallel to `rules.rules`, `nil` where the rule is a
      ## single-event one. A seq rather than a table keyed by rule id because
      ## the engine already walks the rules in order and that order is what
      ## makes alert output reproducible.

proc buildCorrelations(rules: RuleSet; maxPartials: int): seq[CorrelationState] =
  result = newSeq[CorrelationState](rules.rules.len)
  for i, r in rules.rules:
    if r.kind == rkCorrelation:
      result[i] = newCorrelationState(r, maxPartials)

proc newEngine*(rules: RuleSet; maxPartials = DefaultMaxPartials): Engine =
  ## Build an engine over a loaded rule pack.
  ##
  ## `maxPartials` bounds the in-flight state of *each* correlation rule; see
  ## `correlation.nim` for what happens when it is reached. It is a parameter
  ## rather than a constant so a host with tight memory — or a test — can say
  ## how much detection state it is willing to pay for.
  Engine(rules: rules, stats: EngineStats(perRule: initCountTable[string]()),
         maxPartials: maxPartials,
         correlations: buildCorrelations(rules, maxPartials))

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
  ##
  ## A correlation rule may raise more than one alert from a single event, when
  ## that event completes several chains at once; those come out oldest chain
  ## first, which is again a property of the state machine rather than of when
  ## the engine happened to ask.
  inc e.stats.eventsSeen
  for i, r in e.rules.rules:
    if not r.enabled:
      continue # a disabled correlation rule is not fed, so its state stands still
    case r.kind
    of rkSingle:
      if r.prefilter.matches(ev) and evaluate(r.match, ev):
        e.record(result, buildAlert(r, @[ev]))
    of rkCorrelation:
      if i < e.correlations.len and e.correlations[i] != nil:
        for chain in e.correlations[i].advance(ev):
          e.record(result, buildAlert(r, chain))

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
  ##
  ## Correlation state is part of "accumulated state": leaving a half-finished
  ## chain from one trace to be completed by the next would be a fabricated
  ## detection, and would make replay results depend on what the engine had
  ## already seen.
  e.stats = EngineStats(perRule: initCountTable[string]())
  for st in e.correlations:
    if st != nil:
      st.clear()

# ---------------------------------------------------------------------------
# Correlation pressure
# ---------------------------------------------------------------------------

proc correlationStats*(e: Engine): seq[(string, CorrelationStats)] =
  ## Per-rule correlation bookkeeping, in rule order. Exposed because the
  ## interesting number in it — partial matches dropped to stay inside the
  ## memory cap — is detection that was lost, and loss that is not reported may
  ## as well not be measured.
  for i, r in e.rules.rules:
    if i < e.correlations.len and e.correlations[i] != nil:
      result.add (r.id, e.correlations[i].stats)

proc partialsInFlight*(e: Engine): int =
  ## Total partial matches the engine is currently holding across all rules.
  for st in e.correlations:
    if st != nil:
      result += st.pending

proc correlationDropped*(e: Engine): int =
  ## Partial matches thrown away under memory pressure, across all rules.
  ## Nonzero means the engine is blind to some chains; say so out loud.
  for st in e.correlations:
    if st != nil:
      result += st.stats.lost

proc correlationSummary*(e: Engine): string =
  ## Human-readable correlation state, for an operator report. Empty when the
  ## rule pack has no correlation rules.
  var lines: seq[string]
  for i, r in e.rules.rules:
    if i < e.correlations.len and e.correlations[i] != nil:
      lines.add "  " & e.correlations[i].describe()
  if lines.len == 0: "" else: lines.join("\n")

func summary*(s: EngineStats): string =
  var lines = @["events: " & $s.eventsSeen & "   alerts: " & $s.alertsRaised]
  var byRule = s.perRule
  byRule.sort()
  for ruleId, count in byRule:
    lines.add "  " & ruleId & ": " & $count
  lines.join("\n")
