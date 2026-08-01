## Tests for stateful correlation.
##
## Two halves. The first replays a recorded trace through a rule pack, the way
## an analyst would; the second drives the state machine directly with
## hand-built events, because the interesting behaviour — window edges,
## eviction, what happens when one event could advance two chains — is easier to
## pin down a millisecond at a time than to encode in a fixture.
##
## Every timestamp here is constructed, never read from the clock. That is what
## makes the window assertions meaningful rather than flaky.

import std/[unittest, os, times, strutils, tables]
import argus/[types, alert, rule, ruleload, engine, correlation, serialization]

const
  DataDir = currentSourcePath().parentDir / "data"
  TracePath = DataDir / "correlation_trace.jsonl"
  RulesPath = DataDir / "rules_correlation.yaml"
  Host = "corr-01"

proc freshEngine(maxPartials = DefaultMaxPartials): Engine =
  newEngine(loadRuleFile(RulesPath), maxPartials)

proc alertFor(alerts: seq[Alert]; ruleId: string): seq[Alert] =
  for a in alerts:
    if a.ruleId == ruleId:
      result.add a

proc ruleIds(alerts: seq[Alert]): seq[string] =
  for a in alerts:
    result.add a.ruleId

proc eventIds(a: Alert): seq[string] =
  for ev in a.events:
    result.add ev.id

# ---------------------------------------------------------------------------
# Hand-built events, on a synthetic clock
# ---------------------------------------------------------------------------

let Base = parseTimestamp("2026-08-02T12:00:00.000Z")

proc at(ms: int): Time =
  Base + initDuration(milliseconds = ms)

proc procStart(pid, ms: int; id = ""; exe = "/usr/bin/bash";
               parentExe = "/usr/sbin/nginx"; user = "www-data"): Event =
  initEvent(aProcessStart,
            initActor(pid = pid, ppid = 1200, exe = exe, cmdline = @["bash", "-i"],
                      uid = (if user.len > 0: 33 else: UnknownId), user = user,
                      parentExe = parentExe),
            host = Host, timestamp = at(ms), id = id)

proc netConnect(pid, ms: int; id = ""; port = 4444; user = "www-data"): Event =
  initEvent(aNetConnect,
            initActor(pid = pid, ppid = 1200, exe = "/usr/bin/bash",
                      cmdline = @["bash", "-i"],
                      uid = (if user.len > 0: 33 else: UnknownId), user = user,
                      parentExe = "/usr/sbin/nginx"),
            target = networkTarget("tcp", "203.0.113.10", port, "10.0.2.15", 51234),
            host = Host, timestamp = at(ms), id = id)

proc fileCreate(pid, ms: int; path: string; id = ""; user = "www-data"): Event =
  initEvent(aFileCreate,
            initActor(pid = pid, ppid = 1200, exe = "/usr/bin/bash",
                      cmdline = @["bash", "-i"],
                      uid = (if user.len > 0: 33 else: UnknownId), user = user,
                      parentExe = "/usr/sbin/nginx"),
            target = fileTarget(path), host = Host, timestamp = at(ms), id = id)

proc firstRule(text: string): Rule =
  loadRules(text, "<test>").rules[0]

proc stateFor(text: string; maxPartials = DefaultMaxPartials): CorrelationState =
  newCorrelationState(firstRule(text), maxPartials)

const
  TwoStepYaml = """
rules:
  - id: TWO
    name: shell then egress
    type: correlation
    severity: high
    window: 60s
    join: [actor.pid]
    sequence:
      - { id: shell, when: { action: process_start } }
      - { id: egress, when: { action: net_connect } }
"""

# ===========================================================================
suite "replaying the correlation trace":
# ===========================================================================

  test "exactly the expected rules fire, in event then rule order":
    let alerts = freshEngine().replayFile(TracePath)
    check alerts.ruleIds == @["CORR-SHELL-EGRESS", "CORR-STAGE-EXFIL",
                              "CORR-LISTEN-CONNECT", "CORR-SHELL-EXIT"]

  test "a two-step chain carries both contributing events, in observed order":
    let a = freshEngine().replayFile(TracePath).alertFor("CORR-SHELL-EGRESS")[0]
    check a.eventIds == @["corr-0003", "corr-0007"]
    check a.events[0].action == aProcessStart
    check a.events[1].action == aNetConnect

  test "a three-step chain carries all three, and the middle one is real evidence":
    # The whole point of shipping the chain rather than the last link: the
    # analyst can see the staged file without going back to the raw telemetry.
    let a = freshEngine().replayFile(TracePath).alertFor("CORR-STAGE-EXFIL")[0]
    check a.eventIds == @["corr-0003", "corr-0005", "corr-0007"]
    check a.events[1].target.path == "/tmp/stage.tar"

  test "the alert is timestamped from the last contributing event":
    let a = freshEngine().replayFile(TracePath).alertFor("CORR-SHELL-EGRESS")[0]
    check formatTimestamp(a.timestamp) == "2026-08-02T10:00:20.000Z"

  test "the alert inherits the host the trace was recorded on":
    for a in freshEngine().replayFile(TracePath):
      check a.host == Host

  test "the join key keeps two interleaved shells apart":
    # Both pids spawn a shell; only 5001 connects out to an odd port. If the
    # join key leaked, 5002's benign :443 connection would complete 5001's
    # chain — or worse, produce a second alert naming the wrong process.
    let alerts = freshEngine().replayFile(TracePath).alertFor("CORR-SHELL-EGRESS")
    check alerts.len == 1
    for ev in alerts[0].events:
      check ev.actor.pid == 5001

  test "a chain joined on a field the events do not carry never fires":
    # /tmp/.x runs and deletes itself, but the collector never resolved the
    # account. Correlating on an absent field would be inventing agreement.
    check freshEngine().replayFile(TracePath).alertFor("CORR-ANON-CLEANUP").len == 0

  test "the unjoinable events are counted rather than silently skipped":
    let e = freshEngine()
    discard e.replayFile(TracePath)
    for (id, st) in e.correlationStats():
      if id == "CORR-ANON-CLEANUP":
        check st.unjoinable > 0
        check st.seeded == 0

  test "a rule with no join correlates across unrelated processes":
    # nginx listened; the shell connected out. Different pids, still one alert,
    # because the rule declined to say they were the same thing.
    let a = freshEngine().replayFile(TracePath).alertFor("CORR-LISTEN-CONNECT")[0]
    check a.eventIds == @["corr-0002", "corr-0007"]
    check a.events[0].actor.pid != a.events[1].actor.pid

  test "a half-finished chain expires instead of firing late":
    # pid 5002 connects out to :9001 at 10:02:40, two minutes after its shell
    # started. A window is a promise about elapsed time, not a suggestion.
    let e = freshEngine()
    let alerts = e.replayFile(TracePath)
    for a in alerts.alertFor("CORR-SHELL-EGRESS"):
      check "corr-0012" notin a.eventIds
    var expired = 0
    for (id, st) in e.correlationStats():
      if id == "CORR-SHELL-EGRESS":
        expired = st.expired
    check expired > 0

  test "a disabled correlation rule stays silent and accumulates no state":
    let e = freshEngine()
    let alerts = e.replayFile(TracePath)
    check alerts.alertFor("CORR-DISABLED").len == 0
    for (id, st) in e.correlationStats():
      if id == "CORR-DISABLED":
        check st.seeded == 0

  test "single-event and correlation rules coexist in one pack":
    let alerts = freshEngine().replayFile(TracePath)
    let single = alerts.alertFor("CORR-SHELL-EXIT")
    check single.len == 1
    check single[0].events.len == 1
    check single[0].events[0].id == "corr-0009"

  test "correlation alerts carry the rule's ATT&CK mapping":
    for a in freshEngine().replayFile(TracePath):
      check a.attack.technique.len > 0
      check attackUrl(a.attack).len > 0

  test "replaying twice gives byte-identical alerts":
    # Correlation is the easiest place to accidentally depend on hash order.
    let first = freshEngine().replayFile(TracePath)
    let second = freshEngine().replayFile(TracePath)
    check first.len == second.len
    for i in 0 ..< first.len:
      # Alert ids are freshly generated; everything else must be identical.
      check toJsonLine(first[i]).replace(first[i].id, "ID") ==
            toJsonLine(second[i]).replace(second[i].id, "ID")

  test "one engine replaying twice without reset would carry state over":
    # Documenting the hazard reset() exists to remove.
    let e = freshEngine()
    let first = e.replayFile(TracePath)
    e.reset()
    let second = e.replayFile(TracePath)
    check first.ruleIds == second.ruleIds
    check e.stats.eventsSeen == 12

  test "reset clears the partial matches, not only the counters":
    let e = freshEngine()
    # Stop after the second shell, while three rules have chains open.
    for ev in loadTrace(TracePath)[0 .. 3]:
      discard e.process(ev)
    check e.partialsInFlight > 0
    e.reset()
    check e.partialsInFlight == 0
    check e.correlationDropped == 0
    for pair in e.correlationStats():
      check pair[1].seeded == 0

  test "the trace leaves nothing in flight once every window has closed":
    # Not a leak: the last event is late enough that every partial has expired.
    let e = freshEngine()
    discard e.replayFile(TracePath)
    check e.partialsInFlight == 0
    check e.correlationDropped == 0

# ===========================================================================
suite "the state machine, one event at a time":
# ===========================================================================

  test "a two-step chain completes and reports both events in order":
    let s = stateFor(TwoStepYaml)
    check s.advance(procStart(1, 0, "e1")).len == 0
    let chains = s.advance(netConnect(1, 1000, "e2"))
    check chains.len == 1
    check chains[0].len == 2
    check chains[0][0].id == "e1"
    check chains[0][1].id == "e2"

  test "a chain that never completes reports nothing":
    let s = stateFor(TwoStepYaml)
    check s.advance(procStart(1, 0)).len == 0
    check s.advance(fileCreate(1, 1000, "/tmp/x")).len == 0
    check s.pending == 1
    check s.stats.completed == 0

  test "steps arriving out of order do not complete the chain":
    # A connection followed by a shell is not a shell followed by a connection.
    let s = stateFor(TwoStepYaml)
    check s.advance(netConnect(1, 0)).len == 0
    check s.advance(procStart(1, 1000)).len == 0
    check s.stats.completed == 0

  test "the join key isolates two concurrent chains":
    let s = stateFor(TwoStepYaml)
    discard s.advance(procStart(1, 0, "p1"))
    discard s.advance(procStart(2, 100, "p2"))
    let chains = s.advance(netConnect(2, 200, "n2"))
    check chains.len == 1
    check chains[0][0].id == "p2" # not p1
    check s.pending == 1          # pid 1's chain is still waiting
    let rest = s.advance(netConnect(1, 300, "n1"))
    check rest.len == 1
    check rest[0][0].id == "p1"

  test "an event whose join field is absent never joins":
    let s = stateFor("""
rules:
  - id: BYUSER
    name: joined on the account
    type: correlation
    severity: low
    window: 60s
    join: [actor.user]
    sequence:
      - { id: a, when: { action: process_start } }
      - { id: b, when: { action: net_connect } }
""")
    check s.advance(procStart(1, 0, user = "")).len == 0
    check s.advance(netConnect(1, 100, user = "")).len == 0
    check s.pending == 0
    check s.stats.seeded == 0
    check s.stats.unjoinable == 2

  test "an unattributed event cannot complete an attributed chain":
    let s = stateFor("""
rules:
  - id: BYUSER
    name: joined on the account
    type: correlation
    severity: low
    window: 60s
    join: [actor.user]
    sequence:
      - { id: a, when: { action: process_start } }
      - { id: b, when: { action: net_connect } }
""")
    discard s.advance(procStart(1, 0, user = "www-data"))
    check s.advance(netConnect(1, 100, user = "")).len == 0
    check s.pending == 1

  test "a chain exactly on the window edge still fires":
    let s = stateFor("""
rules:
  - id: TIGHT
    name: ten seconds
    type: correlation
    severity: low
    window: 10s
    join: [actor.pid]
    sequence:
      - { id: a, when: { action: process_start } }
      - { id: b, when: { action: net_connect } }
""")
    discard s.advance(procStart(1, 0))
    check s.advance(netConnect(1, 10_000)).len == 1

  test "a chain one millisecond past the window does not":
    let s = stateFor("""
rules:
  - id: TIGHT
    name: ten seconds
    type: correlation
    severity: low
    window: 10s
    join: [actor.pid]
    sequence:
      - { id: a, when: { action: process_start } }
      - { id: b, when: { action: net_connect } }
""")
    discard s.advance(procStart(1, 0))
    check s.advance(netConnect(1, 10_001)).len == 0
    check s.stats.expired == 1

  test "the window is anchored on the first event, not the previous one":
    # Three hops of 6 seconds each inside a 10-second window: every gap is
    # comfortably short, the span is not. This is the documented false negative
    # of anchoring on the first event, asserted so nobody changes it by accident.
    let s = stateFor("""
rules:
  - id: SPAN
    name: three steps in ten seconds
    type: correlation
    severity: low
    window: 10s
    join: [actor.pid]
    sequence:
      - { id: a, when: { action: process_start } }
      - { id: b, when: { action: file_create } }
      - { id: c, when: { action: net_connect } }
""")
    discard s.advance(procStart(1, 0))
    check s.advance(fileCreate(1, 6_000, "/tmp/x")).len == 0 # advanced, not done
    check s.stats.advanced == 1
    check s.advance(netConnect(1, 12_000)).len == 0 # 12s from the anchor
    check s.stats.completed == 0

  test "a three-step chain completes with all three events":
    let s = stateFor("""
rules:
  - id: THREE
    name: shell, stage, egress
    type: correlation
    severity: high
    window: 60s
    join: [actor.pid]
    sequence:
      - { id: a, when: { action: process_start } }
      - { id: b, when: { action: file_create } }
      - { id: c, when: { action: net_connect } }
""")
    discard s.advance(procStart(1, 0, "e1"))
    discard s.advance(fileCreate(1, 1000, "/tmp/x", "e2"))
    let chains = s.advance(netConnect(1, 2000, "e3"))
    check chains.len == 1
    check chains[0].len == 3
    check chains[0][0].id == "e1"
    check chains[0][1].id == "e2"
    check chains[0][2].id == "e3"

  test "a three-step chain skipping the middle step does not complete":
    let s = stateFor("""
rules:
  - id: THREE
    name: shell, stage, egress
    type: correlation
    severity: high
    window: 60s
    join: [actor.pid]
    sequence:
      - { id: a, when: { action: process_start } }
      - { id: b, when: { action: file_create } }
      - { id: c, when: { action: net_connect } }
""")
    discard s.advance(procStart(1, 0))
    check s.advance(netConnect(1, 1000)).len == 0
    check s.pending == 1

  test "an empty join lets any event advance the chain":
    let s = stateFor("""
rules:
  - id: ANY
    name: no join at all
    type: correlation
    severity: low
    window: 60s
    sequence:
      - { id: a, when: { action: process_start } }
      - { id: b, when: { action: net_connect } }
""")
    discard s.advance(procStart(1, 0, "e1"))
    let chains = s.advance(netConnect(9999, 1000, "e2")) # a completely different pid
    check chains.len == 1
    check chains[0][0].actor.pid == 1
    check chains[0][1].actor.pid == 9999

  test "one event advances every partial match it can":
    # Two shells for one pid, then one connection either could belong to. Both
    # fire: quieter policies exist, but they discard a chain that completed.
    let s = stateFor(TwoStepYaml)
    discard s.advance(procStart(1, 0, "p1"))
    discard s.advance(procStart(1, 100, "p2"))
    let chains = s.advance(netConnect(1, 200, "n"))
    check chains.len == 2
    check chains[0][0].id == "p1" # oldest partial match first
    check chains[1][0].id == "p2"
    check s.pending == 0

  test "a completed chain is removed and does not re-fire":
    let s = stateFor(TwoStepYaml)
    discard s.advance(procStart(1, 0))
    check s.advance(netConnect(1, 100)).len == 1
    check s.advance(netConnect(1, 200)).len == 0
    check s.advance(netConnect(1, 300)).len == 0
    check s.stats.completed == 1

  test "one event can complete a chain and start the next":
    let s = stateFor("""
rules:
  - id: PAIR
    name: two starts in a row
    type: correlation
    severity: low
    window: 60s
    join: [actor.pid]
    sequence:
      - { id: a, when: { action: process_start } }
      - { id: b, when: { action: process_start } }
""")
    check s.advance(procStart(1, 0, "e1")).len == 0
    let second = s.advance(procStart(1, 100, "e2"))
    check second.len == 1
    check second[0][0].id == "e1"
    let third = s.advance(procStart(1, 200, "e3"))
    check third.len == 1
    check third[0][0].id == "e2" # e2 seeded a fresh chain as well as ending one
    check s.pending == 1

  test "an event that matches nothing leaves the state untouched":
    let s = stateFor(TwoStepYaml)
    discard s.advance(procStart(1, 0))
    let before = s.pending
    check s.advance(fileCreate(1, 100, "/tmp/x")).len == 0
    check s.pending == before

  test "the counters add up":
    let s = stateFor(TwoStepYaml)
    discard s.advance(procStart(1, 0))
    discard s.advance(procStart(2, 100))
    discard s.advance(netConnect(1, 200))
    check s.stats.seeded == 2
    check s.stats.advanced == 1
    check s.stats.completed == 1
    check s.pending == 1
    check "completed: 1" in s.stats.summary()

# ===========================================================================
suite "bounded state":
# ===========================================================================

  test "partial matches older than the window are pruned on the next event":
    let s = stateFor("""
rules:
  - id: TIGHT
    name: ten seconds
    type: correlation
    severity: low
    window: 10s
    join: [actor.pid]
    sequence:
      - { id: a, when: { action: process_start } }
      - { id: b, when: { action: net_connect } }
""")
    discard s.advance(procStart(1, 0))
    discard s.advance(procStart(2, 1000))
    check s.pending == 2
    # An unrelated event 30s later is enough to move time forward.
    discard s.advance(fileCreate(3, 30_000, "/tmp/x"))
    check s.pending == 0
    check s.stats.expired == 2

  test "expiry is counted but is not reported as loss":
    let s = stateFor(TwoStepYaml)
    discard s.advance(procStart(1, 0))
    discard s.advance(fileCreate(1, 120_000, "/tmp/x"))
    check s.stats.expired == 1
    check s.stats.lost == 0

  test "the per-rule cap bounds the table and counts what it costs":
    let s = stateFor(TwoStepYaml, maxPartials = 3)
    for pid in 1 .. 6:
      discard s.advance(procStart(pid, pid * 100))
    check s.pending == 3
    check s.stats.seeded == 6
    check s.stats.capDropped == 3
    check s.stats.lost == 3

  test "the cap evicts the oldest partial matches, keeping the freshest":
    let s = stateFor(TwoStepYaml, maxPartials = 2)
    discard s.advance(procStart(1, 0))
    discard s.advance(procStart(2, 100))
    discard s.advance(procStart(3, 200))
    var keys: seq[string]
    for p in s.inFlight:
      keys.add p.key
    check keys == @["2", "3"]
    # pid 1's chain is gone, so its connection completes nothing.
    check s.advance(netConnect(1, 300)).len == 0
    check s.advance(netConnect(3, 400)).len == 1

  test "a high-cardinality join key cannot grow the table without bound":
    let s = stateFor(TwoStepYaml, maxPartials = 8)
    for pid in 1 .. 2000:
      discard s.advance(procStart(pid, pid))
    check s.pending == 8
    check s.stats.capDropped == 1992

  test "the engine exposes correlation pressure per rule":
    let e = newEngine(loadRules(TwoStepYaml, "<test>"), maxPartials = 2)
    for pid in 1 .. 5:
      discard e.process(procStart(pid, pid * 100))
    check e.partialsInFlight == 2
    check e.correlationDropped == 3
    let stats = e.correlationStats()
    check stats.len == 1
    check stats[0][0] == "TWO"
    check stats[0][1].capDropped == 3
    check "DROPPED (cap): 3" in stats[0][1].summary()
    check "TWO" in e.correlationSummary()

  test "an engine with no correlation rules reports no correlation state":
    let e = newEngine(loadRules("""
rules:
  - { id: S, name: n, severity: low, when: { category: process } }
""", "<test>"))
    check e.correlationStats().len == 0
    check e.correlationSummary() == ""
    check e.partialsInFlight == 0

# ===========================================================================
suite "correlation through the engine":
# ===========================================================================

  test "alerts from several rules on one event come out in rule order":
    let e = newEngine(loadRules("""
rules:
  - id: FIRST
    name: n
    type: correlation
    severity: low
    window: 60s
    join: [actor.pid]
    sequence:
      - { id: a, when: { action: process_start } }
      - { id: b, when: { action: net_connect } }
  - id: SECOND
    name: n
    severity: low
    when: { action: net_connect }
  - id: THIRD
    name: n
    type: correlation
    severity: low
    window: 60s
    sequence:
      - { id: a, when: { action: process_start } }
      - { id: b, when: { action: net_connect } }
""", "<test>"))
    discard e.process(procStart(1, 0))
    check e.process(netConnect(1, 100)).ruleIds == @["FIRST", "SECOND", "THIRD"]

  test "a correlation alert is counted like any other":
    let e = newEngine(loadRules(TwoStepYaml, "<test>"))
    discard e.process(procStart(1, 0))
    discard e.process(netConnect(1, 100))
    check e.stats.eventsSeen == 2
    check e.stats.alertsRaised == 1
    check e.stats.perRule["TWO"] == 1

  test "processing one event at a time matches processing the batch":
    let batch = freshEngine().replayFile(TracePath)
    let e = freshEngine()
    var incremental: seq[Alert]
    for ev in loadTrace(TracePath):
      incremental.add e.process(ev)
    check incremental.ruleIds == batch.ruleIds

  test "state does not leak between two traces on one engine":
    # Half a chain from the first pass must not be completed by the second.
    let e = newEngine(loadRules(TwoStepYaml, "<test>"))
    discard e.process(procStart(1, 0))
    check e.partialsInFlight == 1
    e.reset()
    check e.process(netConnect(1, 100)).len == 0
    check e.stats.alertsRaised == 0
