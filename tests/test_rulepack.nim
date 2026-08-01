## Tests for the shipped starter rule pack.
##
## The pack is documentation as much as code: it is the first thing a reader
## looks at to learn what a rule can express. So it gets held to the same
## standard as the engine — it must load, every rule must be reachable, and it
## must actually detect the trace it claims to detect.

import std/[unittest, os, strutils, sets, tables, options, times]
import argus/[types, alert, rule, ruleload, engine, fields, serialization]

const
  RepoRoot = currentSourcePath().parentDir.parentDir
  RulesDir = RepoRoot / "rules"
  TracePath = RepoRoot / "tests" / "data" / "sample_trace.jsonl"

let pack = loadRuleDir(RulesDir)

suite "the pack is well-formed":

  test "it loads":
    check pack.len > 0

  test "every rule has a name and a description":
    for r in pack.rules:
      check (r.id, r.name.len > 0) == (r.id, true)
      check (r.id, r.description.len > 0) == (r.id, true)

  test "every rule carries a MITRE ATT&CK technique with a resolvable URL":
    # The whole point of the mapping is that an analyst can pivot on it.
    for r in pack.rules:
      check (r.id, r.attack.technique.len > 0) == (r.id, true)
      check (r.id, r.attack.tactic.len > 0) == (r.id, true)
      check (r.id, attackUrl(r.attack).len > 0) == (r.id, true)

  test "rule ids are unique and follow the ARG- convention":
    var seen: HashSet[string]
    for r in pack.rules:
      check r.id notin seen
      seen.incl r.id
      check r.id.startsWith("ARG-")

  test "every rule references only fields the event model actually has":
    # loadRuleDir already enforces this; asserting it here means a future
    # rename of a field path fails in the pack's own test, not mysteriously
    # at load time on someone's host.
    for r in pack.rules:
      for path in r.referencedFields():
        check (r.id, path, isKnownField(path)) == (r.id, path, true)

  test "every rule is enabled — a shipped rule that is off is just confusing":
    for r in pack.rules:
      check (r.id, r.enabled) == (r.id, true)

  test "severities are spread rather than everything being critical":
    # A pack where everything is critical trains people to ignore it.
    var bySeverity: CountTable[Severity]
    for r in pack.rules:
      bySeverity.inc r.severity
    check bySeverity.len >= 3

suite "coverage across the pipeline":

  test "the pack covers process, file and network events":
    var categories: HashSet[string]
    for r in pack.rules:
      if r.kind == rkSingle and r.prefilter.category.isSome:
        categories.incl $r.prefilter.category.get
      for path in r.referencedFields():
        if path.startsWith("target.path"): categories.incl "file"
        elif path.startsWith("target.remote") or path.startsWith("target.local"):
          categories.incl "network"
        elif path.startsWith("actor.exe") or path.startsWith("actor.cmdline"):
          categories.incl "process"
    check "process" in categories
    check "file" in categories
    check "network" in categories

  test "the pack includes correlation rules":
    var correlations = 0
    for r in pack.rules:
      if r.kind == rkCorrelation:
        inc correlations
    check correlations >= 2

  test "every correlation rule has at least two steps and a positive window":
    for r in pack.rules:
      if r.kind == rkCorrelation:
        check (r.id, r.steps.len >= 2) == (r.id, true)
        check (r.id, r.window.inMilliseconds > 0) == (r.id, true)

  test "no correlation rule joins an actor field across a file step":
    # File events carry no actor — neither inotify nor a directory scan knows
    # which process made a change — so `joinKey` on any actor field returns
    # empty and the event can neither seed nor advance a chain.
    #
    # A rule pairing a file step with a process step on `actor.pid` therefore
    # loads without complaint and can NEVER fire. That is precisely the
    # silently-never-fires failure this project refuses to ship, and it is
    # invisible to every other test here, so it gets its own.
    for r in pack.rules:
      if r.kind != rkCorrelation: continue
      var joinsOnActor = false
      for j in r.join:
        if j.startsWith("actor."):
          joinsOnActor = true
      if not joinsOnActor: continue
      for step in r.steps:
        let touchesFiles =
          (step.prefilter.category.isSome and step.prefilter.category.get == ecFile) or
          (step.prefilter.action.isSome and categoryOf(step.prefilter.action.get) == ecFile)
        if touchesFiles:
          checkpoint "rule " & r.id & " step '" & step.id &
            "' matches file events but the rule joins on an actor field, " &
            "so this chain can never complete"
        check not touchesFiles

  test "a file event really does produce an empty join key on actor fields":
    # The premise of the test above, asserted directly so it cannot rot.
    let fileEvent = initEvent(aFileCreate, initActor(UnknownId),
                              fileTarget("/tmp/staged"), host = "h")
    check joinKey(fileEvent, @["actor.pid"]) == ""
    check joinKey(fileEvent, @["actor.user"]) == ""

suite "the pack detects the sample trace":

  let alerts = newEngine(pack).replayFile(TracePath)

  test "it fires on the intrusion half of the trace":
    var ids: HashSet[string]
    for a in alerts:
      ids.incl a.ruleId
    check "ARG-PROC-001" in ids # nginx spawned bash
    check "ARG-FILE-001" in ids # bash wrote a cron entry
    check "ARG-NET-001" in ids  # bash connected out

  test "the correlation rule links the shell to its outbound connection":
    var correlated: seq[Alert]
    for a in alerts:
      if a.ruleId == "ARG-CORR-001":
        correlated.add a
    check correlated.len == 1
    # The evidence must be the whole chain, not just the last link.
    check correlated[0].events.len == 2
    check correlated[0].events[0].action == aProcessStart
    check correlated[0].events[1].action == aNetConnect
    check correlated[0].events[0].actor.pid == correlated[0].events[1].actor.pid

  test "it stays silent on the benign package-manager activity":
    # The trace contains apt writing to /etc three times. A pack that alerts
    # on those is noise, and noise is how a real deployment gets muted.
    for a in alerts:
      for ev in a.events:
        if ev.actor.exe == "/usr/bin/apt":
          checkpoint "rule " & a.ruleId & " fired on benign apt activity"
          check false

  test "replaying twice is byte-identical":
    let second = newEngine(pack).replayFile(TracePath)
    check alerts.len == second.len
    for i in 0 ..< alerts.len:
      check toJsonLine(alerts[i]).replace(alerts[i].id, "ID") ==
            toJsonLine(second[i]).replace(second[i].id, "ID")

suite "every correlation rule is actually reachable":

  # A correlation rule that cannot complete is the worst thing this pack could
  # ship, so each one gets a hand-built chain proving it fires.

  proc fires(ruleId: string; events: seq[Event]): bool =
    for a in newEngine(pack).processAll(events):
      if a.ruleId == ruleId:
        return true
    false

  let t0 = parseTimestamp("2026-08-01T12:00:00.000Z")

  proc webShell(pid: int; at: Time): Event =
    initEvent(aProcessStart,
              initActor(pid, ppid = 1240, exe = "/usr/bin/bash",
                        cmdline = @["bash", "-i"], uid = 33, user = "www-data",
                        parentExe = "/usr/sbin/nginx"),
              host = "web-01", timestamp = at)

  test "ARG-CORR-001 fires on shell-then-egress":
    check fires("ARG-CORR-001", @[
      webShell(4711, t0),
      initEvent(aNetConnect, initActor(4711, exe = "/usr/bin/bash", uid = 33,
                                       user = "www-data"),
                networkTarget("tcp", "203.0.113.10", 4444, "10.0.2.15", 51234),
                host = "web-01", timestamp = t0 + initDuration(seconds = 5))])

  test "ARG-CORR-002 fires on shell-then-listen":
    check fires("ARG-CORR-002", @[
      webShell(4711, t0),
      initEvent(aNetListen, initActor(4711, exe = "/usr/bin/bash", uid = 33,
                                      user = "www-data"),
                networkTarget("tcp", "", 0, "0.0.0.0", 4444, "listen"),
                host = "web-01", timestamp = t0 + initDuration(seconds = 5))])

  test "ARG-CORR-003 fires on recon-then-egress by one account":
    check fires("ARG-CORR-003", @[
      initEvent(aProcessStart,
                initActor(5000, exe = "/usr/bin/whoami", uid = 33,
                          user = "www-data"),
                host = "web-01", timestamp = t0),
      initEvent(aNetConnect, initActor(5001, exe = "/usr/bin/curl", uid = 33,
                                       user = "www-data"),
                networkTarget("tcp", "203.0.113.10", 4444, "10.0.2.15", 51234),
                host = "web-01", timestamp = t0 + initDuration(seconds = 30))])

  test "a chain outside its window does not fire":
    check not fires("ARG-CORR-001", @[
      webShell(4711, t0),
      initEvent(aNetConnect, initActor(4711, exe = "/usr/bin/bash"),
                networkTarget("tcp", "203.0.113.10", 4444, "10.0.2.15", 51234),
                host = "web-01", timestamp = t0 + initDuration(minutes = 30))])

  test "a chain whose steps belong to different actors does not fire":
    check not fires("ARG-CORR-001", @[
      webShell(4711, t0),
      initEvent(aNetConnect, initActor(9999, exe = "/usr/bin/bash"),
                networkTarget("tcp", "203.0.113.10", 4444, "10.0.2.15", 51234),
                host = "web-01", timestamp = t0 + initDuration(seconds = 5))])

suite "the pack does not fire on an empty or quiet trace":

  test "no events, no alerts":
    check newEngine(pack).processAll(@[]).len == 0

  test "an ordinary process starting raises nothing":
    let quiet = initEvent(aProcessStart,
                          initActor(100, ppid = 1, exe = "/usr/bin/vim",
                                    cmdline = @["vim", "notes.txt"], uid = 1000,
                                    user = "alice", parentExe = "/usr/bin/bash"),
                          host = "workstation")
    check newEngine(pack).process(quiet).len == 0

  test "an ordinary HTTPS connection raises nothing":
    let quiet = initEvent(aNetConnect,
                          initActor(200, exe = "/usr/bin/curl", uid = 1000,
                                    user = "alice"),
                          networkTarget("tcp", "93.184.216.34", 443,
                                        "10.0.0.5", 40000),
                          host = "workstation")
    check newEngine(pack).process(quiet).len == 0
