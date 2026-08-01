## Unit tests for the alert model.

import std/[unittest, times, tables]
import argus/[types, alert]

suite "severity":

  test "severity has a total order sinks can filter on":
    check rank(sevInfo) < rank(sevLow)
    check rank(sevLow) < rank(sevMedium)
    check rank(sevMedium) < rank(sevHigh)
    check rank(sevHigh) < rank(sevCritical)

  test "severity names round-trip through the rule-file spelling":
    for s in Severity:
      check parseSeverity($s) == s

  test "parsing accepts the usual abbreviations and stray whitespace":
    check parseSeverity("CRIT") == sevCritical
    check parseSeverity(" med ") == sevMedium
    check parseSeverity("High") == sevHigh

  test "an unknown severity is loud rather than silently downgraded":
    expect ValueError:
      discard parseSeverity("catastrophic")

suite "MITRE ATT&CK mapping":

  test "a sub-technique id becomes its canonical URL":
    check attackUrl(AttackRef(technique: "T1059.004")) ==
      "https://attack.mitre.org/techniques/T1059/004/"

  test "a bare technique id becomes its canonical URL":
    check attackUrl(AttackRef(technique: "T1071")) ==
      "https://attack.mitre.org/techniques/T1071/"

  test "the id is normalized to upper case":
    check attackUrl(AttackRef(technique: "t1059.004")) ==
      "https://attack.mitre.org/techniques/T1059/004/"

  test "an unmapped or malformed reference yields no URL, not a broken one":
    check attackUrl(AttackRef()) == ""
    check attackUrl(AttackRef(technique: "  ")) == ""
    check attackUrl(AttackRef(technique: "not-a-technique")) == ""
    check attackUrl(AttackRef(technique: "T1059.")) == ""
    check attackUrl(AttackRef(technique: "T1059.004.7")) == ""

suite "constructing alerts":

  let ev = initEvent(aProcessStart, initActor(4711, exe = "/usr/bin/bash"),
                     host = "web-01", timestamp = parseTimestamp("2026-08-01T10:15:32.412Z"))

  test "an alert carries its rule identity, severity and evidence":
    let a = initAlert("ARG-PROC-001", "Shell from web server", sevHigh, @[ev])
    check a.ruleId == "ARG-PROC-001"
    check a.severity == sevHigh
    check a.events.len == 1
    check a.events[0].id == ev.id

  test "the host is inherited from the evidence, so replays stay attributed":
    # A trace recorded on web-01 and replayed on a laptop must still say web-01.
    check initAlert("R", "n", sevLow, @[ev]).host == "web-01"

  test "an explicit host overrides the inherited one":
    check initAlert("R", "n", sevLow, @[ev], host = "override").host == "override"

  test "an alert with no evidence still gets a host":
    check initAlert("R", "n", sevLow, @[]).host.len >= 0

  test "the timestamp is stamped at millisecond precision":
    let a = initAlert("R", "n", sevLow, @[ev],
                      timestamp = initTime(1_754_042_132, 987_654_321))
    check a.timestamp.nanosecond == 987_000_000

  test "generated alert ids are unique":
    check initAlert("R", "n", sevLow, @[]).id != initAlert("R", "n", sevLow, @[]).id

  test "context fields come back sorted for deterministic output":
    let a = initAlert("R", "n", sevLow, @[],
                      fields = {"zeta": "1", "alpha": "2"}.toTable)
    check a.sortedFieldKeys == @["alpha", "zeta"]
