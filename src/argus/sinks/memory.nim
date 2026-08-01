## Argus — in-memory sink.
##
## A test double, and the mechanism replay tests use to assert which rules
## fired. It is part of the shipped library rather than the test tree because
## anything embedding the engine wants the same capability.

import ../[alert, sink]

type
  MemorySink* = ref object of Sink
    alerts*: seq[Alert]

proc newMemorySink*(minSeverity = sevInfo): MemorySink =
  MemorySink(name: "memory", minSeverity: minSeverity)

method emit*(s: MemorySink; a: Alert) =
  s.alerts.add a

proc clear*(s: MemorySink) =
  s.alerts.setLen 0

func len*(s: MemorySink): int =
  s.alerts.len

func ruleIds*(s: MemorySink): seq[string] =
  ## The rule that produced each captured alert, in order — the usual thing a
  ## replay test asserts on.
  for a in s.alerts:
    result.add a.ruleId
