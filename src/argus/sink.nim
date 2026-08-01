## Argus — the alert sink interface.
##
## A sink is anywhere an alert can go. The engine knows only this interface, so
## adding syslog, HTTP or a message queue later is a new subclass and no change
## anywhere else.

import ./alert

type
  Sink* = ref object of RootObj
    name*: string          ## identifies the sink in logs and errors
    minSeverity*: Severity ## alerts below this floor are dropped by `submit`

method emit*(s: Sink; a: Alert) {.base, gcsafe.} =
  ## Deliver one alert. Implementations override this.
  ##
  ## Prefer calling `submit`, which applies the sink's severity floor first.
  raise newException(CatchableError,
    "sink '" & s.name & "': emit is not implemented")

method close*(s: Sink) {.base, gcsafe.} =
  ## Flush and release resources. Must be idempotent — `close` is called on
  ## shutdown paths that may already have run.
  discard

proc submit*(s: Sink; a: Alert) =
  ## Deliver an alert if it clears this sink's severity floor.
  if rank(a.severity) >= rank(s.minSeverity):
    s.emit(a)

type
  SinkGroup* = ref object
    ## Fan an alert out to several sinks.
    ##
    ## One failing sink must not silence the others: a full disk on the JSON
    ## file sink should never cost you the console alert. Failures are
    ## collected and reported after every sink has had its turn.
    sinks*: seq[Sink]

  SinkError* = object of CatchableError

proc newSinkGroup*(sinks: varargs[Sink]): SinkGroup =
  SinkGroup(sinks: @sinks)

proc add*(g: SinkGroup; s: Sink) =
  g.sinks.add s

proc submit*(g: SinkGroup; a: Alert) =
  ## Submit to every sink. If any raised, one aggregated error is raised after
  ## all of them have been tried.
  var failures: seq[string]
  for s in g.sinks:
    try:
      s.submit(a)
    except CatchableError as e:
      failures.add s.name & ": " & e.msg
  if failures.len > 0:
    var msg = "alert delivery failed for " & $failures.len & " sink(s):"
    for f in failures:
      msg.add "\n  - " & f
    raise newException(SinkError, msg)

proc close*(g: SinkGroup) =
  ## Close every sink, ignoring individual failures so that one bad sink cannot
  ## leak the others' file handles.
  for s in g.sinks:
    try:
      s.close()
    except CatchableError:
      discard
