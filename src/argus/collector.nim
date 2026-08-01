## Argus — the collector interface.
##
## One abstract base, so a new event source or a new operating system can be
## added without the engine, the rules or the sinks changing. Collectors are
## the only code allowed to know what a `/proc` file or an inotify mask looks
## like; everything they emit is already normalized.
##
## **Collectors observe. That is the whole of their authority.** Nothing here
## opens a handle for writing, signals another process, or loads code into one.
## A collector that needed to would be the wrong design for this project.
##
## Each collector declares the privilege it wants and what it can still see
## without it, so `argus doctor` can tell you honestly what you are and are not
## monitoring instead of silently collecting nothing.

import std/strutils
import ./[types, bus]

type
  Privilege* = object
    what*: string     ## the capability or access, e.g. "read /proc/<pid>/exe"
    why*: string      ## the telemetry it buys
    optional*: bool   ## true when a degraded mode exists without it

  Collector* = ref object of RootObj
    name*: string
    running*: bool

  CollectorError* = object of CatchableError

func privilege*(what, why: string; optional = false): Privilege =
  Privilege(what: what, why: why, optional: optional)

method start*(c: Collector; b: EventBus) {.base, gcsafe.} =
  ## Begin collecting, publishing normalized events onto the bus.
  ##
  ## Must not block: a collector with a long-running reader owns a thread and
  ## returns once it is spawned.
  raise newException(CollectorError,
    "collector '" & c.name & "': start is not implemented")

method stop*(c: Collector) {.base, gcsafe.} =
  ## Stop collecting and release resources. Must be idempotent — shutdown
  ## paths overlap.
  c.running = false

method privileges*(c: Collector): seq[Privilege] {.base, gcsafe.} =
  ## What this collector needs, and why. Declared up front so it can be
  ## reported before anything is collected.
  @[]

method available*(c: Collector): bool {.base, gcsafe.} =
  ## Whether this collector can run here at all: right platform, kernel
  ## feature present, access held.
  false

method unavailableReason*(c: Collector): string {.base, gcsafe.} =
  ## Why `available` is false, in words a user can act on.
  "not available on this platform"

method describe*(c: Collector): string {.base, gcsafe.} =
  ## One line for `argus doctor`.
  c.name

# ---------------------------------------------------------------------------
# Managing several collectors
# ---------------------------------------------------------------------------

type
  CollectorSet* = ref object
    ## Starts and stops a group of collectors together.
    collectors*: seq[Collector]

proc newCollectorSet*(collectors: varargs[Collector]): CollectorSet =
  CollectorSet(collectors: @collectors)

proc add*(s: CollectorSet; c: Collector) =
  s.collectors.add c

func len*(s: CollectorSet): int =
  s.collectors.len

proc availableCollectors*(s: CollectorSet): seq[Collector] =
  for c in s.collectors:
    if c.available:
      result.add c

proc startAll*(s: CollectorSet; b: EventBus): seq[string] =
  ## Start every available collector. Returns a line per collector that was
  ## skipped or failed, so the caller can report exactly what is not being
  ## watched rather than implying full coverage.
  for c in s.collectors:
    if not c.available:
      result.add c.name & ": " & c.unavailableReason()
      continue
    try:
      c.start(b)
    except CatchableError as e:
      result.add c.name & ": failed to start: " & e.msg

proc stopAll*(s: CollectorSet) =
  ## Stop everything, tolerating individual failures so one bad collector
  ## cannot leak the others' resources.
  for c in s.collectors:
    try:
      c.stop()
    except CatchableError:
      discard

proc privilegeReport*(s: CollectorSet): string =
  ## A human-readable account of what each collector needs and whether it can
  ## run. This is what makes "least privilege" checkable rather than a claim.
  var lines: seq[string]
  for c in s.collectors:
    let status = if c.available: "available" else: "unavailable"
    lines.add c.name & " — " & status
    if not c.available:
      lines.add "    reason: " & c.unavailableReason()
    let privs = c.privileges()
    if privs.len == 0:
      lines.add "    privilege: none required"
    for p in privs:
      lines.add "    privilege: " & p.what &
        (if p.optional: " (optional)" else: " (required)")
      lines.add "        for: " & p.why
  lines.join("\n")
