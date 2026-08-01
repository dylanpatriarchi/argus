## Argus — field path resolution.
##
## Rules address event fields by dotted path (`actor.exe`, `target.remotePort`,
## `raw.source`). This module is the single place that knows the mapping from
## path to value, so adding a field to the event model means adding it here and
## nowhere else.
##
## **Absence is a first-class result.** `target.path` on a network event is not
## an empty string, it is *absent*, and every operator except `not_exists`
## fails against absent. That is what lets rules be written without defensive
## category guards. A field the collector could not read — an unreadable `exe`,
## an unknown `uid` — is absent for the same reason: "we did not observe this"
## and "we observed the empty string" are different facts.

import std/[tables, strutils]
import ./types

type
  FieldKind* = enum
    fkAbsent
    fkString
    fkInt
    fkStringList

  FieldValue* = object
    case kind*: FieldKind
    of fkAbsent: discard
    of fkString: str*: string
    of fkInt: num*: int
    of fkStringList: list*: seq[string]

func absent*(): FieldValue =
  FieldValue(kind: fkAbsent)

func fv*(s: string): FieldValue =
  ## A string value — or absent, if the collector left it empty.
  if s.len == 0: absent() else: FieldValue(kind: fkString, str: s)

func fvInt*(i: int): FieldValue =
  ## An integer value — or absent, if it is the unknown sentinel.
  if i == UnknownId: absent() else: FieldValue(kind: fkInt, num: i)

func fvExactInt*(i: int): FieldValue =
  ## An integer that is meaningful even at the sentinel value (a port of 0 on a
  ## listening socket, say). Used where `UnknownId` is not the unknown marker.
  FieldValue(kind: fkInt, num: i)

func fv*(l: seq[string]): FieldValue =
  if l.len == 0: absent() else: FieldValue(kind: fkStringList, list: l)

func isAbsent*(v: FieldValue): bool =
  v.kind == fkAbsent

func `$`*(v: FieldValue): string =
  case v.kind
  of fkAbsent: "<absent>"
  of fkString: v.str
  of fkInt: $v.num
  of fkStringList: v.list.join(" ")

# ---------------------------------------------------------------------------
# The path table
# ---------------------------------------------------------------------------

const
  RawPrefix* = "raw."

  KnownFields* = [
    "id", "timestamp", "host", "category", "action",
    "actor.pid", "actor.ppid", "actor.uid",
    "actor.exe", "actor.user", "actor.parentExe",
    "actor.cmdline", "actor.cmdlineText",
    "target.kind",
    "target.path", "target.newPath",
    "target.protocol", "target.localAddr", "target.remoteAddr",
    "target.direction", "target.localPort", "target.remotePort",
    "target.targetPid", "target.targetExe",
  ] ## Every path a rule may name, `raw.*` aside. The rule loader checks
    ## against this so a typo in a rule file is rejected at load time rather
    ## than silently never matching.

func isKnownField*(path: string): bool =
  ## Whether a rule may reference this path.
  if path.startsWith(RawPrefix):
    return path.len > RawPrefix.len
  for known in KnownFields:
    if known == path:
      return true
  false

proc getField*(ev: Event; path: string): FieldValue =
  ## Resolve a dotted field path against an event.
  ##
  ## An unknown path resolves to absent rather than raising: the loader has
  ## already rejected unknown paths, and an engine should not crash at match
  ## time over a field name.
  if path.startsWith(RawPrefix):
    let key = path[RawPrefix.len .. ^1]
    return if ev.raw.hasKey(key): fv(ev.raw[key]) else: absent()

  case path
  of "id": fv(ev.id)
  of "timestamp": fv(formatTimestamp(ev.timestamp))
  of "host": fv(ev.host)
  of "category": fv($ev.category)
  of "action": fv($ev.action)

  of "actor.pid": fvInt(ev.actor.pid)
  of "actor.ppid": fvInt(ev.actor.ppid)
  of "actor.uid": fvInt(ev.actor.uid)
  of "actor.exe": fv(ev.actor.exe)
  of "actor.user": fv(ev.actor.user)
  of "actor.parentExe": fv(ev.actor.parentExe)
  of "actor.cmdline": fv(ev.actor.cmdline)
  of "actor.cmdlineText":
    # The argv joined with single spaces, for rules that want to match the
    # command line as one string. Unquoted, unlike the console rendering:
    # this is match input, never something to be executed.
    fv(ev.actor.cmdline.join(" "))

  of "target.kind": fv($ev.target.kind)

  of "target.path":
    if ev.target.kind == tkFile: fv(ev.target.path) else: absent()
  of "target.newPath":
    if ev.target.kind == tkFile: fv(ev.target.newPath) else: absent()

  of "target.protocol":
    if ev.target.kind == tkNetwork: fv(ev.target.protocol) else: absent()
  of "target.localAddr":
    if ev.target.kind == tkNetwork: fv(ev.target.localAddr) else: absent()
  of "target.remoteAddr":
    if ev.target.kind == tkNetwork: fv(ev.target.remoteAddr) else: absent()
  of "target.direction":
    if ev.target.kind == tkNetwork: fv(ev.target.direction) else: absent()
  of "target.localPort":
    if ev.target.kind == tkNetwork: fvExactInt(ev.target.localPort) else: absent()
  of "target.remotePort":
    if ev.target.kind == tkNetwork: fvExactInt(ev.target.remotePort) else: absent()

  of "target.targetPid":
    if ev.target.kind == tkProcess: fvInt(ev.target.targetPid) else: absent()
  of "target.targetExe":
    if ev.target.kind == tkProcess: fv(ev.target.targetExe) else: absent()

  else: absent()

proc joinKey*(ev: Event; paths: seq[string]): string =
  ## A comparable key built from several fields, used by correlation rules to
  ## decide whether two events are about the same thing (same pid, same user).
  ##
  ## Returns the empty string when any component is absent: two events cannot
  ## be said to agree on a field neither of them has.
  var parts: seq[string]
  for p in paths:
    let v = getField(ev, p)
    if v.isAbsent:
      return ""
    parts.add $v
  parts.join("\x1f")
