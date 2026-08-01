## Argus — JSON serialization for events and alerts.
##
## Written by hand rather than derived, for three reasons: the wire format is a
## published contract other tools consume, object variants do not auto-marshal
## into a shape a SIEM would enjoy, and recorded traces must round-trip exactly
## so replay tests are meaningful.
##
## The output is deterministic: keys are emitted in a fixed order and maps are
## sorted, so two runs over the same input produce byte-identical lines.

import std/[json, tables, strutils, times]
import ./types, ./alert

type
  EventParseError* = object of CatchableError
    ## Raised when a JSON document is not a well-formed serialized event.

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

proc expectObject(n: JsonNode; what: string): JsonNode =
  if n.isNil or n.kind != JObject:
    raise newException(EventParseError, what & ": expected a JSON object, got " &
      (if n.isNil: "nothing" else: $n.kind))
  n

proc str(n: JsonNode; key: string; default = ""): string =
  ## Optional string field.
  if n.hasKey(key) and n[key].kind == JString: n[key].getStr else: default

proc reqStr(n: JsonNode; key, what: string): string =
  if not n.hasKey(key) or n[key].kind != JString:
    raise newException(EventParseError, what & ": missing string field '" & key & "'")
  n[key].getStr

proc num(n: JsonNode; key: string; default = 0): int =
  ## Optional integer field.
  if n.hasKey(key) and n[key].kind == JInt: n[key].getInt else: default

proc strSeq(n: JsonNode; key: string): seq[string] =
  if n.hasKey(key) and n[key].kind == JArray:
    for item in n[key]:
      if item.kind != JString:
        raise newException(EventParseError, "'" & key & "': expected an array of strings")
      result.add item.getStr

proc strTable(n: JsonNode; key: string): Table[string, string] =
  result = initTable[string, string]()
  if n.hasKey(key) and n[key].kind == JObject:
    for k, v in n[key]:
      result[k] = (if v.kind == JString: v.getStr else: $v)

proc parseEnumOrFail[T: enum](s: string; what: string): T =
  try:
    parseEnum[T](s)
  except ValueError:
    raise newException(EventParseError, what & ": unknown value '" & s & "'")

# ---------------------------------------------------------------------------
# Event -> JSON
# ---------------------------------------------------------------------------

proc toJson*(a: Actor): JsonNode =
  result = newJObject()
  result["pid"] = %a.pid
  result["ppid"] = %a.ppid
  result["exe"] = %a.exe
  result["cmdline"] = %a.cmdline
  result["uid"] = %a.uid
  result["user"] = %a.user
  result["parentExe"] = %a.parentExe

proc toJson*(t: Target): JsonNode =
  result = newJObject()
  result["kind"] = %($t.kind)
  case t.kind
  of tkNone:
    discard
  of tkFile:
    result["path"] = %t.path
    result["newPath"] = %t.newPath
  of tkNetwork:
    result["protocol"] = %t.protocol
    result["localAddr"] = %t.localAddr
    result["localPort"] = %t.localPort
    result["remoteAddr"] = %t.remoteAddr
    result["remotePort"] = %t.remotePort
    result["direction"] = %t.direction
  of tkProcess:
    result["targetPid"] = %t.targetPid
    result["targetExe"] = %t.targetExe

proc toJson*(ev: Event): JsonNode =
  result = newJObject()
  result["id"] = %ev.id
  result["timestamp"] = %formatTimestamp(ev.timestamp)
  result["host"] = %ev.host
  result["category"] = %($ev.category)
  result["action"] = %($ev.action)
  result["actor"] = toJson(ev.actor)
  result["target"] = toJson(ev.target)
  let raw = newJObject()
  for k in ev.sortedRawKeys:
    raw[k] = %ev.raw[k]
  result["raw"] = raw

# ---------------------------------------------------------------------------
# JSON -> Event
# ---------------------------------------------------------------------------

proc parseActor*(n: JsonNode): Actor =
  if n.isNil or n.kind != JObject:
    return initActor(UnknownId)
  Actor(
    pid: num(n, "pid", UnknownId),
    ppid: num(n, "ppid", UnknownId),
    exe: str(n, "exe"),
    cmdline: strSeq(n, "cmdline"),
    uid: num(n, "uid", UnknownId),
    user: str(n, "user"),
    parentExe: str(n, "parentExe"))

proc parseTarget*(n: JsonNode): Target =
  if n.isNil or n.kind != JObject:
    return noTarget()
  let kind = parseEnumOrFail[TargetKind](str(n, "kind", $tkNone), "target.kind")
  case kind
  of tkNone:
    noTarget()
  of tkFile:
    fileTarget(str(n, "path"), str(n, "newPath"))
  of tkNetwork:
    networkTarget(
      protocol = str(n, "protocol"),
      remoteAddr = str(n, "remoteAddr"),
      remotePort = num(n, "remotePort"),
      localAddr = str(n, "localAddr"),
      localPort = num(n, "localPort"),
      direction = str(n, "direction"))
  of tkProcess:
    processTarget(num(n, "targetPid", UnknownId), str(n, "targetExe"))

proc parseEvent*(n: JsonNode): Event =
  ## Rebuild an event from its JSON form.
  ##
  ## The category is re-derived from the action rather than trusted from the
  ## document, so a hand-edited trace cannot smuggle in an inconsistent event.
  let n = expectObject(n, "event")
  let action = parseEnumOrFail[EventAction](reqStr(n, "action", "event"), "event.action")
  let tsRaw = reqStr(n, "timestamp", "event")
  var ts: Time
  try:
    ts = parseTimestamp(tsRaw)
  except TimeParseError:
    raise newException(EventParseError,
      "event.timestamp: '" & tsRaw & "' is not " & TimestampFormat)
  Event(
    id: str(n, "id"),
    timestamp: ts,
    host: str(n, "host"),
    category: categoryOf(action),
    action: action,
    actor: parseActor(n.getOrDefault("actor")),
    target: parseTarget(n.getOrDefault("target")),
    raw: strTable(n, "raw"))

proc parseEvent*(line: string): Event =
  ## Parse one serialized event from text.
  try:
    parseEvent(parseJson(line))
  except JsonParsingError as e:
    raise newException(EventParseError, "event: invalid JSON: " & e.msg)

proc toJsonLine*(ev: Event): string =
  ## One event as a single JSONL record (no trailing newline).
  $toJson(ev)

# ---------------------------------------------------------------------------
# Alert <-> JSON
# ---------------------------------------------------------------------------

proc toJson*(a: AttackRef): JsonNode =
  result = newJObject()
  result["tactic"] = %a.tactic
  result["technique"] = %a.technique
  result["url"] = %attackUrl(a)

proc toJson*(a: Alert): JsonNode =
  result = newJObject()
  result["id"] = %a.id
  result["timestamp"] = %formatTimestamp(a.timestamp)
  result["host"] = %a.host
  let rule = newJObject()
  rule["id"] = %a.ruleId
  rule["name"] = %a.ruleName
  result["rule"] = rule
  result["severity"] = %($a.severity)
  result["description"] = %a.description
  result["attack"] = toJson(a.attack)
  let fields = newJObject()
  for k in a.sortedFieldKeys:
    fields[k] = %a.fields[k]
  result["fields"] = fields
  let events = newJArray()
  for ev in a.events:
    events.add toJson(ev)
  result["events"] = events

proc parseAlert*(n: JsonNode): Alert =
  ## Rebuild an alert from its JSON form. Mainly for tests and for tools that
  ## re-read an Argus alert file.
  let n = expectObject(n, "alert")
  let rule = n.getOrDefault("rule")
  let tsRaw = reqStr(n, "timestamp", "alert")
  var ts: Time
  try:
    ts = parseTimestamp(tsRaw)
  except TimeParseError:
    raise newException(EventParseError,
      "alert.timestamp: '" & tsRaw & "' is not " & TimestampFormat)
  var events: seq[Event]
  if n.hasKey("events") and n["events"].kind == JArray:
    for item in n["events"]:
      events.add parseEvent(item)
  let attackNode = n.getOrDefault("attack")
  var attack = AttackRef()
  if not attackNode.isNil and attackNode.kind == JObject:
    attack = AttackRef(tactic: str(attackNode, "tactic"),
                       technique: str(attackNode, "technique"))
  var severity = sevInfo
  let sevRaw = str(n, "severity", $sevInfo)
  try:
    severity = parseSeverity(sevRaw)
  except ValueError:
    raise newException(EventParseError, "alert.severity: unknown value '" & sevRaw & "'")
  Alert(
    id: str(n, "id"),
    timestamp: ts,
    host: str(n, "host"),
    ruleId: (if rule.isNil: "" else: str(rule, "id")),
    ruleName: (if rule.isNil: "" else: str(rule, "name")),
    severity: severity,
    description: str(n, "description"),
    attack: attack,
    events: events,
    fields: strTable(n, "fields"))

proc parseAlert*(line: string): Alert =
  try:
    parseAlert(parseJson(line))
  except JsonParsingError as e:
    raise newException(EventParseError, "alert: invalid JSON: " & e.msg)

proc toJsonLine*(a: Alert): string =
  ## One alert as a single JSONL record (no trailing newline).
  $toJson(a)

# ---------------------------------------------------------------------------
# Traces
# ---------------------------------------------------------------------------

iterator parseTrace*(content: string): Event =
  ## Read a JSONL trace: one serialized event per line, blank lines and `#`
  ## comments ignored. This is the input format for replay tests, which is how
  ## rules get tested without any live host activity.
  var lineNo = 0
  for rawLine in content.splitLines:
    inc lineNo
    let line = rawLine.strip()
    if line.len == 0 or line.startsWith('#'):
      continue
    try:
      yield parseEvent(line)
    except EventParseError as e:
      raise newException(EventParseError, "line " & $lineNo & ": " & e.msg)

proc loadTrace*(path: string): seq[Event] =
  ## Read every event from a JSONL trace file.
  for ev in parseTrace(readFile(path)):
    result.add ev

proc saveTrace*(path: string; events: seq[Event]) =
  ## Write events as a JSONL trace — the counterpart of `loadTrace`, used to
  ## record fixtures.
  var buf = ""
  for ev in events:
    buf.add toJsonLine(ev)
    buf.add '\n'
  writeFile(path, buf)
