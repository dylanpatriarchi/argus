## Argus — the alert model.
##
## An alert is what the detection engine produces when a rule matches. It
## carries the identity of the rule, its severity, its MITRE ATT&CK mapping,
## and — crucially — the normalized events that caused it, so a reader can see
## the evidence rather than take the verdict on faith.

import std/[times, tables, strutils, algorithm]
import ./types

type
  Severity* = enum
    sevInfo     = "info"
    sevLow      = "low"
    sevMedium   = "medium"
    sevHigh     = "high"
    sevCritical = "critical"

  AttackRef* = object
    ## A MITRE ATT&CK mapping. Every rule carries one so alerts can be pivoted
    ## on technique in a SIEM.
    tactic*: string    ## e.g. "execution"
    technique*: string ## e.g. "T1059.004"; "" when deliberately unmapped

  Alert* = object
    id*: string
    timestamp*: Time
    host*: string
    ruleId*: string
    ruleName*: string
    severity*: Severity
    description*: string
    attack*: AttackRef
    events*: seq[Event]         ## the evidence, in the order it was observed
    fields*: Table[string, string] ## extra rule-supplied context

func rank*(s: Severity): int =
  ## Total order on severity, so sinks can filter with `>=`.
  ord(s)

func parseSeverity*(s: string): Severity =
  ## Parse a severity name from a rule file. Raises `ValueError` on an unknown
  ## name rather than silently defaulting — a typo in a rule should be loud.
  case s.strip().toLowerAscii()
  of "info": sevInfo
  of "low": sevLow
  of "medium", "med": sevMedium
  of "high": sevHigh
  of "critical", "crit": sevCritical
  else: raise newException(ValueError, "unknown severity: " & s)

func attackUrl*(a: AttackRef): string =
  ## Canonical ATT&CK URL for the technique, derived from its id.
  ## `T1059.004` becomes `.../techniques/T1059/004/`. Empty when unmapped or
  ## when the id is not a recognizable technique reference.
  let t = a.technique.strip()
  if t.len < 2 or t[0] notin {'T', 't'}:
    return ""
  let parts = t.split('.')
  for p in parts:
    if p.len == 0: return ""
  case parts.len
  of 1: "https://attack.mitre.org/techniques/" & parts[0].toUpperAscii & "/"
  of 2: "https://attack.mitre.org/techniques/" & parts[0].toUpperAscii & "/" &
        parts[1] & "/"
  else: ""

proc initAlert*(ruleId, ruleName: string; severity: Severity;
                events: seq[Event]; description = "";
                attack = AttackRef(); host = ""; timestamp = getTime();
                id = "";
                fields: Table[string, string] = initTable[string, string]()): Alert =
  ## Build an alert. The host defaults to the host of the first contributing
  ## event, which keeps replayed traces attributed to the machine they were
  ## recorded on rather than to the machine replaying them.
  let resolvedHost =
    if host.len > 0: host
    elif events.len > 0: events[0].host
    else: defaultHost()
  Alert(
    id: if id.len > 0: id else: newEventId(),
    timestamp: truncateToMillis(timestamp),
    host: resolvedHost,
    ruleId: ruleId,
    ruleName: ruleName,
    severity: severity,
    description: description,
    attack: attack,
    events: events,
    fields: fields)

func sortedFieldKeys*(a: Alert): seq[string] =
  ## Context keys in a deterministic order, for stable serialized output.
  for k in a.fields.keys:
    result.add k
  result.sort()
