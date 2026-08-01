## Argus — loading rules from YAML.
##
## Everything checkable is checked here: unknown field paths, unknown
## operators, regexes that do not compile, CIDRs that do not parse, `gt` given
## two values, duplicate rule ids, correlation rules with one step. A rule pack
## either loads whole or fails with a message naming the exact rule and the
## exact path inside it — a detection that silently never fires is worse than
## one that refuses to load.

import std/[json, options, os, strutils, times, algorithm, sets]
import yaml/tojson
import ./[types, alert, fields, rule]

type
  RuleLoadError* = object of CatchableError
    ## Raised for any malformed rule. The message carries the source file, the
    ## rule id, and the path within the rule.

const
  BoolTrue = ["true", "yes", "on", "1"]
  BoolFalse = ["false", "no", "off", "0"]

# ---------------------------------------------------------------------------
# Error reporting
# ---------------------------------------------------------------------------

type Ctx = object
  ## Where we are, so every error can say exactly where it came from.
  source: string
  ruleId: string
  path: string

func at(c: Ctx; segment: string): Ctx =
  result = c
  result.path = if c.path.len == 0: segment else: c.path & "." & segment

func atIndex(c: Ctx; segment: string; i: int): Ctx =
  c.at(segment & "[" & $i & "]")

proc fail(c: Ctx; msg: string) {.noreturn.} =
  var s = ""
  if c.source.len > 0: s.add c.source & ": "
  if c.ruleId.len > 0: s.add "rule " & c.ruleId & ": "
  if c.path.len > 0: s.add c.path & ": "
  s.add msg
  raise newException(RuleLoadError, s)

# ---------------------------------------------------------------------------
# Small typed readers
# ---------------------------------------------------------------------------

proc scalarText(c: Ctx; n: JsonNode): string =
  ## YAML scalars arrive as strings, ints, floats or bools depending on how
  ## they look. Rule values are compared as text, so normalize them all.
  case n.kind
  of JString: n.getStr
  of JInt: $n.getInt
  of JFloat: $n.getFloat
  of JBool: (if n.getBool: "true" else: "false")
  of JNull: ""
  else: c.fail("expected a scalar, got " & $n.kind)

proc reqString(c: Ctx; n: JsonNode; key: string): string =
  if not n.hasKey(key):
    c.fail("missing required key '" & key & "'")
  let v = c.at(key).scalarText(n[key])
  if v.strip().len == 0:
    c.at(key).fail("must not be empty")
  v.strip()

proc optString(c: Ctx; n: JsonNode; key: string; default = ""): string =
  if n.hasKey(key) and n[key].kind != JNull:
    c.at(key).scalarText(n[key]).strip()
  else:
    default

proc optBool(c: Ctx; n: JsonNode; key: string; default: bool): bool =
  if not n.hasKey(key) or n[key].kind == JNull:
    return default
  if n[key].kind == JBool:
    return n[key].getBool
  let s = c.at(key).scalarText(n[key]).strip().toLowerAscii
  if s in BoolTrue: true
  elif s in BoolFalse: false
  else: c.at(key).fail("expected a boolean, got '" & s & "'")

proc stringList(c: Ctx; n: JsonNode): seq[string] =
  ## A scalar or a sequence of scalars, both accepted anywhere a list is.
  case n.kind
  of JArray:
    for i, item in n.getElems:
      result.add c.atIndex("", i).scalarText(item)
  of JNull:
    discard
  else:
    result.add c.scalarText(n)

proc requireObject(c: Ctx; n: JsonNode): JsonNode =
  if n.kind != JObject:
    c.fail("expected a mapping, got " & $n.kind)
  n

# ---------------------------------------------------------------------------
# Durations
# ---------------------------------------------------------------------------

proc parseWindow*(c: Ctx; s: string): Duration =
  ## `500ms`, `30s`, `5m`, `2h`, or a bare number meaning seconds.
  let t = s.strip().toLowerAscii
  if t.len == 0:
    c.fail("window must not be empty")

  var numPart = t
  var unit = "s"
  for suffix in ["ms", "s", "m", "h"]:
    if t.endsWith(suffix) and t.len > suffix.len:
      numPart = t[0 ..< t.len - suffix.len]
      unit = suffix
      break

  var n: int
  try:
    n = parseInt(numPart.strip())
  except ValueError:
    c.fail("'" & s & "' is not a duration (try 30s, 5m, 2h)")
  if n <= 0:
    c.fail("window must be positive, got '" & s & "'")

  case unit
  of "ms": initDuration(milliseconds = n)
  of "s": initDuration(seconds = n)
  of "m": initDuration(minutes = n)
  else: initDuration(hours = n)

# ---------------------------------------------------------------------------
# Conditions
# ---------------------------------------------------------------------------

proc parseOp(c: Ctx; s: string): MatchOp =
  for op in MatchOp:
    if $op == s:
      return op
  var known: seq[string]
  for op in MatchOp:
    known.add $op
  c.fail("unknown operator '" & s & "'; known operators: " & known.join(", "))

proc parseLeaf(c: Ctx; n: JsonNode): Condition =
  let field = c.reqString(n, "field")
  if not isKnownField(field):
    c.at("field").fail("unknown field path '" & field &
      "'; see docs/design.md for the field table")

  let op = c.at("op").parseOp(c.reqString(n, "op"))

  var values: seq[string]
  if n.hasKey("values"):
    values = c.at("values").stringList(n["values"])
  elif n.hasKey("value"):
    values = c.at("value").stringList(n["value"])

  if op.takesNoValues:
    if values.len > 0:
      c.fail("operator '" & $op & "' takes no values")
  elif values.len == 0:
    c.fail("operator '" & $op & "' needs at least one value")
  elif op.takesExactlyOneValue and values.len != 1:
    c.fail("operator '" & $op & "' takes exactly one value, got " & $values.len)

  if op.isNumeric:
    for v in values:
      try:
        discard parseInt(v.strip())
      except ValueError:
        c.fail("operator '" & $op & "' needs an integer, got '" & v & "'")

  let ignoreCase = c.optBool(n, "ignore_case", false)
  try:
    newLeaf(field, op, values, ignoreCase)
  except ValueError as e:
    c.fail(e.msg)

proc parseCondition(c: Ctx; n: JsonNode): Condition =
  ## A condition is `{all: [...]}`, `{any: [...]}`, `{not: {...}}`, a leaf, or
  ## a bare sequence — which reads as `all`, since that is what a list of
  ## requirements means to anyone writing one.
  if n.kind == JArray:
    var children: seq[Condition]
    for i, item in n.getElems:
      children.add c.atIndex("", i).parseCondition(item)
    return newAll(children)

  let obj = c.requireObject(n)

  var combinators: seq[string]
  for key in ["all", "any", "not"]:
    if obj.hasKey(key):
      combinators.add key
  if combinators.len > 1:
    c.fail("a condition may use only one of all/any/not, found " &
      combinators.join(" and "))

  if obj.hasKey("all") or obj.hasKey("any"):
    let key = if obj.hasKey("all"): "all" else: "any"
    let node = obj[key]
    if node.kind != JArray:
      c.at(key).fail("expected a sequence of conditions, got " & $node.kind)
    if node.len == 0:
      c.at(key).fail("must contain at least one condition")
    var children: seq[Condition]
    for i, item in node.getElems:
      children.add c.atIndex(key, i).parseCondition(item)
    return if key == "all": newAll(children) else: newAny(children)

  if obj.hasKey("not"):
    return newNot(c.at("not").parseCondition(obj["not"]))

  if not obj.hasKey("field"):
    c.fail("expected a condition: one of all/any/not, or a leaf with 'field'")
  c.parseLeaf(obj)

# ---------------------------------------------------------------------------
# Prefilter
# ---------------------------------------------------------------------------

proc parsePrefilter(c: Ctx; n: JsonNode): Prefilter =
  if n.isNil or n.kind == JNull:
    return Prefilter()
  let obj = c.requireObject(n)
  for key in obj.keys:
    if key notin ["category", "action"]:
      c.fail("unknown key '" & key & "' in 'when'; only category and action are allowed")

  let categoryText = c.optString(obj, "category")
  if categoryText.len > 0:
    try:
      result.category = some(parseEnum[EventCategory](categoryText))
    except ValueError:
      var known: seq[string]
      for v in EventCategory: known.add $v
      c.at("category").fail("unknown category '" & categoryText &
        "'; known: " & known.join(", "))

  let actionText = c.optString(obj, "action")
  if actionText.len > 0:
    var action: EventAction
    try:
      action = parseEnum[EventAction](actionText)
    except ValueError:
      var known: seq[string]
      for v in EventAction: known.add $v
      c.at("action").fail("unknown action '" & actionText &
        "'; known: " & known.join(", "))
    if result.category.isSome and categoryOf(action) != result.category.get:
      c.fail("action '" & actionText & "' is a " & $categoryOf(action) &
        " action but category says '" & categoryText & "'")
    result.action = some(action)

# ---------------------------------------------------------------------------
# Rules
# ---------------------------------------------------------------------------

proc parseAttack(c: Ctx; n: JsonNode): AttackRef =
  if n.isNil or n.kind == JNull:
    return AttackRef()
  let obj = c.requireObject(n)
  result = AttackRef(tactic: c.optString(obj, "tactic"),
                     technique: c.optString(obj, "technique"))
  if result.technique.len > 0 and attackUrl(result).len == 0:
    c.at("technique").fail("'" & result.technique &
      "' is not a MITRE ATT&CK technique id (expected e.g. T1059 or T1059.004)")

proc parseRule(c: Ctx; n: JsonNode): Rule =
  var ctx = c
  let obj = ctx.requireObject(n)
  ctx.ruleId = ctx.optString(obj, "id")
  if ctx.ruleId.len == 0:
    ctx.fail("missing required key 'id'")

  let name = ctx.reqString(obj, "name")
  let severityText = ctx.reqString(obj, "severity")
  var severity: Severity
  try:
    severity = parseSeverity(severityText)
  except ValueError:
    var known: seq[string]
    for s in Severity: known.add $s
    ctx.at("severity").fail("unknown severity '" & severityText &
      "'; known: " & known.join(", "))

  let kindText = ctx.optString(obj, "type", $rkSingle)
  var kind: RuleKind
  try:
    kind = parseEnum[RuleKind](kindText)
  except ValueError:
    ctx.at("type").fail("unknown rule type '" & kindText &
      "'; expected 'single' or 'correlation'")

  let description = ctx.optString(obj, "description")
  let attack = ctx.at("attack").parseAttack(obj.getOrDefault("attack"))
  let references = if obj.hasKey("references"):
      ctx.at("references").stringList(obj["references"])
    else: @[]
  let enabled = ctx.optBool(obj, "enabled", true)

  case kind
  of rkSingle:
    for key in ["window", "join", "sequence"]:
      if obj.hasKey(key):
        ctx.fail("'" & key & "' belongs to a correlation rule; set 'type: correlation'")
    if not obj.hasKey("match") and not obj.hasKey("when"):
      ctx.fail("a rule needs 'match', 'when', or both — otherwise it fires on everything")
    let prefilter = ctx.at("when").parsePrefilter(obj.getOrDefault("when"))
    let match = if obj.hasKey("match"):
        ctx.at("match").parseCondition(obj["match"])
      else:
        alwaysTrue()
    result = Rule(kind: rkSingle, id: ctx.ruleId, name: name,
                  description: description, severity: severity, attack: attack,
                  references: references, enabled: enabled,
                  prefilter: prefilter, match: match)

  of rkCorrelation:
    if not obj.hasKey("sequence"):
      ctx.fail("a correlation rule needs a 'sequence'")
    if obj["sequence"].kind != JArray:
      ctx.at("sequence").fail("expected a sequence of steps")
    if obj["sequence"].len < 2:
      ctx.at("sequence").fail(
        "a correlation rule needs at least two steps; with one step it is a single-event rule")

    let window = if obj.hasKey("window"):
        ctx.at("window").parseWindow(ctx.optString(obj, "window"))
      else:
        ctx.fail("a correlation rule needs a 'window'")
    var join: seq[string]
    if obj.hasKey("join"):
      join = ctx.at("join").stringList(obj["join"])
      for j in join:
        if not isKnownField(j):
          ctx.at("join").fail("unknown field path '" & j & "'")

    var steps: seq[SequenceStep]
    var stepIds: HashSet[string]
    for i, stepNode in obj["sequence"].getElems:
      let sc = ctx.atIndex("sequence", i)
      let stepObj = sc.requireObject(stepNode)
      let stepId = sc.optString(stepObj, "id", "step" & $(i + 1))
      if stepId in stepIds:
        sc.fail("duplicate step id '" & stepId & "'")
      stepIds.incl stepId
      if not stepObj.hasKey("match") and not stepObj.hasKey("when"):
        sc.fail("a step needs 'match', 'when', or both")
      steps.add SequenceStep(
        id: stepId,
        prefilter: sc.at("when").parsePrefilter(stepObj.getOrDefault("when")),
        match: if stepObj.hasKey("match"):
            sc.at("match").parseCondition(stepObj["match"])
          else:
            alwaysTrue())

    result = Rule(kind: rkCorrelation, id: ctx.ruleId, name: name,
                  description: description, severity: severity, attack: attack,
                  references: references, enabled: enabled,
                  window: window, join: join, steps: steps)

# ---------------------------------------------------------------------------
# Entry points
# ---------------------------------------------------------------------------

proc rulesNode(c: Ctx; doc: JsonNode): JsonNode =
  ## A document is either `{rules: [...]}` or a bare list of rules.
  case doc.kind
  of JArray: doc
  of JObject:
    if not doc.hasKey("rules"):
      c.fail("expected a top-level 'rules:' sequence")
    if doc["rules"].kind != JArray:
      c.at("rules").fail("expected a sequence, got " & $doc["rules"].kind)
    doc["rules"]
  of JNull: newJArray()
  else:
    c.fail("expected a mapping with 'rules:' or a sequence of rules, got " & $doc.kind)

proc parseRules*(text: string; source = ""): seq[Rule] =
  ## Parse every rule in a YAML document (or multi-document stream).
  let ctx = Ctx(source: source)
  var docs: seq[JsonNode]
  try:
    docs = loadToJson(text)
  except CatchableError as e:
    ctx.fail("invalid YAML: " & e.msg)
  for doc in docs:
    let node = ctx.rulesNode(doc)
    for i, ruleNode in node.getElems:
      result.add ctx.atIndex("rules", i).parseRule(ruleNode)

proc checkUniqueIds(rules: seq[Rule]; source: string) =
  var seen: HashSet[string]
  for r in rules:
    if r.id in seen:
      raise newException(RuleLoadError,
        (if source.len > 0: source & ": " else: "") &
        "duplicate rule id '" & r.id & "'")
    seen.incl r.id

proc newRuleSet*(rules: seq[Rule]): RuleSet =
  ## Wrap already-parsed rules, rejecting duplicate ids.
  checkUniqueIds(rules, "")
  RuleSet(rules: rules)

proc loadRules*(text: string; source = "<string>"): RuleSet =
  ## Load a rule pack from YAML text.
  let rules = parseRules(text, source)
  checkUniqueIds(rules, source)
  RuleSet(rules: rules)

proc loadRuleFile*(path: string): RuleSet =
  ## Load a rule pack from one YAML file.
  if not fileExists(path):
    raise newException(RuleLoadError, "no such rule file: " & path)
  loadRules(readFile(path), path)

proc loadRuleDir*(dir: string): RuleSet =
  ## Load every `.yaml`/`.yml` file in a directory, in sorted order so that
  ## rule ordering — and therefore alert ordering — is reproducible.
  if not dirExists(dir):
    raise newException(RuleLoadError, "no such rule directory: " & dir)
  var files: seq[string]
  for kind, path in walkDir(dir):
    if kind == pcFile and path.splitFile.ext in [".yaml", ".yml"]:
      files.add path
  files.sort()
  if files.len == 0:
    raise newException(RuleLoadError, "no .yaml rule files in " & dir)

  var all: seq[Rule]
  var origin: seq[string]
  for f in files:
    let parsed = parseRules(readFile(f), f)
    for r in parsed:
      for i, existing in all:
        if existing.id == r.id:
          raise newException(RuleLoadError,
            "duplicate rule id '" & r.id & "' in " & f & " (already defined in " &
            origin[i] & ")")
      all.add r
      origin.add f
  RuleSet(rules: all)
