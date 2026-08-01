## Argus — the rule model.
##
## A rule is a loaded, validated, ready-to-evaluate detection. Everything that
## can be checked once — that the field path exists, that a regex compiles,
## that `gt` was given exactly one integer — is checked at load time, so match
## time is only matching. A broken rule fails when you load your rule pack, not
## silently at 3 a.m. when it should have fired.

import std/[times, options, strutils]
import regex
import ./[types, alert, fields, patterns]

type
  MatchOp* = enum
    opEquals     = "equals"
    opNotEquals  = "not_equals"
    opIn         = "in"
    opNotIn      = "not_in"
    opContains   = "contains"
    opStartsWith = "starts_with"
    opEndsWith   = "ends_with"
    opBasenameIn = "basename_in"
    opRegex      = "regex"
    opNotRegex   = "not_regex"
    opGlob       = "glob"
    opPathUnder  = "path_under"
    opGt         = "gt"
    opGte        = "gte"
    opLt         = "lt"
    opLte        = "lte"
    opCidr       = "cidr"
    opExists     = "exists"
    opNotExists  = "not_exists"

  ConditionKind* = enum
    ckLeaf, ckAll, ckAny, ckNot

  Condition* = ref object
    ## A boolean tree over field comparisons.
    case kind*: ConditionKind
    of ckLeaf:
      field*: string
      op*: MatchOp
      values*: seq[string]
      ignoreCase*: bool
      ints*: seq[int]        ## `values` parsed as integers, where they parse
      regexes*: seq[Regex2]  ## compiled once at load time
      cidrs*: seq[CidrRange] ## parsed once at load time
    of ckAll, ckAny:
      children*: seq[Condition]
    of ckNot:
      child*: Condition

  Prefilter* = object
    ## A cheap category/action gate evaluated before the condition tree, so the
    ## engine can skip most rules for most events without walking them.
    category*: Option[EventCategory]
    action*: Option[EventAction]

  SequenceStep* = object
    ## One stage of a correlation rule.
    id*: string
    prefilter*: Prefilter
    match*: Condition

  RuleKind* = enum
    rkSingle      = "single"
    rkCorrelation = "correlation"

  Rule* = ref object
    id*: string
    name*: string
    description*: string
    severity*: Severity
    attack*: AttackRef
    references*: seq[string]
    enabled*: bool
    case kind*: RuleKind
    of rkSingle:
      prefilter*: Prefilter
      match*: Condition
    of rkCorrelation:
      window*: Duration
      join*: seq[string]  ## field paths all steps must agree on
      steps*: seq[SequenceStep]

  RuleSet* = ref object
    ## A loaded rule pack.
    rules*: seq[Rule]

# ---------------------------------------------------------------------------
# Operator metadata — used by the loader to validate before anything runs
# ---------------------------------------------------------------------------

func takesNoValues*(op: MatchOp): bool =
  op in {opExists, opNotExists}

func takesExactlyOneValue*(op: MatchOp): bool =
  op in {opGt, opGte, opLt, opLte}

func isNumeric*(op: MatchOp): bool =
  op in {opGt, opGte, opLt, opLte}

func usesRegex*(op: MatchOp): bool =
  op in {opRegex, opNotRegex}

func usesCidr*(op: MatchOp): bool =
  op == opCidr

func isNegated*(op: MatchOp): bool =
  ## Operators whose plain reading is "none of the values match".
  ##
  ## These need care on list fields: `not_in` over `actor.cmdline` must mean
  ## "no argument is in the set", not "some argument is not in the set" — the
  ## latter is true of almost every command line and would make the rule
  ## useless.
  op in {opNotEquals, opNotIn, opNotRegex}

# ---------------------------------------------------------------------------
# Prefilter
# ---------------------------------------------------------------------------

func matches*(p: Prefilter; ev: Event): bool =
  if p.category.isSome and ev.category != p.category.get:
    return false
  if p.action.isSome and ev.action != p.action.get:
    return false
  true

func isEmpty*(p: Prefilter): bool =
  p.category.isNone and p.action.isNone

func `$`*(p: Prefilter): string =
  if p.isEmpty:
    "any event"
  elif p.action.isSome:
    $p.action.get
  else:
    $p.category.get

# ---------------------------------------------------------------------------
# Construction helpers (used by the loader and by tests)
# ---------------------------------------------------------------------------

proc newLeaf*(field: string; op: MatchOp; values: seq[string] = @[];
              ignoreCase = false): Condition =
  ## Build a leaf condition, precomputing whatever the operator will need.
  ##
  ## Raises `ValueError` if a regex does not compile or a CIDR does not parse —
  ## the loader turns that into a message naming the offending rule.
  result = Condition(kind: ckLeaf, field: field, op: op, values: values,
                     ignoreCase: ignoreCase)
  for v in values:
    try:
      result.ints.add parseInt(v.strip())
    except ValueError:
      discard # not every value is a number, and that is fine
  if op.usesRegex:
    for v in values:
      let pattern = if ignoreCase: "(?i)" & v else: v
      try:
        result.regexes.add re2(pattern)
      except RegexError as e:
        raise newException(ValueError, "invalid regex '" & v & "': " & e.msg)
  if op.usesCidr:
    for v in values:
      try:
        result.cidrs.add parseCidr(v)
      except CidrError as e:
        raise newException(ValueError, e.msg)

proc newAll*(children: varargs[Condition]): Condition =
  Condition(kind: ckAll, children: @children)

proc newAny*(children: varargs[Condition]): Condition =
  Condition(kind: ckAny, children: @children)

proc newNot*(child: Condition): Condition =
  Condition(kind: ckNot, child: child)

func alwaysTrue*(): Condition =
  ## An empty `all` is vacuously true — what a rule with only a prefilter gets.
  Condition(kind: ckAll, children: @[])

# ---------------------------------------------------------------------------
# Introspection
# ---------------------------------------------------------------------------

iterator leaves*(c: Condition): Condition =
  ## Every leaf in a condition tree, for validation and for `argus rules`.
  var stack = @[c]
  while stack.len > 0:
    let node = stack.pop()
    if node.isNil: continue
    case node.kind
    of ckLeaf: yield node
    of ckAll, ckAny:
      for child in node.children: stack.add child
    of ckNot: stack.add node.child

proc referencedFields*(r: Rule): seq[string] =
  ## Every field path a rule reads. Handy for `argus rules --explain` and for
  ## checking a rule against the event model.
  var seen: seq[string]
  proc collect(c: Condition) =
    for leaf in c.leaves:
      if leaf.field notin seen:
        seen.add leaf.field
  case r.kind
  of rkSingle: collect(r.match)
  of rkCorrelation:
    for step in r.steps: collect(step.match)
    for j in r.join:
      if j notin seen: seen.add j
  seen

func describe*(r: Rule): string =
  ## One line naming a rule, for logs and CLI listings.
  var s = r.id & "  " & r.name & "  [" & $r.severity & "]"
  if r.attack.technique.len > 0:
    s.add "  " & r.attack.technique
  if r.kind == rkCorrelation:
    s.add "  (correlation, " & $r.steps.len & " steps, window " &
      $r.window.inSeconds & "s)"
  if not r.enabled:
    s.add "  (disabled)"
  s

proc find*(rs: RuleSet; id: string): Option[Rule] =
  for r in rs.rules:
    if r.id == id:
      return some(r)
  none(Rule)

func len*(rs: RuleSet): int =
  rs.rules.len
