## Argus — condition evaluation.
##
## Given a loaded `Condition` and a normalized `Event`, decide whether they
## match. Two rules govern the whole module:
##
## 1. **Absent never matches**, except for `not_exists`. A rule about
##    `target.path` is simply not about network events.
## 2. **List fields match if any element matches** — except for the negated
##    operators, where the natural reading is "no element matches". `not_in`
##    over `actor.cmdline` meaning "some argument is not in the set" would be
##    true of nearly every command line and would silently neuter the rule.

import std/strutils
import regex
import ./[types, fields, rule, patterns]

func eq(a, b: string; ignoreCase: bool): bool =
  if ignoreCase: cmpIgnoreCase(a, b) == 0 else: a == b

proc matchesString(c: Condition; s: string): bool =
  ## Whether one string satisfies a leaf's operator. Negation is applied by the
  ## caller, so `not_equals` is evaluated here as `equals`.
  case c.op
  of opEquals, opNotEquals:
    for v in c.values:
      if eq(s, v, c.ignoreCase): return true
    false
  of opIn, opNotIn:
    for v in c.values:
      if eq(s, v, c.ignoreCase): return true
    false
  of opContains:
    for v in c.values:
      if c.ignoreCase:
        if s.toLowerAscii.contains(v.toLowerAscii): return true
      elif s.contains(v):
        return true
    false
  of opStartsWith:
    for v in c.values:
      if c.ignoreCase:
        if s.toLowerAscii.startsWith(v.toLowerAscii): return true
      elif s.startsWith(v):
        return true
    false
  of opEndsWith:
    for v in c.values:
      if c.ignoreCase:
        if s.toLowerAscii.endsWith(v.toLowerAscii): return true
      elif s.endsWith(v):
        return true
    false
  of opBasenameIn:
    let base = baseName(s)
    for v in c.values:
      if eq(base, v, c.ignoreCase): return true
    false
  of opRegex, opNotRegex:
    for r in c.regexes:
      if s.contains(r): return true
    false
  of opGlob:
    for v in c.values:
      if globMatch(v, s, c.ignoreCase): return true
    false
  of opPathUnder:
    for v in c.values:
      if pathUnder(s, v, c.ignoreCase): return true
    false
  of opCidr:
    for r in c.cidrs:
      if r.cidrMatch(s): return true
    false
  of opGt, opGte, opLt, opLte:
    # A numeric operator against a string field: compare only if the field's
    # text really is a number. Rules like `raw.exit_code > 0` depend on this,
    # since raw metadata is untyped.
    var n: int
    try:
      n = parseInt(s.strip())
    except ValueError:
      return false
    if c.ints.len != 1: return false
    case c.op
    of opGt: n > c.ints[0]
    of opGte: n >= c.ints[0]
    of opLt: n < c.ints[0]
    else: n <= c.ints[0]
  of opExists, opNotExists:
    true # presence was already established by the caller

func matchesInt(c: Condition; n: int): bool =
  case c.op
  of opEquals, opNotEquals, opIn, opNotIn:
    for v in c.ints:
      if n == v: return true
    false
  of opGt: c.ints.len == 1 and n > c.ints[0]
  of opGte: c.ints.len == 1 and n >= c.ints[0]
  of opLt: c.ints.len == 1 and n < c.ints[0]
  of opLte: c.ints.len == 1 and n <= c.ints[0]
  of opExists, opNotExists:
    true
  else:
    # Textual operators against a numeric field fall back to its rendering, so
    # `regex` on a pid is at least coherent rather than mysteriously false.
    false

proc evalLeaf*(c: Condition; ev: Event): bool =
  let value = getField(ev, c.field)

  # Presence operators answer purely from absence.
  if c.op == opExists:
    return not value.isAbsent
  if c.op == opNotExists:
    return value.isAbsent

  # Everything else is false against an absent field, including the negated
  # operators: "the exe is not bash" is not a claim you can make about an
  # event whose exe was never readable.
  if value.isAbsent:
    return false

  let positive =
    case value.kind
    of fkAbsent:
      false
    of fkString:
      matchesString(c, value.str)
    of fkInt:
      if c.op in {opRegex, opNotRegex, opContains, opStartsWith, opEndsWith,
                  opGlob, opBasenameIn, opPathUnder, opCidr}:
        matchesString(c, $value.num)
      else:
        matchesInt(c, value.num)
    of fkStringList:
      var any = false
      for item in value.list:
        if matchesString(c, item):
          any = true
          break
      any

  if c.op.isNegated: not positive else: positive

proc evaluate*(c: Condition; ev: Event): bool =
  ## Whether an event satisfies a condition tree.
  if c.isNil:
    return true
  case c.kind
  of ckLeaf:
    evalLeaf(c, ev)
  of ckAll:
    for child in c.children:
      if not evaluate(child, ev): return false
    true
  of ckAny:
    if c.children.len == 0:
      return false # an empty `any` matches nothing, unlike an empty `all`
    for child in c.children:
      if evaluate(child, ev): return true
    false
  of ckNot:
    not evaluate(c.child, ev)

proc matches*(step: SequenceStep; ev: Event): bool =
  step.prefilter.matches(ev) and evaluate(step.match, ev)

proc matches*(r: Rule; ev: Event): bool =
  ## Whether a single-event rule fires on this event.
  ##
  ## Correlation rules are never matched whole — the engine advances them step
  ## by step — so asking here is a programming error rather than a false.
  doAssert r.kind == rkSingle,
    "matches() takes a single-event rule; correlation rule " & r.id &
    " must go through the engine"
  r.enabled and r.prefilter.matches(ev) and evaluate(r.match, ev)
