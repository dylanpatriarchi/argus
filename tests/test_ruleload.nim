## Unit tests for YAML rule loading.
##
## The theme throughout: a rule pack either loads whole or fails with a message
## naming the offending rule. A detection that silently never fires is worse
## than one that refuses to load, so most of these tests are about rejection.

import std/[unittest, options, os, strutils, times, tempfiles]
import argus/[types, alert, rule, matcher, ruleload]

const MinimalRule = """
rules:
  - id: ARG-1
    name: A rule
    severity: high
    when: { category: process }
"""

proc loadOne(text: string): Rule =
  let rs = loadRules(text, "<test>")
  doAssert rs.len == 1, "expected exactly one rule, got " & $rs.len
  rs.rules[0]

proc failsWith(text, fragment: string): bool =
  ## Whether loading raises a `RuleLoadError` whose message mentions `fragment`.
  try:
    discard loadRules(text, "<test>")
    return false
  except RuleLoadError as e:
    if fragment notin e.msg:
      echo "  message was: ", e.msg
      return false
    return true

suite "loading a well-formed rule":

  test "the core metadata is read":
    let r = loadOne("""
rules:
  - id: ARG-PROC-001
    name: Interactive shell spawned by a web server
    severity: high
    description: >
      A web server process spawned an interactive shell.
    attack:
      tactic: execution
      technique: T1059.004
    references:
      - https://attack.mitre.org/techniques/T1059/004/
    when:
      category: process
      action: process_start
    match:
      field: actor.exe
      op: basename_in
      values: [sh, bash]
""")
    check r.id == "ARG-PROC-001"
    check r.name == "Interactive shell spawned by a web server"
    check r.severity == sevHigh
    check r.kind == rkSingle
    check r.attack.technique == "T1059.004"
    check r.attack.tactic == "execution"
    check r.references.len == 1
    check r.enabled
    check "spawned an interactive shell" in r.description

  test "a folded description keeps its text":
    check "one two" in loadOne("""
rules:
  - id: ARG-1
    name: n
    severity: low
    description: >
      one
      two
    when: { category: process }
""").description

  test "a bare top-level sequence is accepted":
    let rs = loadRules("""
- id: ARG-1
  name: n
  severity: low
  when: { category: process }
""", "<test>")
    check rs.len == 1

  test "several rules load in file order":
    let rs = loadRules("""
rules:
  - { id: A, name: n, severity: low, when: { category: process } }
  - { id: B, name: n, severity: low, when: { category: file } }
""", "<test>")
    check rs.len == 2
    check rs.rules[0].id == "A"
    check rs.rules[1].id == "B"

  test "a rule can be disabled in the file":
    check not loadOne("""
rules:
  - id: ARG-1
    name: n
    severity: low
    enabled: false
    when: { category: process }
""").enabled

  test "find looks a rule up by id":
    let rs = loadRules(MinimalRule, "<test>")
    check rs.find("ARG-1").isSome
    check rs.find("nope").isNone

suite "prefilters":

  test "category alone":
    let r = loadOne(MinimalRule)
    check r.prefilter.category == some(ecProcess)
    check r.prefilter.action.isNone

  test "action alone implies its category at match time":
    let r = loadOne("""
rules:
  - { id: A, name: n, severity: low, when: { action: net_connect } }
""")
    check r.prefilter.action == some(aNetConnect)

  test "an unknown category is rejected and the known ones listed":
    check failsWith("""
rules:
  - { id: A, name: n, severity: low, when: { category: registry } }
""", "unknown category 'registry'")

  test "an unknown action is rejected":
    check failsWith("""
rules:
  - { id: A, name: n, severity: low, when: { action: process_teleport } }
""", "unknown action")

  test "a category that contradicts its action is rejected":
    check failsWith("""
rules:
  - { id: A, name: n, severity: low, when: { category: file, action: net_connect } }
""", "is a network action but category says 'file'")

  test "an unknown key inside 'when' is rejected":
    check failsWith("""
rules:
  - { id: A, name: n, severity: low, when: { catgory: process } }
""", "unknown key 'catgory'")

suite "conditions":

  test "a single leaf":
    let r = loadOne("""
rules:
  - id: A
    name: n
    severity: low
    match: { field: actor.exe, op: equals, value: /bin/sh }
""")
    check r.referencedFields() == @["actor.exe"]

  test "'value' and 'values' are interchangeable":
    for key in ["value", "values"]:
      let r = loadOne("""
rules:
  - id: A
    name: n
    severity: low
    match: { field: actor.exe, op: in, """ & key & """: [/bin/sh] }
""")
      var n = 0
      for _ in r.match.leaves: inc n
      check n == 1

  test "all / any / not nest":
    let r = loadOne("""
rules:
  - id: A
    name: n
    severity: low
    match:
      all:
        - field: target.path
          op: path_under
          values: ["/etc"]
        - not:
            any:
              - { field: actor.exe, op: in, values: ["/usr/bin/apt"] }
              - { field: actor.exe, op: in, values: ["/usr/bin/dpkg"] }
""")
    check r.match.kind == ckAll
    check r.referencedFields().len == 2

  test "a bare sequence reads as 'all'":
    let r = loadOne("""
rules:
  - id: A
    name: n
    severity: low
    match:
      - { field: actor.exe, op: exists }
      - { field: actor.uid, op: equals, value: 0 }
""")
    check r.match.kind == ckAll
    check r.match.children.len == 2

  test "a rule with only a prefilter matches its whole category":
    let r = loadOne(MinimalRule)
    check r.match.kind == ckAll
    check r.match.children.len == 0

  test "numbers in YAML are usable as values":
    let r = loadOne("""
rules:
  - id: A
    name: n
    severity: low
    match: { field: target.remotePort, op: equals, values: [4444, 5555] }
""")
    let leaf = r.match
    check leaf.values == @["4444", "5555"]

  test "ignore_case is read":
    check loadOne("""
rules:
  - id: A
    name: n
    severity: low
    match: { field: actor.exe, op: equals, value: /BIN/SH, ignore_case: true }
""").match.ignoreCase

  test "a loaded rule actually evaluates":
    let r = loadOne("""
rules:
  - id: A
    name: n
    severity: low
    when: { action: process_start }
    match:
      all:
        - { field: actor.exe, op: basename_in, values: [bash] }
        - { field: actor.parentExe, op: basename_in, values: [nginx] }
""")
    let hit = initEvent(aProcessStart,
                        initActor(1, exe = "/usr/bin/bash",
                                  parentExe = "/usr/sbin/nginx"), host = "h")
    let miss = initEvent(aProcessStart,
                         initActor(1, exe = "/usr/bin/bash",
                                   parentExe = "/usr/bin/sshd"), host = "h")
    check r.matches(hit)
    check not r.matches(miss)

suite "rejecting malformed rules":

  test "a missing id":
    check failsWith("rules:\n  - { name: n, severity: low }", "missing required key 'id'")

  test "a missing name":
    check failsWith("rules:\n  - { id: A, severity: low }", "missing required key 'name'")

  test "a missing severity":
    check failsWith("rules:\n  - { id: A, name: n }", "missing required key 'severity'")

  test "an unknown severity, with the known ones listed":
    check failsWith("rules:\n  - { id: A, name: n, severity: apocalyptic, when: { category: file } }",
                    "unknown severity 'apocalyptic'")

  test "a rule with neither 'match' nor 'when' — it would fire on everything":
    check failsWith("rules:\n  - { id: A, name: n, severity: low }",
                    "fires on everything")

  test "an unknown field path, which is how a typo is caught":
    check failsWith("""
rules:
  - { id: A, name: n, severity: low, match: { field: actor.exee, op: exists } }
""", "unknown field path 'actor.exee'")

  test "an unknown operator, with the known ones listed":
    check failsWith("""
rules:
  - { id: A, name: n, severity: low, match: { field: actor.exe, op: sounds_like, value: x } }
""", "unknown operator 'sounds_like'")

  test "a regex that does not compile":
    check failsWith("""
rules:
  - { id: A, name: n, severity: low, match: { field: actor.exe, op: regex, value: "[unclosed" } }
""", "invalid regex")

  test "a CIDR that does not parse":
    check failsWith("""
rules:
  - { id: A, name: n, severity: low, match: { field: target.remoteAddr, op: cidr, value: "10.0.0.0/99" } }
""", "prefix /99 out of range")

  test "an operator given no values":
    check failsWith("""
rules:
  - { id: A, name: n, severity: low, match: { field: actor.exe, op: equals } }
""", "needs at least one value")

  test "a presence operator given values":
    check failsWith("""
rules:
  - { id: A, name: n, severity: low, match: { field: actor.exe, op: exists, value: x } }
""", "takes no values")

  test "a comparison operator given two values":
    check failsWith("""
rules:
  - { id: A, name: n, severity: low, match: { field: actor.pid, op: gt, values: [1, 2] } }
""", "takes exactly one value")

  test "a comparison operator given a non-number":
    check failsWith("""
rules:
  - { id: A, name: n, severity: low, match: { field: actor.pid, op: gt, value: many } }
""", "needs an integer")

  test "an ATT&CK technique that is not a technique id":
    check failsWith("""
rules:
  - id: A
    name: n
    severity: low
    when: { category: file }
    attack: { technique: shell-stuff }
""", "not a MITRE ATT&CK technique id")

  test "a condition using two combinators at once":
    check failsWith("""
rules:
  - id: A
    name: n
    severity: low
    match:
      all: [{ field: actor.exe, op: exists }]
      any: [{ field: actor.uid, op: exists }]
""", "only one of all/any/not")

  test "an empty all":
    check failsWith("""
rules:
  - { id: A, name: n, severity: low, match: { all: [] } }
""", "at least one condition")

  test "a leaf with no 'field'":
    check failsWith("""
rules:
  - { id: A, name: n, severity: low, match: { op: equals, value: x } }
""", "expected a condition")

  test "duplicate rule ids":
    check failsWith("""
rules:
  - { id: A, name: n, severity: low, when: { category: file } }
  - { id: A, name: m, severity: low, when: { category: file } }
""", "duplicate rule id 'A'")

  test "invalid YAML":
    check failsWith("rules:\n  - { id: A,, }", "invalid YAML")

  test "a document that is not a rule pack":
    check failsWith("just a string", "expected a mapping with 'rules:'")

  test "the error names the source and the rule":
    try:
      discard loadRules("""
rules:
  - { id: A, name: n, severity: low, when: { category: file } }
  - { id: B, name: n, severity: low, match: { field: bogus.path, op: exists } }
""", "mypack.yaml")
      check false
    except RuleLoadError as e:
      check "mypack.yaml" in e.msg
      check "rule B" in e.msg
      check "rules[1].match.field" in e.msg

suite "correlation rules":

  const Corr = """
rules:
  - id: ARG-CORR-001
    name: Web shell then egress
    type: correlation
    severity: critical
    window: 60s
    join: [actor.pid]
    attack: { tactic: command-and-control, technique: T1071.001 }
    sequence:
      - id: shell
        when: { action: process_start }
        match: { field: actor.parentExe, op: basename_in, values: [nginx] }
      - id: egress
        when: { action: net_connect }
        match: { field: target.remotePort, op: not_in, values: [80, 443] }
"""

  test "the shape is read":
    let r = loadOne(Corr)
    check r.kind == rkCorrelation
    check r.window == initDuration(seconds = 60)
    check r.join == @["actor.pid"]
    check r.steps.len == 2
    check r.steps[0].id == "shell"
    check r.steps[1].id == "egress"

  test "steps get default ids when unnamed":
    let r = loadOne("""
rules:
  - id: A
    name: n
    type: correlation
    severity: low
    window: 30s
    sequence:
      - { when: { category: process } }
      - { when: { category: network } }
""")
    check r.steps[0].id == "step1"
    check r.steps[1].id == "step2"

  test "referencedFields covers steps and join keys":
    let paths = loadOne(Corr).referencedFields()
    check "actor.parentExe" in paths
    check "target.remotePort" in paths
    check "actor.pid" in paths

  test "describe says it is a correlation rule":
    check "correlation" in loadOne(Corr).describe()

  test "window units":
    proc window(w: string): Duration =
      # Built with explicit newlines: Nim eats the newline that follows an
      # opening `"""`, which would splice `window:` and `sequence:` together.
      loadOne("rules:\n" &
              "  - id: A\n" &
              "    name: n\n" &
              "    type: correlation\n" &
              "    severity: low\n" &
              "    window: " & w & "\n" &
              "    sequence:\n" &
              "      - { when: { category: process } }\n" &
              "      - { when: { category: network } }\n").window
    check window("500ms") == initDuration(milliseconds = 500)
    check window("30s") == initDuration(seconds = 30)
    check window("5m") == initDuration(minutes = 5)
    check window("2h") == initDuration(hours = 2)
    check window("45") == initDuration(seconds = 45)

  test "a missing window is rejected":
    check failsWith("""
rules:
  - id: A
    name: n
    type: correlation
    severity: low
    sequence:
      - { when: { category: process } }
      - { when: { category: network } }
""", "needs a 'window'")

  test "an unparseable window is rejected":
    check failsWith("""
rules:
  - id: A
    name: n
    type: correlation
    severity: low
    window: soon
    sequence:
      - { when: { category: process } }
      - { when: { category: network } }
""", "is not a duration")

  test "a zero or negative window is rejected":
    check failsWith("""
rules:
  - id: A
    name: n
    type: correlation
    severity: low
    window: 0s
    sequence:
      - { when: { category: process } }
      - { when: { category: network } }
""", "must be positive")

  test "a one-step correlation rule is rejected — that is a single-event rule":
    check failsWith("""
rules:
  - id: A
    name: n
    type: correlation
    severity: low
    window: 30s
    sequence:
      - { when: { category: process } }
""", "at least two steps")

  test "duplicate step ids are rejected":
    check failsWith("""
rules:
  - id: A
    name: n
    type: correlation
    severity: low
    window: 30s
    sequence:
      - { id: s, when: { category: process } }
      - { id: s, when: { category: network } }
""", "duplicate step id 's'")

  test "an unknown join field is rejected":
    check failsWith("""
rules:
  - id: A
    name: n
    type: correlation
    severity: low
    window: 30s
    join: [actor.pd]
    sequence:
      - { when: { category: process } }
      - { when: { category: network } }
""", "unknown field path 'actor.pd'")

  test "correlation keys on a single-event rule are rejected":
    check failsWith("""
rules:
  - { id: A, name: n, severity: low, window: 30s, when: { category: file } }
""", "set 'type: correlation'")

  test "an unknown rule type is rejected":
    check failsWith("""
rules:
  - { id: A, name: n, severity: low, type: magic, when: { category: file } }
""", "unknown rule type 'magic'")

suite "loading from disk":

  setup:
    let dir = createTempDir("argus-rules-", "")
  teardown:
    removeDir(dir)

  test "a single file loads":
    let path = dir / "pack.yaml"
    writeFile(path, MinimalRule)
    check loadRuleFile(path).len == 1

  test "a missing file is reported clearly":
    try:
      discard loadRuleFile(dir / "absent.yaml")
      check false
    except RuleLoadError as e:
      check "no such rule file" in e.msg

  test "a directory loads every yaml file, in sorted order":
    writeFile(dir / "b.yaml", "rules:\n  - { id: B, name: n, severity: low, when: { category: file } }")
    writeFile(dir / "a.yml", "rules:\n  - { id: A, name: n, severity: low, when: { category: file } }")
    writeFile(dir / "notes.txt", "ignored")
    let rs = loadRuleDir(dir)
    check rs.len == 2
    check rs.rules[0].id == "A" # a.yml sorts before b.yaml

  test "a duplicate id across files names both files":
    writeFile(dir / "a.yaml", MinimalRule)
    writeFile(dir / "b.yaml", MinimalRule)
    try:
      discard loadRuleDir(dir)
      check false
    except RuleLoadError as e:
      check "duplicate rule id 'ARG-1'" in e.msg
      check "a.yaml" in e.msg
      check "b.yaml" in e.msg

  test "a directory with no rule files is reported":
    try:
      discard loadRuleDir(dir)
      check false
    except RuleLoadError as e:
      check "no .yaml rule files" in e.msg

  test "a missing directory is reported":
    try:
      discard loadRuleDir(dir / "absent")
      check false
    except RuleLoadError as e:
      check "no such rule directory" in e.msg
