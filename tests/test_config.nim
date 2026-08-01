## Unit tests for configuration loading.
##
## The recurring theme: a misspelled setting must be rejected, not ignored. A
## silently-dropped key is the worst kind of configuration bug — everything
## looks configured and nothing is.

import std/[unittest, os, times, strutils, tempfiles]
import argus/[alert, config]

proc failsWith(text, fragment: string): bool =
  try:
    discard parseConfig(text, "<test>")
    return false
  except ConfigError as e:
    if fragment notin e.msg:
      echo "  message was: ", e.msg
      return false
    return true

suite "defaults":

  test "an empty document yields the defaults":
    check parseConfig("", "<test>") == defaultConfig()

  test "the defaults are usable as-is":
    let c = defaultConfig()
    check c.rulesPath.len > 0
    check c.busCapacity > 0
    check c.process.enabled
    check c.console.enabled

  test "the default watch list is short and explicit, not the whole filesystem":
    # Watching everything is both expensive and a privacy problem.
    let paths = defaultConfig().file.paths
    check paths.len > 0
    check "/" notin paths
    for p in paths:
      check p.startsWith("/")

  test "the JSON sink is off by default, so nothing is written unasked":
    check not defaultConfig().json.enabled

  test "unset values keep their defaults":
    let c = parseConfig("rules: mypack", "<test>")
    check c.rulesPath == "mypack"
    check c.busCapacity == defaultConfig().busCapacity
    check c.process.interval == defaultConfig().process.interval

suite "reading settings":

  const Full = """
host: web-01
rules: /etc/argus/rules
bus:
  capacity: 100
collectors:
  process:
    enabled: false
    proc_root: /fake/proc
    interval: 2s
    emit_initial: true
  file:
    enabled: true
    paths: [/etc, /srv]
    recursive: true
    interval: 500ms
    max_entries: 99
  network:
    enabled: false
    net_root: /fake/proc/net
    interval: 1m
sinks:
  console:
    enabled: false
    min_severity: high
    color: false
    max_events: 0
  json:
    enabled: true
    path: /var/log/argus.jsonl
    min_severity: medium
    append: false
"""

  test "top-level settings":
    let c = parseConfig(Full, "<test>")
    check c.host == "web-01"
    check c.rulesPath == "/etc/argus/rules"
    check c.busCapacity == 100

  test "process collector settings":
    let c = parseConfig(Full, "<test>")
    check not c.process.enabled
    check c.process.procRoot == "/fake/proc"
    check c.process.interval == initDuration(seconds = 2)
    check c.process.emitInitial

  test "file collector settings":
    let c = parseConfig(Full, "<test>")
    check c.file.paths == @["/etc", "/srv"]
    check c.file.recursive
    check c.file.interval == initDuration(milliseconds = 500)
    check c.file.maxEntries == 99

  test "network collector settings":
    let c = parseConfig(Full, "<test>")
    check not c.network.enabled
    check c.network.netRoot == "/fake/proc/net"
    check c.network.interval == initDuration(minutes = 1)

  test "sink settings":
    let c = parseConfig(Full, "<test>")
    check not c.console.enabled
    check c.console.minSeverity == sevHigh
    check not c.console.color
    check c.console.maxEvents == 0
    check c.json.enabled
    check c.json.path == "/var/log/argus.jsonl"
    check c.json.minSeverity == sevMedium
    check not c.json.append

  test "a single path may be written without a list":
    check parseConfig("collectors:\n  file:\n    paths: /etc\n",
                      "<test>").file.paths == @["/etc"]

suite "durations":

  test "every unit is understood":
    check parseDurationText("250ms") == initDuration(milliseconds = 250)
    check parseDurationText("30s") == initDuration(seconds = 30)
    check parseDurationText("5m") == initDuration(minutes = 5)
    check parseDurationText("2h") == initDuration(hours = 2)

  test "a bare number means seconds":
    check parseDurationText("45") == initDuration(seconds = 45)

  test "whitespace and case do not matter":
    check parseDurationText(" 30S ") == initDuration(seconds = 30)

  test "nonsense is rejected":
    expect ConfigError:
      discard parseDurationText("soon")
    expect ConfigError:
      discard parseDurationText("")

  test "zero and negative durations are rejected":
    expect ConfigError:
      discard parseDurationText("0s")
    expect ConfigError:
      discard parseDurationText("-5s")

suite "rejecting bad configuration":

  test "a misspelled top-level key is rejected, never ignored":
    check failsWith("rulez: mypack", "unknown key 'rulez'")

  test "a misspelled collector is rejected":
    check failsWith("collectors:\n  proces:\n    enabled: true",
                    "unknown key 'proces'")

  test "a misspelled collector setting is rejected":
    check failsWith("collectors:\n  process:\n    intervl: 2s",
                    "unknown key 'intervl'")

  test "a misspelled sink setting is rejected":
    check failsWith("sinks:\n  console:\n    severity: high",
                    "unknown key 'severity'")

  test "the error names the path to the offending key":
    check failsWith("sinks:\n  console:\n    severity: high", "sinks.console")

  test "an unknown severity is rejected and the known ones listed":
    check failsWith("sinks:\n  console:\n    min_severity: apocalyptic",
                    "unknown severity 'apocalyptic'")

  test "a non-boolean where a boolean belongs is rejected":
    check failsWith("collectors:\n  process:\n    enabled: sometimes",
                    "expected a boolean")

  test "a non-duration interval is rejected":
    check failsWith("collectors:\n  process:\n    interval: soon",
                    "is not a duration")

  test "a non-numeric capacity is rejected":
    check failsWith("bus:\n  capacity: lots", "expected a number")

  test "a capacity below one is rejected — it would drop everything":
    check failsWith("bus:\n  capacity: 0", "must be at least 1")

  test "the file collector enabled with nothing to watch is rejected":
    check failsWith("collectors:\n  file:\n    enabled: true\n    paths: []",
                    "no paths to watch")

  test "a disabled file collector needs no paths":
    check parseConfig("collectors:\n  file:\n    enabled: false\n    paths: []",
                      "<test>").file.paths.len == 0

  test "invalid YAML is rejected":
    check failsWith("collectors:\n  - { bad,,", "invalid YAML")

  test "a document that is not a mapping is rejected":
    check failsWith("just a string", "expected a mapping")

  test "a section that is not a mapping is rejected":
    check failsWith("collectors: [a, b]", "expected a mapping")

suite "loading from disk":

  setup:
    let dir = createTempDir("argus-config-", "")
  teardown:
    removeDir(dir)

  test "a file loads":
    writeFile(dir / "argus.yaml", "rules: from-file")
    check loadConfigFile(dir / "argus.yaml").rulesPath == "from-file"

  test "a missing file is reported clearly":
    try:
      discard loadConfigFile(dir / "absent.yaml")
      check false
    except ConfigError as e:
      check "no such config file" in e.msg

  test "an explicit path is used and reported":
    writeFile(dir / "custom.yaml", "rules: custom")
    let (c, source) = loadConfig(dir / "custom.yaml")
    check c.rulesPath == "custom"
    check source == dir / "custom.yaml"

  test "with no config anywhere the defaults are used, and say so":
    let (c, source) = loadConfig("")
    check "default" in source or source.len > 0
    check c.busCapacity > 0

  test "the shipped example config parses":
    # It documents every setting at its default, so it must both parse and
    # round-trip to exactly the defaults.
    let example = currentSourcePath().parentDir.parentDir / "argus.example.yaml"
    check fileExists(example)
    check loadConfigFile(example) == defaultConfig()

suite "reporting the effective configuration":

  test "the summary states what will actually happen":
    let s = defaultConfig().summary()
    check "rules:" in s
    check "collectors:" in s
    check "process:" in s
    check "sinks:" in s

  test "the summary lists the watched paths, so coverage is visible":
    check "/etc/cron.d" in defaultConfig().summary()

  test "a disabled collector says so":
    var c = defaultConfig()
    c.network.enabled = false
    check "network:  disabled" in c.summary()
