## Argus — configuration.
##
## A YAML file describing what to collect, which rules to load, and where
## alerts go. Parsed into plain data here; the CLI turns that data into
## collectors and sinks. Keeping the two apart means the config can be
## validated — and tested — without starting anything or touching a host.
##
## Every setting has a defensible default, so `argus run` works with no config
## at all. What the defaults deliberately do **not** do is collect more than
## they need: command lines can carry secrets and file paths can carry names,
## so the watch list is short and explicit rather than "everything".

import std/[json, os, strutils, times, tables]
import yaml/tojson
import ./alert

type
  ConfigError* = object of CatchableError

  ProcessConfig* = object
    enabled*: bool
    procRoot*: string
    interval*: Duration
    emitInitial*: bool

  FileConfig* = object
    enabled*: bool
    paths*: seq[string]
    recursive*: bool
    interval*: Duration
    maxEntries*: int

  NetworkConfig* = object
    enabled*: bool
    procRoot*: string
    netRoot*: string
    interval*: Duration

  ConsoleSinkConfig* = object
    enabled*: bool
    minSeverity*: Severity
    color*: bool
    maxEvents*: int

  JsonSinkConfig* = object
    enabled*: bool
    path*: string      ## empty means stdout
    minSeverity*: Severity
    append*: bool

  Config* = object
    host*: string           ## override the reported host name; "" means detect
    rulesPath*: string      ## rule file or directory
    busCapacity*: int
    process*: ProcessConfig
    file*: FileConfig
    network*: NetworkConfig
    console*: ConsoleSinkConfig
    json*: JsonSinkConfig

const
  DefaultConfigPaths* = ["argus.yaml", "argus.yml",
                         "/etc/argus/argus.yaml"]
    ## Searched in order when no `--config` is given.

func defaultConfig*(): Config =
  ## The configuration Argus uses when none is supplied.
  ##
  ## The watched file paths are the classic persistence locations rather than
  ## the whole filesystem: a short, explicit list is both cheaper and less of a
  ## privacy problem than watching everything and filtering later.
  Config(
    host: "",
    rulesPath: "rules",
    busCapacity: 8192,
    process: ProcessConfig(
      enabled: true,
      procRoot: "/proc",
      interval: initDuration(milliseconds = 750),
      emitInitial: false),
    file: FileConfig(
      enabled: true,
      paths: @["/etc/cron.d", "/etc/systemd/system", "/tmp", "/dev/shm"],
      recursive: false,
      interval: initDuration(seconds = 2),
      maxEntries: 20_000),
    network: NetworkConfig(
      enabled: true,
      procRoot: "/proc",
      netRoot: "/proc/net",
      interval: initDuration(seconds = 2)),
    console: ConsoleSinkConfig(
      enabled: true,
      minSeverity: sevLow,
      color: true,
      maxEvents: 5),
    json: JsonSinkConfig(
      enabled: false,
      path: "",
      minSeverity: sevInfo,
      append: true))

# ---------------------------------------------------------------------------
# Durations
# ---------------------------------------------------------------------------

proc parseDurationText*(s: string; what = "duration"): Duration =
  ## `500ms`, `30s`, `5m`, `2h`, or a bare number meaning seconds.
  ##
  ## Shared by the config and by correlation windows in rule files, so both
  ## accept exactly the same spellings — a user should not have to remember two
  ## dialects.
  let t = s.strip().toLowerAscii
  if t.len == 0:
    raise newException(ConfigError, what & " must not be empty")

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
    raise newException(ConfigError,
      what & ": '" & s & "' is not a duration (try 500ms, 30s, 5m, 2h)")
  if n <= 0:
    raise newException(ConfigError, what & " must be positive, got '" & s & "'")

  case unit
  of "ms": initDuration(milliseconds = n)
  of "s": initDuration(seconds = n)
  of "m": initDuration(minutes = n)
  else: initDuration(hours = n)

# ---------------------------------------------------------------------------
# Typed readers
# ---------------------------------------------------------------------------

proc fail(path, msg: string) {.noreturn.} =
  raise newException(ConfigError,
    (if path.len > 0: path & ": " else: "") & msg)

proc scalar(node: JsonNode; path: string): string =
  case node.kind
  of JString: node.getStr
  of JInt: $node.getInt
  of JFloat: $node.getFloat
  of JBool: (if node.getBool: "true" else: "false")
  of JNull: ""
  else: fail(path, "expected a scalar, got " & $node.kind)

proc section(node: JsonNode; key, path: string): JsonNode =
  if node.isNil or not node.hasKey(key) or node[key].kind == JNull:
    return nil
  if node[key].kind != JObject:
    fail(path & "." & key, "expected a mapping, got " & $node[key].kind)
  node[key]

proc readString(node: JsonNode; key, path: string; current: string): string =
  if node.isNil or not node.hasKey(key) or node[key].kind == JNull: current
  else: scalar(node[key], path & "." & key).strip()

proc readBool(node: JsonNode; key, path: string; current: bool): bool =
  if node.isNil or not node.hasKey(key) or node[key].kind == JNull:
    return current
  if node[key].kind == JBool:
    return node[key].getBool
  let s = scalar(node[key], path & "." & key).strip().toLowerAscii
  case s
  of "true", "yes", "on", "1": true
  of "false", "no", "off", "0": false
  else: fail(path & "." & key, "expected a boolean, got '" & s & "'")

proc readInt(node: JsonNode; key, path: string; current: int;
             minimum = 1): int =
  if node.isNil or not node.hasKey(key) or node[key].kind == JNull:
    return current
  var value: int
  if node[key].kind == JInt:
    value = node[key].getInt
  else:
    try:
      value = parseInt(scalar(node[key], path & "." & key).strip())
    except ValueError:
      fail(path & "." & key, "expected a number")
  if value < minimum:
    fail(path & "." & key, "must be at least " & $minimum & ", got " & $value)
  value

proc readDuration(node: JsonNode; key, path: string; current: Duration): Duration =
  if node.isNil or not node.hasKey(key) or node[key].kind == JNull:
    return current
  try:
    parseDurationText(scalar(node[key], path & "." & key), path & "." & key)
  except ConfigError as e:
    fail("", e.msg)

proc readSeverity(node: JsonNode; key, path: string; current: Severity): Severity =
  if node.isNil or not node.hasKey(key) or node[key].kind == JNull:
    return current
  let raw = scalar(node[key], path & "." & key)
  try:
    parseSeverity(raw)
  except ValueError:
    var known: seq[string]
    for s in Severity: known.add $s
    fail(path & "." & key, "unknown severity '" & raw & "'; known: " & known.join(", "))

proc readStringList(node: JsonNode; key, path: string;
                    current: seq[string]): seq[string] =
  if node.isNil or not node.hasKey(key) or node[key].kind == JNull:
    return current
  let n = node[key]
  case n.kind
  of JArray:
    for item in n.getElems:
      let s = scalar(item, path & "." & key).strip()
      if s.len > 0:
        result.add s
  else:
    let s = scalar(n, path & "." & key).strip()
    if s.len > 0:
      result.add s

proc checkKnownKeys(node: JsonNode; allowed: openArray[string]; path: string) =
  ## Reject a key nobody reads.
  ##
  ## A misspelled setting that is silently ignored is the worst kind of
  ## configuration bug: everything looks configured and nothing is.
  if node.isNil:
    return
  for key in node.keys:
    if key notin allowed:
      fail(path, "unknown key '" & key & "'; allowed: " & allowed.join(", "))

# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------

proc parseConfig*(text: string; source = "<string>"): Config =
  ## Parse a configuration document, filling unset values from the defaults.
  result = defaultConfig()
  var docs: seq[JsonNode]
  try:
    docs = loadToJson(text)
  except CatchableError as e:
    fail(source, "invalid YAML: " & e.msg)
  if docs.len == 0:
    return result

  let root = docs[0]
  if root.kind == JNull:
    return result
  if root.kind != JObject:
    fail(source, "expected a mapping at the top level, got " & $root.kind)

  checkKnownKeys(root, ["host", "rules", "bus", "collectors", "sinks"], source)

  result.host = readString(root, "host", source, result.host)
  result.rulesPath = readString(root, "rules", source, result.rulesPath)

  let busNode = section(root, "bus", source)
  checkKnownKeys(busNode, ["capacity"], source & ".bus")
  result.busCapacity = readInt(busNode, "capacity", source & ".bus",
                               result.busCapacity)

  let collectors = section(root, "collectors", source)
  checkKnownKeys(collectors, ["process", "file", "network"], source & ".collectors")

  let procNode = section(collectors, "process", source & ".collectors")
  checkKnownKeys(procNode, ["enabled", "proc_root", "interval", "emit_initial"],
                 source & ".collectors.process")
  result.process.enabled = readBool(procNode, "enabled",
    source & ".collectors.process", result.process.enabled)
  result.process.procRoot = readString(procNode, "proc_root",
    source & ".collectors.process", result.process.procRoot)
  result.process.interval = readDuration(procNode, "interval",
    source & ".collectors.process", result.process.interval)
  result.process.emitInitial = readBool(procNode, "emit_initial",
    source & ".collectors.process", result.process.emitInitial)

  let fileNode = section(collectors, "file", source & ".collectors")
  checkKnownKeys(fileNode, ["enabled", "paths", "recursive", "interval", "max_entries"],
                 source & ".collectors.file")
  result.file.enabled = readBool(fileNode, "enabled",
    source & ".collectors.file", result.file.enabled)
  result.file.paths = readStringList(fileNode, "paths",
    source & ".collectors.file", result.file.paths)
  result.file.recursive = readBool(fileNode, "recursive",
    source & ".collectors.file", result.file.recursive)
  result.file.interval = readDuration(fileNode, "interval",
    source & ".collectors.file", result.file.interval)
  result.file.maxEntries = readInt(fileNode, "max_entries",
    source & ".collectors.file", result.file.maxEntries)

  let netNode = section(collectors, "network", source & ".collectors")
  checkKnownKeys(netNode, ["enabled", "proc_root", "net_root", "interval"],
                 source & ".collectors.network")
  result.network.enabled = readBool(netNode, "enabled",
    source & ".collectors.network", result.network.enabled)
  result.network.procRoot = readString(netNode, "proc_root",
    source & ".collectors.network", result.network.procRoot)
  result.network.netRoot = readString(netNode, "net_root",
    source & ".collectors.network", result.network.netRoot)
  result.network.interval = readDuration(netNode, "interval",
    source & ".collectors.network", result.network.interval)

  let sinks = section(root, "sinks", source)
  checkKnownKeys(sinks, ["console", "json"], source & ".sinks")

  let consoleNode = section(sinks, "console", source & ".sinks")
  checkKnownKeys(consoleNode, ["enabled", "min_severity", "color", "max_events"],
                 source & ".sinks.console")
  result.console.enabled = readBool(consoleNode, "enabled",
    source & ".sinks.console", result.console.enabled)
  result.console.minSeverity = readSeverity(consoleNode, "min_severity",
    source & ".sinks.console", result.console.minSeverity)
  result.console.color = readBool(consoleNode, "color",
    source & ".sinks.console", result.console.color)
  result.console.maxEvents = readInt(consoleNode, "max_events",
    source & ".sinks.console", result.console.maxEvents, minimum = 0)

  let jsonNode = section(sinks, "json", source & ".sinks")
  checkKnownKeys(jsonNode, ["enabled", "path", "min_severity", "append"],
                 source & ".sinks.json")
  result.json.enabled = readBool(jsonNode, "enabled",
    source & ".sinks.json", result.json.enabled)
  result.json.path = readString(jsonNode, "path",
    source & ".sinks.json", result.json.path)
  result.json.minSeverity = readSeverity(jsonNode, "min_severity",
    source & ".sinks.json", result.json.minSeverity)
  result.json.append = readBool(jsonNode, "append",
    source & ".sinks.json", result.json.append)

  if result.file.enabled and result.file.paths.len == 0:
    fail(source & ".collectors.file", "enabled but no paths to watch")

proc loadConfigFile*(path: string): Config =
  ## Load a configuration file.
  if not fileExists(path):
    raise newException(ConfigError, "no such config file: " & path)
  parseConfig(readFile(path), path)

proc findConfigFile*(searchFrom = "."): string =
  ## The first default config path that exists, or "" if none does.
  for candidate in DefaultConfigPaths:
    let p = if candidate.isAbsolute: candidate else: searchFrom / candidate
    if fileExists(p):
      return p
  ""

proc loadConfig*(path = ""): tuple[config: Config, source: string] =
  ## Load an explicit config, or the first default that exists, or the
  ## built-in defaults. The source is reported so `argus run` can say which
  ## configuration it is actually using rather than leaving you to guess.
  if path.len > 0:
    return (loadConfigFile(path), path)
  let found = findConfigFile()
  if found.len > 0:
    return (loadConfigFile(found), found)
  (defaultConfig(), "<built-in defaults>")

proc summary*(c: Config): string =
  ## A human-readable account of the effective configuration.
  var lines: seq[string]
  lines.add "rules:    " & c.rulesPath
  lines.add "host:     " & (if c.host.len > 0: c.host else: "<detected>")
  lines.add "bus:      capacity " & $c.busCapacity
  lines.add "collectors:"
  lines.add "  process:  " & (if c.process.enabled: "enabled" else: "disabled") &
    ", root " & c.process.procRoot & ", every " & $c.process.interval.inMilliseconds & "ms"
  lines.add "  file:     " & (if c.file.enabled: "enabled" else: "disabled") &
    ", every " & $c.file.interval.inMilliseconds & "ms" &
    (if c.file.recursive: ", recursive" else: "") &
    "\n              watching: " & c.file.paths.join(", ")
  lines.add "  network:  " & (if c.network.enabled: "enabled" else: "disabled") &
    ", root " & c.network.netRoot & ", every " & $c.network.interval.inMilliseconds & "ms"
  lines.add "sinks:"
  lines.add "  console:  " & (if c.console.enabled: "enabled, >= " & $c.console.minSeverity
                              else: "disabled")
  lines.add "  json:     " & (if c.json.enabled:
      "enabled, >= " & $c.json.minSeverity & ", " &
      (if c.json.path.len > 0: c.json.path else: "stdout")
    else: "disabled")
  lines.join("\n")
