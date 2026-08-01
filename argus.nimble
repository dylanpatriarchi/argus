# Argus — a minimal, educational EDR / endpoint monitor.
# Read-only and defensive by design. Not a production security control.

version       = "0.1.0"
author        = "Dylan Patriarchi"
description   = "Educational, read-only EDR: normalized endpoint telemetry with a rule-based detection engine mapped to MITRE ATT&CK."
license       = "MIT"
srcDir        = "src"
bin           = @["argus"]
installExt    = @["nim"]

requires "nim >= 2.0.0"
requires "yaml >= 2.1.0"   # rule and config files
requires "regex >= 0.25.0" # pure-Nim regex: no libpcre to install

const testModules = [
  "tests/test_event.nim",
  "tests/test_alert.nim",
  "tests/test_serialization.nim",
  "tests/test_sinks.nim",
  "tests/test_patterns.nim",
  "tests/test_fields.nim",
  "tests/test_matcher.nim",
  "tests/test_ruleload.nim",
  "tests/test_engine.nim",
  "tests/test_bus.nim",
  "tests/test_procfs.nim",
  "tests/test_collector.nim",
  "tests/test_filewatch.nim",
  "tests/test_procnet.nim",
  "tests/test_network.nim",
  "tests/test_correlation.nim",
  "tests/test_config.nim",
  "tests/test_runner.nim",
  "tests/test_rulepack.nim",
]

task test, "Run the unit test suite":
  for m in testModules:
    echo "\n=== ", m, " ==="
    exec "nim c -r --hints:off --warning:UnusedImport:off --path:src " & m

task lint, "Type-check every module without producing binaries":
  exec "nim check --hints:off --path:src src/argus.nim"
  for m in testModules:
    exec "nim check --hints:off --path:src " & m
