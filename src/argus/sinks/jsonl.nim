## Argus — JSON Lines alert sink.
##
## One alert per line, to stdout or to a file. This is the SIEM-facing output:
## every line is an independent, complete JSON document, so a collector agent
## can tail the file and forward records without needing to parse a stream.

import std/os
import ../[alert, sink, serialization]

type
  JsonSink* = ref object of Sink
    stream: File
    ownsStream: bool ## false for stdout/stderr — never close those
    autoFlush: bool
    closed: bool

proc newJsonStdoutSink*(minSeverity = sevInfo; autoFlush = true): JsonSink =
  ## Write alerts as JSONL to stdout.
  JsonSink(name: "json:stdout", minSeverity: minSeverity, stream: stdout,
           ownsStream: false, autoFlush: autoFlush)

proc newJsonFileSink*(path: string; minSeverity = sevInfo; autoFlush = true;
                      append = true): JsonSink =
  ## Write alerts as JSONL to a file, appending by default so restarts do not
  ## discard history. Parent directories are created if missing.
  ##
  ## Raises `IOError` if the file cannot be opened — a misconfigured alert
  ## destination should fail at startup, not silently at the first detection.
  let dir = path.parentDir
  if dir.len > 0 and not dirExists(dir):
    createDir(dir)
  var f: File
  if not f.open(path, if append: fmAppend else: fmWrite):
    raise newException(IOError, "cannot open alert file for writing: " & path)
  JsonSink(name: "json:" & path, minSeverity: minSeverity, stream: f,
           ownsStream: true, autoFlush: autoFlush)

method emit*(s: JsonSink; a: Alert) =
  if s.closed:
    raise newException(IOError, "sink '" & s.name & "' is closed")
  s.stream.write(toJsonLine(a))
  s.stream.write('\n')
  if s.autoFlush:
    s.stream.flushFile()

method close*(s: JsonSink) =
  if s.closed:
    return
  s.closed = true
  try:
    s.stream.flushFile()
  except IOError:
    discard
  if s.ownsStream:
    s.stream.close()
