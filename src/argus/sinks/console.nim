## Argus — human-readable console sink.
##
## Where the JSON sink serves machines, this one serves the person watching the
## terminal: severity up front and colored, the ATT&CK mapping on its own line,
## then the evidence indented beneath.
##
## Rendering is a pure function (`render`) so tests assert on exact text, and
## color is a separate concern applied on top — it is disabled automatically
## when the output is not a terminal, so piping to a file yields clean text.

import std/[strutils, tables, terminal, envvars, wordwrap]
import ../[types, alert, sink]

type
  ConsoleSink* = ref object of Sink
    stream: File
    color: bool
    maxEvents: int ## evidence lines to print per alert; <= 0 means all

const
  Reset = "\e[0m"
  Dim = "\e[2m"
  Bold = "\e[1m"
  LabelWidth = 6        ## label column, followed by a single space
  DescriptionWidth = 88 ## description text is reflowed to this many columns

func label(name: string): string =
  ## A dim label column. Names longer than the column simply push the value
  ## right by one space rather than running into it.
  name.alignLeft(LabelWidth) & " "

func severityColor(s: Severity): string =
  case s
  of sevInfo: "\e[2;37m"     # dim grey
  of sevLow: "\e[36m"        # cyan
  of sevMedium: "\e[33m"     # yellow
  of sevHigh: "\e[31m"       # red
  of sevCritical: "\e[1;31m" # bold red

func paint(text, code: string; enabled: bool): string =
  if enabled and text.len > 0: code & text & Reset else: text

proc newConsoleSink*(stream: File = stdout; minSeverity = sevInfo;
                     color = true; maxEvents = 5): ConsoleSink =
  ## Create a console sink. `color` is a request, not a guarantee: it is
  ## honoured only when the stream is an interactive terminal and `NO_COLOR` is
  ## unset.
  ConsoleSink(name: "console", minSeverity: minSeverity, stream: stream,
              color: color and isatty(stream) and not existsEnv("NO_COLOR"),
              maxEvents: maxEvents)

proc renderEvent(ev: Event; color: bool; indent: string): string =
  ## One event as an indented evidence block.
  result = indent & paint("· ", Dim, color) & summary(ev) & "\n"
  let detail = indent & "    "
  proc field(name, value: string): string =
    if value.len == 0: ""
    else: detail & paint(label(name), Dim, color) & value & "\n"

  if ev.actor.exe.len > 0:
    result.add field("exe", ev.actor.exe)
  if ev.actor.cmdline.len > 0:
    result.add field("cmdline", renderCmdline(ev.actor.cmdline))
  if ev.actor.parentExe.len > 0 or ev.actor.ppid != UnknownId:
    let parent =
      if ev.actor.parentExe.len > 0 and ev.actor.ppid != UnknownId:
        ev.actor.parentExe & " (pid " & $ev.actor.ppid & ")"
      elif ev.actor.parentExe.len > 0:
        ev.actor.parentExe
      else:
        "pid " & $ev.actor.ppid
    result.add field("parent", parent)
  if ev.actor.user.len > 0 or ev.actor.uid != UnknownId:
    let user =
      if ev.actor.user.len > 0 and ev.actor.uid != UnknownId:
        ev.actor.user & " (uid " & $ev.actor.uid & ")"
      elif ev.actor.user.len > 0:
        ev.actor.user
      else:
        "uid " & $ev.actor.uid
    result.add field("user", user)
  result.add field("host", ev.host)
  result.add field("time", formatTimestamp(ev.timestamp))

proc render*(a: Alert; color = false; maxEvents = 5): string =
  ## The exact text a console sink writes for this alert, newline-terminated.
  let sev = paint("[" & ($a.severity).toUpperAscii & "]", severityColor(a.severity), color)
  result = sev & " " & paint(a.ruleId, Bold, color) & "  " & a.ruleName & "\n"

  let indent = "    "
  result.add indent & paint(label("when"), Dim, color) & formatTimestamp(a.timestamp) &
    "  " & paint(label("host"), Dim, color) & a.host & "\n"

  if a.attack.technique.len > 0 or a.attack.tactic.len > 0:
    var line = indent & paint(label("attack"), Dim, color)
    if a.attack.technique.len > 0:
      line.add a.attack.technique
    if a.attack.tactic.len > 0:
      line.add (if a.attack.technique.len > 0: " · " else: "") & a.attack.tactic
    let url = attackUrl(a.attack)
    if url.len > 0:
      line.add "  " & paint(url, Dim, color)
    result.add line & "\n"

  if a.description.len > 0:
    # Rule descriptions are written as folded YAML, so they arrive with
    # incidental line breaks. Reflow them to the terminal rather than
    # inheriting the rule file's wrapping.
    var flat = ""
    for line in a.description.splitLines:
      let l = line.strip()
      if l.len == 0: continue
      if flat.len > 0: flat.add ' '
      flat.add l
    for line in flat.wrapWords(DescriptionWidth).splitLines:
      result.add indent & line & "\n"

  for k in a.sortedFieldKeys:
    result.add indent & paint(label(k), Dim, color) & a.fields[k] & "\n"

  if a.events.len > 0:
    result.add indent & paint("evidence", Dim, color) & "\n"
    let limit = if maxEvents <= 0: a.events.len else: min(maxEvents, a.events.len)
    for i in 0 ..< limit:
      result.add renderEvent(a.events[i], color, indent & "  ")
    if a.events.len > limit:
      result.add indent & "  " &
        paint("… and " & $(a.events.len - limit) & " more event(s)", Dim, color) & "\n"

method emit*(s: ConsoleSink; a: Alert) =
  s.stream.write(render(a, s.color, s.maxEvents))
  s.stream.flushFile()

method close*(s: ConsoleSink) =
  try:
    s.stream.flushFile()
  except IOError:
    discard
