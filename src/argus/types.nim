## Argus — the normalized event model.
##
## Everything downstream of a collector works on the `Event` type defined here
## and never on raw platform structures. Keeping that boundary sharp is what
## makes the detection engine portable across operating systems and testable by
## replaying recorded traces.
##
## This model is meant to be **stable**: the rule engine, the rule files and the
## alert sinks all depend on its field names.

import std/[times, tables, strutils, algorithm, oids, nativesockets]

type
  EventCategory* = enum ## The kind of activity an event describes.
    ecProcess = "process"
    ecFile    = "file"
    ecNetwork = "network"

  EventAction* = enum ## What specifically happened. Each action belongs to
                      ## exactly one category — see `categoryOf`.
    aProcessStart = "process_start"
    aProcessExit  = "process_exit"
    aFileCreate   = "file_create"
    aFileModify   = "file_modify"
    aFileDelete   = "file_delete"
    aFileRename   = "file_rename"
    aNetConnect   = "net_connect"
    aNetListen    = "net_listen"
    aNetAccept    = "net_accept"

  Actor* = object
    ## The process held responsible for the event.
    ##
    ## Fields are best-effort: a short-lived process can exit before `/proc` is
    ## read, and an unprivileged Argus cannot inspect processes owned by other
    ## users. Unknown values are left empty (`""`) or `UnknownId` rather than
    ## guessed, so rules can distinguish "absent" from "actually zero".
    pid*: int
    ppid*: int
    exe*: string          ## resolved absolute path of the executable
    cmdline*: seq[string] ## argv; may be redacted by configuration
    uid*: int
    user*: string         ## resolved account name
    parentExe*: string    ## executable of `ppid`, enables parent-based rules

  TargetKind* = enum
    tkNone    = "none"
    tkFile    = "file"
    tkNetwork = "network"
    tkProcess = "process"

  Target* = object
    ## What the event acted upon. Modelled as a variant so that an impossible
    ## combination — a file event carrying a remote port — cannot be built.
    case kind*: TargetKind
    of tkFile:
      path*: string
      newPath*: string   ## rename destination; empty otherwise
    of tkNetwork:
      protocol*: string  ## "tcp" | "udp"
      localAddr*: string
      localPort*: int
      remoteAddr*: string
      remotePort*: int
      direction*: string ## "outbound" | "inbound" | "listen"
    of tkProcess:
      targetPid*: int
      targetExe*: string
    of tkNone:
      discard

  Event* = object
    ## A single normalized observation. The unit of currency of the whole
    ## pipeline.
    id*: string                 ## unique per event
    timestamp*: Time            ## UTC, millisecond resolution on the wire
    host*: string
    category*: EventCategory
    action*: EventAction
    actor*: Actor
    target*: Target
    raw*: Table[string, string] ## collector-specific extras; core logic never
                                ## reads these, rules may opt in via `raw.*`

const
  UnknownId* = -1 ## Sentinel for a pid/ppid/uid the collector could not read.

# ---------------------------------------------------------------------------
# Category / action relationship
# ---------------------------------------------------------------------------

func categoryOf*(action: EventAction): EventCategory =
  ## The one category an action can belong to. Used to keep constructed events
  ## internally consistent.
  case action
  of aProcessStart, aProcessExit:
    ecProcess
  of aFileCreate, aFileModify, aFileDelete, aFileRename:
    ecFile
  of aNetConnect, aNetListen, aNetAccept:
    ecNetwork

# ---------------------------------------------------------------------------
# Timestamps
# ---------------------------------------------------------------------------

const TimestampFormat* = "yyyy-MM-dd'T'HH:mm:ss'.'fff'Z'"
  ## RFC 3339 in UTC with millisecond precision — what sinks write and what
  ## recorded traces contain.

func truncateToMillis*(t: Time): Time =
  ## Drop sub-millisecond precision so that a value survives a JSON round trip
  ## unchanged. Events are stamped through this on construction.
  initTime(t.toUnix, (t.nanosecond div 1_000_000) * 1_000_000)

proc formatTimestamp*(t: Time): string =
  ## Render a `Time` in the wire format.
  t.utc.format(TimestampFormat)

proc parseTimestamp*(s: string): Time =
  ## Inverse of `formatTimestamp`. Raises `TimeParseError` on malformed input.
  parse(s, TimestampFormat, utc()).toTime

# ---------------------------------------------------------------------------
# Constructors
# ---------------------------------------------------------------------------

proc newEventId*(): string =
  ## An identifier unique to one observation, so an alert can reference the
  ## exact events that produced it.
  $genOid()

proc defaultHost*(): string =
  ## Host name for events this process observes locally.
  try:
    getHostname()
  except OSError:
    ""

func initActor*(pid: int; ppid = UnknownId; exe = ""; cmdline: seq[string] = @[];
                uid = UnknownId; user = ""; parentExe = ""): Actor =
  ## Build an actor, leaving unknown fields explicitly unknown.
  Actor(pid: pid, ppid: ppid, exe: exe, cmdline: cmdline, uid: uid,
        user: user, parentExe: parentExe)

func noTarget*(): Target =
  Target(kind: tkNone)

func fileTarget*(path: string; newPath = ""): Target =
  Target(kind: tkFile, path: path, newPath: newPath)

func networkTarget*(protocol, remoteAddr: string; remotePort: int;
                    localAddr = ""; localPort = 0;
                    direction = "outbound"): Target =
  Target(kind: tkNetwork, protocol: protocol, localAddr: localAddr,
         localPort: localPort, remoteAddr: remoteAddr, remotePort: remotePort,
         direction: direction)

func processTarget*(targetPid: int; targetExe = ""): Target =
  Target(kind: tkProcess, targetPid: targetPid, targetExe: targetExe)

func `==`*(a, b: Target): bool =
  ## Structural equality. Written by hand because Nim's derived `==` cannot
  ## walk an object variant; without it, `Event` comparison — which replay
  ## tests and trace round-tripping rely on — would not compile.
  if a.kind != b.kind:
    return false
  case a.kind
  of tkNone:
    true
  of tkFile:
    a.path == b.path and a.newPath == b.newPath
  of tkNetwork:
    a.protocol == b.protocol and
      a.localAddr == b.localAddr and a.localPort == b.localPort and
      a.remoteAddr == b.remoteAddr and a.remotePort == b.remotePort and
      a.direction == b.direction
  of tkProcess:
    a.targetPid == b.targetPid and a.targetExe == b.targetExe

proc initEvent*(action: EventAction; actor: Actor; target = noTarget();
                host = ""; timestamp = getTime(); id = "";
                raw: Table[string, string] = initTable[string, string]()): Event =
  ## Construct a normalized event.
  ##
  ## The category is derived from the action rather than passed in, so the two
  ## can never disagree. `host` and `id` default to the local host name and a
  ## freshly generated id; tests pass them explicitly to stay deterministic.
  Event(
    id: if id.len > 0: id else: newEventId(),
    timestamp: truncateToMillis(timestamp),
    host: if host.len > 0: host else: defaultHost(),
    category: categoryOf(action),
    action: action,
    actor: actor,
    target: target,
    raw: raw)

# ---------------------------------------------------------------------------
# Small helpers used by rules and by human-readable output
# ---------------------------------------------------------------------------

func baseName*(path: string): string =
  ## Last path component. `/usr/bin/bash` -> `bash`. Kept here rather than
  ## taken from `os` so it behaves identically on POSIX paths regardless of the
  ## host Argus is *replaying* on.
  let i = path.rfind('/')
  if i < 0: path else: path[i + 1 .. ^1]

func shellQuote(s: string): string =
  if s.len == 0:
    "''"
  elif s.allCharsInSet({'A'..'Z', 'a'..'z', '0'..'9', '_', '-', '.', '/', ':', '=', '@', ','}):
    s
  else:
    "'" & s.replace("'", "'\\''") & "'"

func renderCmdline*(cmdline: seq[string]): string =
  ## Join argv for display. Arguments containing whitespace or shell
  ## metacharacters are quoted so the rendering is unambiguous — this output is
  ## for a human reading an alert, never for execution.
  var parts = newSeqOfCap[string](cmdline.len)
  for arg in cmdline:
    parts.add shellQuote(arg)
  parts.join(" ")

func summary*(ev: Event): string =
  ## One-line description of an event, used by the console sink.
  case ev.target.kind
  of tkNone:
    let exe = if ev.actor.exe.len > 0: ev.actor.exe else: "<unknown>"
    $ev.action & " " & exe & " (pid " & $ev.actor.pid & ")"
  of tkFile:
    if ev.target.newPath.len > 0:
      $ev.action & " " & ev.target.path & " -> " & ev.target.newPath
    else:
      $ev.action & " " & ev.target.path
  of tkNetwork:
    $ev.action & " " & ev.target.protocol & " " &
      ev.target.remoteAddr & ":" & $ev.target.remotePort
  of tkProcess:
    let exe = if ev.target.targetExe.len > 0: " " & ev.target.targetExe else: ""
    $ev.action & " pid " & $ev.target.targetPid & exe

func sortedRawKeys*(ev: Event): seq[string] =
  ## Raw-metadata keys in a deterministic order, so serialized output is stable
  ## across runs and diffable in tests.
  for k in ev.raw.keys:
    result.add k
  result.sort()
