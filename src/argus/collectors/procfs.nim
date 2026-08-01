## Argus — reading process state from a `/proc`-shaped tree.
##
## Split deliberately into two layers:
##
## - **Parsers** (`parseProcStat`, `parseProcCmdline`, `parseProcStatus`) are
##   pure functions over text. They are where the fiddly details live, and they
##   are unit-tested directly, on any platform.
## - **Readers** (`readProcess`, `scanProcesses`) take the root of the tree as
##   an argument rather than hard-coding `/proc`. On Linux that is `/proc`; in
##   tests it is a fixture directory. The same code path is exercised either
##   way, which is worth far more than a mock.
##
## Everything here is read-only. Argus opens `/proc` entries for reading and
## nothing else.

import std/[os, strutils, tables, algorithm, options]

type
  ProcParseError* = object of CatchableError

  ProcStat* = object
    ## The fields of `/proc/<pid>/stat` that Argus uses.
    pid*: int
    comm*: string      ## the kernel's short name, without parentheses
    state*: char       ## R, S, D, Z, T, ...
    ppid*: int
    startTicks*: uint64 ## start time in clock ticks since boot

  ProcSnapshot* = object
    ## What Argus knows about one running process at one moment.
    ##
    ## Fields it could not read stay empty or `-1`: an unprivileged Argus
    ## cannot read `exe` for another user's process, and saying so is better
    ## than guessing.
    pid*: int
    ppid*: int
    uid*: int
    comm*: string
    exe*: string
    exeFromLink*: bool ## true when `exe` came from the kernel's own
                       ## `/proc/<pid>/exe` symlink, false when it is a
                       ## fallback to argv[0]. Recorded at the point the
                       ## distinction is actually known — inferring it later by
                       ## comparing `exe` to `cmdline[0]` is wrong, because
                       ## those are legitimately equal whenever a program is
                       ## invoked by absolute path.
    user*: string
    cmdline*: seq[string]
    startTicks*: uint64

  UserResolver* = proc (uid: int): string {.gcsafe, raises: [].}
    ## Maps a uid to an account name. Injected rather than called directly so
    ## the scanner stays testable without a real password database.

const UnknownIdValue = -1

# ---------------------------------------------------------------------------
# Parsers
# ---------------------------------------------------------------------------

proc parseProcStat*(content: string): ProcStat =
  ## Parse `/proc/<pid>/stat`.
  ##
  ## The awkward part is field 2: the executable's short name, in parentheses,
  ## and it may itself contain spaces *and* parentheses — a process named
  ## `(evil) thing` is legal. Splitting on whitespace therefore corrupts every
  ## field after it. The only correct approach is to find the **last** `)` and
  ## treat everything after it positionally.
  let open = content.find('(')
  let close = content.rfind(')')
  if open < 0 or close < open:
    raise newException(ProcParseError, "stat: no comm field in '" &
      content[0 ..< min(60, content.len)] & "'")

  try:
    result.pid = parseInt(content[0 ..< open].strip())
  except ValueError:
    raise newException(ProcParseError, "stat: pid is not a number")
  result.comm = content[open + 1 ..< close]

  let rest = content[close + 1 .. ^1].strip().splitWhitespace()
  # `rest[0]` is field 3 (state), so field N is at rest[N - 3].
  if rest.len < 1:
    raise newException(ProcParseError, "stat: truncated after comm")
  result.state = rest[0][0]

  if rest.len < 2:
    raise newException(ProcParseError, "stat: no ppid")
  try:
    result.ppid = parseInt(rest[1])
  except ValueError:
    raise newException(ProcParseError, "stat: ppid is not a number")

  # Field 22 is starttime; absent on a truncated read, which is not fatal —
  # it only costs us pid-reuse detection for this one process.
  if rest.len >= 20:
    try:
      result.startTicks = parseBiggestUInt(rest[19])
    except ValueError:
      discard

proc parseProcCmdline*(raw: string): seq[string] =
  ## Parse `/proc/<pid>/cmdline`: NUL-separated argv with a trailing NUL.
  ##
  ## Empty for kernel threads, which is a fact worth preserving rather than
  ## papering over — it is how a rule can tell a kernel thread from a process.
  for part in raw.split('\0'):
    if part.len > 0:
      result.add part

proc parseProcStatus*(content: string): tuple[name: string, ppid, uid: int] =
  ## Parse the few lines Argus needs out of `/proc/<pid>/status`.
  ##
  ## Used as a fallback when `stat` is unreadable, and as the only source of
  ## the uid. `Uid:` carries four values — real, effective, saved, filesystem —
  ## and the real uid is the first.
  result = (name: "", ppid: UnknownIdValue, uid: UnknownIdValue)
  for line in content.splitLines:
    let colon = line.find(':')
    if colon < 0: continue
    let key = line[0 ..< colon]
    let value = line[colon + 1 .. ^1].strip()
    case key
    of "Name":
      result.name = value
    of "PPid":
      try: result.ppid = parseInt(value.strip())
      except ValueError: discard
    of "Uid":
      let parts = value.splitWhitespace()
      if parts.len > 0:
        try: result.uid = parseInt(parts[0])
        except ValueError: discard
    else:
      discard

func isPidDir*(name: string): bool =
  ## Whether a `/proc` entry names a process. `/proc` mixes pid directories in
  ## with `self`, `net`, `meminfo` and friends.
  if name.len == 0:
    return false
  for ch in name:
    if ch notin {'0' .. '9'}:
      return false
  true

# ---------------------------------------------------------------------------
# Readers
# ---------------------------------------------------------------------------

proc readFileOrEmpty(path: string): string =
  ## Read a `/proc` file, treating every failure as "not available".
  ##
  ## Both failure modes are routine and neither is an error: the process may
  ## have exited between listing and reading, and an unprivileged Argus is
  ## simply not allowed to read other users' entries.
  try:
    readFile(path)
  except CatchableError:
    ""

proc readLinkOrEmpty(path: string): string =
  try:
    if symlinkExists(path): expandSymlink(path) else: ""
  except CatchableError:
    ""

proc readProcess*(root: string; pid: int;
                  resolveUser: UserResolver = nil): Option[ProcSnapshot] =
  ## Read one process. Returns `none` if it has gone — which happens
  ## constantly and is not a failure.
  let dir = root / $pid
  if not dirExists(dir):
    return none(ProcSnapshot)

  var snap = ProcSnapshot(pid: pid, ppid: UnknownIdValue, uid: UnknownIdValue)

  let statText = readFileOrEmpty(dir / "stat")
  if statText.len > 0:
    try:
      let st = parseProcStat(statText)
      snap.ppid = st.ppid
      snap.comm = st.comm
      snap.startTicks = st.startTicks
    except ProcParseError:
      discard

  let statusText = readFileOrEmpty(dir / "status")
  if statusText.len > 0:
    let status = parseProcStatus(statusText)
    snap.uid = status.uid
    if snap.comm.len == 0:
      snap.comm = status.name
    if snap.ppid == UnknownIdValue:
      snap.ppid = status.ppid

  snap.cmdline = parseProcCmdline(readFileOrEmpty(dir / "cmdline"))
  snap.exe = readLinkOrEmpty(dir / "exe")
  snap.exeFromLink = snap.exe.len > 0

  # `exe` needs privilege for other users' processes. Falling back to argv[0]
  # is better than nothing, but it is attacker-controlled and must not be
  # mistaken for the real path — hence the separate `comm`, which comes from
  # the kernel.
  if snap.exe.len == 0 and snap.cmdline.len > 0 and snap.cmdline[0].len > 0:
    snap.exe = snap.cmdline[0]

  if snap.comm.len == 0 and snap.cmdline.len == 0 and snap.uid == UnknownIdValue:
    # Nothing readable at all: the directory was a race, not a process.
    return none(ProcSnapshot)

  if resolveUser != nil and snap.uid != UnknownIdValue:
    snap.user = resolveUser(snap.uid)
  some(snap)

proc listPids*(root: string): seq[int] =
  ## Every pid in the tree, sorted, so scans are deterministic.
  if not dirExists(root):
    return @[]
  for kind, path in walkDir(root, relative = true):
    if kind in {pcDir, pcLinkToDir} and isPidDir(path):
      try:
        result.add parseInt(path)
      except ValueError:
        discard
  result.sort()

proc scanProcesses*(root: string;
                    resolveUser: UserResolver = nil): OrderedTable[int, ProcSnapshot] =
  ## Snapshot every readable process in the tree, in pid order.
  ##
  ## A scan is inherently a blurred photograph: processes start and exit while
  ## it runs. Ones that vanish mid-scan are simply absent from the result,
  ## which the diff then reads as an exit — the correct conclusion.
  result = initOrderedTable[int, ProcSnapshot]()
  for pid in listPids(root):
    let snap = readProcess(root, pid, resolveUser)
    if snap.isSome:
      result[pid] = snap.get

func exeOf*(snapshots: OrderedTable[int, ProcSnapshot]; pid: int): string =
  ## The executable of a pid in a snapshot, or "" if it is not there. Used to
  ## fill in `parentExe`, which is what makes parent-based rules possible.
  if snapshots.hasKey(pid): snapshots[pid].exe else: ""
