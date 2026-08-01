## Argus — reading the kernel's socket tables from a `/proc`-shaped tree.
##
## Split the same way `procfs.nim` is, and for the same reason:
##
## - **Parsers** (`parseHexAddress`, `parseProcNetLine`, `parseProcNetTable`,
##   `parseSocketInode`) are pure functions over text. Every awkward detail of
##   the kernel's format lives here, so every awkward detail is unit-tested
##   directly, on any platform.
## - **Readers** (`readSocketTables`, `mapInodesToPids`) take the directory
##   they read as an argument instead of hard-coding `/proc`. On Linux that is
##   `/proc/net` and `/proc`; in tests it is a fixture tree. The production
##   code path is the one the tests exercise.
##
## **Why this format is worth a module.** `/proc/net/tcp` looks like a table of
## hex numbers and is not. The address column is a hex dump of the address as
## it sits in kernel memory — that is, **little-endian per 32-bit word** — while
## the port next to it is big-endian. So `0100007F:0050` is `127.0.0.1:80`, and
## reading it left to right gives `1.0.0.127`, a plausible-looking address that
## is simply wrong. Getting this backwards does not crash anything; it silently
## produces alerts about the wrong hosts. Hence a parser with tests rather than
## a few lines of `parseHexInt` at a call site.
##
## Everything here is read-only. Argus opens these files for reading and does
## nothing else: it never creates a socket, never connects, and never touches a
## connection it observes.

import std/[os, strutils, tables, options]
import ./procfs

type
  SocketState* = enum
    ## The kernel's TCP state machine, as reported in the `st` column.
    ##
    ## UDP rows reuse the same column with only two values in practice:
    ## `01` when the socket has a default peer (`connect`ed) and `07` when it
    ## does not. `ssUnknown` covers a code this kernel emitted and Argus does
    ## not recognise — recorded rather than guessed at.
    ssUnknown     = "unknown"
    ssEstablished = "established"
    ssSynSent     = "syn_sent"
    ssSynRecv     = "syn_recv"
    ssFinWait1    = "fin_wait1"
    ssFinWait2    = "fin_wait2"
    ssTimeWait    = "time_wait"
    ssClose       = "close"
    ssCloseWait   = "close_wait"
    ssLastAck     = "last_ack"
    ssListen      = "listen"
    ssClosing     = "closing"
    ssNewSynRecv  = "new_syn_recv"

  NetSocket* = object
    ## One row of `/proc/net/{tcp,tcp6,udp,udp6}`.
    ##
    ## `inode` is the interesting field: it is the socket's inode number, and
    ## it is the only thing that joins a row of this table to a process, via a
    ## `socket:[<inode>]` symlink under `/proc/<pid>/fd`. Without it a
    ## connection has no owner.
    protocol*: string   ## "tcp" | "udp" — the v4 and v6 tables are merged
    localAddr*: string
    localPort*: int
    remoteAddr*: string
    remotePort*: int
    state*: SocketState
    inode*: int         ## 0 for sockets with no owning file, e.g. TIME_WAIT
    uid*: int           ## owner of the socket, straight from the table

const
  NetTableFiles*: array[4, tuple[file, protocol: string]] = [
    ("tcp", "tcp"), ("tcp6", "tcp"), ("udp", "udp"), ("udp6", "udp")]
    ## The files `readSocketTables` reads, and the protocol each one carries.
    ## v4 and v6 collapse to one protocol name because the event schema's
    ## `target.protocol` describes the transport, and the address family is
    ## already evident from `target.remoteAddr`.

# ---------------------------------------------------------------------------
# States
# ---------------------------------------------------------------------------

func socketStateOf*(code: int): SocketState =
  ## The kernel's numeric TCP state, named. These constants are `TCP_*` in
  ## `include/net/tcp_states.h` and have not changed in the lifetime of the
  ## file format.
  case code
  of 1: ssEstablished
  of 2: ssSynSent
  of 3: ssSynRecv
  of 4: ssFinWait1
  of 5: ssFinWait2
  of 6: ssTimeWait
  of 7: ssClose
  of 8: ssCloseWait
  of 9: ssLastAck
  of 10: ssListen
  of 11: ssClosing
  of 12: ssNewSynRecv
  else: ssUnknown

func stateCode*(s: SocketState): int =
  ## Inverse of `socketStateOf`. `ssUnknown` has no code and maps to 0, which
  ## the kernel never emits.
  case s
  of ssUnknown: 0
  of ssEstablished: 1
  of ssSynSent: 2
  of ssSynRecv: 3
  of ssFinWait1: 4
  of ssFinWait2: 5
  of ssTimeWait: 6
  of ssClose: 7
  of ssCloseWait: 8
  of ssLastAck: 9
  of ssListen: 10
  of ssClosing: 11
  of ssNewSynRecv: 12

# ---------------------------------------------------------------------------
# Hex decoding
# ---------------------------------------------------------------------------

func hexNibble(c: char): int =
  case c
  of '0' .. '9': ord(c) - ord('0')
  of 'a' .. 'f': ord(c) - ord('a') + 10
  of 'A' .. 'F': ord(c) - ord('A') + 10
  else: -1

func decodeAddressBytes(hex: string; bytes: var seq[uint8]): bool =
  ## Turn the address column into network-order bytes, or fail.
  ##
  ## The column is one or four 32-bit words, each printed as eight hex digits
  ## of the word **as stored**. On the little-endian machines this format was
  ## designed on that means the printed bytes are in reverse network order
  ## *within each word* — and only within each word, which is why an IPv6
  ## address cannot simply be reversed end to end.
  if hex.len == 0 or hex.len mod 8 != 0:
    return false
  var i = 0
  while i < hex.len:
    var word: array[4, uint8]
    for j in 0 ..< 4:
      let hi = hexNibble(hex[i + j * 2])
      let lo = hexNibble(hex[i + j * 2 + 1])
      if hi < 0 or lo < 0:
        return false
      word[j] = uint8(hi * 16 + lo)
    for j in countdown(3, 0):
      bytes.add word[j]
    i += 8
  true

func formatIPv4(b: openArray[uint8]): string =
  $b[0] & "." & $b[1] & "." & $b[2] & "." & $b[3]

func hexGroup(v: int): string =
  ## One IPv6 group, lowercase and without leading zeros, per RFC 5952.
  if v == 0:
    "0"
  else:
    toHex(v, 4).toLowerAscii.strip(leading = true, trailing = false,
                                   chars = {'0'})

func formatIPv6(b: openArray[uint8]): string =
  ## Render 16 bytes in the canonical text form: lowercase, no leading zeros,
  ## and the **longest** run of zero groups collapsed to `::`.
  ##
  ## Canonicalising matters more than it looks. A rule that matches
  ## `target.remoteAddr equals "::1"` must not be defeated by Argus having
  ## written `0:0:0:0:0:0:0:1` instead.
  var groups: array[8, int]
  for i in 0 .. 7:
    groups[i] = (int(b[2 * i]) shl 8) or int(b[2 * i + 1])

  # An IPv4-mapped address (::ffff:a.b.c.d) is what a v6 socket bound to a v4
  # peer looks like in /proc/net/tcp6. Printing it in dotted form is both the
  # canonical rendering and the one a rule author would think to write.
  var mappedPrefix = groups[5] == 0xffff
  for i in 0 .. 4:
    if groups[i] != 0:
      mappedPrefix = false
  if mappedPrefix:
    return "::ffff:" & formatIPv4(b[12 .. 15])

  var bestStart = -1
  var bestLen = 0
  var runStart = -1
  var runLen = 0
  for i in 0 .. 7:
    if groups[i] == 0:
      if runStart < 0:
        runStart = i
        runLen = 0
      inc runLen
      if runLen > bestLen:
        bestLen = runLen
        bestStart = runStart
    else:
      runStart = -1
      runLen = 0
  if bestLen < 2:
    # A single zero group is written as "0"; collapsing it would not be
    # shorter and RFC 5952 forbids it.
    bestStart = -1

  var parts: seq[string]
  var i = 0
  while i < 8:
    if i == bestStart:
      parts.add "" # the empty part becomes the "::"
      i += bestLen
    else:
      parts.add hexGroup(groups[i])
      inc i
  result = parts.join(":")
  if bestStart == 0:
    result = ":" & result
  if bestStart >= 0 and bestStart + bestLen == 8:
    result = result & ":"

func parseHexAddress*(hex: string): string =
  ## Decode an address column into text. Returns `""` for anything that is not
  ## a well-formed 8- or 32-digit hex address, so a corrupt line is dropped
  ## rather than turned into a confident lie about some other host.
  var bytes: seq[uint8]
  if not decodeAddressBytes(hex, bytes):
    return ""
  case bytes.len
  of 4: formatIPv4(bytes)
  of 16: formatIPv6(bytes)
  else: "" # 64- or 96-bit addresses do not exist; refuse to invent a rendering

func parseHexPort*(hex: string): int =
  ## Decode a port column. Unlike the address beside it, the port is printed
  ## big-endian — it is a `__be16` rendered as a number, not a memory dump —
  ## so `0050` really is 80. Returns -1 for malformed input.
  if hex.len != 4:
    return -1
  var value = 0
  for c in hex:
    let n = hexNibble(c)
    if n < 0:
      return -1
    value = value * 16 + n
  value

func parseAddrPort*(field: string): Option[tuple[address: string, port: int]] =
  ## Split and decode one `ADDRESS:PORT` column.
  let colon = field.rfind(':')
  if colon <= 0 or colon == field.high:
    return none(tuple[address: string, port: int])
  let address = parseHexAddress(field[0 ..< colon])
  let port = parseHexPort(field[colon + 1 .. ^1])
  if address.len == 0 or port < 0:
    return none(tuple[address: string, port: int])
  some((address: address, port: port))

# ---------------------------------------------------------------------------
# Rows and tables
# ---------------------------------------------------------------------------

func allDigits(s: string): bool =
  if s.len == 0:
    return false
  for c in s:
    if c notin {'0' .. '9'}:
      return false
  true

proc parseProcNetLine*(line: string; protocol: string): Option[NetSocket] =
  ## Parse one row of a socket table, or `none` if this line is not one.
  ##
  ## The columns Argus uses are, after whitespace splitting:
  ##
  ## ```text
  ##  0    1              2            3   4                 ...  7    ...  9
  ##  sl:  local_address  rem_address  st  tx_queue:rx_queue       uid       inode
  ## ```
  ##
  ## The header line, blank lines and truncated lines all return `none`
  ## instead of raising: this file is read on every poll, and a monitor that
  ## dies because the kernel appended a column is a worse monitor. The header
  ## is recognised structurally — its first field is `sl`, not `<n>:` — rather
  ## than by skipping line 1, so the parser is correct on a fragment too.
  let f = line.splitWhitespace()
  if f.len < 10:
    return none(NetSocket)
  if not f[0].endsWith(":") or not allDigits(f[0][0 ..< f[0].high]):
    return none(NetSocket)

  let local = parseAddrPort(f[1])
  let remote = parseAddrPort(f[2])
  if local.isNone or remote.isNone:
    return none(NetSocket)

  var state = ssUnknown
  if f[3].len == 2:
    var code = 0
    let hi = hexNibble(f[3][0])
    let lo = hexNibble(f[3][1])
    if hi >= 0 and lo >= 0:
      code = hi * 16 + lo
      state = socketStateOf(code)

  var uid = -1
  if allDigits(f[7]):
    try: uid = parseInt(f[7])
    except ValueError: discard

  var inode = 0
  if allDigits(f[9]):
    try: inode = parseInt(f[9])
    except ValueError: discard

  some(NetSocket(
    protocol: protocol,
    localAddr: local.get.address, localPort: local.get.port,
    remoteAddr: remote.get.address, remotePort: remote.get.port,
    state: state, inode: inode, uid: uid))

proc parseProcNetTable*(content, protocol: string): seq[NetSocket] =
  ## Parse a whole `/proc/net/*` file. Rows that do not parse are dropped
  ## silently — see `parseProcNetLine` for why that is the right failure mode
  ## here.
  for line in content.splitLines:
    let sock = parseProcNetLine(line, protocol)
    if sock.isSome:
      result.add sock.get

func socketKey*(s: NetSocket): string =
  ## Identity of a socket across polls.
  ##
  ## Deliberately excludes the state: a socket that moves from `syn_sent` to
  ## `established` between two polls is the same connection, and keying on
  ## state would report it as a second one. It includes the inode so that a
  ## reused four-tuple — a fresh connection to the same peer from the same
  ## ephemeral port — is correctly seen as new.
  s.protocol & "|" & s.localAddr & ":" & $s.localPort & "|" &
    s.remoteAddr & ":" & $s.remotePort & "|" & $s.inode

func cmpSockets*(a, b: NetSocket): int =
  ## Total order over sockets, so event output does not depend on hash order.
  result = cmp(a.protocol, b.protocol)
  if result != 0: return
  result = cmp(a.localPort, b.localPort)
  if result != 0: return
  result = cmp(a.localAddr, b.localAddr)
  if result != 0: return
  result = cmp(a.remotePort, b.remotePort)
  if result != 0: return
  result = cmp(a.remoteAddr, b.remoteAddr)
  if result != 0: return
  result = cmp(a.inode, b.inode)

proc socketTable*(sockets: seq[NetSocket]): OrderedTable[string, NetSocket] =
  ## Index sockets by `socketKey`, keeping the order they were read in.
  ##
  ## Duplicate keys can occur — the same socket can appear twice if the table
  ## is re-read while the kernel is walking its hash buckets — and the last
  ## row wins, which is the fresher one.
  result = initOrderedTable[string, NetSocket]()
  for s in sockets:
    result[socketKey(s)] = s

func isBoundUdp*(s: NetSocket): bool =
  ## A UDP socket bound to a port with no default peer. UDP has no accept, so
  ## this is the closest thing it has to a listener, and it is what a DNS or
  ## syslog server looks like in the table.
  s.protocol == "udp" and s.remotePort == 0 and s.localPort != 0

func isListening*(s: NetSocket): bool =
  ## Whether this socket is accepting traffic rather than originating it.
  s.state == ssListen or isBoundUdp(s)

# ---------------------------------------------------------------------------
# Readers
# ---------------------------------------------------------------------------

proc readSocketTables*(netDir: string): seq[NetSocket] =
  ## Read every socket table under a `/proc/net`-shaped directory.
  ##
  ## Files that are absent are skipped rather than treated as an error: a
  ## kernel built without IPv6 has no `tcp6`, and that is a fact about the
  ## host, not a failure. Read order is fixed by `NetTableFiles` so two scans
  ## of the same tree produce the same sequence.
  for entry in NetTableFiles:
    let path = netDir / entry.file
    if not fileExists(path):
      continue
    var content = ""
    try:
      content = readFile(path)
    except CatchableError:
      # /proc/net entries are generated on read and can fail transiently.
      continue
    result.add parseProcNetTable(content, entry.protocol)

proc parseSocketInode*(linkTarget: string): Option[int] =
  ## Pull the inode out of a `/proc/<pid>/fd/<n>` link target.
  ##
  ## A socket descriptor points at the synthetic target `socket:[12345]`.
  ## Everything else under `fd` — regular files, pipes, epoll handles,
  ## anonymous inodes — returns `none`, which is how the caller tells a socket
  ## from the dozens of descriptors that are not one.
  const prefix = "socket:["
  if not linkTarget.startsWith(prefix) or not linkTarget.endsWith("]"):
    return none(int)
  let inner = linkTarget[prefix.len ..< linkTarget.high]
  if not allDigits(inner):
    return none(int)
  try:
    some(parseInt(inner))
  except ValueError:
    none(int)

proc mapInodesToPids*(procRoot: string): Table[int, int] =
  ## Build the socket-inode -> pid index that turns a connection into an actor.
  ##
  ## **This is the privileged part of the network collector.** `/proc/<pid>/fd`
  ## is readable only by the process's owner and by root, so an unprivileged
  ## Argus can attribute its own user's connections and no one else's. The
  ## sockets it cannot attribute are still reported — with the pid left
  ## unknown — because "someone on this host connected to that address" is
  ## worth strictly more than silence.
  ##
  ## Pids are walked in ascending order and the first claimant of an inode
  ## wins, so a descriptor shared by a parent and its children is attributed
  ## to the parent, deterministically. That is a guess about which process is
  ## responsible, and the only alternative — reporting the connection several
  ## times — is worse.
  result = initTable[int, int]()
  for pid in listPids(procRoot):
    let fdDir = procRoot / $pid / "fd"
    if not dirExists(fdDir):
      continue
    try:
      for _, path in walkDir(fdDir):
        var target = ""
        try:
          if symlinkExists(path):
            target = expandSymlink(path)
        except CatchableError:
          continue # the descriptor closed under us; routine
        if target.len == 0:
          continue
        let inode = parseSocketInode(target)
        if inode.isSome and not result.hasKey(inode.get):
          result[inode.get] = pid
    except CatchableError:
      # No permission to list this process's descriptors, or it exited. Both
      # are expected; the connection simply stays unattributed.
      discard
