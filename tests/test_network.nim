## Unit tests for the network collector.
##
## The collector reads a `/proc/net`-shaped directory and a `/proc`-shaped tree
## whose paths are both parameters, so these tests drive the real code path
## against fixture directories. No socket is created, nothing is connected to,
## and no connection on the machine running the tests is observed.

import std/[unittest, os, times, tables, options, sets, strutils, tempfiles]
import argus/[types, bus, collector, ruleload, engine]
import argus/collectors/[procnet, network]

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

const TcpHeader = "  sl  local_address rem_address   st tx_queue rx_queue " &
                  "tr tm->when retrnsmt   uid  timeout inode"

proc row(sl: int; local, remote, st: string; uid, inode: int): string =
  ## One `/proc/net/tcp`-shaped row, with the columns at their real positions.
  ##
  ## Built rather than hand-written because `uid` is column 8 and `inode` is
  ## column 10, and miscounting the queue and timer columns between them is
  ## exactly the mistake these tests exist to catch.
  "  " & align($sl, 2) & ": " & local & " " & remote & " " & st &
    " 00000000:00000000 00:00000000 00000000 " & align($uid, 5) &
    "        0 " & $inode & " 1 0000000000000000 100 0 0 10 0"

proc writeTable(netDir, name: string; rows: varargs[string]) =
  var text = TcpHeader & "\n"
  for i, r in rows:
    text.add r & "\n"
  writeFile(netDir / name, text)

proc sock(protocol: string; localAddr: string; localPort: int;
          remoteAddr = "0.0.0.0"; remotePort = 0; state = ssEstablished;
          inode = 0; uid = 1000): NetSocket =
  NetSocket(protocol: protocol, localAddr: localAddr, localPort: localPort,
            remoteAddr: remoteAddr, remotePort: remotePort, state: state,
            inode: inode, uid: uid)

proc tbl(socks: varargs[NetSocket]): OrderedTable[string, NetSocket] =
  socketTable(@socks)

proc listenSet(socks: varargs[NetSocket]): HashSet[ListenKey] =
  result = initHashSet[ListenKey]()
  for s in socks:
    if isListening(s):
      result.incl (s.protocol, s.localPort)

proc statLine(pid: int; comm: string; ppid: int): string =
  var fields = @[$pid, "(" & comm & ")", "S", $ppid]
  for _ in 5 .. 21: fields.add "0"
  fields.add "1000"
  fields.add "0"
  fields.join(" ")

proc writeProc(procRoot: string; pid: int; comm: string; ppid: int;
               cmdline: seq[string]; uid = 1000; fds: seq[string] = @[]) =
  ## Build one `/proc/<pid>` directory, optionally with a table of descriptors.
  let dir = procRoot / $pid
  createDir(dir)
  writeFile(dir / "stat", statLine(pid, comm, ppid) & "\n")
  writeFile(dir / "status",
    "Name:\t" & comm & "\nPPid:\t" & $ppid & "\nUid:\t" & $uid & "\t" & $uid &
    "\t" & $uid & "\t" & $uid & "\n")
  writeFile(dir / "cmdline", cmdline.join("\0") & "\0")
  if fds.len > 0:
    createDir(dir / "fd")
    var n = 0
    for t in fds:
      createSymlink(t, dir / "fd" / $n)
      inc n

let stamp = parseTimestamp("2026-08-01T10:15:32.412Z")
let noPids = initTable[int, int]()

# ---------------------------------------------------------------------------

suite "classifying a newly seen socket":

  test "a LISTEN socket is a listen, and that is observed rather than inferred":
    let c = classifySocket(sock("tcp", "0.0.0.0", 8080, state = ssListen),
                           initHashSet[ListenKey]())
    check c.isSome
    check c.get.action == aNetListen
    check c.get.direction == "listen"
    check "LISTEN" in c.get.basis

  test "SYN_SENT is unambiguously outbound":
    # Only the initiating side of a handshake enters this state.
    let c = classifySocket(sock("tcp", "10.0.0.5", 44321, "93.184.216.34", 443,
                                state = ssSynSent), initHashSet[ListenKey]())
    check c.get.action == aNetConnect
    check c.get.direction == "outbound"
    check "SYN_SENT" in c.get.basis

  test "an established socket on an ephemeral local port is treated as outbound":
    let c = classifySocket(sock("tcp", "10.0.0.5", 44321, "93.184.216.34", 443),
                           initHashSet[ListenKey]())
    check c.get.action == aNetConnect
    check c.get.direction == "outbound"

  test "an established socket on a port this host listens on is an accept":
    let listener = sock("tcp", "0.0.0.0", 8080, state = ssListen)
    let c = classifySocket(sock("tcp", "10.0.0.5", 8080, "203.0.113.9", 51000),
                           listenSet(listener))
    check c.get.action == aNetAccept
    check c.get.direction == "inbound"
    check "8080" in c.get.basis

  test "the reasoning behind an inferred direction is recorded, not hidden":
    let c = classifySocket(sock("tcp", "10.0.0.5", 44321, "1.1.1.1", 53),
                           initHashSet[ListenKey]())
    check "ephemeral" in c.get.basis

  test "a half-open inbound handshake is an accept too":
    let listener = sock("tcp", "0.0.0.0", 22, state = ssListen)
    for st in [ssSynRecv, ssNewSynRecv]:
      let c = classifySocket(
        sock("tcp", "10.0.0.5", 22, "203.0.113.9", 51000, state = st),
        listenSet(listener))
      check c.get.action == aNetAccept

  test "a udp socket bound with no peer is the only listener udp can show":
    let c = classifySocket(sock("udp", "127.0.0.53", 53, state = ssClose),
                           initHashSet[ListenKey]())
    check c.get.action == aNetListen
    check "udp has no" in c.get.basis

  test "a connected udp socket is an outbound connect":
    let c = classifySocket(
      sock("udp", "10.0.0.5", 45678, "1.1.1.1", 53, state = ssEstablished),
      initHashSet[ListenKey]())
    check c.get.action == aNetConnect
    check c.get.direction == "outbound"

  test "a connection first seen while it is already tearing down produces nothing":
    # Polling missed its whole life. Reporting "a connection was made" at the
    # moment of teardown would put a misleading timestamp on the event.
    for st in [ssFinWait1, ssFinWait2, ssTimeWait, ssCloseWait, ssLastAck,
               ssClosing, ssUnknown]:
      check classifySocket(
        sock("tcp", "10.0.0.5", 44321, "1.1.1.1", 443, state = st),
        initHashSet[ListenKey]()).isNone

  test "an unbound tcp socket in CLOSE produces nothing":
    check classifySocket(sock("tcp", "0.0.0.0", 0, state = ssClose),
                         initHashSet[ListenKey]()).isNone

suite "diffing two socket tables":

  test "a new established socket is an outbound connect":
    let events = snapshotEvents(
      tbl(), tbl(sock("tcp", "10.0.0.5", 44321, "93.184.216.34", 443, inode = 900)),
      noPids, "h", stamp)
    check events.len == 1
    check events[0].action == aNetConnect
    check events[0].category == ecNetwork
    check events[0].target.kind == tkNetwork
    check events[0].target.protocol == "tcp"
    check events[0].target.remoteAddr == "93.184.216.34"
    check events[0].target.remotePort == 443
    check events[0].target.localAddr == "10.0.0.5"
    check events[0].target.localPort == 44321
    check events[0].target.direction == "outbound"

  test "a new LISTEN socket is a listen":
    let events = snapshotEvents(
      tbl(), tbl(sock("tcp", "0.0.0.0", 8080, state = ssListen, inode = 10)),
      noPids, "h", stamp)
    check events.len == 1
    check events[0].action == aNetListen
    check events[0].target.direction == "listen"

  test "a connection into an already-listening port is an accept":
    let listener = sock("tcp", "0.0.0.0", 8080, state = ssListen, inode = 10)
    let events = snapshotEvents(
      tbl(listener),
      tbl(listener, sock("tcp", "10.0.0.5", 8080, "203.0.113.9", 51000, inode = 11)),
      noPids, "h", stamp)
    check events.len == 1
    check events[0].action == aNetAccept
    check events[0].target.direction == "inbound"

  test "a listener that closed in the same interval still explains the accept":
    let listener = sock("tcp", "0.0.0.0", 8080, state = ssListen, inode = 10)
    let events = snapshotEvents(
      tbl(listener),
      tbl(sock("tcp", "10.0.0.5", 8080, "203.0.113.9", 51000, inode = 11)),
      noPids, "h", stamp)
    check events[0].action == aNetAccept

  test "an unchanged table produces nothing":
    let t = tbl(sock("tcp", "0.0.0.0", 22, state = ssListen, inode = 1),
                sock("tcp", "10.0.0.5", 44321, "1.1.1.1", 443, inode = 2))
    check snapshotEvents(t, t, noPids, "h", stamp).len == 0

  test "a socket moving from syn_sent to established is one connection, reported once":
    # The identity key excludes the state precisely so this does not double up.
    let before = sock("tcp", "10.0.0.5", 44321, "1.1.1.1", 443,
                      state = ssSynSent, inode = 900)
    var after = before
    after.state = ssEstablished
    check snapshotEvents(tbl(), tbl(before), noPids, "h", stamp).len == 1
    check snapshotEvents(tbl(before), tbl(after), noPids, "h", stamp).len == 0

  test "a vanished socket produces nothing, because the schema has no close":
    let t = tbl(sock("tcp", "10.0.0.5", 44321, "1.1.1.1", 443, inode = 2))
    check snapshotEvents(t, tbl(), noPids, "h", stamp).len == 0

  test "the same four-tuple with a new inode is a genuinely new connection":
    let first = sock("tcp", "10.0.0.5", 44321, "1.1.1.1", 443, inode = 900)
    var second = first
    second.inode = 901
    check snapshotEvents(tbl(first), tbl(second), noPids, "h", stamp).len == 1

  test "output is deterministic and independent of table order":
    let a = sock("tcp", "10.0.0.5", 100, "1.1.1.1", 443, inode = 1)
    let b = sock("tcp", "10.0.0.5", 200, "2.2.2.2", 443, inode = 2)
    let c = sock("udp", "10.0.0.5", 300, "3.3.3.3", 53, inode = 3)
    let one = snapshotEvents(tbl(), tbl(c, b, a), noPids, "h", stamp)
    let two = snapshotEvents(tbl(), tbl(a, c, b), noPids, "h", stamp)
    check one.len == 3
    check two.len == 3
    for i in 0 ..< 3:
      check one[i].target.localPort == two[i].target.localPort
      check one[i].target.remoteAddr == two[i].target.remoteAddr
    check one[0].target.protocol == "tcp" # tcp sorts before udp
    check one[0].target.localPort == 100
    check one[1].target.localPort == 200
    check one[2].target.protocol == "udp"

  test "events are normalized, stamped and hosted as asked":
    let events = snapshotEvents(
      tbl(), tbl(sock("tcp", "10.0.0.5", 44321, "1.1.1.1", 443, inode = 7,
                      uid = 33)),
      noPids, "web-01", stamp)
    check events[0].host == "web-01"
    check formatTimestamp(events[0].timestamp) == "2026-08-01T10:15:32.412Z"
    check events[0].raw["source"] == "procnet-poll"
    check events[0].raw["state"] == "established"
    check events[0].raw["inode"] == "7"
    check events[0].actor.uid == 33 # the socket's owner, from the table itself

suite "correlating a socket to a pid":

  test "an inode in the map names the actor":
    let pids = {900: 4711}.toTable
    let events = snapshotEvents(
      tbl(), tbl(sock("tcp", "10.0.0.5", 44321, "1.1.1.1", 443, inode = 900)),
      pids, "h", stamp)
    check events[0].actor.pid == 4711
    check events[0].raw["pid_source"] == "proc_fd"
    check not events[0].raw.hasKey("pid_reason")

  test "an inode with no owner leaves the pid unknown rather than guessing":
    let events = snapshotEvents(
      tbl(), tbl(sock("tcp", "10.0.0.5", 44321, "1.1.1.1", 443, inode = 900)),
      {901: 4711}.toTable, "h", stamp)
    check events[0].actor.pid == UnknownId
    check events[0].raw["pid_source"] == "unattributed"
    check "900" in events[0].raw["pid_reason"]

  test "the reason names the privilege that would have fixed it":
    let events = snapshotEvents(
      tbl(), tbl(sock("tcp", "10.0.0.5", 44321, "1.1.1.1", 443, inode = 900)),
      noPids, "h", stamp)
    check "root" in events[0].raw["pid_reason"]

  test "a socket with no inode says so, rather than blaming permissions":
    let events = snapshotEvents(
      tbl(), tbl(sock("tcp", "10.0.0.5", 44321, "1.1.1.1", 443, inode = 0)),
      noPids, "h", stamp)
    check events[0].actor.pid == UnknownId
    check "no inode" in events[0].raw["pid_reason"]

  test "the connection is still reported when it cannot be attributed":
    # "Someone on this host connected there" is worth strictly more than
    # silence.
    let events = snapshotEvents(
      tbl(), tbl(sock("tcp", "10.0.0.5", 44321, "1.1.1.1", 443, inode = 900)),
      noPids, "h", stamp)
    check events.len == 1
    check events[0].target.remoteAddr == "1.1.1.1"

suite "network collector availability":

  setup:
    let netDir = createTempDir("argus-net-", "")
  teardown:
    removeDir(netDir)

  test "a directory holding a socket table is available":
    writeTable(netDir, "tcp")
    check newNetworkCollector(netDir = netDir).available

  test "a missing directory is unavailable, in words a user can act on":
    let c = newNetworkCollector(netDir = netDir / "absent")
    check not c.available
    check "procfs" in c.unavailableReason()

  test "an empty directory distinguishes itself from a missing one":
    let c = newNetworkCollector(netDir = netDir)
    check not c.available
    check "none of tcp" in c.unavailableReason()

  test "starting an unavailable collector raises rather than collecting nothing":
    expect CollectorError:
      newNetworkCollector(netDir = netDir / "absent").start(newEventBus())

  test "the declared privileges separate reading the table from naming the owner":
    let privs = newNetworkCollector(procRoot = "/p", netDir = netDir).privileges()
    check privs.len == 4
    check not privs[0].optional     # the table itself is required
    check netDir in privs[0].what
    var mentionsRoot = false
    for p in privs[1 .. ^1]:
      check p.optional              # everything about attribution degrades
      if "root" in p.what: mentionsRoot = true
    check mentionsRoot

  test "describe is honest about what polling misses and what it infers":
    let d = newNetworkCollector(netDir = netDir,
                                interval = initDuration(milliseconds = 500)).describe()
    check "500ms" in d
    check "misses" in d
    check "inferred" in d

  test "describe says when attribution has been turned off":
    check "disabled" in newNetworkCollector(netDir = netDir,
                                            attributePids = false).describe()

suite "polling a fixture tree":

  setup:
    let netDir = createTempDir("argus-net-", "")
    let procRoot = createTempDir("argus-proc-", "")
    writeTable(netDir, "tcp",
               row(0, "0100007F:0277", "00000000:0000", "0A", 0, 20892))
    let b = newEventBus()
    let c = newNetworkCollector(procRoot = procRoot, netDir = netDir,
                                host = "web-01")
  teardown:
    removeDir(netDir)
    removeDir(procRoot)

  test "the first poll establishes a baseline and reports no activity":
    # Otherwise every socket already open would look like it just appeared.
    check c.pollOnce(b) == 0
    check b.pending == 0

  test "a connection appearing after the baseline is an attributed net_connect":
    discard c.pollOnce(b)
    writeProc(procRoot, 4711, "curl", 1240,
              @["/usr/bin/curl", "https://example.com"],
              fds = @["/dev/null", "socket:[31461]"])
    writeProc(procRoot, 1240, "bash", 1, @["/bin/bash"])
    writeTable(netDir, "tcp",
               row(0, "0100007F:0277", "00000000:0000", "0A", 0, 20892),
               row(1, "0500000A:AD31", "22D8B85D:01BB", "01", 1000, 31461))
    check c.pollOnce(b) == 1
    let ev = b.drain()[0]
    check ev.action == aNetConnect
    check ev.host == "web-01"
    check ev.target.remoteAddr == "93.184.216.34"
    check ev.target.remotePort == 443
    check ev.target.direction == "outbound"
    check ev.actor.pid == 4711
    check ev.actor.exe == "/usr/bin/curl"
    check ev.actor.cmdline == @["/usr/bin/curl", "https://example.com"]
    check ev.actor.ppid == 1240
    check ev.actor.parentExe == "/bin/bash"
    check ev.raw["pid_source"] == "proc_fd"
    check ev.raw["comm"] == "curl"

  test "a connection whose owner cannot be read is still reported, unattributed":
    discard c.pollOnce(b)
    writeTable(netDir, "tcp",
               row(0, "0100007F:0277", "00000000:0000", "0A", 0, 20892),
               row(1, "0500000A:AD31", "22D8B85D:01BB", "01", 1000, 31461))
    check c.pollOnce(b) == 1
    let ev = b.drain()[0]
    check ev.actor.pid == UnknownId
    check ev.actor.exe == ""
    check ev.actor.uid == 1000 # still known: the table says who owns the socket
    check ev.raw["pid_source"] == "unattributed"

  test "a new listener is a net_listen":
    discard c.pollOnce(b)
    writeTable(netDir, "tcp",
               row(0, "0100007F:0277", "00000000:0000", "0A", 0, 20892),
               row(1, "00000000:1F90", "00000000:0000", "0A", 1000, 55501))
    check c.pollOnce(b) == 1
    let ev = b.drain()[0]
    check ev.action == aNetListen
    check ev.target.localAddr == "0.0.0.0"
    check ev.target.localPort == 8080
    check ev.target.direction == "listen"

  test "an inbound connection on a listening port is a net_accept":
    writeTable(netDir, "tcp",
               row(0, "00000000:1F90", "00000000:0000", "0A", 1000, 55501))
    discard c.pollOnce(b)
    writeTable(netDir, "tcp",
               row(0, "00000000:1F90", "00000000:0000", "0A", 1000, 55501),
               row(1, "0500000A:1F90", "0901A8C0:C738", "01", 1000, 55510))
    check c.pollOnce(b) == 1
    let ev = b.drain()[0]
    check ev.action == aNetAccept
    check ev.target.direction == "inbound"
    check ev.target.remoteAddr == "192.168.1.9"

  test "IPv6 and UDP tables are polled the same way":
    discard c.pollOnce(b)
    writeTable(netDir, "tcp6",
               row(0, "00000000000000000000000001000000:1F90",
                      "00000000000000000000000001000000:C2B4", "01", 1000, 60001))
    writeTable(netDir, "udp",
               row(0, "0500000A:B2A5", "01010101:0035", "01", 1000, 60002))
    check c.pollOnce(b) == 2
    var seen: seq[string]
    for ev in b.drain():
      seen.add ev.target.protocol & " " & ev.target.remoteAddr
    check "tcp ::1" in seen
    check "udp 1.1.1.1" in seen

  test "a quiet interval produces nothing and does not walk /proc at all":
    discard c.pollOnce(b)
    check c.pollOnce(b) == 0
    check b.pending == 0

  test "a socket disappearing produces nothing":
    discard c.pollOnce(b)
    writeTable(netDir, "tcp")
    check c.pollOnce(b) == 0

  test "emitInitial reports the sockets that already existed":
    let initial = newNetworkCollector(procRoot = procRoot, netDir = netDir,
                                      emitInitial = true, host = "h")
    check initial.pollOnce(b) == 1
    check b.drain()[0].action == aNetListen

  test "priming explicitly suppresses the initial burst":
    let primed = newNetworkCollector(procRoot = procRoot, netDir = netDir,
                                     emitInitial = true, host = "h")
    primed.primeBaseline()
    check primed.pollOnce(b) == 0

  test "attribution can be turned off, and the events say why they lack a pid":
    let cheap = newNetworkCollector(procRoot = procRoot, netDir = netDir,
                                    attributePids = false, host = "h")
    discard cheap.pollOnce(b)
    writeProc(procRoot, 4711, "curl", 1, @["/usr/bin/curl"],
              fds = @["socket:[31461]"])
    writeTable(netDir, "tcp",
               row(0, "0100007F:0277", "00000000:0000", "0A", 0, 20892),
               row(1, "0500000A:AD31", "22D8B85D:01BB", "01", 1000, 31461))
    check cheap.pollOnce(b) == 1
    let ev = b.drain()[0]
    check ev.actor.pid == UnknownId
    check ev.raw["pid_source"] == "unattributed"

  test "a full bus drops rather than blocking the scan":
    let tiny = newEventBus(capacity = 1)
    discard c.pollOnce(tiny)
    var rows = @[row(0, "0100007F:0277", "00000000:0000", "0A", 0, 20892)]
    for i in 1 .. 5:
      rows.add row(i, "0500000A:" & toHex(40000 + i, 4), "01010101:01BB", "01",
                   1000, 70000 + i)
    writeTable(netDir, "tcp", rows)
    check c.pollOnce(tiny) == 1
    check tiny.dropped == 4
    check tiny.pending == 1

  test "a corrupt table costs the rows it corrupted and nothing else":
    discard c.pollOnce(b)
    writeFile(netDir / "tcp", TcpHeader & "\n" &
      row(0, "0100007F:0277", "00000000:0000", "0A", 0, 20892) & "\n" &
      "   1: GARBAGE:0000 nonsense\n" &
      row(2, "0500000A:AD31", "22D8B85D:01BB", "01", 1000, 31461) & "\n")
    check c.pollOnce(b) == 1
    check b.drain()[0].target.remoteAddr == "93.184.216.34"

suite "running the network collector in its own thread":

  setup:
    let netDir = createTempDir("argus-net-", "")
    let procRoot = createTempDir("argus-proc-", "")
    writeTable(netDir, "tcp",
               row(0, "0100007F:0277", "00000000:0000", "0A", 0, 20892))
  teardown:
    removeDir(netDir)
    removeDir(procRoot)

  test "a started collector picks up a connection without blocking the caller":
    let b = newEventBus()
    let c = newNetworkCollector(procRoot = procRoot, netDir = netDir,
                                host = "web-01",
                                interval = initDuration(milliseconds = 20))
    # Prime before starting, so the baseline cannot race with the fixture
    # changing and quietly absorb it.
    c.primeBaseline()
    c.start(b)
    check c.running

    writeTable(netDir, "tcp",
               row(0, "0100007F:0277", "00000000:0000", "0A", 0, 20892),
               row(1, "0500000A:AD31", "22D8B85D:01BB", "01", 1000, 31461))
    var events: seq[Event]
    for _ in 0 ..< 200: # up to ~2s, far longer than needed
      events.add b.drain()
      if events.len > 0: break
      sleep(10)
    c.stop()
    check not c.running

    check events.len >= 1
    check events[0].action == aNetConnect
    check events[0].target.remoteAddr == "93.184.216.34"

  test "starting twice is a no-op rather than a second thread":
    let b = newEventBus()
    let c = newNetworkCollector(procRoot = procRoot, netDir = netDir,
                                interval = initDuration(milliseconds = 20))
    c.start(b)
    c.start(b)
    c.stop()
    check not c.running

  test "stopping twice is harmless":
    let b = newEventBus()
    let c = newNetworkCollector(procRoot = procRoot, netDir = netDir,
                                interval = initDuration(milliseconds = 20))
    c.start(b)
    c.stop()
    c.stop()

  test "stop returns promptly even with a long poll interval":
    # The loop sleeps in slices so shutdown does not wait out a whole interval.
    let b = newEventBus()
    let c = newNetworkCollector(procRoot = procRoot, netDir = netDir,
                                interval = initDuration(seconds = 30))
    c.start(b)
    let began = getTime()
    c.stop()
    check (getTime() - began).inMilliseconds < 2000

suite "the network collector inside a collector set":

  setup:
    let netDir = createTempDir("argus-net-", "")
    writeTable(netDir, "tcp",
               row(0, "0100007F:0277", "00000000:0000", "0A", 0, 20892))
  teardown:
    removeDir(netDir)

  test "an available collector starts and an unavailable one is reported":
    let good = newNetworkCollector(netDir = netDir)
    let s = newCollectorSet(good, newNetworkCollector(netDir = netDir / "absent"))
    let problems = s.startAll(newEventBus())
    check problems.len == 1
    check good.running
    s.stopAll()
    check not good.running

  test "the privilege report explains the degraded, unprivileged mode":
    let report = newCollectorSet(newNetworkCollector(netDir = netDir)).privilegeReport()
    check "network" in report
    check "(optional)" in report
    check "unprivileged" in report

suite "network events into the engine":

  setup:
    let netDir = createTempDir("argus-net-", "")
    let procRoot = createTempDir("argus-proc-", "")
    writeTable(netDir, "tcp",
               row(0, "0100007F:0277", "00000000:0000", "0A", 0, 20892))
  teardown:
    removeDir(netDir)
    removeDir(procRoot)

  test "an attributed outbound connection flows through the bus into an alert":
    let rules = loadRules("""
rules:
  - id: NET-1
    name: Egress on a non-web port
    severity: medium
    attack: { tactic: command-and-control, technique: T1071 }
    when: { category: network, action: net_connect }
    match:
      all:
        - { field: target.remotePort, op: not_in, values: [80, 443] }
        - { field: actor.exe, op: basename_in, values: [nc] }
""", "<test>")

    let b = newEventBus()
    let c = newNetworkCollector(procRoot = procRoot, netDir = netDir,
                                host = "web-01")
    discard c.pollOnce(b) # baseline
    writeProc(procRoot, 5000, "nc", 1, @["/usr/bin/nc", "10.0.0.9", "4444"],
              fds = @["socket:[80080]"])
    writeTable(netDir, "tcp",
               row(0, "0100007F:0277", "00000000:0000", "0A", 0, 20892),
               row(1, "0500000A:AD31", "0900000A:115C", "01", 1000, 80080))
    discard c.pollOnce(b)

    let alerts = newEngine(rules).processAll(b.drain())
    check alerts.len == 1
    check alerts[0].ruleId == "NET-1"
    check alerts[0].events[0].actor.pid == 5000
    check alerts[0].events[0].target.remotePort == 4444
    check alerts[0].host == "web-01"

  test "an ordinary https connection raises nothing":
    let rules = loadRules("""
rules:
  - id: NET-1
    name: Egress on a non-web port
    severity: medium
    when: { category: network, action: net_connect }
    match: { field: target.remotePort, op: not_in, values: [80, 443] }
""", "<test>")
    let b = newEventBus()
    let c = newNetworkCollector(procRoot = procRoot, netDir = netDir, host = "h")
    discard c.pollOnce(b)
    writeTable(netDir, "tcp",
               row(0, "0100007F:0277", "00000000:0000", "0A", 0, 20892),
               row(1, "0500000A:AD31", "22D8B85D:01BB", "01", 1000, 31461))
    discard c.pollOnce(b)
    check newEngine(rules).processAll(b.drain()).len == 0
