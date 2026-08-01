## Argus — the network collector (Linux).
##
## Polls the kernel's socket tables under a `/proc/net`-shaped directory and
## turns the difference between consecutive snapshots into `net_connect`,
## `net_listen` and `net_accept` events, attributing each one to the process
## that owns the socket.
##
## **Why polling.** The complete answers here are a netlink `sock_diag`
## subscription or an eBPF probe on `tcp_connect`; both need privilege, a good
## deal of struct marshalling, and a kernel new enough to have them. Reading
## `/proc/net/*` needs nothing but read access, is a few hundred lines
## including the parser, and its one real limitation is easy to state: **a
## connection that opens and closes between two polls is never seen.** A
## `curl` to an exfiltration endpoint that completes in 40ms will be missed by
## a 750ms poll. That is the honest cost of the cheap path, and the collector
## interface is the same either way, so a `sock_diag` collector can replace
## this one later without the engine noticing. See docs/design.md.
##
## **Read-only, and specifically so here.** This collector never creates a
## socket, never connects anywhere, never resolves a name over the network,
## and never touches a connection it observes. It reads four generated text
## files and a directory of symlinks.
##
## Both the `/proc` root and the `/proc/net` directory are parameters rather
## than hard-coded paths, so the exact code path that runs in production also
## runs against a fixture tree in the tests.

import std/[os, times, tables, options, sets, algorithm, atomics]
import ../[types, bus, collector]
import ./[procnet, procfs, process]

type
  ListenKey* = tuple[protocol: string, port: int]
    ## What "this host listens here" is keyed on. The address is deliberately
    ## not part of it: a service bound to `0.0.0.0:8080` and a connection
    ## accepted on `10.0.0.5:8080` must match, and they differ in the address.

  SocketClass* = object
    ## How one newly seen socket was interpreted, and on what evidence.
    action*: EventAction
    direction*: string ## "outbound" | "inbound" | "listen"
    basis*: string     ## recorded in `raw.direction_basis`, so an analyst can
                       ## see the reasoning rather than trust it

  NetworkCollector* = ref object of Collector
    procRoot*: string       ## the `/proc` tree, for inode -> pid correlation
    netDir*: string         ## the directory holding tcp, tcp6, udp, udp6
    interval*: Duration     ## time between scans
    emitInitial*: bool      ## report the sockets that already existed
    attributePids*: bool    ## walk `/proc/*/fd`; off makes every event unattributed
    host: string
    previous: OrderedTable[string, NetSocket]
    primed: bool ## whether `previous` is a real baseline rather than "no scan yet"
    busRef: EventBus ## held so the bus cannot be freed while the thread uses it
    stopFlag: Atomic[bool]
    thread: Thread[tuple[collector: pointer, bus: pointer]]
    threaded: bool

const
  DefaultNetProcRoot* = "/proc"
  DefaultNetDir* = "/proc/net"
  DefaultNetInterval* = initDuration(milliseconds = 750)
  StopCheckSlice = 50 ## ms between stop-flag checks while sleeping

# ---------------------------------------------------------------------------
# Classification — what a newly observed socket means
# ---------------------------------------------------------------------------

func classifySocket*(s: NetSocket; listening: HashSet[ListenKey]): Option[SocketClass] =
  ## Decide what event, if any, a socket seen for the first time represents.
  ##
  ## **On deciding direction from a poll.** The kernel table does not record
  ## who initiated a connection, so this has to be inferred, and the inference
  ## is not always available:
  ##
  ## - `SYN_SENT` is certain. Only the initiating side enters it.
  ## - `LISTEN` is certain, and so is a UDP socket bound with no peer.
  ## - `ESTABLISHED` is a judgement. If the socket's local port is one this
  ##   host is also listening on, the connection was accepted (`net_accept`,
  ##   inbound); otherwise the local port is ephemeral and the connection was
  ##   initiated here (`net_connect`, outbound).
  ##
  ## That judgement is right for ordinary traffic and wrong in two knowable
  ## cases: a client that explicitly bound its source port to a port this host
  ## also serves on, and a connection whose listener closed before Argus first
  ## saw the connection. Both are recorded, never hidden — the reasoning goes
  ## into `raw.direction_basis` on every event so a reader can disagree with
  ## it.
  ##
  ## States that mean a connection is already ending — `FIN_WAIT*`,
  ## `TIME_WAIT`, `CLOSE_WAIT`, `LAST_ACK`, `CLOSING` — produce nothing. Seeing
  ## one for the first time means the poll missed the connection's whole life,
  ## and reporting "a connection was made" at the moment it is being torn down
  ## would put a misleading timestamp on the event.
  if s.state == ssListen:
    return some(SocketClass(action: aNetListen, direction: "listen",
      basis: "tcp socket is in the LISTEN state"))
  if isBoundUdp(s):
    return some(SocketClass(action: aNetListen, direction: "listen",
      basis: "udp socket is bound to a local port with no peer; udp has no " &
             "accept, so a bound socket is the only listener it can show"))
  case s.state
  of ssSynSent:
    some(SocketClass(action: aNetConnect, direction: "outbound",
      basis: "socket state is SYN_SENT, which only the initiating side enters"))
  of ssEstablished, ssSynRecv, ssNewSynRecv:
    if (s.protocol, s.localPort) in listening:
      some(SocketClass(action: aNetAccept, direction: "inbound",
        basis: "local port " & $s.localPort & " is also being listened on, " &
               "so this connection was accepted rather than initiated"))
    else:
      some(SocketClass(action: aNetConnect, direction: "outbound",
        basis: "local port " & $s.localPort & " is not listened on here, so " &
               "it is an ephemeral source port and the connection went out"))
  else:
    none(SocketClass)

# ---------------------------------------------------------------------------
# Snapshot diffing — pure, and where the detection value lives
# ---------------------------------------------------------------------------

proc socketEvent(s: NetSocket; cls: SocketClass; pidMap: Table[int, int];
                 host: string; stamp: times.Time): Event =
  ## Normalize one socket into an event, recording how its pid was obtained.
  var pid = UnknownId
  var raw = {"source": "procnet-poll",
             "state": $s.state,
             "inode": $s.inode,
             "direction_basis": cls.basis}.toTable

  if s.inode != 0 and pidMap.hasKey(s.inode):
    pid = pidMap[s.inode]
    raw["pid_source"] = "proc_fd"
  else:
    # Never guess an owner. An event attributed to the wrong process is worse
    # than one attributed to none, because a rule will happily fire on it.
    raw["pid_source"] = "unattributed"
    raw["pid_reason"] =
      if s.inode == 0:
        "the kernel reports no inode for this socket (usual for TIME_WAIT " &
        "and request sockets), so there is nothing to join a pid on"
      else:
        "no /proc/<pid>/fd entry refers to socket inode " & $s.inode &
        "; an unprivileged Argus cannot read other users' file descriptors, " &
        "so run as root to attribute every connection"

  initEvent(action = cls.action,
            actor = initActor(pid = pid, uid = s.uid),
            target = networkTarget(protocol = s.protocol,
                                   remoteAddr = s.remoteAddr,
                                   remotePort = s.remotePort,
                                   localAddr = s.localAddr,
                                   localPort = s.localPort,
                                   direction = cls.direction),
            host = host, timestamp = stamp, raw = raw)

proc snapshotEvents*(prev, cur: OrderedTable[string, NetSocket];
                     pidMap: Table[int, int];
                     host: string; stamp: times.Time): seq[Event] =
  ## The events implied by moving from one socket table to the next.
  ##
  ## Only *appearances* produce events. A socket that vanishes produces
  ## nothing, because the event schema has no close action — and adding one
  ## would be dishonest here anyway, since polling sees a disappearance long
  ## after it happened. A socket that merely changes state (`syn_sent` ->
  ## `established`) also produces nothing: `socketKey` deliberately excludes
  ## the state so that the one connection is reported once.
  ##
  ## Output is ordered by `cmpSockets` rather than by table order, so the same
  ## two tables always yield the same sequence.
  var listening = initHashSet[ListenKey]()
  for s in cur.values:
    if isListening(s):
      listening.incl (s.protocol, s.localPort)
  for s in prev.values:
    # A listener that closed in this same interval still explains a connection
    # that was accepted through it while it was open.
    if isListening(s):
      listening.incl (s.protocol, s.localPort)

  var fresh: seq[NetSocket]
  for key, s in cur.pairs:
    if not prev.hasKey(key):
      fresh.add s
  fresh.sort(cmpSockets)

  for s in fresh:
    let cls = classifySocket(s, listening)
    if cls.isSome:
      result.add socketEvent(s, cls.get, pidMap, host, stamp)

# ---------------------------------------------------------------------------
# The collector
# ---------------------------------------------------------------------------

proc newNetworkCollector*(procRoot = DefaultNetProcRoot;
                          netDir = DefaultNetDir;
                          interval = DefaultNetInterval;
                          emitInitial = false; attributePids = true;
                          host = ""): NetworkCollector =
  ## Create a network collector.
  ##
  ## `emitInitial` is off by default for the same reason as in the process
  ## collector: reporting every socket that already existed would bury the
  ## connections that mean something under a census of the machine's steady
  ## state. Turning it on is how `argus doctor` could show what is currently
  ## listening.
  ##
  ## `attributePids` can be turned off on a host where walking `/proc/*/fd`
  ## every interval is too expensive; the events still carry the connection,
  ## and say in `raw.pid_reason` why they carry no pid.
  result = NetworkCollector(
    name: "network", procRoot: procRoot, netDir: netDir, interval: interval,
    emitInitial: emitInitial, attributePids: attributePids,
    host: if host.len > 0: host else: defaultHost(),
    previous: initOrderedTable[string, NetSocket]())

proc tableFilesPresent(c: NetworkCollector): int =
  for entry in NetTableFiles:
    if fileExists(c.netDir / entry.file):
      inc result

method available*(c: NetworkCollector): bool =
  dirExists(c.netDir) and c.tableFilesPresent() > 0

method unavailableReason*(c: NetworkCollector): string =
  if not dirExists(c.netDir):
    "no " & c.netDir & " on this system; the network collector needs a " &
      "Linux-style procfs"
  else:
    c.netDir & " exists but holds none of tcp, tcp6, udp, udp6"

method privileges*(c: NetworkCollector): seq[Privilege] =
  @[
    privilege("read " & c.netDir & "/{tcp,tcp6,udp,udp6}",
              "enumerate every socket on the host with its addresses, ports " &
              "and state"),
    privilege("read " & c.procRoot & "/<pid>/fd",
              "join a socket's inode to the process that owns it; without it " &
              "connections are still reported, with an unknown actor",
              optional = true),
    privilege("root (or CAP_SYS_PTRACE) to read OTHER users' " &
              c.procRoot & "/<pid>/fd",
              "attribute all pids rather than only this user's; unprivileged, " &
              "Argus sees every connection but can name the owner of only its " &
              "own user's",
              optional = true),
    privilege("read " & c.procRoot & "/<pid>/exe and /cmdline",
              "name the executable behind an attributed connection; without " &
              "it the event carries a pid and nothing else",
              optional = true),
  ]

method describe*(c: NetworkCollector): string =
  "network — polls " & c.netDir & " every " & $c.interval.inMilliseconds &
    "ms (misses connections shorter-lived than that; direction of an " &
    "already-established connection is inferred, not observed)" &
    (if c.attributePids: "" else: " [pid attribution disabled]")

proc enrichActor(c: NetworkCollector; ev: var Event) =
  ## Fill in what `/proc` knows about an attributed pid.
  ##
  ## Kept out of `snapshotEvents` deliberately: this is I/O, and the diff has
  ## to stay a pure function of its two tables to be worth testing. The
  ## socket's uid is left as the table reported it rather than overwritten
  ## with the process's — for a setuid process the two genuinely differ, and
  ## the one that owns the socket is the relevant one here.
  if ev.actor.pid == UnknownId:
    return
  let snap = readProcess(c.procRoot, ev.actor.pid, lookupUser)
  if snap.isNone:
    # The process exited between the fd walk and this read. Common, and not a
    # reason to drop the connection.
    ev.raw["actor_detail"] = "process exited before it could be read"
    return
  let s = snap.get
  ev.actor.ppid = s.ppid
  ev.actor.exe = s.exe
  ev.actor.cmdline = s.cmdline
  if ev.actor.uid == UnknownId:
    ev.actor.uid = s.uid
  if s.user.len > 0:
    ev.actor.user = s.user
  if s.comm.len > 0:
    ev.raw["comm"] = s.comm
  if s.exe.len > 0 and s.cmdline.len > 0 and s.exe == s.cmdline[0]:
    # argv[0] is controlled by the process itself; say so rather than let a
    # rule author read it as a real /proc/<pid>/exe link.
    ev.raw["exe_source"] = "argv0"
  if s.ppid != UnknownId:
    let parent = readProcess(c.procRoot, s.ppid)
    if parent.isSome:
      ev.actor.parentExe = parent.get.exe

proc scan(c: NetworkCollector): OrderedTable[string, NetSocket] =
  socketTable(readSocketTables(c.netDir))

proc pollOnce*(c: NetworkCollector; b: EventBus): int {.discardable.} =
  ## Take one scan and publish whatever appeared. Returns the number of events
  ## actually published — events the bus dropped are not counted.
  ##
  ## Public because it is how the tests drive the collector, and how a
  ## single-threaded embedder can drive it without a thread at all.
  let cur = c.scan()
  let stamp = getTime()
  var published = 0
  if not c.primed:
    # The first scan establishes a baseline; it is not a burst of activity.
    # Tracked with a flag rather than by testing whether `previous` is empty,
    # so a genuinely socket-less host is not mistaken for "no scan yet".
    c.primed = true
    if not c.emitInitial:
      c.previous = cur
      return 0

  var appeared = false
  for key in cur.keys:
    if not c.previous.hasKey(key):
      appeared = true
      break
  if not appeared:
    # Walking every process's descriptors is by far the expensive half of a
    # poll, so it is skipped entirely on a quiet interval — which is most of
    # them.
    c.previous = cur
    return 0

  let pidMap = if c.attributePids: mapInodesToPids(c.procRoot)
               else: initTable[int, int]()
  var events = snapshotEvents(c.previous, cur, pidMap, c.host, stamp)
  for ev in events.mitems:
    c.enrichActor(ev)
    if b.publish(ev):
      inc published
  c.previous = cur
  published

proc primeBaseline*(c: NetworkCollector) =
  ## Record the sockets that exist right now without emitting anything.
  c.previous = c.scan()
  c.primed = true

proc collectLoop(args: tuple[collector: pointer, bus: pointer]) {.thread.} =
  {.cast(gcsafe).}:
    # Both must be cursors: the casts do not touch the refcount, so an owning
    # binding would be decremented when this scope ends and free objects the
    # main thread still holds. See the note at the bottom of bus.nim.
    let c {.cursor.} = cast[NetworkCollector](args.collector)
    let b {.cursor.} = fromHandle(args.bus)
    if not c.primed and not c.emitInitial:
      # Take the baseline immediately rather than one interval in, so a
      # connection made during the first interval is still reported. A
      # baseline the caller already took explicitly wins — otherwise anything
      # between `primeBaseline` and `start` would be absorbed into it.
      c.primeBaseline()
    while not c.stopFlag.load():
      # Sleep in slices so `stop` is responsive even with a long interval.
      var remaining = c.interval.inMilliseconds.int
      while remaining > 0 and not c.stopFlag.load():
        let slice = min(StopCheckSlice, remaining)
        sleep(slice)
        remaining -= slice
      if c.stopFlag.load():
        break
      try:
        discard c.pollOnce(b)
      except CatchableError:
        # A scan can fail transiently — /proc/net is generated on read and
        # descriptors vanish mid-walk. Losing one scan is not a reason to stop
        # collecting.
        discard

method start*(c: NetworkCollector; b: EventBus) =
  if c.running:
    return
  if not c.available:
    raise newException(CollectorError, c.name & ": " & c.unavailableReason())
  c.stopFlag.store(false)
  c.busRef = b # keeps the bus alive for the thread, which only holds a cursor
  c.running = true
  c.threaded = true
  createThread(c.thread, collectLoop, (cast[pointer](c), b.handle))

method stop*(c: NetworkCollector) =
  if not c.running:
    return
  c.stopFlag.store(true)
  if c.threaded:
    joinThread(c.thread)
    c.threaded = false
  c.busRef = nil
  c.running = false
