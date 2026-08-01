## Unit tests for parsing the kernel's socket tables.
##
## The parsers are tested on real-shaped text, including the cases that break
## naive implementations — and the byte order of the address column is the
## whole reason this module exists, so it is tested from both ends. The readers
## are tested against a fixture tree built in a temp directory, which exercises
## the same code path that runs against a real `/proc` — no mocks involved.

import std/[unittest, os, tables, options, strutils, tempfiles]
import argus/collectors/procnet

# A verbatim header and two rows from a Linux 6.x /proc/net/tcp.
const RealTcp = """  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:0277 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 20892 1 ffff8a1e42a2c000 100 0 0 10 0
   1: 0100007F:8B33 0100007F:0277 01 00000000:00000000 00:00000000 00000000  1000        0 31461 1 ffff8a1e42a2d800 20 4 30 10 -1
"""

const RealTcp6 = """  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000000000000:0016 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 18456 1 0000000000000000 100 0 0 10 0
   1: 0000000000000000FFFF00000100007F:1F90 0000000000000000FFFF00000100007F:C2B4 01 00000000:00000000 00:00000000 00000000  1000        0 40213 1 0000000000000000 20 4 30 10 -1
"""

const RealUdp = """   sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
  664: 3500007F:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000   101        0 25601 2 ffff8a1e4c0f0000 0
  982: 0100007F:B2A5 0101A8C0:0035 01 00000000:00000000 00:00000000 00000000  1000        0 44112 2 ffff8a1e4c0f0800 0
"""

suite "decoding the IPv4 address column":

  test "the word is little-endian, so 0100007F is 127.0.0.1 and not 1.0.0.127":
    # This single fact is the reason the module exists. Reading the hex left to
    # right yields a plausible address that is simply the wrong host.
    check parseHexAddress("0100007F") == "127.0.0.1"

  test "the unspecified address decodes to 0.0.0.0":
    check parseHexAddress("00000000") == "0.0.0.0"

  test "a routable address round-trips byte for byte":
    check parseHexAddress("0101A8C0") == "192.168.1.1"
    check parseHexAddress("08080808") == "8.8.8.8"
    check parseHexAddress("FFFFFFFF") == "255.255.255.255"

  test "lowercase hex is accepted, because kernels have printed both":
    check parseHexAddress("0100007f") == "127.0.0.1"

  test "malformed input yields empty rather than a confident wrong answer":
    check parseHexAddress("") == ""
    check parseHexAddress("ABC") == ""
    check parseHexAddress("0100007G") == ""
    check parseHexAddress("010000 F") == ""

  test "a length that is neither a v4 nor a v6 address is refused":
    # 8 hex digits is v4 and 32 is v6; 16 is a well-formed word pair that is
    # not an address, and inventing a rendering for it would be worse than "".
    check parseHexAddress("0100007F00000000") == ""

suite "decoding the IPv6 address column":

  test "four little-endian words, not one big reversal: ::1":
    # Reversing the whole 32-digit string also produces "::1" here, which is
    # exactly why this case alone does not prove the implementation.
    check parseHexAddress("00000000000000000000000001000000") == "::1"

  test "the unspecified address collapses to ::":
    check parseHexAddress("00000000000000000000000000000000") == "::"

  test "a global address proves the word boundaries are respected":
    # 2001:db8::1 — the first word is b8 0d 01 20 when dumped little-endian.
    # A whole-string reversal would give 1::8bd:1002 instead.
    check parseHexAddress("B80D01200000000000000000" & "01000000") == "2001:db8::1"

  test "a trailing run of zeros compresses at the end":
    check parseHexAddress("B80D0120" & "00000000" & "00000000" & "00000000") ==
      "2001:db8::"

  test "a single zero group is written out, not collapsed":
    # RFC 5952: "::" must not stand for exactly one group.
    check parseHexAddress("B80D0120" & "00000100" & "03000200" & "05000400") ==
      "2001:db8:1:0:2:3:4:5"

  test "the longest run of zeros is the one that collapses":
    # 2001:0:0:1:0:0:0:2 -> the three-group run wins over the two-group run.
    # bytes 20 01 00 00 00 00 00 01 00 00 00 00 00 00 00 02
    check parseHexAddress("00000120" & "01000000" & "00000000" & "02000000") ==
      "2001:0:0:1::2"

  test "an IPv4-mapped address is rendered in the dotted form a rule would match":
    check parseHexAddress("0000000000000000FFFF00000100007F") ==
      "::ffff:127.0.0.1"

  test "leading zeros inside a group are dropped":
    # fe80::1
    check parseHexAddress("000080FE" & "00000000" & "00000000" & "01000000") ==
      "fe80::1"

suite "decoding the port column":

  test "the port is big-endian, unlike the address beside it":
    check parseHexPort("0050") == 80
    check parseHexPort("01BB") == 443
    check parseHexPort("0277") == 631

  test "the extremes decode":
    check parseHexPort("0000") == 0
    check parseHexPort("FFFF") == 65535

  test "malformed input is -1, which is not a port":
    check parseHexPort("") == -1
    check parseHexPort("50") == -1
    check parseHexPort("00500") == -1
    check parseHexPort("005G") == -1

suite "the address:port column":

  test "an IPv4 pair splits and decodes":
    let ap = parseAddrPort("0100007F:0050")
    check ap.isSome
    check ap.get.address == "127.0.0.1"
    check ap.get.port == 80

  test "an IPv6 pair splits on the LAST colon":
    let ap = parseAddrPort("00000000000000000000000001000000:1F90")
    check ap.isSome
    check ap.get.address == "::1"
    check ap.get.port == 8080

  test "a pair missing either half is rejected":
    check parseAddrPort("0100007F").isNone
    check parseAddrPort("0100007F:").isNone
    check parseAddrPort(":0050").isNone
    check parseAddrPort("").isNone

suite "TCP state codes":

  test "every code the kernel emits has a name":
    check socketStateOf(1) == ssEstablished
    check socketStateOf(2) == ssSynSent
    check socketStateOf(3) == ssSynRecv
    check socketStateOf(4) == ssFinWait1
    check socketStateOf(5) == ssFinWait2
    check socketStateOf(6) == ssTimeWait
    check socketStateOf(7) == ssClose
    check socketStateOf(8) == ssCloseWait
    check socketStateOf(9) == ssLastAck
    check socketStateOf(10) == ssListen
    check socketStateOf(11) == ssClosing
    check socketStateOf(12) == ssNewSynRecv

  test "an unrecognized code is unknown rather than mislabelled":
    check socketStateOf(0) == ssUnknown
    check socketStateOf(13) == ssUnknown
    check socketStateOf(-1) == ssUnknown

  test "the mapping is invertible for every named state":
    for s in ssEstablished .. ssNewSynRecv:
      check socketStateOf(stateCode(s)) == s

  test "the wire names are the stable, lowercase ones rules will match on":
    check $ssListen == "listen"
    check $ssEstablished == "established"
    check $ssSynSent == "syn_sent"

  test "the hex in the table decodes to the state, including 0A":
    # 0A is 10, not 1 followed by A — a decimal read here turns every listener
    # into an unknown state.
    check parseProcNetLine(RealTcp.splitLines[1], "tcp").get.state == ssListen

suite "parsing one row":

  test "a listening row yields the address, port, state and inode":
    let s = parseProcNetLine(RealTcp.splitLines[1], "tcp")
    check s.isSome
    check s.get.protocol == "tcp"
    check s.get.localAddr == "127.0.0.1"
    check s.get.localPort == 631
    check s.get.remoteAddr == "0.0.0.0"
    check s.get.remotePort == 0
    check s.get.state == ssListen
    check s.get.uid == 0
    check s.get.inode == 20892

  test "an established row carries both endpoints and the owning uid":
    let s = parseProcNetLine(RealTcp.splitLines[2], "tcp").get
    check s.localPort == 35635
    check s.remoteAddr == "127.0.0.1"
    check s.remotePort == 631
    check s.state == ssEstablished
    check s.uid == 1000
    check s.inode == 31461

  test "the header line is not a socket":
    check parseProcNetLine(RealTcp.splitLines[0], "tcp").isNone

  test "the header is rejected structurally, so a fragment parses correctly":
    # Recognized by its first field being "sl" rather than "<n>:", not by
    # being line 1 — a caller may hand us any slice of the file.
    check parseProcNetLine("   7: 0100007F:0277 00000000:0000 0A 0 0 0 0 0 99",
                           "tcp").isSome

  test "blank and truncated lines return none instead of raising":
    check parseProcNetLine("", "tcp").isNone
    check parseProcNetLine("   ", "tcp").isNone
    check parseProcNetLine("   0: 0100007F:0277", "tcp").isNone
    check parseProcNetLine("   0: 0100007F:0277 00000000:0000 0A", "tcp").isNone

  test "a row whose addresses are corrupt is dropped, not half-read":
    check parseProcNetLine(
      "   0: ZZZZZZZZ:0277 00000000:0000 0A 0 0 0 0 0 99", "tcp").isNone
    check parseProcNetLine(
      "   0: 0100007F:XXXX 00000000:0000 0A 0 0 0 0 0 99", "tcp").isNone

  test "ragged whitespace is tolerated":
    let padded = "\t 3:\t0100007F:0050    00000000:0000   0A   0 0 0   " &
                 "1000   0   777   1"
    let s = parseProcNetLine(padded, "tcp")
    check s.isSome
    check s.get.localPort == 80
    check s.get.uid == 1000
    check s.get.inode == 777

  test "a non-numeric uid or inode degrades to unknown rather than dropping the socket":
    let s = parseProcNetLine(
      "   0: 0100007F:0277 00000000:0000 0A 0 0 0 x 0 y", "tcp").get
    check s.uid == -1
    check s.inode == 0
    check s.localPort == 631

  test "an unrecognized state code still yields a socket":
    let s = parseProcNetLine(
      "   0: 0100007F:0277 00000000:0000 FE 0 0 0 0 0 99", "tcp").get
    check s.state == ssUnknown
    check s.inode == 99

suite "parsing a whole table":

  test "the header is skipped and every row is kept":
    let socks = parseProcNetTable(RealTcp, "tcp")
    check socks.len == 2
    check socks[0].state == ssListen
    check socks[1].state == ssEstablished

  test "an IPv6 table decodes to canonical addresses":
    let socks = parseProcNetTable(RealTcp6, "tcp")
    check socks.len == 2
    check socks[0].localAddr == "::"
    check socks[0].localPort == 22
    check socks[0].state == ssListen
    check socks[1].localAddr == "::ffff:127.0.0.1"
    check socks[1].localPort == 8080
    check socks[1].remotePort == 49844

  test "a UDP table parses with the same code, protocol and all":
    let socks = parseProcNetTable(RealUdp, "udp")
    check socks.len == 2
    check socks[0].protocol == "udp"
    check socks[0].localAddr == "127.0.0.53"
    check socks[0].localPort == 53
    check socks[0].state == ssClose # udp's "no default peer"
    check socks[1].remoteAddr == "192.168.1.1"
    check socks[1].state == ssEstablished

  test "an empty or header-only file yields nothing rather than raising":
    check parseProcNetTable("", "tcp").len == 0
    check parseProcNetTable(RealTcp.splitLines[0] & "\n", "tcp").len == 0

  test "garbage in the middle does not stop the rows after it":
    let mixed = RealTcp.splitLines[0] & "\n" &
                "!!! not a row !!!\n" &
                RealTcp.splitLines[1] & "\n" &
                "\n" &
                RealTcp.splitLines[2] & "\n"
    check parseProcNetTable(mixed, "tcp").len == 2

suite "socket identity and ordering":

  test "the key ignores state, so syn_sent -> established is one connection":
    var a = parseProcNetLine(RealTcp.splitLines[2], "tcp").get
    var b = a
    b.state = ssSynSent
    check socketKey(a) == socketKey(b)

  test "the key includes the inode, so a reused four-tuple is a new socket":
    var a = parseProcNetLine(RealTcp.splitLines[2], "tcp").get
    var b = a
    b.inode = a.inode + 1
    check socketKey(a) != socketKey(b)

  test "two different sockets do not collide":
    let socks = parseProcNetTable(RealTcp, "tcp")
    check socketKey(socks[0]) != socketKey(socks[1])

  test "the table indexes by key and keeps read order":
    let t = socketTable(parseProcNetTable(RealTcp, "tcp"))
    check t.len == 2
    var keys: seq[string]
    for k in t.keys: keys.add k
    check keys[0] == socketKey(parseProcNetTable(RealTcp, "tcp")[0])

  test "the comparator is a total order over the fields that identify a socket":
    let socks = parseProcNetTable(RealTcp, "tcp")
    check cmpSockets(socks[0], socks[0]) == 0
    check cmpSockets(socks[0], socks[1]) == -cmpSockets(socks[1], socks[0])

suite "recognizing what listens":

  test "a tcp socket in LISTEN listens":
    check isListening(parseProcNetTable(RealTcp, "tcp")[0])

  test "an established tcp socket does not":
    check not isListening(parseProcNetTable(RealTcp, "tcp")[1])

  test "a udp socket bound with no peer is the closest thing udp has to a listener":
    let socks = parseProcNetTable(RealUdp, "udp")
    check isBoundUdp(socks[0])
    check isListening(socks[0])

  test "a connected udp socket is not listening":
    check not isListening(parseProcNetTable(RealUdp, "udp")[1])

  test "a tcp socket is never mistaken for a bound udp one":
    var s = parseProcNetTable(RealTcp, "tcp")[1]
    s.remotePort = 0
    check not isBoundUdp(s)

suite "parsing an fd link target":

  test "a socket descriptor yields its inode":
    check parseSocketInode("socket:[12345]") == some(12345)
    check parseSocketInode("socket:[1]") == some(1)

  test "descriptors that are not sockets yield none":
    # /proc/<pid>/fd is mostly *not* sockets, so this is the common case.
    check parseSocketInode("/dev/null").isNone
    check parseSocketInode("/var/log/nginx/access.log").isNone
    check parseSocketInode("pipe:[9876]").isNone
    check parseSocketInode("anon_inode:[eventpoll]").isNone
    check parseSocketInode("").isNone

  test "a malformed socket target is refused rather than half-parsed":
    check parseSocketInode("socket:[]").isNone
    check parseSocketInode("socket:[abc]").isNone
    check parseSocketInode("socket:[12").isNone
    check parseSocketInode("socket:[-1]").isNone
    check parseSocketInode("xsocket:[12]").isNone

# ---------------------------------------------------------------------------
# Fixture trees
# ---------------------------------------------------------------------------

proc writeFds(procRoot: string; pid: int; targets: varargs[string]) =
  ## Build a `/proc/<pid>/fd` directory the way Linux would: a directory of
  ## symlinks whose targets are synthetic strings that point nowhere real.
  let dir = procRoot / $pid / "fd"
  createDir(dir)
  var n = 0
  for t in targets:
    createSymlink(t, dir / $n)
    inc n

suite "reading the socket tables from a directory":

  setup:
    let netDir = createTempDir("argus-net-", "")
  teardown:
    removeDir(netDir)

  test "every present table is read, in a fixed order":
    writeFile(netDir / "tcp", RealTcp)
    writeFile(netDir / "udp", RealUdp)
    let socks = readSocketTables(netDir)
    check socks.len == 4
    check socks[0].protocol == "tcp"
    check socks[2].protocol == "udp"

  test "v4 and v6 are merged under one protocol name":
    writeFile(netDir / "tcp", RealTcp)
    writeFile(netDir / "tcp6", RealTcp6)
    let socks = readSocketTables(netDir)
    check socks.len == 4
    for s in socks:
      check s.protocol == "tcp"
    check socks[2].localAddr == "::" # the v6 rows follow the v4 ones

  test "a kernel without IPv6 is not an error, just fewer tables":
    writeFile(netDir / "tcp", RealTcp)
    check readSocketTables(netDir).len == 2

  test "a directory with no tables at all reads to nothing":
    check readSocketTables(netDir).len == 0
    check readSocketTables(netDir / "absent").len == 0

  test "two reads of an unchanged directory produce the same sequence":
    writeFile(netDir / "tcp", RealTcp)
    writeFile(netDir / "udp6", RealUdp)
    let a = readSocketTables(netDir)
    let b = readSocketTables(netDir)
    check a.len == b.len
    for i in 0 ..< a.len:
      check socketKey(a[i]) == socketKey(b[i])

suite "mapping socket inodes to pids":

  setup:
    let procRoot = createTempDir("argus-proc-", "")
  teardown:
    removeDir(procRoot)

  test "a socket descriptor attributes its inode to the owning pid":
    writeFds(procRoot, 4711, "/dev/null", "socket:[31461]", "pipe:[7]")
    let m = mapInodesToPids(procRoot)
    check m.len == 1
    check m[31461] == 4711

  test "several processes each keep their own sockets":
    writeFds(procRoot, 100, "socket:[20892]")
    writeFds(procRoot, 200, "socket:[31461]", "socket:[31462]")
    let m = mapInodesToPids(procRoot)
    check m.len == 3
    check m[20892] == 100
    check m[31461] == 200
    check m[31462] == 200

  test "a process with no sockets contributes nothing":
    writeFds(procRoot, 100, "/dev/null", "anon_inode:[eventfd]")
    check mapInodesToPids(procRoot).len == 0

  test "a shared descriptor goes to the lowest pid, deterministically":
    # A forked child inherits its parent's sockets. Reporting the connection
    # twice would be worse than attributing it to the parent.
    writeFds(procRoot, 900, "socket:[555]")
    writeFds(procRoot, 100, "socket:[555]")
    check mapInodesToPids(procRoot)[555] == 100
    check mapInodesToPids(procRoot)[555] == 100

  test "a process without a readable fd directory is skipped, not fatal":
    # This is what every other user's process looks like to an unprivileged
    # Argus, so it must be the quietest possible failure.
    createDir(procRoot / "300")
    writeFds(procRoot, 400, "socket:[42]")
    let m = mapInodesToPids(procRoot)
    check m.len == 1
    check m[42] == 400

  test "non-pid entries in /proc are ignored":
    writeFds(procRoot, 1, "socket:[42]")
    createDir(procRoot / "net")
    writeFile(procRoot / "meminfo", "MemTotal: 1\n")
    check mapInodesToPids(procRoot).len == 1

  test "an empty or missing tree maps nothing rather than raising":
    check mapInodesToPids(procRoot).len == 0
    check mapInodesToPids(procRoot / "absent").len == 0
