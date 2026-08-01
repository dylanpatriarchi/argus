## Unit tests for reading process state from a `/proc`-shaped tree.
##
## The parsers are tested on real-shaped text, including the cases that break
## naive implementations. The readers are tested against a fixture tree built
## in a temp directory, which exercises the same code path that runs against a
## real `/proc` — no mocks involved.

import std/[unittest, os, tables, options, strutils, tempfiles]
import argus/collectors/procfs

# A real line from a Linux 6.x /proc/<pid>/stat, trimmed to 24 fields.
const RealStat = "4711 (bash) S 1240 4711 4711 34816 4711 4194304 1234 0 0 0 " &
                 "12 5 0 0 20 0 1 0 987654 12345678 456 18446744073709551615 " &
                 "94000000000000 94000000001000"

proc statLine(pid: int; comm: string; ppid: int; startTicks: int;
              state = 'S'): string =
  ## A `/proc/<pid>/stat` line with the fields at their real positions.
  ##
  ## Built rather than hand-written because `starttime` is field 22 and
  ## miscounting the filler between ppid and it is exactly the mistake this
  ## suite exists to catch.
  var fields = @[$pid, "(" & comm & ")", $state, $ppid]
  for _ in 5 .. 21:
    fields.add "0"
  fields.add $startTicks # field 22
  fields.add "0"         # field 23
  fields.join(" ")

suite "parsing /proc/<pid>/stat":

  test "the fields Argus uses are read":
    let st = parseProcStat(RealStat)
    check st.pid == 4711
    check st.comm == "bash"
    check st.state == 'S'
    check st.ppid == 1240
    check st.startTicks == 987654'u64

  test "a comm containing spaces does not shift every later field":
    # Splitting on whitespace would read ppid out of the process name.
    let st = parseProcStat(statLine(42, "my program", 7, 555, 'R'))
    check st.comm == "my program"
    check st.ppid == 7
    check st.startTicks == 555'u64

  test "a comm containing parentheses is handled by scanning to the LAST one":
    # A process may legally be named "(evil)". Finding the first ')' would
    # truncate the name and misparse everything after it.
    let st = parseProcStat(statLine(42, "(evil) thing", 9, 777))
    check st.comm == "(evil) thing"
    check st.ppid == 9
    check st.startTicks == 777'u64

  test "an empty comm is legal":
    let st = parseProcStat(statLine(42, "", 9, 1))
    check st.comm == ""
    check st.ppid == 9

  test "a truncated stat still yields pid, comm and ppid":
    let st = parseProcStat("42 (sh) S 9")
    check st.pid == 42
    check st.ppid == 9
    check st.startTicks == 0'u64 # absent, not invented

  test "malformed input is rejected rather than half-read":
    expect ProcParseError:
      discard parseProcStat("no parens here")
    expect ProcParseError:
      discard parseProcStat("notanumber (sh) S 9")
    expect ProcParseError:
      discard parseProcStat("42 (sh)")

suite "parsing /proc/<pid>/cmdline":

  test "NUL-separated argv is split":
    check parseProcCmdline("bash\0-i\0") == @["bash", "-i"]

  test "the trailing NUL does not produce an empty argument":
    check parseProcCmdline("ls\0-la\0/tmp\0") == @["ls", "-la", "/tmp"]

  test "a missing trailing NUL is tolerated":
    check parseProcCmdline("ls\0-la") == @["ls", "-la"]

  test "an argument containing spaces stays one argument":
    check parseProcCmdline("sh\0-c\0echo hi\0") == @["sh", "-c", "echo hi"]

  test "a kernel thread has an empty command line, and that is a fact worth keeping":
    check parseProcCmdline("") == newSeq[string]()
    check parseProcCmdline("\0\0\0") == newSeq[string]()

suite "parsing /proc/<pid>/status":

  const RealStatus = """Name:	bash
Umask:	0022
State:	S (sleeping)
Tgid:	4711
Pid:	4711
PPid:	1240
Uid:	33	33	33	33
Gid:	33	33	33	33
Threads:	1
"""

  test "name, ppid and the real uid are read":
    let s = parseProcStatus(RealStatus)
    check s.name == "bash"
    check s.ppid == 1240
    check s.uid == 33

  test "the FIRST of the four uid columns is the real uid":
    # real, effective, saved, filesystem. Taking the wrong one misattributes
    # every setuid process.
    check parseProcStatus("Uid:\t1000\t0\t0\t0\n").uid == 1000

  test "uid 0 is read as 0, not as unknown":
    check parseProcStatus("Uid:\t0\t0\t0\t0\n").uid == 0

  test "missing fields come back as unknown rather than zero":
    let s = parseProcStatus("Name:\tsh\n")
    check s.name == "sh"
    check s.ppid == -1
    check s.uid == -1

  test "unparseable values do not corrupt the rest":
    let s = parseProcStatus("Name:\tsh\nPPid:\tmany\nUid:\t7\t7\t7\t7\n")
    check s.name == "sh"
    check s.ppid == -1
    check s.uid == 7

suite "recognizing pid directories":

  test "digits are pids":
    check isPidDir("1")
    check isPidDir("4711")

  test "everything else in /proc is not":
    check not isPidDir("self")
    check not isPidDir("net")
    check not isPidDir("meminfo")
    check not isPidDir("")
    check not isPidDir("12a")
    check not isPidDir("-1")

# ---------------------------------------------------------------------------
# Fixture trees
# ---------------------------------------------------------------------------

proc writeProc(root: string; pid: int; comm: string; ppid: int;
               cmdline: seq[string]; uid: int; startTicks = 1000) =
  ## Build one `/proc/<pid>` directory the way Linux would.
  let dir = root / $pid
  createDir(dir)
  writeFile(dir / "stat", statLine(pid, comm, ppid, startTicks) & "\n")
  writeFile(dir / "status",
    "Name:\t" & comm & "\nPPid:\t" & $ppid & "\nUid:\t" & $uid & "\t" & $uid &
    "\t" & $uid & "\t" & $uid & "\n")
  writeFile(dir / "cmdline", cmdline.join("\0") & "\0")

suite "reading a process from a tree":

  setup:
    let root = createTempDir("argus-proc-", "")
  teardown:
    removeDir(root)

  test "a complete process is read":
    writeProc(root, 4711, "bash", 1240, @["bash", "-i"], 33)
    let snap = readProcess(root, 4711)
    check snap.isSome
    check snap.get.pid == 4711
    check snap.get.ppid == 1240
    check snap.get.uid == 33
    check snap.get.comm == "bash"
    check snap.get.cmdline == @["bash", "-i"]
    check snap.get.startTicks == 1000'u64

  test "a pid that is not there returns none, which is not an error":
    # Processes exit between listing and reading. Constantly.
    check readProcess(root, 9999).isNone

  test "argv[0] stands in when exe is unreadable, and is marked as such":
    # /proc/<pid>/exe needs privilege for other users' processes.
    writeProc(root, 100, "sshd", 1, @["/usr/sbin/sshd", "-D"], 0)
    let snap = readProcess(root, 100).get
    check snap.exe == "/usr/sbin/sshd"
    check not snap.exeFromLink

  test "a readable exe symlink is marked as trustworthy":
    # Regression: the provenance of `exe` used to be inferred afterwards by
    # comparing it to cmdline[0]. Those are equal whenever a program is
    # invoked by absolute path — as below — so a genuinely kernel-sourced path
    # was flagged attacker-controlled, silently suppressing every rule that
    # excludes argv[0]-derived paths. A Linux demo run caught it; this pins it.
    writeProc(root, 101, "sleep", 1, @["/tmp/staged-sleep", "2"], 0)
    createSymlink("/tmp/staged-sleep", root / "101" / "exe")
    let snap = readProcess(root, 101).get
    check snap.exe == "/tmp/staged-sleep"
    check snap.exe == snap.cmdline[0] # identical, and yet trustworthy
    check snap.exeFromLink

  test "a kernel thread with no cmdline still reads":
    writeProc(root, 2, "kthreadd", 0, @[], 0)
    let snap = readProcess(root, 2)
    check snap.isSome
    check snap.get.comm == "kthreadd"
    check snap.get.cmdline.len == 0
    check snap.get.exe == ""

  test "a directory with nothing readable in it is not a process":
    createDir(root / "500")
    check readProcess(root, 500).isNone

  test "the uid resolver is applied when given":
    writeProc(root, 300, "bash", 1, @["bash"], 33)
    proc fake(uid: int): string {.gcsafe, raises: [].} =
      if uid == 33: "www-data" else: ""
    check readProcess(root, 300, fake).get.user == "www-data"

  test "without a resolver the user is left empty rather than guessed":
    writeProc(root, 301, "bash", 1, @["bash"], 33)
    check readProcess(root, 301).get.user == ""

suite "scanning a tree":

  setup:
    let root = createTempDir("argus-proc-", "")
  teardown:
    removeDir(root)

  test "every process is found, in pid order":
    writeProc(root, 100, "init", 0, @["/sbin/init"], 0)
    writeProc(root, 20, "sshd", 1, @["/usr/sbin/sshd"], 0)
    writeProc(root, 3, "kthreadd", 0, @[], 0)
    check listPids(root) == @[3, 20, 100]
    var seen: seq[int]
    for pid in scanProcesses(root).keys:
      seen.add pid
    check seen == @[3, 20, 100]

  test "non-pid entries in /proc are ignored":
    writeProc(root, 1, "init", 0, @["/sbin/init"], 0)
    createDir(root / "net")
    createDir(root / "self")
    writeFile(root / "meminfo", "MemTotal: 1\n")
    check listPids(root) == @[1]

  test "an empty tree scans to nothing":
    check scanProcesses(root).len == 0

  test "a tree that does not exist scans to nothing rather than raising":
    check listPids(root / "absent").len == 0
    check scanProcesses(root / "absent").len == 0

  test "exeOf looks a parent's executable up in a snapshot":
    writeProc(root, 1240, "nginx", 1, @["/usr/sbin/nginx"], 0)
    writeProc(root, 4711, "bash", 1240, @["/usr/bin/bash"], 33)
    let snaps = scanProcesses(root)
    check exeOf(snaps, 1240) == "/usr/sbin/nginx"
    check exeOf(snaps, 9999) == ""
