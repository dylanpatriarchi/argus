## Unit tests for the file collector.
##
## Three layers, tested separately:
##
## - The **inotify decoder** is pure, so it is tested here on macOS with masks
##   written as literals. Nothing in this suite needs a Linux kernel.
## - The **snapshot diff** is pure too, and is driven with hand-built snapshots
##   so that cases a real filesystem will not reproduce on demand — an inode
##   reused, a same-size rewrite, a hard-linked pair — can be tested at all.
## - The **collector** is driven against fixture trees in temp directories,
##   which exercises the same code path that runs in production. It watches
##   only what it creates and never touches anything outside them.

import std/[unittest, os, times, tables, options, strutils, sequtils, tempfiles]
import argus/[types, bus, collector]
import argus/collectors/filewatch

let stamp = parseTimestamp("2026-08-01T10:15:32.412Z")

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

proc fsnap(path: string; size = 10'i64; mtime = 1_000; inode = 0'u64;
           kind = fekFile): FileSnapshot =
  ## A snapshot with everything explicit, so a test says exactly which field it
  ## is varying.
  FileSnapshot(path: path, size: size, mtime: fromUnix(mtime), inode: inode,
               kind: kind)

proc tbl(snaps: varargs[FileSnapshot]): OrderedTable[string, FileSnapshot] =
  result = initOrderedTable[string, FileSnapshot]()
  for s in snaps:
    result[s.path] = s

proc rec(mask: uint32; path: string; cookie = 0'u32;
         at = stamp): InotifyRecord =
  InotifyRecord(mask: mask, cookie: cookie, path: path, at: at)

proc paths(changes: seq[FileChange]): seq[string] =
  changes.mapIt(it.path)

proc later(ms: int): times.Time =
  stamp + initDuration(milliseconds = ms)

# ---------------------------------------------------------------------------

suite "mapping an inotify mask to a normalized action":

  test "a creation is a create":
    check maskToAction(IN_CREATE) == some(aFileCreate)

  test "both ways of learning about a write become a modify":
    # Argus subscribes to IN_MODIFY and IN_CLOSE_WRITE both: the first is the
    # write itself, the second is the point the writer was done.
    check maskToAction(IN_MODIFY) == some(aFileModify)
    check maskToAction(IN_CLOSE_WRITE) == some(aFileModify)

  test "a metadata change is a modify rather than a dropped event":
    # There is no metadata action in the schema, and chmod u+s is exactly the
    # kind of thing a file watcher exists to see.
    check maskToAction(IN_ATTRIB) == some(aFileModify)

  test "a deletion, of a child or of the watched path itself, is a delete":
    check maskToAction(IN_DELETE) == some(aFileDelete)
    check maskToAction(IN_DELETE_SELF) == some(aFileDelete)

  test "both halves of a move, and a self-move, are renames":
    check maskToAction(IN_MOVED_FROM) == some(aFileRename)
    check maskToAction(IN_MOVED_TO) == some(aFileRename)
    check maskToAction(IN_MOVE_SELF) == some(aFileRename)

  test "reads are not changes and map to nothing":
    check maskToAction(IN_ACCESS).isNone
    check maskToAction(IN_OPEN).isNone
    check maskToAction(IN_CLOSE_NOWRITE).isNone

  test "the kernel's control messages are not events":
    # Overflow is loss to be counted, not a file change to be reported.
    check maskToAction(IN_Q_OVERFLOW).isNone
    check maskToAction(IN_IGNORED).isNone
    check maskToAction(IN_UNMOUNT).isNone

  test "an empty or unrecognized mask maps to nothing rather than to a guess":
    check maskToAction(0'u32).isNone
    check maskToAction(0x00080000'u32).isNone # a bit Argus does not know

  test "IN_ISDIR rides along on any mask without changing the action":
    check maskToAction(IN_CREATE or IN_ISDIR) == some(aFileCreate)
    check maskToAction(IN_DELETE or IN_ISDIR) == some(aFileDelete)
    check maskToAction(IN_MOVED_TO or IN_ISDIR) == some(aFileRename)
    check maskToAction(IN_ISDIR).isNone # on its own it says nothing happened

  test "a move stays a move when combined with a bit that looks like a create":
    # Most-specific-first ordering: reporting this as a create would throw away
    # the half that makes it a move.
    check maskToAction(IN_MOVED_TO or IN_CREATE) == some(aFileRename)
    check maskToAction(IN_MOVED_FROM or IN_DELETE) == some(aFileRename)

  test "a create combined with a write is a create":
    check maskToAction(IN_CREATE or IN_MODIFY) == some(aFileCreate)

  test "a delete outranks a stale write bit":
    check maskToAction(IN_DELETE or IN_MODIFY) == some(aFileDelete)

suite "recording a mask verbatim":

  test "known bits are named":
    check maskNames(IN_CREATE) == "IN_CREATE"
    check maskNames(IN_MODIFY or IN_ISDIR) == "IN_MODIFY|IN_ISDIR"

  test "an unknown mask falls back to hex rather than to silence":
    # If Argus ever decodes something oddly, the raw mask is what makes the
    # mistake diagnosable after the fact.
    check maskNames(0x00080000'u32) == "0x00080000"
    check maskNames(0'u32) == "0x00000000"

  test "the subscribed mask asks for changes and not for reads":
    check (WatchMask and IN_CREATE) != 0
    check (WatchMask and IN_DELETE) != 0
    check (WatchMask and IN_MOVED_FROM) != 0
    check (WatchMask and IN_MOVED_TO) != 0
    check (WatchMask and IN_CLOSE_WRITE) != 0
    # Subscribing to reads would drown the queue on a busy machine.
    check (WatchMask and IN_ACCESS) == 0
    check (WatchMask and IN_OPEN) == 0

suite "pairing the two halves of an inotify rename":

  setup:
    let tracker = newRenameTracker(initDuration(milliseconds = 500))

  test "a move source is held rather than reported, because its partner is coming":
    check tracker.feed(rec(IN_MOVED_FROM, "/w/a", cookie = 7)).len == 0
    check tracker.pendingCount == 1

  test "the matching destination completes one rename carrying both paths":
    discard tracker.feed(rec(IN_MOVED_FROM, "/w/a", cookie = 7))
    let res = tracker.feed(rec(IN_MOVED_TO, "/w/b", cookie = 7, at = later(3)))
    check res.len == 1
    check res[0].action == aFileRename
    check res[0].path == "/w/a"
    check res[0].newPath == "/w/b"
    check res[0].extra["rename_source"] == "cookie"
    check tracker.pendingCount == 0

  test "two renames interleaved are paired by cookie, not by arrival order":
    discard tracker.feed(rec(IN_MOVED_FROM, "/w/a", cookie = 1))
    discard tracker.feed(rec(IN_MOVED_FROM, "/w/c", cookie = 2))
    let first = tracker.feed(rec(IN_MOVED_TO, "/w/d", cookie = 2, at = later(1)))
    let second = tracker.feed(rec(IN_MOVED_TO, "/w/b", cookie = 1, at = later(2)))
    check first[0].path == "/w/c"
    check first[0].newPath == "/w/d"
    check second[0].path == "/w/a"
    check second[0].newPath == "/w/b"

  test "an unpaired move source expires into a delete":
    # `mv /watched/x /tmp/x`: the destination event goes to a watch that does
    # not exist, so the partner never arrives. From inside the watched set the
    # file is simply gone, and losing that fact is not an option.
    discard tracker.feed(rec(IN_MOVED_FROM, "/w/a", cookie = 7))
    check tracker.expire(later(100)).len == 0 # still inside the window
    let res = tracker.expire(later(2_000))
    check res.len == 1
    check res[0].action == aFileDelete
    check res[0].path == "/w/a"
    check res[0].extra["unpaired"] == "window elapsed"
    check tracker.pendingCount == 0

  test "expiry is idempotent — an expired source is not reported twice":
    discard tracker.feed(rec(IN_MOVED_FROM, "/w/a", cookie = 7))
    check tracker.expire(later(2_000)).len == 1
    check tracker.expire(later(3_000)).len == 0

  test "expired sources come out in arrival order, so output is deterministic":
    discard tracker.feed(rec(IN_MOVED_FROM, "/w/z", cookie = 1))
    discard tracker.feed(rec(IN_MOVED_FROM, "/w/a", cookie = 2))
    check tracker.expire(later(2_000)).paths == @["/w/z", "/w/a"]

  test "a destination with no source is a creation, not half a rename":
    # A file moved *in* from outside the watched set. It appeared; that is all
    # Argus can honestly say.
    let res = tracker.feed(rec(IN_MOVED_TO, "/w/b", cookie = 9))
    check res.len == 1
    check res[0].action == aFileCreate
    check res[0].path == "/w/b"
    check "outside" in res[0].extra["unpaired"]

  test "a destination arriving after the window is reported as two events":
    # Cookies are recycled, so a stale match is more likely a coincidence than
    # a slow rename. Argus declines to assert a link it cannot stand behind.
    discard tracker.feed(rec(IN_MOVED_FROM, "/w/a", cookie = 7))
    let res = tracker.feed(rec(IN_MOVED_TO, "/w/b", cookie = 7, at = later(5_000)))
    check res.len == 2
    check res[0].action == aFileDelete
    check res[0].path == "/w/a"
    check res[1].action == aFileCreate
    check res[1].path == "/w/b"

  test "a move without a cookie cannot be paired and is reported immediately":
    let res = tracker.feed(rec(IN_MOVED_FROM, "/w/a", cookie = 0))
    check res.len == 1
    check res[0].action == aFileDelete
    check res[0].extra["unpaired"] == "no cookie"
    check tracker.pendingCount == 0

  test "the pending table is bounded, and evicts as a delete rather than dropping":
    let small = newRenameTracker(maxPending = 2)
    discard small.feed(rec(IN_MOVED_FROM, "/w/1", cookie = 1))
    discard small.feed(rec(IN_MOVED_FROM, "/w/2", cookie = 2))
    let res = small.feed(rec(IN_MOVED_FROM, "/w/3", cookie = 3))
    check res.len == 1
    check res[0].action == aFileDelete
    check res[0].path == "/w/1"
    check res[0].extra["unpaired"] == "tracker full"
    check small.pendingCount == 2

  test "non-move masks pass straight through with the raw mask recorded":
    let res = tracker.feed(rec(IN_CREATE or IN_ISDIR, "/w/sub"))
    check res.len == 1
    check res[0].action == aFileCreate
    check res[0].extra["kind"] == "dir"
    check res[0].extra["inotify_mask"] == "IN_CREATE|IN_ISDIR"

  test "a mask that means nothing produces nothing":
    check tracker.feed(rec(IN_OPEN, "/w/a")).len == 0
    check tracker.feed(rec(IN_ACCESS, "/w/a")).len == 0

suite "normalizing a change into an event":

  test "a change becomes a file event with both paths on the target":
    let ev = toEvent(fileChange(aFileRename, "/w/a", "/w/b"), "web-01", stamp,
                     InotifySource)
    check ev.category == ecFile
    check ev.action == aFileRename
    check ev.target.kind == tkFile
    check ev.target.path == "/w/a"
    check ev.target.newPath == "/w/b"
    check ev.host == "web-01"
    check formatTimestamp(ev.timestamp) == "2026-08-01T10:15:32.412Z"
    check ev.raw["source"] == "inotify"

  test "the actor is left unknown rather than guessed at":
    # Neither inotify nor a directory scan carries the responsible pid. A zero
    # here would be read by a rule as "the kernel did it".
    let ev = toEvent(fileChange(aFileCreate, "/w/a"), "h", stamp, PollSource)
    check ev.actor.pid == UnknownId
    check ev.actor.ppid == UnknownId
    check ev.actor.uid == UnknownId
    check ev.actor.exe == ""
    check ev.raw["attribution"] == "none"

  test "a non-rename event carries no destination path":
    let ev = toEvent(fileChange(aFileDelete, "/w/a"), "h", stamp, PollSource)
    check ev.target.newPath == ""

suite "snapshotting a tree":

  setup:
    let root = createTempDir("argus-file-", "")
    writeFile(root / "a.txt", "one")
    writeFile(root / "b.txt", "two")
    createDir(root / "sub")
    writeFile(root / "sub" / "deep.txt", "three")
  teardown:
    removeDir(root)

  test "a non-recursive scan sees the top level, including subdirectories":
    # The subdirectory itself is an entry, so `mkdir` in a watched directory is
    # a create; its contents are not.
    let scan = scanTree(@[root], recursive = false, maxEntries = 1000)
    check not scan.truncated
    check scan.missing.len == 0
    check toSeq(scan.entries.keys) == @[root / "a.txt", root / "b.txt",
                                        root / "sub"]

  test "a recursive scan descends":
    let scan = scanTree(@[root], recursive = true, maxEntries = 1000)
    check (root / "sub" / "deep.txt") in scan.entries
    check scan.entries.len == 4

  test "the watched directory itself is not an entry":
    # Its mtime moves every time a child appears, which would report a modify
    # of the directory alongside every single create.
    check root notin scanTree(@[root], false, 1000).entries

  test "sizes, kinds and inodes are recorded":
    let scan = scanTree(@[root], false, 1000)
    check scan.entries[root / "a.txt"].size == 3
    check scan.entries[root / "a.txt"].kind == fekFile
    check scan.entries[root / "sub"].kind == fekDir
    check scan.entries[root / "a.txt"].inode != 0 # POSIX always has one

  test "a configured path that is a single file is watched as itself":
    let scan = scanTree(@[root / "a.txt"], false, 1000)
    check scan.entries.len == 1
    check (root / "a.txt") in scan.entries

  test "a root that is not there is reported, not silently skipped":
    let scan = scanTree(@[root, root / "absent"], false, 1000)
    check scan.missing == @[root / "absent"]
    check scan.entries.len == 3

  test "the entry cap truncates honestly rather than eating the machine":
    let scan = scanTree(@[root], recursive = true, maxEntries = 2)
    check scan.truncated
    check scan.entries.len == 2

  test "a cap larger than the tree is not reported as truncation":
    check not scanTree(@[root], true, 1000).truncated

  test "a zero cap cannot look, and says so instead of reporting an empty tree":
    # Reporting nothing would diff into a deletion of every watched file.
    let scan = scanTree(@[root], false, 0)
    check scan.entries.len == 0
    check scan.truncated

  test "truncation keeps the same entries every run":
    # Directory listings arrive in filesystem order; without sorting, *which*
    # entries survive the cap would vary between runs.
    for _ in 0 .. 4:
      check toSeq(scanTree(@[root], true, 2).entries.keys) ==
            @[root / "a.txt", root / "b.txt"]

  test "scanning twice with no changes gives an identical result":
    check toSeq(scanPaths(@[root], true, 1000).keys) ==
          toSeq(scanPaths(@[root], true, 1000).keys)

  test "a directory symlink is recorded but not followed":
    # Otherwise a link planted in a watched directory would quietly widen the
    # scan to a tree nobody configured — and a link to an ancestor would loop.
    createSymlink(root / "sub", root / "link")
    let scan = scanTree(@[root], recursive = true, maxEntries = 1000)
    check scan.entries[root / "link"].kind == fekLink
    check (root / "link" / "deep.txt") notin scan.entries

suite "diffing two snapshots":

  test "a new path is a create":
    let evs = snapshotEvents(tbl(fsnap("/w/a")), tbl(fsnap("/w/a"), fsnap("/w/b")),
                             "h", stamp)
    check evs.len == 1
    check evs[0].action == aFileCreate
    check evs[0].target.path == "/w/b"

  test "a vanished path is a delete":
    let evs = snapshotEvents(tbl(fsnap("/w/a"), fsnap("/w/b")), tbl(fsnap("/w/a")),
                             "h", stamp)
    check evs.len == 1
    check evs[0].action == aFileDelete
    check evs[0].target.path == "/w/b"

  test "an unchanged tree produces nothing":
    let t = tbl(fsnap("/w/a"), fsnap("/w/b", kind = fekDir))
    check snapshotEvents(t, t, "h", stamp).len == 0

  test "a changed size is a modify, and both sizes are recorded":
    let evs = snapshotEvents(tbl(fsnap("/w/a", size = 10)),
                             tbl(fsnap("/w/a", size = 40)), "h", stamp)
    check evs.len == 1
    check evs[0].action == aFileModify
    check evs[0].raw["change"] == "size"
    check evs[0].raw["previous_size"] == "10"
    check evs[0].raw["size"] == "40"

  test "a changed mtime at the same size is still a modify":
    let evs = snapshotEvents(tbl(fsnap("/w/a", mtime = 1000)),
                             tbl(fsnap("/w/a", mtime = 2000)), "h", stamp)
    check evs.len == 1
    check evs[0].raw["change"] == "mtime"

  test "a same-path file swapped for a different inode is a replacement":
    # write-to-temp-then-rename, and also how a file is swapped under a reader.
    let evs = snapshotEvents(tbl(fsnap("/w/a", inode = 1)),
                             tbl(fsnap("/w/a", inode = 2)), "h", stamp)
    check evs.len == 1
    check evs[0].action == aFileModify
    check evs[0].raw["change"] == "replaced"

  test "a path that changed kind is reported as a modify":
    let evs = snapshotEvents(tbl(fsnap("/w/a", kind = fekFile)),
                             tbl(fsnap("/w/a", kind = fekLink)), "h", stamp)
    check evs.len == 1
    check evs[0].raw["change"] == "kind"

  test "a directory's mtime churn is not reported":
    # A directory's mtime moves whenever a child appears. Reporting it would
    # emit a modify of the parent next to every create, burying the create.
    let evs = snapshotEvents(tbl(fsnap("/w/d", mtime = 1, kind = fekDir)),
                             tbl(fsnap("/w/d", mtime = 9, kind = fekDir)),
                             "h", stamp)
    check evs.len == 0

  test "a directory replaced by a different directory is still reported":
    let evs = snapshotEvents(tbl(fsnap("/w/d", inode = 1, kind = fekDir)),
                             tbl(fsnap("/w/d", inode = 2, kind = fekDir)),
                             "h", stamp)
    check evs.len == 1
    check evs[0].action == aFileModify

  test "a path gone and another arrived with the same inode is ONE rename":
    # A delete plus a create reads as two unrelated events to a rule, and
    # "something was deleted, something was created" is not the same claim as
    # "/etc/passwd was replaced".
    let evs = snapshotEvents(tbl(fsnap("/w/a", inode = 42)),
                             tbl(fsnap("/w/b", inode = 42)), "h", stamp)
    check evs.len == 1
    check evs[0].action == aFileRename
    check evs[0].target.path == "/w/a"
    check evs[0].target.newPath == "/w/b"
    check evs[0].raw["rename_source"] == "inode"

  test "without an inode there is nothing to pair on, so both halves are reported":
    let evs = snapshotEvents(tbl(fsnap("/w/a", inode = 0)),
                             tbl(fsnap("/w/b", inode = 0)), "h", stamp)
    check evs.len == 2
    check evs[0].action == aFileDelete
    check evs[1].action == aFileCreate

  test "an ambiguous inode is not paired, because hard links share one":
    # Two names gone and one arrived: guessing which one moved would be worse
    # than reporting the delete and the create separately.
    let evs = snapshotEvents(tbl(fsnap("/w/a", inode = 42), fsnap("/w/b", inode = 42)),
                             tbl(fsnap("/w/c", inode = 42)), "h", stamp)
    check evs.len == 3
    check evs.mapIt(it.action) == @[aFileDelete, aFileDelete, aFileCreate]

  test "a rename is not invented across a change of kind":
    let evs = snapshotEvents(tbl(fsnap("/w/a", inode = 42, kind = fekFile)),
                             tbl(fsnap("/w/b", inode = 42, kind = fekDir)),
                             "h", stamp)
    check evs.len == 2

  test "a rename alongside unrelated churn keeps them apart":
    let evs = snapshotEvents(tbl(fsnap("/w/a", inode = 1), fsnap("/w/x", inode = 2)),
                             tbl(fsnap("/w/b", inode = 1), fsnap("/w/y", inode = 3)),
                             "h", stamp)
    check evs.len == 3
    check evs[0].action == aFileRename # /w/a -> /w/b
    check evs[1].action == aFileDelete # /w/x, inode 2 is gone entirely
    check evs[2].action == aFileCreate # /w/y is a genuinely new inode

  test "output is ordered by path and identical between runs":
    let prev = tbl(fsnap("/w/zz"), fsnap("/w/mm"))
    let cur = tbl(fsnap("/w/aa"), fsnap("/w/mm", size = 99))
    let first = snapshotChanges(prev, cur).paths
    check first == @["/w/aa", "/w/mm", "/w/zz"]
    for _ in 0 .. 4:
      check snapshotChanges(prev, cur).paths == first

  test "events are normalized, stamped and sourced as asked":
    let evs = snapshotEvents(initOrderedTable[string, FileSnapshot](),
                             tbl(fsnap("/w/a")), "web-01", stamp)
    check evs[0].category == ecFile
    check evs[0].host == "web-01"
    check formatTimestamp(evs[0].timestamp) == "2026-08-01T10:15:32.412Z"
    check evs[0].raw["source"] == "file-poll"
    check evs[0].raw["kind"] == "file"

  test "a truncated scan marks every event it produced":
    # So an analyst can tell "nothing else changed" from "Argus stopped looking".
    let empty = initOrderedTable[string, FileSnapshot]()
    let truncated = snapshotEvents(empty, tbl(fsnap("/w/a")), "h", stamp,
                                   truncated = true)
    check truncated[0].raw["scan_truncated"] == "true"
    let complete = snapshotEvents(empty, tbl(fsnap("/w/a")), "h", stamp)
    check "scan_truncated" notin complete[0].raw

suite "choosing a backend":

  test "polling is the answer wherever the kernel offers nothing":
    check chooseBackend(preferKernel = true, kernelSupported = false,
                        recursive = false) == fbPolling

  test "the kernel backend is used when it is there and wanted":
    check chooseBackend(true, true, false) == fbInotify

  test "asking for polling gets polling even on a kernel that supports inotify":
    check chooseBackend(preferKernel = false, kernelSupported = true,
                        recursive = false) == fbPolling

  test "a recursive watch forces polling, because inotify cannot be recursive":
    # Covering a tree with inotify means one watch per directory and losing
    # every event in a subdirectory created between the walk and the watch. A
    # poller that is honestly late beats a watch that is silently incomplete.
    check chooseBackend(true, true, recursive = true) == fbPolling

  test "this build's collector reports a backend it can actually run":
    let c = newFileCollector(@["."])
    when defined(linux):
      check c.backend == fbInotify
    else:
      check c.backend == fbPolling

suite "file collector availability":

  setup:
    let root = createTempDir("argus-file-", "")
    writeFile(root / "a.txt", "one")
  teardown:
    removeDir(root)

  test "an existing, readable path is available":
    check newFileCollector(@[root]).available

  test "a path that does not exist is unavailable, and says which one":
    let c = newFileCollector(@[root, root / "absent"])
    check not c.available
    check "does not exist" in c.unavailableReason()
    check (root / "absent") in c.unavailableReason()

  test "one missing path disables the collector rather than implying coverage":
    # Watching three of four configured paths and starting anyway reports a
    # coverage Argus does not have.
    check newFileCollector(@[root, root / "absent"]).pathProblems().len == 1

  test "no configured paths is unavailable and says what to do about it":
    let c = newFileCollector(@[])
    check not c.available
    check "no paths configured" in c.unavailableReason()

  test "starting an unavailable collector raises rather than collecting nothing":
    expect CollectorError:
      newFileCollector(@[root / "absent"]).start(newEventBus())

  test "the declared privileges name the paths and warn about personal data":
    let privs = newFileCollector(@[root]).privileges()
    check privs.len == 3
    check root in privs[0].what
    check "personal data" in privs[0].why
    check privs[0].optional == false
    check privs[2].optional # inotify is the optional upgrade

  test "describe names the backend and what it misses":
    let d = newFileCollector(@[root], interval = initDuration(milliseconds = 250),
                             preferKernel = false).describe()
    check "250ms" in d
    check "misses" in d
    check "cannot attribute" in d

  test "describe distinguishes a recursive watch from a top-level one":
    check "top level only" in newFileCollector(@[root], preferKernel = false).describe()
    check "recursively" in newFileCollector(@[root], recursive = true).describe()

  test "a collector set reports the file collector's privileges":
    let report = newCollectorSet(newFileCollector(@[root])).privilegeReport()
    check "available" in report
    check root in report

suite "polling a watched directory":

  setup:
    let root = createTempDir("argus-file-", "")
    writeFile(root / "a.txt", "one")
    let b = newEventBus()
    let c = newFileCollector(@[root], host = "web-01", preferKernel = false)
  teardown:
    removeDir(root)

  test "the first poll establishes a baseline and reports no activity":
    # Otherwise every file that already existed would look like it just arrived.
    check c.pollOnce(b) == 0
    check b.pending == 0

  test "a file appearing after the baseline is a create":
    discard c.pollOnce(b)
    writeFile(root / "new.txt", "hello")
    check c.pollOnce(b) == 1
    let evs = b.drain()
    check evs[0].action == aFileCreate
    check evs[0].target.path == root / "new.txt"
    check evs[0].host == "web-01"
    check evs[0].raw["size"] == "5"

  test "appending to a watched file is a modify":
    discard c.pollOnce(b)
    writeFile(root / "a.txt", "one plus more")
    check c.pollOnce(b) == 1
    let evs = b.drain()
    check evs[0].action == aFileModify
    check evs[0].target.path == root / "a.txt"

  test "removing a watched file is a delete":
    discard c.pollOnce(b)
    removeFile(root / "a.txt")
    check c.pollOnce(b) == 1
    check b.drain()[0].action == aFileDelete

  test "renaming a file within the watched directory is one rename event":
    discard c.pollOnce(b)
    moveFile(root / "a.txt", root / "renamed.txt")
    check c.pollOnce(b) == 1
    let evs = b.drain()
    check evs[0].action == aFileRename
    check evs[0].target.path == root / "a.txt"
    check evs[0].target.newPath == root / "renamed.txt"

  test "a new subdirectory is a create":
    discard c.pollOnce(b)
    createDir(root / "sub")
    check c.pollOnce(b) == 1
    let evs = b.drain()
    check evs[0].action == aFileCreate
    check evs[0].raw["kind"] == "dir"

  test "a non-recursive watch does not see inside a subdirectory":
    createDir(root / "sub")
    discard c.pollOnce(b)
    writeFile(root / "sub" / "hidden.txt", "x")
    check c.pollOnce(b) == 0

  test "a recursive watch does":
    createDir(root / "sub")
    let deep = newFileCollector(@[root], recursive = true, preferKernel = false)
    discard deep.pollOnce(b)
    writeFile(root / "sub" / "seen.txt", "x")
    check deep.pollOnce(b) == 1
    check b.drain()[0].target.path == root / "sub" / "seen.txt"

  test "a quiet interval produces nothing":
    discard c.pollOnce(b)
    check c.pollOnce(b) == 0

  test "emitInitial reports what was already there":
    writeFile(root / "b.txt", "two")
    let initial = newFileCollector(@[root], emitInitial = true, host = "h",
                                   preferKernel = false)
    check initial.pollOnce(b) == 2
    for e in b.drain():
      check e.action == aFileCreate

  test "priming explicitly suppresses the initial burst":
    let primed = newFileCollector(@[root], emitInitial = true,
                                  preferKernel = false)
    primed.primeBaseline()
    check primed.pollOnce(b) == 0

  test "a truncated scan is flagged on the collector and on its events":
    let capped = newFileCollector(@[root], maxEntries = 2, preferKernel = false)
    discard capped.pollOnce(b)
    for i in 1 .. 4:
      writeFile(root / ("f" & $i & ".txt"), "x")
    discard capped.pollOnce(b)
    check capped.lastScanTruncated
    let evs = b.drain()
    check evs.len >= 1
    check evs[0].raw["scan_truncated"] == "true"

  test "a full bus drops rather than blocking the scan":
    let tiny = newEventBus(capacity = 1)
    discard c.pollOnce(tiny)
    for i in 1 .. 5:
      writeFile(root / ("f" & $i & ".txt"), "x")
    check c.pollOnce(tiny) == 1
    check tiny.dropped == 4

  test "a watched directory that disappears mid-run does not crash the scan":
    discard c.pollOnce(b)
    removeDir(root)
    discard c.pollOnce(b) # its contents read as deletions, which is the truth
    createDir(root)       # put it back for teardown
    check b.drain().anyIt(it.action == aFileDelete)

suite "running the file collector in its own thread":

  setup:
    let root = createTempDir("argus-file-", "")
    writeFile(root / "a.txt", "one")
  teardown:
    removeDir(root)

  test "a started collector picks up a new file without blocking the caller":
    let b = newEventBus()
    let c = newFileCollector(@[root], host = "web-01", preferKernel = false,
                             interval = initDuration(milliseconds = 20))
    # Prime before starting, so the baseline cannot race with the fixture
    # appearing and quietly absorb it.
    c.primeBaseline()
    c.start(b)
    check c.running

    writeFile(root / "dropped.txt", "payload")
    var events: seq[Event]
    for _ in 0 ..< 200: # up to ~2s, far longer than needed
      events.add b.drain()
      if events.len > 0: break
      sleep(10)
    c.stop()
    check not c.running

    check events.len >= 1
    check events[0].action == aFileCreate
    check events[0].target.path == root / "dropped.txt"

  test "starting twice is a no-op rather than a second thread":
    let c = newFileCollector(@[root], preferKernel = false,
                             interval = initDuration(milliseconds = 20))
    let b = newEventBus()
    c.start(b)
    c.start(b)
    c.stop()
    check not c.running

  test "stopping twice is harmless":
    let c = newFileCollector(@[root], preferKernel = false,
                             interval = initDuration(milliseconds = 20))
    let b = newEventBus()
    c.start(b)
    c.stop()
    c.stop()

  test "stop returns promptly even with a long poll interval":
    # The loop sleeps in slices so shutdown does not wait out a whole interval.
    let c = newFileCollector(@[root], preferKernel = false,
                             interval = initDuration(seconds = 30))
    let b = newEventBus()
    c.start(b)
    let began = getTime()
    c.stop()
    check (getTime() - began).inMilliseconds < 2000
