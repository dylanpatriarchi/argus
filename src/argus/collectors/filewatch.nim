## Argus — the file collector.
##
## Turns changes under a set of configured paths into `file_create`,
## `file_modify`, `file_delete` and `file_rename` events.
##
## **Two backends, one collector.**
##
## - A **directory-scan poller** that works on every platform. It compares
##   consecutive snapshots of the watched tree, exactly the way the process
##   collector compares consecutive snapshots of `/proc`. It needs nothing but
##   read access, and it is what the unit tests drive.
## - **inotify** on Linux, which the kernel pushes rather than Argus pulling.
##   Only the syscalls live behind `when defined(linux)`; the decoding — mask to
##   action, and pairing the two halves of a rename — is pure and is tested on
##   any host.
##
## **What neither backend can tell you.** Nothing here names the process that
## touched the file. An inotify event carries no pid, and a directory scan sees
## only the result. Every event therefore has an actor of `UnknownId` and
## `raw.attribution = "none"` rather than a plausible guess; correlating a file
## event with a process is the rule engine's job (milestone 6), on shared
## fields like the timestamp, and it can only do that honestly if the collector
## refuses to invent an actor here.
##
## **What polling misses.** A file created and deleted between two scans is
## never seen, and a file written twice within one scan interval is one modify
## rather than two. Worse, a modification that changes neither the size nor the
## recorded mtime — a same-length overwrite on a filesystem with coarse
## timestamps — is invisible to a scan. Argus does not hash file contents to
## close that gap: hashing every watched file on every interval would cost more
## than the telemetry is worth, and saying so is better than pretending.
##
## **What inotify misses.** inotify watches are **not recursive**. Adding a
## watch on a directory reports events for its immediate children and nothing
## deeper, and there is no kernel flag that changes this. Watching a tree means
## adding one watch per directory and racing the creation of new ones — a real
## limitation, not an oversight, and the reason `newFileCollector(recursive =
## true)` selects the polling backend even on Linux. The kernel queue can also
## overflow under load; when it does, the loss is counted and reported rather
## than hidden.
##
## Read-only throughout. Argus stats and lists the paths it is given, opens
## nothing for writing, and never moves or removes a watched file.

import std/[os, times, tables, algorithm, options, strutils, atomics]
import ../[types, bus, collector]

# ---------------------------------------------------------------------------
# Snapshots of the filesystem
# ---------------------------------------------------------------------------

type
  FileEntryKind* = enum ## What kind of thing an entry is, coarsely.
                        ## A symlink is its own kind rather than being resolved
                        ## to what it points at — see `snapshotOf`.
    fekFile = "file"
    fekDir  = "dir"
    fekLink = "link"

  FileSnapshot* = object
    ## What Argus knows about one path at one moment.
    ##
    ## `inode` is 0 when the platform did not supply one; the diff treats that
    ## as "no identity" and declines to pair renames with it rather than
    ## pairing them wrongly.
    path*: string
    size*: int64
    mtime*: times.Time
    inode*: uint64
    kind*: FileEntryKind

  FileScan* = object
    ## The result of one walk of the configured paths.
    entries*: OrderedTable[string, FileSnapshot]
    truncated*: bool     ## the entry cap was hit, so this scan is incomplete
    missing*: seq[string] ## configured roots that were not there when we looked

  FileChange* = object
    ## One decoded change, before it becomes an `Event`.
    ##
    ## Both backends produce these, so normalization happens in exactly one
    ## place and a rule cannot tell which backend observed the change except by
    ## reading `raw.source` — which is the point.
    action*: EventAction
    path*: string
    newPath*: string ## rename destination; empty otherwise
    extra*: Table[string, string]

const
  PollSource* = "file-poll"
  InotifySource* = "inotify"

func entryKind*(kind: PathComponent): FileEntryKind =
  ## Collapse `os`'s path component kinds into the four Argus reports.
  case kind
  of pcFile: fekFile
  of pcDir: fekDir
  of pcLinkToFile, pcLinkToDir: fekLink

func fileChange*(action: EventAction; path: string; newPath = "";
                 extra: Table[string, string] = initTable[string, string]()): FileChange =
  FileChange(action: action, path: path, newPath: newPath, extra: extra)

proc snapshotOf*(path: string): Option[FileSnapshot] =
  ## Stat one path. `none` when it is gone or unreadable — both of which happen
  ## routinely during a scan and neither of which is an error.
  ##
  ## Symlinks are **not** followed: Argus records the link itself, so that
  ## repointing a symlink is visible as a change to the link rather than
  ## silently reported as a change to whatever it now aims at.
  try:
    let info = getFileInfo(path, followSymlink = false)
    some(FileSnapshot(path: path, size: int64(info.size),
                      mtime: info.lastWriteTime,
                      inode: uint64(info.id.file),
                      kind: entryKind(info.kind)))
  except CatchableError:
    none(FileSnapshot)

proc scanTree*(roots: seq[string]; recursive: bool; maxEntries: int): FileScan =
  ## Walk the configured roots and snapshot what is there.
  ##
  ## Three deliberate properties:
  ##
  ## - **Bounded.** `maxEntries` caps the result. Watching `/` must degrade into
  ##   an honestly-truncated scan rather than into an out-of-memory kill; a
  ##   monitor that takes down the host it was watching has done more harm than
  ##   the events it missed. The cap is reported, never silently applied.
  ## - **Deterministic.** Directory listings arrive in filesystem order, which
  ##   differs between runs and between machines, so each directory's entries
  ##   are sorted before use. That matters most exactly when the cap is hit:
  ##   otherwise *which* entries survive truncation would vary run to run.
  ## - **Breadth-first**, so a truncated scan keeps the shallow entries, which
  ##   are the ones a watch on a directory was most likely asking about.
  ##
  ## Directory symlinks are never traversed. That rules out symlink loops
  ## without a visited set, and stops a link inside a watched directory from
  ## quietly widening the scan to a tree the operator did not configure.
  result.entries = initOrderedTable[string, FileSnapshot]()
  if maxEntries <= 0:
    # A zero budget cannot even look. Report it as truncated rather than as an
    # empty tree, which would diff into a delete for everything.
    result.truncated = roots.len > 0
    return

  var dirs: seq[string]
  for root in roots:
    let snap = snapshotOf(root)
    if snap.isNone:
      result.missing.add root
      continue
    if snap.get.kind == fekDir:
      # The watched directory itself is traversed but not recorded: its own
      # mtime changes every time a child appears, which would report a modify
      # of the directory alongside every create.
      dirs.add root
    else:
      if result.entries.len >= maxEntries:
        result.truncated = true
        return
      result.entries[root] = snap.get

  var i = 0
  while i < dirs.len:
    let dir = dirs[i]
    inc i
    if result.entries.len >= maxEntries:
      # Conservative: there may be nothing left to read here, but claiming a
      # complete scan we did not finish is the failure that matters.
      result.truncated = true
      return
    var names: seq[string]
    try:
      for entry in walkDir(dir, relative = true, checkDir = true):
        names.add entry.path
    except CatchableError:
      # Unreadable or vanished mid-scan. Its entries are simply absent, which
      # the diff reads as deletions — the same conclusion a real deletion draws,
      # and the reason `available` checks readability up front.
      continue
    names.sort()
    for name in names:
      let child = dir / name
      let cs = snapshotOf(child)
      if cs.isNone:
        continue
      if result.entries.len >= maxEntries:
        result.truncated = true
        return
      result.entries[child] = cs.get
      if recursive and cs.get.kind == fekDir:
        dirs.add child

proc scanPaths*(roots: seq[string]; recursive: bool;
                maxEntries: int): OrderedTable[string, FileSnapshot] =
  ## The entries of `scanTree`, for callers that do not need to know whether
  ## the scan was complete. Prefer `scanTree` in the collector itself: dropping
  ## the truncation flag is exactly how silent loss gets introduced.
  scanTree(roots, recursive, maxEntries).entries

# ---------------------------------------------------------------------------
# Diffing two snapshots — pure, and where the polling backend's value lives
# ---------------------------------------------------------------------------

func renamePairs*(prev, cur: OrderedTable[string, FileSnapshot]):
    seq[tuple[old, new: string]] =
  ## Paths that disappeared and reappeared under a new name with the same
  ## inode, oldest path first.
  ##
  ## Why bother: a rename reported as an unrelated delete plus an unrelated
  ## create is two events that no rule can join back together. "`/etc/passwd`
  ## was replaced" and "something was deleted, something was created" are not
  ## the same claim, and only the first is actionable. One `file_rename`
  ## carrying both paths keeps the fact intact.
  ##
  ## Pairing is refused unless the inode occurs exactly once on each side. Hard
  ## links give one inode several names, and guessing which of them moved would
  ## be worse than reporting the delete and the create separately. An inode
  ## recycled by the filesystem within a single interval can still produce a
  ## false pair; that is inherent to identifying files by inode and is why the
  ## event records `raw.rename_source`.
  var goneByInode = initTable[uint64, seq[string]]()
  var newByInode = initTable[uint64, seq[string]]()
  var gone: seq[string]
  for path, snap in prev:
    if not cur.hasKey(path):
      gone.add path
      if snap.inode != 0:
        goneByInode.mgetOrPut(snap.inode, @[]).add path
  for path, snap in cur:
    if not prev.hasKey(path) and snap.inode != 0:
      newByInode.mgetOrPut(snap.inode, @[]).add path
  gone.sort()
  for path in gone:
    let inode = prev[path].inode
    if inode == 0 or not newByInode.hasKey(inode):
      continue
    if goneByInode.getOrDefault(inode, @[]).len != 1 or
       newByInode[inode].len != 1:
      continue
    let dest = newByInode[inode][0]
    if prev[path].kind != cur[dest].kind:
      continue
    result.add (old: path, new: dest)

func modification(before, after: FileSnapshot): tuple[changed: bool, why: string] =
  ## Whether one entry differs from itself a scan later, and what said so.
  ##
  ## Directories are compared on identity only. A directory's mtime moves
  ## whenever any child is added or removed, so reporting it would emit a
  ## modify of the parent next to every single create — noise that buries the
  ## event that actually mattered.
  if before.kind != after.kind:
    (true, "kind")
  elif before.kind == fekDir:
    (before.inode != after.inode and before.inode != 0 and after.inode != 0,
     "replaced")
  elif before.inode != after.inode and before.inode != 0 and after.inode != 0:
    # Same name, different file: the atomic write-to-temp-then-rename pattern,
    # and also how a file gets swapped underneath a reader.
    (true, "replaced")
  elif before.size != after.size:
    (true, "size")
  elif before.mtime != after.mtime:
    (true, "mtime")
  else:
    (false, "")

proc describeEntry(snap: FileSnapshot): Table[string, string] =
  result = {"kind": $snap.kind}.toTable
  if snap.kind != fekDir:
    result["size"] = $snap.size
    result["mtime"] = formatTimestamp(snap.mtime)

proc snapshotChanges*(prev, cur: OrderedTable[string, FileSnapshot]): seq[FileChange] =
  ## The changes implied by moving from one snapshot to the next, ordered by
  ## path so that two runs over the same pair of snapshots produce byte-for-byte
  ## the same output. Replay tests depend on that; so does anyone diffing two
  ## alert logs.
  let pairs = renamePairs(prev, cur)
  var renamedFrom = initTable[string, string]() ## old -> new
  var renamedTo = initTable[string, string]()   ## new -> old
  for p in pairs:
    renamedFrom[p.old] = p.new
    renamedTo[p.new] = p.old

  var paths: seq[string]
  for path in prev.keys:
    paths.add path
  for path in cur.keys:
    if not prev.hasKey(path):
      paths.add path
  paths.sort()

  for path in paths:
    if renamedTo.hasKey(path):
      continue # already reported, at its old path, as a rename
    if renamedFrom.hasKey(path):
      let dest = renamedFrom[path]
      var extra = describeEntry(cur[dest])
      extra["rename_source"] = "inode"
      result.add fileChange(aFileRename, path, dest, extra)
    elif prev.hasKey(path) and cur.hasKey(path):
      let (changed, why) = modification(prev[path], cur[path])
      if changed:
        var extra = describeEntry(cur[path])
        extra["change"] = why
        if prev[path].kind != fekDir:
          extra["previous_size"] = $prev[path].size
        result.add fileChange(aFileModify, path, "", extra)
    elif cur.hasKey(path):
      result.add fileChange(aFileCreate, path, "", describeEntry(cur[path]))
    else:
      result.add fileChange(aFileDelete, path, "", describeEntry(prev[path]))

proc toEvent*(ch: FileChange; host: string; stamp: times.Time;
              source: string): Event =
  ## Normalize one change.
  ##
  ## The actor is left entirely unknown on purpose — see the module doc. A
  ## `pid: 0` here would be read by a rule as "the kernel did it".
  var raw = ch.extra
  raw["source"] = source
  raw["attribution"] = "none"
  initEvent(action = ch.action,
            actor = initActor(pid = UnknownId),
            target = fileTarget(ch.path, ch.newPath),
            host = host, timestamp = stamp, raw = raw)

proc toEvents*(changes: seq[FileChange]; host: string; stamp: times.Time;
               source: string): seq[Event] =
  for ch in changes:
    result.add toEvent(ch, host, stamp, source)

proc snapshotEvents*(prev, cur: OrderedTable[string, FileSnapshot];
                     host: string; stamp: times.Time;
                     truncated = false): seq[Event] =
  ## The events implied by moving from one snapshot to the next.
  ##
  ## `truncated` marks every event of an incomplete scan with
  ## `raw.scan_truncated`, so an analyst reading the output can tell "nothing
  ## else changed" from "Argus stopped looking".
  for ch in snapshotChanges(prev, cur):
    var c = ch
    if truncated:
      c.extra["scan_truncated"] = "true"
    result.add toEvent(c, host, stamp, PollSource)

# ---------------------------------------------------------------------------
# inotify decoding — pure, so it is tested everywhere and not only on Linux
# ---------------------------------------------------------------------------

const
  # Declared here rather than imported from `std/inotify`, which is Linux-only
  # and therefore cannot be imported at module scope on a portable module. The
  # values are ABI, fixed since Linux 2.6.13.
  IN_ACCESS*        = 0x00000001'u32 ## file was read
  IN_MODIFY*        = 0x00000002'u32 ## contents were written
  IN_ATTRIB*        = 0x00000004'u32 ## metadata changed (mode, owner, xattrs)
  IN_CLOSE_WRITE*   = 0x00000008'u32 ## a writable handle was closed
  IN_CLOSE_NOWRITE* = 0x00000010'u32 ## a read-only handle was closed
  IN_OPEN*          = 0x00000020'u32
  IN_MOVED_FROM*    = 0x00000040'u32 ## rename source, carries a cookie
  IN_MOVED_TO*      = 0x00000080'u32 ## rename destination, same cookie
  IN_CREATE*        = 0x00000100'u32
  IN_DELETE*        = 0x00000200'u32
  IN_DELETE_SELF*   = 0x00000400'u32 ## the watched path itself went away
  IN_MOVE_SELF*     = 0x00000800'u32 ## the watched path itself was renamed
  IN_UNMOUNT*       = 0x00002000'u32
  IN_Q_OVERFLOW*    = 0x00004000'u32 ## the kernel queue overflowed: events lost
  IN_IGNORED*       = 0x00008000'u32 ## watch removed, by us or by the kernel
  IN_EXCL_UNLINK*   = 0x04000000'u32
  IN_ISDIR*         = 0x40000000'u32 ## ORed into any event about a directory

const WatchMask* = IN_CREATE or IN_DELETE or IN_DELETE_SELF or
                   IN_CLOSE_WRITE or IN_MODIFY or IN_ATTRIB or
                   IN_MOVED_FROM or IN_MOVED_TO or IN_MOVE_SELF or
                   IN_EXCL_UNLINK
  ## What Argus asks the kernel for. `IN_ACCESS` and `IN_OPEN` are deliberately
  ## absent: reads are not changes, and subscribing to them turns a busy machine
  ## into a firehose that overflows the queue and costs the events that matter.

const MaskBitNames = [
  (IN_ACCESS, "IN_ACCESS"), (IN_MODIFY, "IN_MODIFY"), (IN_ATTRIB, "IN_ATTRIB"),
  (IN_CLOSE_WRITE, "IN_CLOSE_WRITE"), (IN_CLOSE_NOWRITE, "IN_CLOSE_NOWRITE"),
  (IN_OPEN, "IN_OPEN"), (IN_MOVED_FROM, "IN_MOVED_FROM"),
  (IN_MOVED_TO, "IN_MOVED_TO"), (IN_CREATE, "IN_CREATE"),
  (IN_DELETE, "IN_DELETE"), (IN_DELETE_SELF, "IN_DELETE_SELF"),
  (IN_MOVE_SELF, "IN_MOVE_SELF"), (IN_UNMOUNT, "IN_UNMOUNT"),
  (IN_Q_OVERFLOW, "IN_Q_OVERFLOW"), (IN_IGNORED, "IN_IGNORED"),
  (IN_ISDIR, "IN_ISDIR")]

func maskNames*(mask: uint32): string =
  ## Render a mask as its bit names, for `raw.inotify_mask`. Recorded verbatim
  ## so that an event Argus decoded oddly can still be understood after the
  ## fact — the normalized action alone would hide the mistake.
  var names: seq[string]
  for (bit, name) in MaskBitNames:
    if (mask and bit) != 0:
      names.add name
  if names.len == 0: "0x" & toHex(mask) else: names.join("|")

func maskToAction*(mask: uint32): Option[EventAction] =
  ## Map an inotify mask onto a normalized action, or `none` for the masks that
  ## do not describe a change.
  ##
  ## Bits are tested most-specific first, because a mask can carry more than
  ## one: a move is a move even when the kernel also flags it as a directory,
  ## and reporting it as the create or delete it superficially resembles would
  ## discard the half that makes it a move.
  ##
  ## Choices worth stating:
  ##
  ## - `IN_CLOSE_WRITE` **and** `IN_MODIFY` both become `file_modify`. Argus
  ##   subscribes to both, so a large write produces several modifies followed
  ##   by one on close; that is a faithful account of what happened, and
  ##   collapsing it would need state the decoder deliberately does not keep.
  ## - `IN_ATTRIB` becomes `file_modify` too. The schema has no metadata action,
  ##   and dropping the event would lose `chmod u+s` — one of the clearest
  ##   persistence signals a file watcher can see. `raw.inotify_mask` preserves
  ##   which it really was.
  ## - Reads (`IN_ACCESS`, `IN_OPEN`, `IN_CLOSE_NOWRITE`) and the kernel's
  ##   control messages (`IN_IGNORED`, `IN_UNMOUNT`, `IN_Q_OVERFLOW`) map to
  ##   `none`. They are not file changes; overflow in particular is loss to be
  ##   counted, not an event to be emitted.
  if (mask and (IN_MOVED_FROM or IN_MOVED_TO or IN_MOVE_SELF)) != 0:
    some(aFileRename)
  elif (mask and IN_CREATE) != 0:
    some(aFileCreate)
  elif (mask and (IN_DELETE or IN_DELETE_SELF)) != 0:
    some(aFileDelete)
  elif (mask and (IN_CLOSE_WRITE or IN_MODIFY or IN_ATTRIB)) != 0:
    some(aFileModify)
  else:
    none(EventAction)

type
  InotifyRecord* = object
    ## One inotify event, with the watch's directory already joined onto the
    ## name the kernel reported, and stamped with when Argus read it.
    mask*: uint32
    cookie*: uint32
    path*: string
    at*: times.Time

  PendingMove* = object
    cookie*: uint32
    path*: string
    isDir*: bool
    at*: times.Time

  RenameTracker* = ref object
    ## Pairs the two halves of a rename.
    ##
    ## The kernel reports `mv a b` as `IN_MOVED_FROM(a)` and `IN_MOVED_TO(b)`
    ## sharing a cookie. They are separate events, usually in the same read but
    ## not guaranteed to be, so the source has to be held briefly.
    window*: Duration
    maxPending*: int
    pending: OrderedTable[uint32, PendingMove]

const
  DefaultRenameWindow* = initDuration(milliseconds = 500)
  DefaultMaxPending* = 1024

proc newRenameTracker*(window = DefaultRenameWindow;
                       maxPending = DefaultMaxPending): RenameTracker =
  RenameTracker(window: window, maxPending: maxPending,
                pending: initOrderedTable[uint32, PendingMove]())

proc pendingCount*(t: RenameTracker): int =
  ## How many move sources are waiting for a partner. Bounded by `maxPending`.
  t.pending.len

func recordExtra(rec: InotifyRecord): Table[string, string] =
  result = {"inotify_mask": maskNames(rec.mask),
            "kind": (if (rec.mask and IN_ISDIR) != 0: "dir" else: "file")}.toTable

func expiredChange(pm: PendingMove; reason: string): FileChange =
  ## An unpaired move source, reported for what it is from where Argus stands.
  var extra = {"kind": (if pm.isDir: "dir" else: "file"),
               "inotify_mask": "IN_MOVED_FROM",
               "unpaired": reason}.toTable
  fileChange(aFileDelete, pm.path, "", extra)

proc expire*(t: RenameTracker; now: times.Time): seq[FileChange] =
  ## Turn move sources that never found a partner into plain deletions.
  ##
  ## This is not a cleanup detail, it is the correctness case. A file moved
  ## *out* of the watched set — `mv /etc/watched/x /tmp/x` — produces an
  ## `IN_MOVED_FROM` whose `IN_MOVED_TO` is delivered to a watch that does not
  ## exist. Waiting for it forever would both grow the table without bound and,
  ## far worse, silently drop the one fact Argus did observe: the file is no
  ## longer where it was. From inside the watched set that is indistinguishable
  ## from a deletion, so that is what it is reported as, with `raw.unpaired`
  ## recording that Argus inferred it rather than saw it.
  var due: seq[uint32]
  for cookie, pm in t.pending:
    if now - pm.at > t.window:
      due.add cookie
  for cookie in due: # OrderedTable preserves arrival order, so this is stable
    result.add expiredChange(t.pending[cookie], "window elapsed")
    t.pending.del(cookie)

proc feed*(t: RenameTracker; rec: InotifyRecord): seq[FileChange] =
  ## Decode one record, pairing moves as they complete.
  ##
  ## A move source returns nothing yet: its partner is usually the very next
  ## record, and emitting a delete now would have to be retracted. `expire`
  ## resolves the ones that never pair.
  let isDir = (rec.mask and IN_ISDIR) != 0

  if (rec.mask and IN_MOVED_FROM) != 0:
    if rec.cookie == 0:
      # Every real IN_MOVED_FROM carries a non-zero cookie. Without one there
      # is nothing to pair on, and holding it would strand it in the table.
      return @[expiredChange(PendingMove(path: rec.path, isDir: isDir),
                             "no cookie")]
    if t.pending.len >= t.maxPending and not t.pending.hasKey(rec.cookie):
      # Bounded, like everything else that buffers here. Evict the oldest as
      # the delete it will almost certainly turn out to be.
      var oldest: uint32
      var found = false
      for cookie, pm in t.pending:
        oldest = cookie
        result.add expiredChange(pm, "tracker full")
        found = true
        break
      if found:
        t.pending.del(oldest)
    t.pending[rec.cookie] = PendingMove(cookie: rec.cookie, path: rec.path,
                                        isDir: isDir, at: rec.at)
    return

  if (rec.mask and IN_MOVED_TO) != 0:
    if rec.cookie != 0 and t.pending.hasKey(rec.cookie):
      let src = t.pending[rec.cookie]
      t.pending.del(rec.cookie)
      if rec.at - src.at <= t.window:
        var extra = recordExtra(rec)
        extra["rename_source"] = "cookie"
        return @[fileChange(aFileRename, src.path, rec.path, extra)]
      # Older than the window. Cookies are recycled by the kernel, so a stale
      # match is more likely a coincidence than a slow rename; report the two
      # halves separately rather than assert a link Argus cannot stand behind.
      var created = recordExtra(rec)
      created["unpaired"] = "cookie older than window"
      return @[expiredChange(src, "window elapsed"),
               fileChange(aFileCreate, rec.path, "", created)]
    # No source: the file was moved *in* from outside the watched set. From
    # here it simply appeared, which is a creation.
    var extra = recordExtra(rec)
    extra["unpaired"] = "moved in from outside the watched paths"
    return @[fileChange(aFileCreate, rec.path, "", extra)]

  let action = maskToAction(rec.mask)
  if action.isSome:
    result.add fileChange(action.get, rec.path, "", recordExtra(rec))

# ---------------------------------------------------------------------------
# Backend selection
# ---------------------------------------------------------------------------

type FileBackend* = enum
  fbPolling = "polling"
  fbInotify = "inotify"

const KernelWatchSupported* = defined(linux)
  ## Whether this build has a kernel notification backend at all.

func chooseBackend*(preferKernel, kernelSupported, recursive: bool): FileBackend =
  ## Which backend a given configuration gets.
  ##
  ## A recursive watch selects polling **even on Linux**. inotify watches only
  ## the immediate children of a directory; covering a tree means walking it,
  ## adding a watch per directory, and losing every event in a subdirectory
  ## created between the walk and the watch. A poller that is honestly a little
  ## late beats a kernel watch that is silently incomplete.
  if preferKernel and kernelSupported and not recursive: fbInotify else: fbPolling

# ---------------------------------------------------------------------------
# The collector
# ---------------------------------------------------------------------------

type
  FileCollector* = ref object of Collector
    paths*: seq[string]     ## what to watch
    recursive*: bool        ## descend into subdirectories (polling only)
    interval*: Duration     ## time between scans, polling backend
    maxEntries*: int        ## cap on one scan's size
    backend*: FileBackend
    emitInitial*: bool      ## emit a create for everything already present
    lastScanTruncated*: bool ## whether the most recent scan hit `maxEntries`
    host: string
    previous: OrderedTable[string, FileSnapshot]
    primed: bool ## whether `previous` is a real baseline rather than "no scan yet"
    tracker: RenameTracker
    busRef: EventBus ## held so the bus cannot be freed while the thread uses it
    stopFlag: Atomic[bool]
    thread: Thread[tuple[collector: pointer, bus: pointer]]
    threaded: bool
    when defined(linux):
      inFd: cint
      watches: Table[cint, string] ## watch descriptor -> directory
      overflows: int               ## kernel queue overflows seen

const
  DefaultFileInterval* = initDuration(milliseconds = 1000)
  DefaultMaxEntries* = 20_000
    ## Enough for a configuration directory or a web root; far short of `/`,
    ## which is the point.
  StopCheckSlice = 50 ## ms between stop-flag checks while sleeping

proc newFileCollector*(paths: seq[string]; recursive = false;
                       interval = DefaultFileInterval; host = "";
                       maxEntries = DefaultMaxEntries; emitInitial = false;
                       preferKernel = true;
                       renameWindow = DefaultRenameWindow): FileCollector =
  ## Create a file collector over `paths`.
  ##
  ## `emitInitial` is off by default for the same reason it is on the process
  ## collector: a create event for every file that was already there is a
  ## directory listing, not telemetry, and it buries the first real change.
  result = FileCollector(
    name: "file", paths: paths, recursive: recursive, interval: interval,
    maxEntries: maxEntries, emitInitial: emitInitial,
    backend: chooseBackend(preferKernel, KernelWatchSupported, recursive),
    host: if host.len > 0: host else: defaultHost(),
    previous: initOrderedTable[string, FileSnapshot](),
    tracker: newRenameTracker(renameWindow))

proc isReadable(path: string): bool =
  ## Whether Argus can actually read a watched path, rather than merely see
  ## that it exists. A directory it cannot list is a watch that would report
  ## nothing while looking healthy.
  try:
    if dirExists(path):
      for entry in walkDir(path, relative = true, checkDir = true):
        discard entry
        break
    else:
      let f = open(path, fmRead)
      f.close()
    true
  except CatchableError:
    false

proc pathProblems*(c: FileCollector): seq[string] =
  ## Every configured path Argus cannot watch, and why. Public because it is
  ## the actionable half of `unavailableReason`.
  for p in c.paths:
    if not (fileExists(p) or dirExists(p) or symlinkExists(p)):
      result.add p & " (does not exist)"
    elif not isReadable(p):
      result.add p & " (not readable by this process)"

method available*(c: FileCollector): bool =
  ## Available only when **every** configured path can be watched.
  ##
  ## Watching three of four configured paths and starting anyway would report
  ## coverage Argus does not have, and the gap would only ever be noticed by
  ## the attack that used it. A missing path is a configuration error, and
  ## `argus doctor` says which one.
  c.paths.len > 0 and c.pathProblems().len == 0

method unavailableReason*(c: FileCollector): string =
  if c.paths.len == 0:
    "no paths configured; the file collector watches only what it is told to"
  else:
    "cannot watch: " & c.pathProblems().join("; ")

method privileges*(c: FileCollector): seq[Privilege] =
  @[
    privilege("read access to " & c.paths.join(", "),
              "observe creations, modifications, deletions and renames under " &
              "the watched paths. File paths routinely carry personal data — " &
              "home directories, mail spools, document names — and every path " &
              "Argus sees ends up in an alert, so configure the narrowest set " &
              "that answers your question rather than the widest one you can read"),
    privilege("execute (search) permission on each watched directory",
              "list the directory to see what changed; without it the watch " &
              "silently reports nothing at all"),
    privilege("an inotify instance and one watch per path (fs.inotify.max_user_watches)",
              "receive changes from the kernel as they happen instead of " &
              "polling; without it Argus falls back to directory scans and " &
              "misses anything that starts and finishes inside one interval",
              optional = true),
  ]

method describe*(c: FileCollector): string =
  let scope = if c.recursive: "recursively" else: "top level only"
  case c.backend
  of fbPolling:
    "file — scans " & $c.paths.len & " path(s) (" & scope & ") every " &
      $c.interval.inMilliseconds & "ms; misses changes that start and finish " &
      "within one interval, and same-size rewrites with an unchanged mtime; " &
      "cannot attribute a change to a process"
  of fbInotify:
    "file — inotify on " & $c.paths.len & " path(s); watches are not " &
      "recursive, so only immediate children are seen, and the kernel queue " &
      "can overflow under load; cannot attribute a change to a process"

proc pollOnce*(c: FileCollector; b: EventBus): int {.discardable.} =
  ## Take one scan and publish whatever changed. Returns the number of events
  ## published — which is not the number produced, because a full bus drops.
  ##
  ## Public because it is how the tests drive the collector, and how a
  ## single-threaded embedder can drive it with no thread at all. It always
  ## runs the polling backend: on a host using inotify, `start` reads the
  ## kernel instead and never calls this.
  let scan = scanTree(c.paths, c.recursive, c.maxEntries)
  c.lastScanTruncated = scan.truncated
  let stamp = getTime()
  var published = 0
  if not c.primed:
    # The first scan is a baseline, not a burst of activity. Tracked with a
    # flag rather than by testing whether `previous` is empty, so an empty
    # directory is not mistaken for "no scan yet".
    c.primed = true
    if not c.emitInitial:
      c.previous = scan.entries
      return 0
  for ev in snapshotEvents(c.previous, scan.entries, c.host, stamp,
                           scan.truncated):
    if b.publish(ev):
      inc published
  c.previous = scan.entries
  published

proc primeBaseline*(c: FileCollector) =
  ## Record what is currently there without emitting anything.
  let scan = scanTree(c.paths, c.recursive, c.maxEntries)
  c.lastScanTruncated = scan.truncated
  c.previous = scan.entries
  c.primed = true

proc pollLoop(args: tuple[collector: pointer, bus: pointer]) {.thread.} =
  {.cast(gcsafe).}:
    # Both must be cursors: the casts do not touch the refcount, so an owning
    # binding would be decremented when this scope ends and free objects the
    # main thread still holds. See the note in bus.nim.
    let c {.cursor.} = cast[FileCollector](args.collector)
    let b {.cursor.} = fromHandle(args.bus)
    if not c.primed and not c.emitInitial:
      # Baseline immediately rather than one interval in, so a change during
      # the first interval is still a change. An explicit `primeBaseline` wins,
      # otherwise anything between it and `start` would be absorbed into a
      # second baseline and lost.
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
        # A scan can fail transiently — a watched directory can be replaced
        # under us. Losing one scan is not a reason to stop collecting.
        discard

# ---------------------------------------------------------------------------
# inotify: the only part that is Linux-specific
# ---------------------------------------------------------------------------

when defined(linux):
  # Imported here, not at module scope: `std/inotify` exists only on Linux.
  # Only the syscalls are taken from it — the constants above are Argus's own
  # so that the decoder can be tested on a host that has no inotify at all.
  from std/inotify import InotifyEvent, inotify_init1, inotify_add_watch,
                          inotify_rm_watch
  from std/posix import read, close

  const
    InNonBlock = 0o4000.cint    ## O_NONBLOCK
    InCloExec = 0o2000000.cint  ## O_CLOEXEC — do not leak the fd across exec
    ReadBufSize = 64 * 1024
      ## One read should drain a burst; a rename's two halves arriving in the
      ## same read is what keeps the tracker's window from ever mattering.

  proc openWatches(c: FileCollector) =
    ## Open the inotify instance and register one watch per configured path.
    ##
    ## Non-blocking, so the reader can check the stop flag between reads
    ## instead of parking in the kernel until the next file event — which on a
    ## quiet directory could be never.
    c.inFd = inotify_init1(InNonBlock or InCloExec)
    if c.inFd < 0:
      raise newException(CollectorError,
        c.name & ": inotify_init1 failed (fs.inotify.max_user_instances?)")
    c.watches = initTable[cint, string]()
    var failed: seq[string]
    for p in c.paths:
      let wd = inotify_add_watch(c.inFd, p.cstring, WatchMask)
      if wd < 0:
        failed.add p
      else:
        c.watches[wd] = p
    if c.watches.len == 0:
      discard close(c.inFd)
      c.inFd = -1
      raise newException(CollectorError,
        c.name & ": could not watch any of " & failed.join(", ") &
        " (fs.inotify.max_user_watches, or permission)")

  proc closeWatches(c: FileCollector) =
    if c.inFd >= 0:
      for wd in c.watches.keys:
        discard inotify_rm_watch(c.inFd, wd)
      discard close(c.inFd)
      c.inFd = -1
    c.watches.clear()

  proc watchLoop(args: tuple[collector: pointer, bus: pointer]) {.thread.} =
    {.cast(gcsafe).}:
      # Cursors, for the reason given in bus.nim.
      let c {.cursor.} = cast[FileCollector](args.collector)
      let b {.cursor.} = fromHandle(args.bus)
      var buf = newSeq[byte](ReadBufSize)
      while not c.stopFlag.load():
        let n = read(c.inFd, addr buf[0], ReadBufSize)
        if n <= 0:
          # EAGAIN on a non-blocking fd just means nothing happened. Any other
          # error is not recoverable by re-reading either, so both are handled
          # the same way: expire what is pending and wait a slice.
          let now = getTime()
          for ev in toEvents(c.tracker.expire(now), c.host, now, InotifySource):
            discard b.publish(ev)
          sleep(StopCheckSlice)
          continue
        let now = getTime()
        var off = 0
        while off + sizeof(InotifyEvent) <= n:
          let ie = cast[ptr InotifyEvent](addr buf[off])
          let nameLen = int(ie.len)
          var name = ""
          if nameLen > 0:
            # The kernel NUL-terminates and pads the name to an alignment
            # boundary, so `len` is not the string length.
            name = $cast[cstring](addr ie.name[0])
          off += sizeof(InotifyEvent) + nameLen
          if (ie.mask and IN_Q_OVERFLOW) != 0:
            # The kernel dropped events. Count it — unreported loss is the one
            # outcome this project does not accept.
            inc c.overflows
            continue
          let dir = c.watches.getOrDefault(ie.wd.cint, "")
          if dir.len == 0:
            continue
          let full = if name.len > 0: dir / name else: dir
          let rec = InotifyRecord(mask: ie.mask, cookie: ie.cookie,
                                  path: full, at: now)
          for ev in toEvents(c.tracker.feed(rec), c.host, now, InotifySource):
            discard b.publish(ev)
        for ev in toEvents(c.tracker.expire(now), c.host, now, InotifySource):
          discard b.publish(ev)

  proc queueOverflows*(c: FileCollector): int =
    ## How many times the kernel queue overflowed. Every overflow is an unknown
    ## number of events Argus never saw; report it.
    c.overflows

method start*(c: FileCollector; b: EventBus) =
  if c.running:
    return
  if not c.available:
    raise newException(CollectorError, c.name & ": " & c.unavailableReason())
  c.stopFlag.store(false)
  c.busRef = b # keeps the bus alive for the thread, which only holds a cursor
  case c.backend
  of fbInotify:
    when defined(linux):
      c.openWatches()
      c.running = true
      c.threaded = true
      createThread(c.thread, watchLoop, (cast[pointer](c), b.handle))
    else:
      # Unreachable: `chooseBackend` cannot pick inotify without it. Raising
      # rather than quietly polling keeps a future porting mistake loud.
      raise newException(CollectorError,
        c.name & ": inotify backend selected on a host without inotify")
  of fbPolling:
    c.running = true
    c.threaded = true
    createThread(c.thread, pollLoop, (cast[pointer](c), b.handle))

method stop*(c: FileCollector) =
  if not c.running:
    return
  c.stopFlag.store(true)
  if c.threaded:
    joinThread(c.thread)
    c.threaded = false
  when defined(linux):
    c.closeWatches()
  c.busRef = nil
  c.running = false
