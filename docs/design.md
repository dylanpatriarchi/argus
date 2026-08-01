# Argus — design

> **Educational project.** Argus is a teaching implementation of endpoint
> detection. It is read-only and defensive by construction. Nothing in this
> document describes, or leaves room for, injection, tampering, evasion or any
> other offensive capability — those are explicitly out of scope forever.

This document is the contract the rest of the codebase is written against: the
normalized event schema, the collector interface, the rule format, and the
milestone plan. The event schema in particular is meant to be **stable** — the
engine, the rules and the sinks all depend on it.

---

## 1. Pipeline

```
┌────────────┐   raw    ┌────────────┐  Event  ┌───────────┐  Event  ┌─────────────┐  Alert  ┌───────┐
│ collectors │ ───────▶ │ normalizer │ ──────▶ │ event bus │ ──────▶ │ rule engine │ ──────▶ │ sinks │
└────────────┘  structs └────────────┘         └───────────┘         └─────────────┘         └───────┘
  platform-              per-collector           in-process            stateless matching      json / console
  specific               translation             queue                 + windowed correlation  / pluggable
```

Two boundaries matter:

1. **Raw platform structures never cross the normalizer.** A netlink
   `proc_event`, an inotify `inotify_event` and a `/proc/net/tcp` line all
   become the same `Event` type. Downstream code has no idea which OS produced
   it — which is what makes both replay-testing and a second platform possible.
2. **Collection never blocks detection.** Collectors push onto a bounded queue;
   the engine drains it. A slow rule cannot stall the kernel-facing reader, and
   a burst of events degrades by dropping (with a counted, reported loss) rather
   than by wedging the collector.

---

## 2. Normalized event model

### 2.1 Nim type

```nim
type
  EventCategory* = enum
    ecProcess = "process"
    ecFile    = "file"
    ecNetwork = "network"

  EventAction* = enum
    aProcessStart = "process_start"
    aProcessExit  = "process_exit"
    aFileCreate   = "file_create"
    aFileModify   = "file_modify"
    aFileDelete   = "file_delete"
    aFileRename   = "file_rename"
    aNetConnect   = "net_connect"   # outbound
    aNetListen    = "net_listen"
    aNetAccept    = "net_accept"    # inbound

  Actor* = object          ## the process responsible for the event
    pid*, ppid*: int
    exe*: string           ## resolved absolute path, "" if unreadable
    cmdline*: seq[string]  ## argv, may be redacted by config
    uid*: int              ## -1 when unknown
    user*: string          ## resolved name, "" if unresolved
    parentExe*: string     ## best-effort, enables parent-based rules

  TargetKind* = enum tkNone, tkFile, tkNetwork, tkProcess

  Target* = object
    case kind*: TargetKind
    of tkFile:
      path*: string
      newPath*: string     ## rename destination only
    of tkNetwork:
      protocol*: string    ## "tcp" | "udp"
      localAddr*: string
      localPort*: int
      remoteAddr*: string
      remotePort*: int
      direction*: string   ## "outbound" | "inbound" | "listen"
    of tkProcess:
      targetPid*: int
      targetExe*: string
    of tkNone: discard

  Event* = object
    id*: string                    ## unique per event
    timestamp*: Time               ## UTC, sink-serialized as RFC3339
    host*: string
    category*: EventCategory
    action*: EventAction
    actor*: Actor
    target*: Target
    raw*: Table[string, string]    ## collector-specific extras, never matched
                                   ## by core logic — rules may opt in via raw.*
```

`Target` is a variant so an impossible combination (a file event with a remote
port) is unrepresentable rather than merely unset. `raw` is the pressure valve:
collectors record whatever else they saw without anyone having to widen the
schema.

### 2.2 JSON wire form

The same shape is what sinks emit and what replay tests read, so a recorded
trace is byte-for-byte something the engine can consume:

```json
{
  "id": "6650f0d0a1b2c3d4e5f60718",
  "timestamp": "2026-08-01T10:15:32.412Z",
  "host": "workstation-01",
  "category": "process",
  "action": "process_start",
  "actor": {
    "pid": 4711, "ppid": 1240, "exe": "/usr/bin/bash",
    "cmdline": ["bash", "-i"], "uid": 33, "user": "www-data",
    "parentExe": "/usr/sbin/nginx"
  },
  "target": { "kind": "none" },
  "raw": { "source": "netlink" }
}
```

### 2.3 Field paths

Rules address fields by dotted path. The resolver returns a typed value
(`string`, `int`, or `seq[string]`), so `pid > 1000` is an integer comparison
and not a lexical one.

| Path | Type | Notes |
|------|------|-------|
| `timestamp`, `host`, `category`, `action`, `id` | string | enums render as their wire name |
| `actor.pid`, `actor.ppid`, `actor.uid` | int | |
| `actor.exe`, `actor.user`, `actor.parentExe` | string | |
| `actor.cmdline` | seq[string] | list ops match if **any** element matches |
| `target.path`, `target.newPath` | string | file events |
| `target.remoteAddr`, `target.localAddr`, `target.protocol`, `target.direction` | string | network events |
| `target.remotePort`, `target.localPort` | int | network events |
| `target.targetPid`, `target.targetExe` | int / string | process-targeting events |
| `raw.<key>` | string | collector extras |

A path that does not apply to the event at hand (`target.path` on a network
event) resolves to *absent*, and every condition except `not_exists` fails
against absent. Rules therefore do not need defensive category guards.

---

## 3. Collector interface

One abstract base, so a new event source or a new OS never touches the engine.

```nim
type
  Privilege* = object
    what*: string   ## e.g. "CAP_NET_ADMIN", "read access to /proc/*/cmdline"
    why*: string    ## the telemetry it buys
    optional*: bool ## true when a degraded fallback exists without it

  Collector* = ref object of RootObj
    name*: string
    running*: bool

method start*(c: Collector, b: EventBus) {.base, gcsafe.}
  ## Begin collecting, publishing normalized events onto the bus. Must not
  ## block; a long-running reader owns a thread and returns once spawned.

method stop*(c: Collector) {.base, gcsafe.}
  ## Stop and release resources. Idempotent.

method privileges*(c: Collector): seq[Privilege] {.base, gcsafe.}
  ## Declared up front so `argus doctor` can report what is missing and
  ## what the degraded mode will be, before anything is collected.

method available*(c: Collector): bool {.base, gcsafe.}
  ## Whether this collector can run here at all (right OS, kernel feature
  ## present, permission held). Drives fallback selection.

method unavailableReason*(c: Collector): string {.base, gcsafe.}
  ## Why not, in words a user can act on.
```

> **Changed from the original proposal.** `start` takes the `EventBus` rather
> than an `emit` closure. A closure captures a GC'd environment, which cannot
> cross a thread boundary in Nim; the bus can, and it is the thing that
> actually provides backpressure. `unavailableReason` was added so
> `argus doctor` can explain a gap instead of just reporting one.

Planned implementations and their cost:

| Collector | Source | Privilege | Limitation |
|-----------|--------|-----------|------------|
| Process | `/proc` polling (**shipped**) | read `/proc` | misses processes shorter-lived than the poll interval |
| Process | netlink proc connector (*future*) | `CAP_NET_ADMIN` or root | none, but far more code |
| File | inotify on configured paths | read access to watched paths | watches are not recursive by default |
| Network | `/proc/net/{tcp,udp,tcp6,udp6}` + `/proc/*/fd` | unprivileged for own processes; root to attribute all pids | polling misses short-lived connections |

Every collector offers a CPU-cheap polling path, so Argus is runnable on a
laptop without root, honestly reporting what it cannot see rather than
demanding privilege it does not need. `argus doctor` prints exactly that
report before anything is collected.

### 3.1 The event bus

Collectors push onto a bounded, lock-protected queue; the engine drains it.

A collector reading kernel telemetry must never wait on a rule evaluation, so
the queue never blocks a producer. When detection falls behind, the honest
options are to drop events or to grow without limit until the process is
killed — and a monitor that OOMs the host it was watching has done more harm
than the events it missed. So the queue has a ceiling, drops past it, and
**counts every drop** so the loss is reported rather than hidden. Silent loss
is the one outcome that is not acceptable.

---

## 4. Rule format

Rules are YAML. A rule file is a list under `rules:`.

### 4.1 Single-event rule

```yaml
rules:
  - id: ARG-PROC-001
    name: Interactive shell spawned by a web server
    severity: high            # info | low | medium | high | critical
    description: >
      A web server process spawned an interactive shell. This is the classic
      shape of post-exploitation command execution through a web application.
    attack:
      tactic: execution
      technique: T1059.004    # Unix Shell
    references:
      - https://attack.mitre.org/techniques/T1059/004/
    when:                     # cheap pre-filter, indexed by the engine
      category: process
      action: process_start
    match:
      all:
        - field: actor.exe
          op: basename_in
          values: [sh, bash, dash, zsh, ksh]
        - field: actor.parentExe
          op: basename_in
          values: [nginx, httpd, apache2, php-fpm]
```

### 4.2 Operators

| Op | Applies to | Meaning |
|----|-----------|---------|
| `equals`, `not_equals` | string, int | exact |
| `in`, `not_in` | string, int | membership in `values` |
| `contains`, `starts_with`, `ends_with` | string | substring |
| `basename_in` | string (paths) | filename-only membership — `/bin/bash` matches `bash` |
| `regex`, `not_regex` | string | anchored on request via `^…$` |
| `glob` | string | shell-style, `*` does not cross `/` |
| `path_under` | string | true path containment, `..` normalized first |
| `gt`, `gte`, `lt`, `lte` | int | numeric |
| `cidr` | string (addresses) | IPv4/IPv6 network membership |
| `exists`, `not_exists` | any | field presence |

Every string op takes `ignore_case: true`. Ops applied to `actor.cmdline`
(a list) match when **any** element matches.

### 4.3 Boolean composition

`all` / `any` / `not` nest arbitrarily:

```yaml
match:
  all:
    - field: target.path
      op: path_under
      values: ["/etc"]
    - not:
        any:
          - field: actor.exe
            op: in
            values: ["/usr/bin/dpkg", "/usr/bin/apt"]
```

### 4.4 Correlation rule (milestone 6)

An ordered sequence over a sliding window, joined on shared field values:

```yaml
  - id: ARG-CORR-001
    name: Web shell followed by outbound connection
    type: correlation
    severity: critical
    attack: { tactic: command-and-control, technique: T1071.001 }
    window: 60s
    join: [actor.pid]        # all steps must agree on these fields
    sequence:
      - id: shell
        when: { category: process, action: process_start }
        match: { field: actor.parentExe, op: basename_in, values: [nginx, php-fpm] }
      - id: egress
        when: { category: network, action: net_connect }
        match: { field: target.remotePort, op: not_in, values: [80, 443] }
```

The engine keeps one bounded, time-ordered partial-match table per correlation
rule, evicts by window on every tick, and emits an alert carrying **all**
contributing events so an analyst sees the whole chain.

### 4.5 Alert output

Every alert carries the rule identity, the ATT&CK mapping, and the triggering
events:

```json
{
  "id": "…", "timestamp": "2026-08-01T10:15:32.500Z", "host": "workstation-01",
  "rule": { "id": "ARG-PROC-001", "name": "Interactive shell spawned by a web server" },
  "severity": "high",
  "description": "…",
  "attack": { "tactic": "execution", "technique": "T1059.004",
              "url": "https://attack.mitre.org/techniques/T1059/004/" },
  "events": [ { "…": "the normalized events that matched" } ]
}
```

---

## 5. Alert sinks

```nim
type Sink* = ref object of RootObj
  name*: string

method emit*(s: Sink, a: Alert) {.base, gcsafe.}
method close*(s: Sink) {.base, gcsafe.}
```

Shipping in milestone 1: `JsonSink` (one JSON object per line, to stdout or a
file — SIEM-friendly), `ConsoleSink` (human-readable, severity-colored), and
`MemorySink` (test double). Anything else — syslog, HTTP, a message queue — is
a new subclass and nothing else changes.

---

## 6. Milestone plan

| # | Milestone | Deliverable | Done when |
|---|-----------|-------------|-----------|
| ✅ **1** | **Foundations** | nimble scaffold, `Event`/`Alert` types, JSON round-trip, console + JSON + memory sinks, unit tests | `nimble test` green; an alert can be built by hand and printed both ways |
| ✅ **2** | **Rule engine v1** | YAML loading, all field operators, boolean composition, ATT&CK on every alert, trace-replay harness | recorded traces replay deterministically and fire the expected rule ids |
| ✅ **3** | **Process collector** | `/proc` polling (netlink left as future work), normalized into the pipeline | live `process_start`/`process_exit` events reach the engine |
| ✅ **4** | **File collector** | inotify watches on configured paths, create/modify/delete/rename | touching a watched path produces a normalized file event |
| ✅ **5** | **Network collector** | connection table via `/proc/net/*`, pid correlation via `/proc/*/fd` | an outbound connection is attributed to the process that made it |
| ✅ **6** | **Correlation** | windowed, join-keyed partial-match state + two shipped correlation rules | the shell-then-egress chain fires in a replay test |
| ✅ **7** | **Product** | CLI, config file, starter rule pack, README, safe demo script | `argus run` on a clean machine detects the demo's benign action |

Each milestone landed as its own reviewed pull request, runnable and tested.
All seven are complete.

### Explicitly future (not being built now)

- eBPF collection on Linux for richer, lower-overhead telemetry.
- A second platform behind the same collector interface — macOS
  EndpointSecurity, Windows ETW.

### Explicitly never

Process injection, tampering, hiding, evasion, or any capability whose purpose
is to act on another process rather than observe it. Argus reads. That is the
whole of its authority.
