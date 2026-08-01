# Argus

**A minimal, educational EDR / endpoint monitor written in Nim.**

Argus observes what happens on a host — process, file and network events —
normalizes them into a single typed event model, and runs a declarative,
rule-based detection engine that raises alerts mapped to MITRE ATT&CK.

> ### ⚠️ Educational project — not a production EDR
>
> Argus exists **to teach how endpoint detection works**, not to protect a real
> fleet. It has no kernel driver, no tamper protection, no anti-evasion, no
> managed update channel, and no support commitment. A determined adversary can
> trivially avoid or disable it. **Do not rely on it as a security control.**
> Use it to read, to experiment, and to understand the pipeline that real EDRs
> implement at far greater depth.

## Principles

- **Defensive and observational only.** Argus reads telemetry. It never
  injects into, tampers with, hides from, or modifies other processes. There is
  no offensive capability in this codebase and none will be added.
- **Least privilege.** Each collector documents exactly which privilege it
  needs and why. Nothing asks for more than its telemetry requires, and Argus
  never asks you to weaken host security to run it.
- **Normalize early.** Raw platform structures stop at the collector boundary.
  Everything downstream — engine, rules, sinks — sees only the normalized
  `Event` type.
- **Handle data responsibly.** Command lines and file paths routinely contain
  personal data. Argus collects the minimum the rules need and gives you
  configuration to narrow it further.

## Pipeline

```
collectors ──▶ normalizer ──▶ event bus ──▶ rule engine ──▶ alert sinks
(platform)     (to Event)     (in-proc)     (YAML rules)    (json/console)
```

## Getting started

Requires Nim 2.0 or newer.

```sh
nimble build      # produces ./argus
nimble test       # runs the unit suite
nimble lint       # type-checks every module

./argus version                              # version + scope disclaimer
./argus demo                                 # a synthetic alert through both sinks
./argus check-trace tests/data/sample_trace.jsonl
```

`argus demo` emits a **synthetic** alert — nothing on your machine is observed
to produce it. It exists so the alert sinks can be seen working before any
collector exists:

```
[CRITICAL] ARG-DEMO-001  Interactive shell spawned by a web server, then outbound connection
    when   2026-08-01T10:15:35.512Z  host   argus-demo
    attack T1059.004 · execution  https://attack.mitre.org/techniques/T1059/004/
    evidence
      · process_start /usr/bin/bash (pid 4711)
          exe    /usr/bin/bash
          cmdline bash -i
          parent /usr/sbin/nginx (pid 1240)
          user   www-data (uid 33)
      · net_connect tcp 203.0.113.10:4444
```

The same alert also goes out as one line of JSON, which is what a SIEM would
ingest.

## Using it as a library

```nim
import argus

let ev = initEvent(
  action = aProcessStart,
  actor = initActor(pid = 4711, ppid = 1240, exe = "/usr/bin/bash",
                    cmdline = @["bash", "-i"], parentExe = "/usr/sbin/nginx"))

let alert = initAlert("MY-RULE-001", "Shell from web server", sevHigh, @[ev],
                      attack = AttackRef(tactic: "execution", technique: "T1059.004"))

let sinks = newSinkGroup(newConsoleSink(), newJsonFileSink("alerts.jsonl"))
sinks.submit(alert)
sinks.close()
```

## Status

Under construction, milestone by milestone. See [`docs/design.md`](docs/design.md)
for the event schema, collector interface, rule format and the full roadmap.

| # | Milestone | Status |
|---|-----------|--------|
| 1 | Scaffold, `Event` model, alert sinks, tests | ✅ done |
| 2 | Rule engine v1: YAML rules, field matching, ATT&CK | ✅ done |
| 3 | Process collector (Linux) | ✅ done |
| 4 | File collector (inotify) | planned |
| 5 | Network collector | planned |
| 6 | Stateful correlation window | planned |
| 7 | CLI, config, starter rule pack, demo | planned |

### Privileges

Run `argus doctor` to see exactly what Argus can and cannot observe on your
host, and what each collector needs, **before** it collects anything:

```
$ argus doctor
process — available
    privilege: read /proc (required)
        for: enumerate running processes and read their pid, ppid and uid
    privilege: read /proc/<pid>/exe (root or CAP_SYS_PTRACE for other users' processes) (optional)
        for: resolve the real executable path; without it Argus falls back to
             argv[0], which the process itself controls and can therefore lie about
```

On a machine with no `/proc` — macOS, for instance — it says so plainly rather
than collecting nothing quietly:

```
process — unavailable
    reason: no /proc on this system; the process collector needs a Linux-style procfs
No collectors can run here. Argus would observe nothing.
```

Argus will never ask you to disable host security or to grant privilege beyond
what its telemetry requires. Command lines and file paths routinely contain
personal data; the collectors that read them mark those privileges optional and
say so.

## License

MIT — see [LICENSE](LICENSE).
