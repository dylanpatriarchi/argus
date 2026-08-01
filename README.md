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

## Status

Under construction, milestone by milestone. See [`docs/design.md`](docs/design.md)
for the event schema, collector interface, rule format and the full roadmap.

| # | Milestone | Status |
|---|-----------|--------|
| 1 | Scaffold, `Event` model, alert sinks, tests | planned |
| 2 | Rule engine v1: YAML rules, field matching, ATT&CK | planned |
| 3 | Process collector (Linux) | planned |
| 4 | File collector (inotify) | planned |
| 5 | Network collector | planned |
| 6 | Stateful correlation window | planned |
| 7 | CLI, config, starter rule pack, demo | planned |

## License

MIT — see [LICENSE](LICENSE).
