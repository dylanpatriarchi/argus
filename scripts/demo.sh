#!/usr/bin/env bash
#
# Argus demo — a safe, self-contained walkthrough.
#
# EDUCATIONAL. Argus is a teaching implementation of endpoint detection, not a
# production security control.
#
# Everything this script does is benign and reversible:
#   * it reads /proc and the directories it configures Argus to watch
#   * it writes a short shell script into its own temporary directory
#   * it runs that script, which prints one line and exits
#   * it deletes the temporary directory on the way out
#
# It changes nothing outside its own temp directory, needs no privilege beyond
# your own user, and asks you to disable nothing.

set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."
ROOT="$PWD"
ARGUS="$ROOT/argus"

bold() { printf '\n\033[1m%s\033[0m\n' "$1"; }
note() { printf '\033[2m%s\033[0m\n' "$1"; }

if [[ ! -x "$ARGUS" ]]; then
  bold "Building argus"
  nimble build -y
fi

bold "Argus demo"
cat <<'EOF'
Argus is an EDUCATIONAL endpoint monitor. It observes process, file and network
activity, normalizes it, and matches declarative rules against it. It is
read-only: it never injects into, tampers with, hides from, or modifies another
process. Do not rely on it as a security control.
EOF

# ---------------------------------------------------------------------------
bold "1. What can Argus see on this host?"
note "Before collecting anything, Argus reports what it can and cannot observe."
"$ARGUS" doctor

# ---------------------------------------------------------------------------
bold "2. What is in the rule pack?"
"$ARGUS" rules rules/ | head -30
note "(truncated)"

# ---------------------------------------------------------------------------
bold "3. Replaying a recorded trace"
cat <<'EOF'
This runs a synthetic, recorded event trace through the rule pack. Nothing on
your machine is observed — the trace is a file in the repository. This is also
how the rules are unit-tested, which is what makes them deterministic.
EOF
"$ARGUS" replay tests/data/sample_trace.jsonl rules/

# ---------------------------------------------------------------------------
if [[ ! -d /proc/1 ]]; then
  bold "4. Live collection — skipped"
  cat <<'EOF'
This host has no Linux-style /proc, so the collectors cannot run and Argus
would observe nothing live. That is what `argus doctor` reported above. The
replay step is the whole demo on this platform.

Run this script on Linux (a container is fine) to see live detection.
EOF
  exit 0
fi

WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/argus-demo.XXXXXX")"
cleanup() { rm -rf "$WORKDIR"; }
trap cleanup EXIT

bold "4. Live collection against a benign action"
cat <<EOF
Argus will watch $WORKDIR for 12 seconds. Meanwhile this script stages two
benign things there and runs them:

  * a shell script, which prints one line and exits
  * a copy of /bin/sleep, run for two seconds

Two starter rules should fire:
  ARG-FILE-006  New file staged in a world-writable directory
  ARG-PROC-005  Process executing from a world-writable directory

Why a copy of /bin/sleep and not just the script? Two honest limitations,
both worth seeing:

  * Running a script with a shebang execs the INTERPRETER. The kernel reports
    /bin/sh as the executable, not the script, so a rule about executables in
    /tmp correctly does not match it. Copying a real binary is what actually
    stages an executable there.
  * The process collector polls. A process that starts and exits between two
    scans is never seen at all, so the copy sleeps for longer than the poll
    interval. This is the documented cost of polling instead of using netlink.

You will NOT see a correlation alert linking the file to the execution.
Neither inotify nor a directory scan knows which process made a change, so
file events carry no actor and cannot be joined to process events. That gap is
explained at the top of rules/04-correlation.yaml.
EOF

cat > "$WORKDIR/argus-demo.yaml" <<EOF
rules: $ROOT/rules
collectors:
  process:
    interval: 300ms
  file:
    paths: [$WORKDIR]
    interval: 300ms
  network:
    enabled: false
sinks:
  console:
    min_severity: low
EOF

"$ARGUS" run --config "$WORKDIR/argus-demo.yaml" --duration 12 &
ARGUS_PID=$!

sleep 3
note "-> writing $WORKDIR/staged-payload.sh"
cat > "$WORKDIR/staged-payload.sh" <<'EOF'
#!/bin/sh
echo "argus demo: this benign script ran"
EOF
chmod +x "$WORKDIR/staged-payload.sh"

sleep 2
note "-> running it"
"$WORKDIR/staged-payload.sh"

sleep 1
note "-> staging a copy of /bin/sleep and running it for 2s"
cp "$(command -v sleep)" "$WORKDIR/staged-sleep"
"$WORKDIR/staged-sleep" 2

wait "$ARGUS_PID"

bold "Done"
cat <<'EOF'
What you just saw is the whole pipeline:

  collectors -> normalizer -> event bus -> rule engine -> alert sinks

Next:
  argus doctor                                  what can be collected here
  argus rules rules/                            what the pack detects
  argus replay <trace.jsonl> rules/             test rules deterministically
  argus run --config argus.example.yaml         watch this host

Rules live in rules/*.yaml and the field paths they can match are documented in
docs/design.md.
EOF
