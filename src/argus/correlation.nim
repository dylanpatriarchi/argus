## Argus — stateful correlation.
##
## A correlation rule is an ordered sequence of steps over a sliding time
## window, joined on shared field values: "nginx spawned a shell, and then *the
## same pid* connected somewhere odd, inside a minute". No single-event rule can
## say that, and an intrusion is exactly the kind of thing that is unremarkable
## step by step and damning as a sequence.
##
## This module is the state machine behind that shape. It holds one bounded
## table of partial matches per rule; the engine feeds it events and gets back
## completed chains, evidence and all.
##
## **Time comes from the events, never from the clock.** Every window decision
## reads `ev.timestamp`. Nothing here calls `getTime()`, so replaying a recorded
## trace reproduces exactly the alerts the live pipeline would have raised —
## which is the only reason a replay test proves anything.
##
## **State is bounded and loss is counted.** A join key like `actor.pid` on a
## busy host is effectively unbounded cardinality, so partial matches are capped
## per rule and every one thrown away is counted. A monitor that OOMs the host
## it was watching has done more damage than the chain it missed; a monitor that
## quietly forgets is worse still, because you cannot tell the difference
## between "nothing happened" and "we stopped looking".
##
## The judgement calls are documented where they are made: the window anchor and
## the multiple-advance and re-fire policies on `advance`, the eviction policy on
## `makeRoom`, and the meaning of an empty `join` on `joinKeyFor`.

import std/times
import ./[types, rule, matcher, fields]

const
  DefaultMaxPartials* = 4096
    ## Partial matches kept per correlation rule before the oldest is evicted.
    ## Sized so a rule joined on pid can track a very busy host for a full
    ## window, while still costing a predictable, bounded amount of memory.

type
  PartialMatch* = object
    ## A chain caught halfway: the steps already satisfied, and what it is
    ## waiting for.
    key*: string        ## the join key every contributing event agrees on
    nextStep*: int      ## index of the step still needed
    anchor*: Time       ## timestamp of the *first* contributing event
    events*: seq[Event] ## evidence so far, in observed order

  CorrelationStats* = object
    ## Bookkeeping for one rule's state machine. `capDropped` is the number that
    ## matters operationally: it is detection lost to memory pressure, and it
    ## belongs in an operator's report rather than in a debugger.
    seeded*: int     ## partial matches started
    advanced*: int   ## steps satisfied, completions included
    completed*: int  ## chains that reached the final step
    expired*: int    ## partial matches dropped because the window closed
    capDropped*: int ## partial matches dropped to stay under `maxPartials`
    unjoinable*: int ## events skipped because a join field was absent

  CorrelationState* = ref object
    ## The per-rule partial-match table.
    ##
    ## Partials live in a plain `seq` in insertion order. That makes iteration —
    ## and therefore alert order — trivially deterministic, which a hash table
    ## would not be, and it keeps eviction a matter of "drop the front". The
    ## price is a linear scan per event; with `maxPartials` bounding the seq that
    ## is a fixed, small cost, but a production engine at real event rates would
    ## want the partials indexed by join key.
    rule*: Rule
    maxPartials*: int
    stats*: CorrelationStats
    partials: seq[PartialMatch]

proc newCorrelationState*(r: Rule; maxPartials = DefaultMaxPartials): CorrelationState =
  ## State for one correlation rule. The rule is held by reference and never
  ## modified.
  doAssert r.kind == rkCorrelation,
    "newCorrelationState takes a correlation rule; " & r.id & " is " & $r.kind
  doAssert maxPartials > 0, "a correlation rule needs room for at least one partial match"
  CorrelationState(rule: r, maxPartials: maxPartials)

# ---------------------------------------------------------------------------
# Join keys
# ---------------------------------------------------------------------------

proc joinKeyFor(s: CorrelationState; ev: Event): tuple[key: string, joinable: bool] =
  ## The bucket this event belongs to, and whether it belongs to one at all.
  ##
  ## **An empty `join` means every event is joinable**: the rule is asking only
  ## "did these things happen in this order, this close together", with no claim
  ## that they were the same process or the same user. Every event then lands in
  ## one shared bucket. That is a legitimate rule to write — "anything listened,
  ## then anything connected out" — but it is a blunt one, and on a busy host it
  ## will correlate unrelated activity. Prefer a join.
  ##
  ## When the rule *does* name join fields and the event is missing one,
  ## `joinKey` returns "" and the event is skipped entirely: it can neither seed
  ## nor advance a chain. Two events cannot be said to agree on a field neither
  ## of them has, and inventing agreement is how correlation rules start firing
  ## on coincidence.
  if s.rule.join.len == 0:
    ("", true)
  else:
    let k = joinKey(ev, s.rule.join)
    (k, k.len > 0)

# ---------------------------------------------------------------------------
# Eviction
# ---------------------------------------------------------------------------

proc prune(s: CorrelationState; now: Time) =
  ## Drop partial matches whose window has closed.
  ##
  ## Run on every event rather than on a timer: the state machine has no clock
  ## of its own, so event arrival is the only thing that can move time forward.
  ## The consequence is that a rule which stops seeing events keeps its last
  ## partials in memory until the next event arrives — bounded by `maxPartials`,
  ## so it is a leak of a known size rather than an unbounded one.
  if s.partials.len == 0:
    return
  var kept = newSeqOfCap[PartialMatch](s.partials.len)
  for p in s.partials.mitems:
    # A negative difference means the trace went backwards in time; keep the
    # partial rather than expiring it on the strength of a clock artefact.
    if now < p.anchor or now - p.anchor <= s.rule.window:
      kept.add p
    else:
      inc s.stats.expired
  s.partials = kept

proc makeRoom(s: CorrelationState) =
  ## Enforce the per-rule cap, counting whatever it costs.
  ##
  ## The **oldest** partial is evicted, not the newest offered. That is the
  ## opposite of `bus.nim`, deliberately: the bus drops the newest because its
  ## job is never to make a collector wait, while here every candidate is
  ## already in hand and the question is only which is worth keeping. The oldest
  ## partial is the closest to its window closing and so has the least remaining
  ## chance of completing, and under a join-key explosion the recent activity is
  ## what an analyst is going to be asked about. Losing the oldest is the
  ## cheapest available mistake — but it is still a mistake, so it is counted in
  ## `capDropped` and reported, never swallowed.
  while s.partials.len >= s.maxPartials:
    s.partials.delete(0)
    inc s.stats.capDropped

# ---------------------------------------------------------------------------
# The state machine
# ---------------------------------------------------------------------------

proc advance*(s: CorrelationState; ev: Event): seq[seq[Event]] =
  ## Feed one event to the rule's state machine. Returns the evidence for every
  ## chain the event completed — each a sequence of events in observed order,
  ## oldest partial match first — or nothing, which is the usual answer.
  ##
  ## An event advances a partial match only if it satisfies that match's next
  ## step, agrees on the join key, and falls within the rule's window.
  ##
  ## **The window is anchored on the first event of the chain**, not the
  ## previous one. `window: 60s` is read as "this whole chain happened inside a
  ## minute", which is what someone writing that line means. A per-hop anchor
  ## would let a ten-step chain paced at 59-second gaps span ten minutes while
  ## still calling itself a one-minute rule, and would leave a partial match
  ## alive for as long as an attacker cared to keep nudging it — the memory
  ## bound and the rule's stated meaning would both stop being true. The cost is
  ## a real false negative: a chain of individually fast steps whose total span
  ## exceeds the window will not fire. Rules whose steps are naturally spread out
  ## must widen their window rather than rely on per-hop timing.
  ##
  ## **An event advances every partial match it can.** Two shells for one pid
  ## can be in flight at once; if an egress could belong to either, both fire.
  ## Choosing one — the oldest, say — would be quieter, but it would silently
  ## discard a chain that genuinely completed, and this codebase would rather
  ## over-report a correlation than lose one without saying so. It does mean a
  ## single event can raise several near-identical alerts; the per-rule cap is
  ## the backstop, and deduplication belongs downstream where an analyst can see
  ## what was collapsed.
  ##
  ## **A completed chain is removed and does not re-fire.** Otherwise a beaconing
  ## implant re-emits the same alert on every callback, because the finished
  ## partial would still be sitting there matching its own last step. To see the
  ## chain a second time, its first step has to happen again — which is the
  ## honest reading of "this sequence occurred".
  ##
  ## Order of operations is prune, then advance, then seed. Seeding last is what
  ## stops one event from walking a brand-new partial match through two steps of
  ## the same rule.
  if s.rule.steps.len == 0:
    return

  s.prune(ev.timestamp)

  let (key, joinable) = s.joinKeyFor(ev)
  if not joinable:
    inc s.stats.unjoinable
    return

  var survivors = newSeqOfCap[PartialMatch](s.partials.len + 1)
  for p in s.partials.mitems:
    var completed = false
    if p.key == key and ev.timestamp >= p.anchor and
       ev.timestamp - p.anchor <= s.rule.window and
       s.rule.steps[p.nextStep].matches(ev):
      p.events.add ev
      inc p.nextStep
      inc s.stats.advanced
      if p.nextStep >= s.rule.steps.len:
        completed = true
        inc s.stats.completed
        result.add p.events
    if not completed:
      survivors.add p
  s.partials = survivors

  # A first-step match always starts a new chain, even if this same event just
  # advanced or completed another one: the shell that ends one chain can be the
  # shell that begins the next.
  if s.rule.steps[0].matches(ev):
    var fresh = PartialMatch(key: key, nextStep: 1, anchor: ev.timestamp,
                             events: @[ev])
    inc s.stats.seeded
    if fresh.nextStep >= s.rule.steps.len:
      # A one-step "sequence" is a single-event rule wearing a disguise. The
      # loader rejects it, but a hand-built rule can reach here, and firing is a
      # kinder answer than an assertion in the middle of a detection loop.
      inc s.stats.advanced
      inc s.stats.completed
      result.add fresh.events
    else:
      s.makeRoom()
      s.partials.add fresh

proc clear*(s: CorrelationState) =
  ## Forget every partial match and reset the counters, so one engine can replay
  ## several traces without the first leaking into the second.
  s.partials.setLen(0)
  s.stats = CorrelationStats()

# ---------------------------------------------------------------------------
# Introspection
# ---------------------------------------------------------------------------

func pending*(s: CorrelationState): int =
  ## How many partial matches are in flight.
  s.partials.len

iterator inFlight*(s: CorrelationState): PartialMatch =
  ## The partial matches, oldest first. For diagnostics and tests; the engine
  ## never needs it.
  for p in s.partials:
    yield p

func lost*(st: CorrelationStats): int =
  ## Partial matches destroyed by memory pressure. Expiry is not loss — a window
  ## closing is the rule working — so it is deliberately not counted here.
  st.capDropped

func summary*(st: CorrelationStats): string =
  ## One line of correlation bookkeeping, for an operator report.
  var s = "seeded: " & $st.seeded & "   advanced: " & $st.advanced &
          "   completed: " & $st.completed & "   expired: " & $st.expired
  if st.unjoinable > 0:
    s.add "   unjoinable: " & $st.unjoinable
  if st.capDropped > 0:
    s.add "   DROPPED (cap): " & $st.capDropped
  s

func describe*(s: CorrelationState): string =
  ## Rule identity plus current pressure, for `argus` diagnostics.
  s.rule.id & "  " & $s.pending & "/" & $s.maxPartials & " partial   " &
    s.stats.summary()
