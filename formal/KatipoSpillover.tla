--------------------------- MODULE KatipoSpillover ---------------------------
(***************************************************************************)
(* Admission across a pool's workers: katipo:pool_call/2, attempt/3,       *)
(* spillover_candidates/2 and spillover/4, against workers that are full,  *)
(* die at any point, restart, and a pool that stops.                       *)
(*                                                                         *)
(* STATUS: matches katipo commit 74e4784 ("fix: never offer a request      *)
(* again after its worker died"), 2026-12-05. Verdicts as in README.       *)
(*                                                                         *)
(*  Caller (src/katipo.erl):                                               *)
(*    pool_call      the first attempt, to wpool's random_worker: any      *)
(*                   worker, running or not. A pool no longer registered   *)
(*                   raises no_workers to the caller.                      *)
(*    attempt/3      the call's result: a reply ({ok, _} or overload), or  *)
(*                   an exit. noproc (no process under the name: the call  *)
(*                   was never sent) is not_running, any other exit        *)
(*                   worker_died, a bounded call's timeout                 *)
(*                   admission_timeout.                                    *)
(*    overload       spillover to spillover_candidates(FullWorker): the    *)
(*                   pool's workers in a random rotation, minus whichever  *)
(*                   is now registered under the full worker's pid.        *)
(*    not_running    spillover to spillover_candidates(undefined): minus   *)
(*                   every worker not registered (NoprocSeen).             *)
(*    spillover/4    each candidate in turn: ok ends it, overload and      *)
(*                   not_running go on to the next, worker_died ends it    *)
(*                   (ReofferDied = FALSE), admission_timeout ends it. No  *)
(*                   candidate left: overload if any was full, else        *)
(*                   worker_died.                                          *)
(*    no_workers     a pool gone by the time the candidates are listed     *)
(*                   has none (CatchNoWorkers): the first error stands.    *)
(*  Worker (src/katipo_worker.erl, handle_call/3): takes the call from its *)
(*    mailbox; at max_in_flight replies {overload, self()}; else writes    *)
(*    the request to its port, and replies: an async request at once, a   *)
(*    sync one when the transfer ends.                                     *)
(*  gen_server:call: a reply sent before the worker died is received       *)
(*    before the monitor's 'DOWN'; a call to a name with no process exits  *)
(*    noproc having sent nothing.                                          *)
(*                                                                         *)
(* Before the fix (ReofferDied = TRUE, NoprocSeen = FALSE,                 *)
(*  CatchNoWorkers = FALSE): attempt/3 took every exit for worker_died;    *)
(*  the first attempt's worker_died was final, spillover/3's went on to    *)
(*  the next candidate, and an empty list was always overload.             *)
(*                                                                         *)
(* Over-approximations (each only adds behaviours):                        *)
(*  - Whether a worker is at max_in_flight is the environment's free       *)
(*    choice at every moment: other callers' requests are not modelled.    *)
(*  - A request abandoned by admission_timeout stays in the worker's       *)
(*    mailbox and may still be sent: the deadline that refuses it is       *)
(*    KatipoFixed.tla's, and not relied on here.                           *)
(*  - The steps of handle_call are separate: a worker can die after taking *)
(*    the call and before writing it, and after writing it.                *)
(*                                                                         *)
(* Simplifications:                                                        *)
(*  - spillover_candidates/2 reads the pool and each name in one step.     *)
(*  - A worker's mailbox is a set: each request has one call at a time.    *)
(*  - stale (another pool generation) is not modelled: it is a reply,      *)
(*    final everywhere, and nothing was sent (KatipoPoolDefaults.tla).     *)
(*                                                                         *)
(* Trusted: no worker exits with reason noproc (katipo_worker stops with   *)
(*  port_died, its supervisor with shutdown or kill), so an exit noproc    *)
(*  means the call reached no process.                                     *)
(***************************************************************************)
EXTENDS Naturals, Sequences, FiniteSets, TLC

CONSTANTS
  R,              \* the requests
  N,              \* the pool's size
  MaxDeaths,      \* worker crashes, outside a stop
  Bounded,        \* async: the admission call is bounded and may time out
  StopOn,         \* the pool may be stopped
  ReofferDied,    \* pre-fix: spillover goes on after worker_died
  NoprocSeen,     \* fix: attempt/3 tells noproc apart, and spills over on it
  CatchNoWorkers  \* fix: spillover_candidates/2 catches no_workers

W == 1..N

\* spillover_candidates(PoolName, undefined); no worker is 0.
Undef == <<0, 0>>

VARIABLES
  up,        \* [W -> the worker is registered and running]
  inc,       \* [W -> its incarnation: a pid]
  full,      \* [W -> at max_in_flight]
  deaths,    \* crashes so far
  stopping,  \* katipo_pool:stop/1 has begun
  poolUp,    \* the pool's name is registered
  pc,        \* [R -> "idle" | "wait" | "cands" | "next" | "done"]
  first,     \* [R -> the current call is the first attempt]
  call,      \* [R -> [w, inc, st]]: the current call
  fp,        \* [R -> the full worker's pid <<w, inc>>, or Undef]
  cands,     \* [R -> the candidates still to try]
  noroom,    \* [R -> "overload" | "nowork": the error if none takes it]
  sent,      \* [R -> times written to any port]
  outcome,   \* [R -> the caller's outcome, or "none"]
  outcomes,  \* [R -> outcomes the caller got]
  seen,      \* [R -> workers found full or not running during admission]
  seenFull   \* [R -> some worker was found full]

vars == <<up, inc, full, deaths, stopping, poolUp, pc, first, call, fp, cands,
          noroom, sent, outcome, outcomes, seen, seenFull>>

\* Outcomes: "ok"; "overload"; "nowork" (worker_died: no worker running);
\* "died" (worker_died: its worker died with the call); "timeout"
\* (admission_timeout); "raised" (no_workers raised by the first pick);
\* "raisedLate" (no_workers raised by spillover_candidates).
Refused == {"overload", "nowork"}

Init ==
  /\ up = [w \in W |-> TRUE]
  /\ inc = [w \in W |-> 0]
  /\ full = [w \in W |-> FALSE]
  /\ deaths = 0
  /\ stopping = FALSE
  /\ poolUp = TRUE
  /\ pc = [r \in R |-> "idle"]
  /\ first = [r \in R |-> TRUE]
  /\ call = [r \in R |-> [w |-> 1, inc |-> 0, st |-> "none"]]
  /\ fp = [r \in R |-> Undef]
  /\ cands = [r \in R |-> <<>>]
  /\ noroom = [r \in R |-> "overload"]
  /\ sent = [r \in R |-> 0]
  /\ outcome = [r \in R |-> "none"]
  /\ outcomes = [r \in R |-> 0]
  /\ seen = [r \in R |-> {}]
  /\ seenFull = [r \in R |-> FALSE]

\* gen_server:call(Name, ...): to the running process under the name, or
\* noproc at once.
MkCall(w) == [w |-> w, inc |-> inc[w], st |-> IF up[w] THEN "queued" ELSE "noproc"]

\* What the caller's call has come to.
Res(r) ==
  LET c == call[r] IN
    CASE c.st \in {"ok", "overload", "noproc"} -> c.st
      [] c.st \in {"queued", "recvd", "sent"} /\ inc[c.w] # c.inc -> "died"
      [] OTHER -> "pending"

Finish(r, o) ==
  /\ pc' = [pc EXCEPT ![r] = "done"]
  /\ outcome' = [outcome EXCEPT ![r] = o]
  /\ outcomes' = [outcomes EXCEPT ![r] = @ + 1]

EnvUnchanged == UNCHANGED <<up, inc, full, deaths, stopping, poolUp>>

-----------------------------------------------------------------------------
\* The caller

\* pool_call: wpool:call(Pool, _, random_worker, Bound).
Begin(r) ==
  /\ pc[r] = "idle"
  /\ IF poolUp
     THEN \E w \in W :
            /\ call' = [call EXCEPT ![r] = MkCall(w)]
            /\ pc' = [pc EXCEPT ![r] = "wait"]
            /\ UNCHANGED <<outcome, outcomes>>
     ELSE Finish(r, "raised") /\ UNCHANGED call
  /\ EnvUnchanged
  /\ UNCHANGED <<first, fp, cands, noroom, sent, seen, seenFull>>

\* The call returns, as attempt/3 maps it, to pool_call or spillover/4.
Return(r) ==
  /\ pc[r] = "wait"
  /\ LET res == Res(r)
         w == call[r].w IN
     /\ res # "pending"
     /\ CASE res = "ok" ->
               Finish(r, "ok") /\ UNCHANGED <<fp, noroom, seen, seenFull>>
          [] res = "overload" ->
               /\ pc' = [pc EXCEPT ![r] = IF first[r] THEN "cands" ELSE "next"]
               /\ fp' = IF first[r] THEN [fp EXCEPT ![r] = <<w, call[r].inc>>] ELSE fp
               /\ noroom' = [noroom EXCEPT ![r] = "overload"]
               /\ seen' = [seen EXCEPT ![r] = @ \cup {w}]
               /\ seenFull' = [seenFull EXCEPT ![r] = TRUE]
               /\ UNCHANGED <<outcome, outcomes>>
          [] res = "noproc" /\ NoprocSeen ->
               /\ pc' = [pc EXCEPT ![r] = IF first[r] THEN "cands" ELSE "next"]
               /\ fp' = IF first[r] THEN [fp EXCEPT ![r] = Undef] ELSE fp
               /\ noroom' = IF first[r] THEN [noroom EXCEPT ![r] = "nowork"] ELSE noroom
               /\ seen' = [seen EXCEPT ![r] = @ \cup {w}]
               /\ UNCHANGED <<seenFull, outcome, outcomes>>
          [] OTHER ->
               \* worker_died: a death with the call in flight, or (no
               \* NoprocSeen) noproc taken for one.
               LET o == IF res = "noproc" THEN "nowork" ELSE "died" IN
               IF first[r] \/ ~ReofferDied
               THEN Finish(r, o) /\ UNCHANGED <<fp, noroom, seen, seenFull>>
               ELSE /\ pc' = [pc EXCEPT ![r] = "next"]
                    /\ UNCHANGED <<fp, noroom, seen, seenFull, outcome, outcomes>>
  /\ first' = [first EXCEPT ![r] = FALSE]
  /\ EnvUnchanged
  /\ UNCHANGED <<call, cands, sent>>

\* A bounded (async) call times out: admission_timeout, everywhere final.
Timeout(r) ==
  /\ Bounded
  /\ pc[r] = "wait"
  /\ Res(r) = "pending"
  /\ Finish(r, "timeout")
  /\ EnvUnchanged
  /\ UNCHANGED <<first, call, fp, cands, noroom, sent, seen, seenFull>>

\* The workers in the random rotation starting at k.
Rot(k) == [i \in 1..N |-> ((k + i - 2) % N) + 1]

\* spillover_candidates/2: whereis(W) =/= FullWorker.
Excluded(r, w) ==
  IF fp[r] = Undef THEN ~up[w] ELSE up[w] /\ <<w, inc[w]>> = fp[r]

Cands(r) ==
  /\ pc[r] = "cands"
  /\ IF poolUp
     THEN \E k \in W :
            /\ cands' = [cands EXCEPT ![r] = SelectSeq(Rot(k), LAMBDA w : ~Excluded(r, w))]
            /\ seen' = [seen EXCEPT ![r] = @ \cup {w \in W : Excluded(r, w)}]
            /\ pc' = [pc EXCEPT ![r] = "next"]
            /\ UNCHANGED <<outcome, outcomes>>
     ELSE IF CatchNoWorkers
          THEN \* A pool gone has no worker running.
               /\ cands' = [cands EXCEPT ![r] = <<>>]
               /\ seen' = [seen EXCEPT ![r] = W]
               /\ pc' = [pc EXCEPT ![r] = "next"]
               /\ UNCHANGED <<outcome, outcomes>>
          ELSE Finish(r, "raisedLate") /\ UNCHANGED <<cands, seen>>
  /\ EnvUnchanged
  /\ UNCHANGED <<first, call, fp, noroom, sent, seenFull>>

\* spillover/4: offer to the next candidate, or give up with NoRoom.
Next1(r) ==
  /\ pc[r] = "next"
  /\ IF cands[r] = <<>>
     THEN Finish(r, IF NoprocSeen THEN noroom[r] ELSE "overload")
          /\ UNCHANGED <<call, cands>>
     ELSE /\ call' = [call EXCEPT ![r] = MkCall(Head(cands[r]))]
          /\ cands' = [cands EXCEPT ![r] = Tail(@)]
          /\ pc' = [pc EXCEPT ![r] = "wait"]
          /\ UNCHANGED <<outcome, outcomes>>
  /\ EnvUnchanged
  /\ UNCHANGED <<first, fp, noroom, sent, seen, seenFull>>

-----------------------------------------------------------------------------
\* The worker: handle_call/3 in three steps.

Alive(r) == up[call[r].w] /\ inc[call[r].w] = call[r].inc

WorkerRecv(r) ==
  /\ call[r].st = "queued" /\ Alive(r)
  /\ call' = [call EXCEPT ![r].st = "recvd"]
  /\ UNCHANGED <<up, inc, full, deaths, stopping, poolUp, pc, first, fp, cands,
                 noroom, sent, outcome, outcomes, seen, seenFull>>

\* at_capacity: reply overload; else admit_call: write to the port.
WorkerDecide(r) ==
  /\ call[r].st = "recvd" /\ Alive(r)
  /\ IF full[call[r].w]
     THEN call' = [call EXCEPT ![r].st = "overload"] /\ UNCHANGED sent
     ELSE call' = [call EXCEPT ![r].st = "sent"] /\ sent' = [sent EXCEPT ![r] = @ + 1]
  /\ UNCHANGED <<up, inc, full, deaths, stopping, poolUp, pc, first, fp, cands,
                 noroom, outcome, outcomes, seen, seenFull>>

\* The reply: an async request's at once, a sync one's when the transfer ends.
WorkerReply(r) ==
  /\ call[r].st = "sent" /\ Alive(r)
  /\ call' = [call EXCEPT ![r].st = "ok"]
  /\ UNCHANGED <<up, inc, full, deaths, stopping, poolUp, pc, first, fp, cands,
                 noroom, sent, outcome, outcomes, seen, seenFull>>

-----------------------------------------------------------------------------
\* The environment

CallerUnchanged == UNCHANGED <<pc, first, call, fp, cands, noroom, sent, outcome,
                               outcomes, seen, seenFull>>

\* A worker dies (its port died, it was killed), at any point: before it
\* takes a call, after, after writing it, after replying.
Die(w) ==
  /\ up[w] /\ ~stopping /\ deaths < MaxDeaths
  /\ up' = [up EXCEPT ![w] = FALSE]
  /\ inc' = [inc EXCEPT ![w] = @ + 1]
  /\ deaths' = deaths + 1
  /\ UNCHANGED <<full, stopping, poolUp>>
  /\ CallerUnchanged

\* Its supervisor restarts it under the same name, with a new pid.
Restart(w) ==
  /\ ~up[w] /\ ~stopping
  /\ up' = [up EXCEPT ![w] = TRUE]
  /\ full' = [full EXCEPT ![w] = FALSE]
  /\ UNCHANGED <<inc, deaths, stopping, poolUp>>
  /\ CallerUnchanged

\* Other callers' requests come and go.
SetFull(w) ==
  /\ up[w]
  /\ full' = [full EXCEPT ![w] = ~@]
  /\ UNCHANGED <<up, inc, deaths, stopping, poolUp>>
  /\ CallerUnchanged

\* katipo_pool:stop/1: the supervisor stops restarting and shuts each
\* worker down; its name goes once all are down.
Stop ==
  /\ StopOn /\ ~stopping
  /\ stopping' = TRUE
  /\ UNCHANGED <<up, inc, full, deaths, poolUp>>
  /\ CallerUnchanged

Shutdown(w) ==
  /\ stopping /\ up[w]
  /\ up' = [up EXCEPT ![w] = FALSE]
  /\ inc' = [inc EXCEPT ![w] = @ + 1]
  /\ UNCHANGED <<full, deaths, stopping, poolUp>>
  /\ CallerUnchanged

PoolGone ==
  /\ stopping /\ poolUp /\ \A w \in W : ~up[w]
  /\ poolUp' = FALSE
  /\ UNCHANGED <<up, inc, full, deaths, stopping>>
  /\ CallerUnchanged

Caller(r) == Begin(r) \/ Return(r) \/ Timeout(r) \/ Cands(r) \/ Next1(r)
Worker(r) == WorkerRecv(r) \/ WorkerDecide(r) \/ WorkerReply(r)

Next ==
  \/ \E r \in R : Caller(r) \/ Worker(r)
  \/ \E w \in W : Die(w) \/ Restart(w) \/ SetFull(w) \/ Shutdown(w)
  \/ Stop \/ PoolGone

Spec == Init /\ [][Next]_vars

\* Fair to the caller and the workers; deaths, restarts, other callers and
\* the stop are the environment's, with no fairness.
Fairness ==
  \A r \in R :
    /\ WF_vars(Begin(r)) /\ WF_vars(Return(r)) /\ WF_vars(Cands(r))
    /\ WF_vars(Next1(r)) /\ WF_vars(Worker(r))

FairSpec == Spec /\ Fairness

-----------------------------------------------------------------------------
\* Properties

TypeOK ==
  /\ pc \in [R -> {"idle", "wait", "cands", "next", "done"}]
  /\ outcome \in [R -> {"none", "ok", "overload", "nowork", "died", "timeout",
                        "raised", "raisedLate"}]
  /\ \A r \in R : seen[r] \subseteq W

\* No request is written to a port twice, across all workers.
AtMostOnceSend == \A r \in R : sent[r] <= 1

\* Each caller gets one outcome at most, and has one once done.
OneOutcome ==
  \A r \in R : outcomes[r] = IF pc[r] = "done" THEN 1 ELSE 0

\* A caller told overload or worker_died for want of a worker running was
\* never sent: it may safely try again.
RefusedNotSent == \A r \in R : outcome[r] \in Refused => sent[r] = 0

\* overload only if some worker was found full.
OverloadMeansFull == \A r \in R : outcome[r] = "overload" => seenFull[r]

\* Refused only once every worker was found full or not running at some
\* moment of the admission. A worker that died with the call refuses it
\* ("died") without the others being asked, by design.
NoNeedlessRefusal == \A r \in R : outcome[r] \in Refused => seen[r] = W

\* no_workers reaches the caller only from the first pick, when the pool
\* was gone before the request was offered anywhere.
NoLateRaise == \A r \in R : outcome[r] # "raisedLate"

\* Every caller gets an outcome.
Termination == \A r \in R : <>(pc[r] = "done")

\* SYMMETRY RPerms (never a liveness config -- unsound there).
RPerms == Permutations(R)

-----------------------------------------------------------------------------
\* The Lean proof's invariants (lean/KatipoProofs/Spillover/Proofs.lean),
\* mirrored. Once: every send is the current call's, and a caller about to
\* offer the request again, or refused, holds a call that sent nothing.
\* Outc: one outcome once done, none before. Seen: every worker passed over
\* was found full or not running; a pool gone has none running.

Range(s) == {s[i] : i \in DOMAIN s}

LeanOnce ==
  \A r \in R :
    /\ sent[r] = IF call[r].st \in {"sent", "ok"} THEN 1 ELSE 0
    /\ pc[r] \in {"cands", "next"} => call[r].st \in {"overload", "noproc"}
    /\ pc[r] = "idle" => call[r].st = "none"
    /\ outcome[r] \in Refused => call[r].st \in {"overload", "noproc"}

LeanOutc ==
  \A r \in R :
    /\ outcomes[r] = IF pc[r] = "done" THEN 1 ELSE 0
    /\ pc[r] # "done" => outcome[r] = "none"

LeanSeen ==
  /\ ~poolUp => stopping /\ \A w \in W : ~up[w]
  /\ \A r \in R :
       /\ pc[r] = "idle" => first[r]
       /\ pc[r] \in {"cands", "next"} => ~first[r]
       /\ pc[r] = "next" => W \subseteq seen[r] \cup Range(cands[r])
       /\ pc[r] = "wait" /\ ~first[r] =>
            W \subseteq seen[r] \cup Range(cands[r]) \cup {call[r].w}
       /\ outcome[r] \in Refused => seen[r] = W

LeanInv == LeanOnce /\ LeanOutc /\ LeanSeen

-----------------------------------------------------------------------------
\* Witnesses (-inv): each is violated, showing the state is reachable.

\* A request is taken by a worker after the first pick was full.
WitnessSpilledOk == ~(\E r \in R : outcome[r] = "ok" /\ seenFull[r])
\* ... after the first pick was not running.
WitnessNoprocSpilled == ~(\E r \in R : outcome[r] = "ok" /\ fp[r] = Undef
                                       /\ ~first[r] /\ seen[r] # {})
\* A worker died after writing a spilled-over request.
WitnessDiedAfterSend == ~(\E r \in R : outcome[r] = "died" /\ sent[r] = 1 /\ seenFull[r])
\* Refused for want of a running worker.
WitnessNowork == ~(\E r \in R : outcome[r] = "nowork")
\* The pool gone between the first pick and the candidates.
WitnessGoneMidway == ~(\E r \in R : outcome[r] \in Refused /\ ~poolUp /\ seen[r] = W
                                    /\ ~first[r])

=============================================================================
