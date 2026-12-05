/-!
# Spillover: transcription of `formal/KatipoSpillover.tla`

A request's admission across a pool's workers: `katipo:pool_call/2`,
`attempt/3`, `spillover_candidates/2` and `spillover/4`, against workers
that are full, die at any point of the call, restart, and a pool that
stops. The worker side is `katipo_worker:handle_call/3` in three steps:
take the call, then reply `overload` or write the request to the port,
then reply.

Each `Step` constructor is one TLA+ action, or one branch of one, named
after it.

## Where this model says more than the code
* Any number of workers and requests, and any number of deaths.
* The candidates are any list in which each of the pool's workers either
  appears, is not running, or was already found full or not running:
  `spillover_candidates/2`'s rotation, and its exclusion of the full
  worker's pid or of every worker not registered, are such lists.
* Whether a worker is full is the environment's choice at every moment;
  a worker may die whenever it runs, the stop included.
* A request abandoned by `admission_timeout` may still be taken and sent
  by its worker: the deadline that refuses it is `Admission`'s.

## Where it says less
* `stale`: a reply, final everywhere, with nothing sent.
* What happens to a request once written: `Admission` and `Retry`.

## Configuration
| knob             | meaning                                                    |
|------------------|------------------------------------------------------------|
| `pool`           | the pool's workers                                         |
| `reofferDied`    | spillover goes on after `worker_died` (before the fix)     |
| `noprocSeen`     | `attempt/3` tells `noproc` apart and spills over (the fix) |
| `catchNoWorkers` | `spillover_candidates/2` catches `no_workers` (the fix)    |
| `bounded`        | the call is bounded and may time out (async)               |
-/

namespace KatipoProofs.Spillover

/-- Where a call is: not made, in the worker's mailbox, taken, answered
`overload`, written to the port, answered with the response (or the
async `Ref`), or never sent for want of a process (`noproc`). -/
inductive Stage | none | queued | recvd | overload | sent | ok | noproc
  deriving DecidableEq, Repr

/-- A `gen_server:call`: the worker, the incarnation it monitors, and how
far the call got. -/
structure Call where
  w : Nat
  inc : Nat
  st : Stage
  deriving DecidableEq, Repr

/-- The caller: not yet called, waiting on a call, listing candidates,
about to offer to the next candidate, done. -/
inductive PC | idle | wait | cands | next | done
  deriving DecidableEq, Repr

/-- What the caller is told. `nowork` and `died` are both `worker_died`:
for want of a worker running, or because its worker died with the call.
`raised` is `no_workers` from the first pick, `raisedLate` from
`spillover_candidates/2`. -/
inductive Outcome | none | ok | overload | nowork | died | timeout | raised | raisedLate
  deriving DecidableEq, Repr

/-- What a call has come to, as `attempt/3` sees it. -/
inductive Res | pending | ok | overload | noproc | died
  deriving DecidableEq, Repr

structure Params where
  pool : List Nat
  reofferDied : Bool
  noprocSeen : Bool
  catchNoWorkers : Bool
  bounded : Bool

/-- `KatipoSpillover.tla` VARIABLES, but `deaths` (unbounded here) and `fp`
(the candidates are any covering list). -/
structure St where
  up : Nat → Bool
  inc : Nat → Nat
  full : Nat → Bool
  stopping : Bool
  poolUp : Bool
  pc : Nat → PC
  first : Nat → Bool
  call : Nat → Call
  cands : Nat → List Nat
  noroom : Nat → Outcome
  sent : Nat → Nat
  outcome : Nat → Outcome
  outcomes : Nat → Nat
  seen : Nat → Nat → Bool
  seenFull : Nat → Bool

def upd {α β : Type} [DecidableEq α] (f : α → β) (a : α) (v : β) : α → β :=
  fun x => if x = a then v else f x

@[simp] theorem upd_same {α β : Type} [DecidableEq α] (f : α → β) (a : α) (v : β) :
    upd f a v a = v := by simp [upd]

@[simp] theorem upd_other {α β : Type} [DecidableEq α] (f : α → β) (a x : α) (v : β)
    (h : x ≠ a) : upd f a v x = f x := by simp [upd, h]

def init : St where
  up := fun _ => true
  inc := fun _ => 0
  full := fun _ => false
  stopping := false
  poolUp := true
  pc := fun _ => .idle
  first := fun _ => true
  call := fun _ => ⟨0, 0, .none⟩
  cands := fun _ => []
  noroom := fun _ => .overload
  sent := fun _ => 0
  outcome := fun _ => .none
  outcomes := fun _ => 0
  seen := fun _ _ => false
  seenFull := fun _ => false

/-- `gen_server:call(Name, ...)`: to the process running under the name,
or `noproc` at once. -/
def mkCall (s : St) (w : Nat) : Call :=
  ⟨w, s.inc w, if s.up w then .queued else .noproc⟩

/-- A reply sent before the worker died is received before the 'DOWN'. -/
def res (s : St) (c : Call) : Res :=
  match c.st with
  | .ok => .ok
  | .overload => .overload
  | .noproc => .noproc
  | .queued | .recvd | .sent => if s.inc c.w = c.inc then .pending else .died
  | .none => .pending

/-- The worker the call went to is the incarnation it monitors, running. -/
def alive (s : St) (c : Call) : Prop := s.up c.w = true ∧ s.inc c.w = c.inc

def finish (s : St) (r : Nat) (o : Outcome) : St :=
  { s with pc := upd s.pc r .done, outcome := upd s.outcome r o,
           outcomes := upd s.outcomes r (s.outcomes r + 1) }

/-- `seen r` plus the call's worker. -/
def see (s : St) (r : Nat) : Nat → Nat → Bool :=
  upd s.seen r (upd (s.seen r) (s.call r).w true)

/-- `spillover_candidates/2` reads `whereis` of each worker: those not
running are seen. -/
def seeDown (s : St) (r : Nat) : Nat → Nat → Bool :=
  upd s.seen r (fun w => s.seen r w || !s.up w)

def setSt (s : St) (r : Nat) (st : Stage) : Nat → Call :=
  upd s.call r { s.call r with st := st }

inductive Step (P : Params) : St → St → Prop
  /-- `pool_call`: `wpool:call(Pool, _, random_worker, Bound)`. -/
  | begin (s : St) (r w : Nat) : s.pc r = .idle → s.poolUp = true →
      Step P s { s with call := upd s.call r (mkCall s w), pc := upd s.pc r .wait }
  /-- ... with the pool gone: `no_workers` raised. -/
  | beginGone (s : St) (r : Nat) : s.pc r = .idle → s.poolUp = false →
      Step P s (finish s r .raised)
  /-- A reply. -/
  | retOk (s : St) (r : Nat) : s.pc r = .wait → res s (s.call r) = .ok →
      Step P s (finish { s with first := upd s.first r false } r .ok)
  /-- `{overload, Pid}`: list the candidates, or go on to the next. -/
  | retOverload (s : St) (r : Nat) : s.pc r = .wait → res s (s.call r) = .overload →
      Step P s { s with pc := upd s.pc r (if s.first r then .cands else .next)
                        first := upd s.first r false
                        noroom := upd s.noroom r .overload
                        seen := see s r
                        seenFull := upd s.seenFull r true }
  /-- `not_running` (the fix): likewise. -/
  | retNoproc (s : St) (r : Nat) : s.pc r = .wait → res s (s.call r) = .noproc →
      P.noprocSeen = true →
      Step P s { s with pc := upd s.pc r (if s.first r then .cands else .next)
                        first := upd s.first r false
                        noroom := if s.first r then upd s.noroom r .nowork else s.noroom
                        seen := see s r }
  /-- `worker_died`, final: on the first attempt, or after the fix. -/
  | retDied (s : St) (r : Nat) : s.pc r = .wait →
      (res s (s.call r) = .died ∨ (res s (s.call r) = .noproc ∧ P.noprocSeen = false)) →
      (s.first r = true ∨ P.reofferDied = false) →
      Step P s (finish { s with first := upd s.first r false } r
                  (if res s (s.call r) = .noproc then .nowork else .died))
  /-- `worker_died` in spillover before the fix: on to the next. -/
  | retReoffer (s : St) (r : Nat) : s.pc r = .wait →
      (res s (s.call r) = .died ∨ (res s (s.call r) = .noproc ∧ P.noprocSeen = false)) →
      s.first r = false → P.reofferDied = true →
      Step P s { s with pc := upd s.pc r .next }
  /-- A bounded call times out: `admission_timeout`. -/
  | timeout (s : St) (r : Nat) : P.bounded = true → s.pc r = .wait →
      res s (s.call r) = .pending →
      Step P s (finish s r .timeout)
  /-- `spillover_candidates/2`. -/
  | candsUp (s : St) (r : Nat) (l : List Nat) : s.pc r = .cands → s.poolUp = true →
      (∀ w ∈ P.pool, w ∈ l ∨ s.up w = false ∨ s.seen r w = true) →
      Step P s { s with cands := upd s.cands r l, seen := seeDown s r,
                        pc := upd s.pc r .next }
  /-- ... with the pool gone, `no_workers` caught (the fix). -/
  | candsGone (s : St) (r : Nat) : s.pc r = .cands → s.poolUp = false →
      P.catchNoWorkers = true →
      Step P s { s with cands := upd s.cands r [], seen := seeDown s r,
                        pc := upd s.pc r .next }
  /-- ... not caught. -/
  | candsRaise (s : St) (r : Nat) : s.pc r = .cands → s.poolUp = false →
      P.catchNoWorkers = false →
      Step P s (finish s r .raisedLate)
  /-- `spillover/4`: offer to the next candidate. -/
  | nextCall (s : St) (r w : Nat) (l : List Nat) : s.pc r = .next → s.cands r = w :: l →
      Step P s { s with call := upd s.call r (mkCall s w), cands := upd s.cands r l,
                        pc := upd s.pc r .wait }
  /-- ... none left: `NoRoom` (always `overload` before the fix). -/
  | nextEmpty (s : St) (r : Nat) : s.pc r = .next → s.cands r = [] →
      Step P s (finish s r (if P.noprocSeen then s.noroom r else .overload))
  /-- The worker takes the call. -/
  | recv (s : St) (r : Nat) : (s.call r).st = .queued → alive s (s.call r) →
      Step P s { s with call := setSt s r .recvd }
  /-- `at_capacity`: `{overload, self()}`. -/
  | decideFull (s : St) (r : Nat) : (s.call r).st = .recvd → alive s (s.call r) →
      s.full (s.call r).w = true →
      Step P s { s with call := setSt s r .overload }
  /-- `admit_call`: the request is written to the port. -/
  | decideSend (s : St) (r : Nat) : (s.call r).st = .recvd → alive s (s.call r) →
      s.full (s.call r).w = false →
      Step P s { s with call := setSt s r .sent, sent := upd s.sent r (s.sent r + 1) }
  /-- The reply: an async request's at once, a sync one's at the end. -/
  | reply (s : St) (r : Nat) : (s.call r).st = .sent → alive s (s.call r) →
      Step P s { s with call := setSt s r .ok }
  /-- A worker dies, at any point; its incarnation is gone. -/
  | die (s : St) (w : Nat) : s.up w = true →
      Step P s { s with up := upd s.up w false, inc := upd s.inc w (s.inc w + 1) }
  /-- Its supervisor restarts it, unless the pool is stopping. -/
  | restart (s : St) (w : Nat) : s.up w = false → s.stopping = false →
      Step P s { s with up := upd s.up w true }
  /-- Other callers' requests come and go. -/
  | setFull (s : St) (w : Nat) (b : Bool) :
      Step P s { s with full := upd s.full w b }
  /-- `katipo_pool:stop/1` begins. -/
  | stop (s : St) : Step P s { s with stopping := true }
  /-- Its name goes once every worker is down. -/
  | gone (s : St) : s.stopping = true → (∀ w ∈ P.pool, s.up w = false) →
      Step P s { s with poolUp := false }

inductive Reach (P : Params) : St → Prop
  | init : Reach P init
  | step {s t : St} : Reach P s → Step P s t → Reach P t

/-- A refusal: `overload`, or `worker_died` for want of a worker running. -/
def Refused (o : Outcome) : Prop := o = .overload ∨ o = .nowork

end KatipoProofs.Spillover
