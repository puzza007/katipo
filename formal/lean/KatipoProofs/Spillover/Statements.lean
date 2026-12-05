import KatipoProofs.Spillover.Counterexamples

/-!
# Spillover: headline statements (frozen)

Proofs live in `Spillover/Proofs.lean` and `Spillover/Counterexamples.lean`;
this file pins what was agreed and only delegates. Every statement holds
for any number of workers and requests, any number of deaths and
restarts, any candidate order, and any interleaving -- TLC checked three
workers, one or two requests and two deaths.

Frozen 2026-12-05.
-/

namespace KatipoProofs.Spillover.Statements
open KatipoProofs.Spillover

/-- With `worker_died` final, no request is written to a port twice,
across all the pool's workers (`AtMostOnceSend`). -/
theorem at_most_once_send (P : Params) (hP : P.reofferDied = false) (s : St)
    (h : Reach P s) (r : Nat) : s.sent r ≤ 1 := by
  rw [(once_reach hP h r).1]; split <;> omega

/-- Each caller gets one outcome once done, and none before (`OneOutcome`),
whatever the knobs. -/
theorem one_outcome (P : Params) (s : St) (h : Reach P s) (r : Nat) :
    s.outcomes r = (if s.pc r = .done then 1 else 0) ∧
      (s.pc r ≠ .done → s.outcome r = .none) :=
  outc_reach h r

/-- A caller told `overload`, or `worker_died` for want of a worker
running, was never sent: it may try again (`RefusedNotSent`). -/
theorem refused_not_sent (P : Params) (hP : P.reofferDied = false) (s : St)
    (h : Reach P s) (r : Nat) (ho : Refused (s.outcome r)) : s.sent r = 0 := by
  obtain ⟨h1, -, -, h4⟩ := once_reach hP h r
  rw [h1]; rcases h4 ho with e | e <;> simp [e]

/-- With the fix, a request is refused only once every worker of the pool
was found full or not running at some moment of its admission
(`NoNeedlessRefusal`). -/
theorem no_needless_refusal (P : Params) (hR : P.reofferDied = false)
    (hN : P.noprocSeen = true) (s : St) (h : Reach P s) (r : Nat)
    (ho : Refused (s.outcome r)) : ∀ w ∈ P.pool, s.seen r w = true :=
  ((seen_reach hR hN h).req r).2.2.2.2 ho

/-- Going on after `worker_died` writes a request twice, whatever the rest
of the protocol (`KatipoSpilloverOld.cfg`, `KatipoSpilloverReoffer.cfg`). -/
theorem reoffer_sends_twice (P : Params) (hP : P.reofferDied = true) :
    ∃ s, Reach P s ∧ s.sent 0 = 2 :=
  reoffer_twice_proof P hP

/-- Before the fix, a caller could be told `overload` for a request that
was written to a port (`KatipoSpilloverOldRefused.cfg`). -/
theorem old_refused_sent :
    ∃ (P : Params) (s : St), P.reofferDied = true ∧ P.noprocSeen = false ∧ Reach P s ∧
      Refused (s.outcome 0) ∧ s.sent 0 = 1 := by
  obtain ⟨s, h1, h2, h3⟩ := old_refused_sent_proof
  exact ⟨pOld, s, rfl, rfl, h1, Or.inl h2, h3⟩

/-- Before the fix, a request whose random pick was restarting was
refused while another worker ran with room (`KatipoSpilloverOldNoproc.cfg`). -/
theorem old_noproc_refused :
    ∃ (P : Params) (s : St), P.reofferDied = true ∧ P.noprocSeen = false ∧ Reach P s ∧
      Refused (s.outcome 0) ∧
      ∃ w ∈ P.pool, s.up w = true ∧ s.full w = false ∧ s.seen 0 w = false := by
  obtain ⟨s, h1, h2, h3, h4, h5⟩ := old_noproc_refused_proof
  exact ⟨pOld, s, rfl, rfl, h1, Or.inr h2, 1, by decide, h3, h4, h5⟩

end KatipoProofs.Spillover.Statements
