import KatipoProofs.Spillover.Proofs

/-!
# Spillover: what the fix needs

Explicit traces, each the one TLC found for the matching config:

* `KatipoSpilloverOld.cfg`, `KatipoSpilloverReoffer.cfg`: the first pick
  is full; the request spills over to a worker that writes it to its port
  and dies; going on after `worker_died`, the next worker writes it again.
  The re-offer alone is enough, whatever the other knobs and the pool.
* `KatipoSpilloverOldRefused.cfg`: the same with no worker left to try:
  the caller is told `overload` for a request that was written.
* `KatipoSpilloverOldNoproc.cfg`: the random pick is restarting, and
  `noproc` taken for `worker_died` on the first attempt is final, though
  another worker runs with room.
-/

namespace KatipoProofs.Spillover

/-- Going on after `worker_died`: the first pick is full, worker 1 writes
the request and dies, worker 2 writes it again. -/
theorem reoffer_twice_proof (P : Params) (hP : P.reofferDied = true) :
    ∃ s, Reach P s ∧ s.sent 0 = 2 := by
  have r1 := Reach.step Reach.init (Step.begin (P := P) _ 0 0 rfl rfl)
  have r2 := Reach.step r1 (Step.recv _ 0 rfl ⟨rfl, rfl⟩)
  have r3 := Reach.step r2 (Step.setFull _ 0 true)
  have r4 := Reach.step r3 (Step.decideFull _ 0 rfl ⟨rfl, rfl⟩ rfl)
  have r5 := Reach.step r4 (Step.retOverload _ 0 rfl rfl)
  have r6 := Reach.step r5
    (Step.candsUp _ 0 (1 :: 2 :: P.pool) rfl rfl (fun w hw => Or.inl (by simp [hw])))
  have r7 := Reach.step r6 (Step.nextCall _ 0 1 (2 :: P.pool) rfl rfl)
  have r8 := Reach.step r7 (Step.recv _ 0 rfl ⟨rfl, rfl⟩)
  have r9 := Reach.step r8 (Step.decideSend _ 0 rfl ⟨rfl, rfl⟩ rfl)
  have r10 := Reach.step r9 (Step.die _ 1 rfl)
  have r11 := Reach.step r10 (Step.retReoffer _ 0 rfl (Or.inl rfl) rfl hP)
  have r12 := Reach.step r11 (Step.nextCall _ 0 2 P.pool rfl rfl)
  have r13 := Reach.step r12 (Step.recv _ 0 rfl ⟨rfl, rfl⟩)
  have r14 := Reach.step r13 (Step.decideSend _ 0 rfl ⟨rfl, rfl⟩ rfl)
  exact ⟨_, r14, rfl⟩

/-- The protocol before the fix, two workers. -/
def pOld : Params :=
  { pool := [0, 1], reofferDied := true, noprocSeen := false, catchNoWorkers := false,
    bounded := false }

/-- The first pick is full, worker 1 writes the request and dies, and with
no candidate left the caller is told `overload`. -/
theorem old_refused_sent_proof :
    ∃ s, Reach pOld s ∧ s.outcome 0 = .overload ∧ s.sent 0 = 1 := by
  have r1 := Reach.step Reach.init (Step.begin (P := pOld) _ 0 0 rfl rfl)
  have r2 := Reach.step r1 (Step.recv _ 0 rfl ⟨rfl, rfl⟩)
  have r3 := Reach.step r2 (Step.setFull _ 0 true)
  have r4 := Reach.step r3 (Step.decideFull _ 0 rfl ⟨rfl, rfl⟩ rfl)
  have r5 := Reach.step r4 (Step.retOverload _ 0 rfl rfl)
  have r6 := Reach.step r5 (Step.candsUp _ 0 [1] rfl rfl (by decide))
  have r7 := Reach.step r6 (Step.nextCall _ 0 1 [] rfl rfl)
  have r8 := Reach.step r7 (Step.recv _ 0 rfl ⟨rfl, rfl⟩)
  have r9 := Reach.step r8 (Step.decideSend _ 0 rfl ⟨rfl, rfl⟩ rfl)
  have r10 := Reach.step r9 (Step.die _ 1 rfl)
  have r11 := Reach.step r10 (Step.retReoffer _ 0 rfl (Or.inl rfl) rfl rfl)
  have r12 := Reach.step r11 (Step.nextEmpty _ 0 rfl rfl)
  exact ⟨_, r12, rfl, rfl⟩

/-- Worker 0 is down when it is picked: `noproc`, taken for `worker_died`,
ends the request, though worker 1 runs with room and was never asked. -/
theorem old_noproc_refused_proof :
    ∃ s, Reach pOld s ∧ s.outcome 0 = .nowork ∧ s.up 1 = true ∧ s.full 1 = false ∧
      s.seen 0 1 = false := by
  have r1 := Reach.step Reach.init (Step.die (P := pOld) _ 0 rfl)
  have r2 := Reach.step r1 (Step.begin _ 0 0 rfl rfl)
  have r3 := Reach.step r2 (Step.retDied _ 0 rfl (Or.inr ⟨rfl, rfl⟩) (Or.inl rfl))
  exact ⟨_, r3, rfl, rfl, rfl, rfl⟩

end KatipoProofs.Spillover
