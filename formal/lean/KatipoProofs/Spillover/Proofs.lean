import KatipoProofs.Spillover.Model

/-!
# Spillover: invariants

`Outc` holds for every configuration: a caller has one outcome once done,
none before. `Once` holds once `worker_died` is final (`reofferDied =
false`): every send is the current call's, and a caller about to offer
the request again holds a call that sent nothing, so no request is
written twice and a refused one was never written. `Seen` holds with the
whole fix: every worker the caller passes over was found full or not
running.
-/

namespace KatipoProofs.Spillover

/-! ## One outcome -/

def OR (pc : PC) (outs : Nat) (o : Outcome) : Prop :=
  outs = (if pc = .done then 1 else 0) ∧ (pc ≠ .done → o = .none)

def Outc (s : St) : Prop := ∀ r, OR (s.pc r) (s.outcomes r) (s.outcome r)

theorem outc_finish {s : St} (hO : Outc s) {r : Nat} (hr : s.pc r ≠ .done) (o : Outcome)
    (f : Nat → Bool) (c : Nat → Call) :
    Outc (finish { s with first := f, call := c } r o) := by
  intro x
  have hx := hO x
  have hrr := hO r
  by_cases e : x = r
  · subst e; simp [finish, OR] at hrr ⊢; simp [hr] at hrr; omega
  · simp [finish, OR, e] at hx ⊢; exact hx

theorem outc_step {P : Params} {s t : St} (hO : Outc s) (h : Step P s t) : Outc t := by
  have fin := fun r (hr : s.pc r ≠ .done) o => outc_finish hO hr o s.first s.call
  cases h with
  | begin r w hp _ =>
    intro x; have hx := hO x
    by_cases e : x = r
    · subst e; simp [OR, hp] at hx ⊢; exact hx
    · simpa [OR, e] using hx
  | beginGone r hp _ => exact fin r (by simp [hp]) _
  | retOk r hp _ =>
    exact outc_finish hO (by simp [hp]) _ (upd s.first r false) s.call
  | retOverload r hp _ =>
    intro x; have hx := hO x
    by_cases e : x = r
    · subst e; simp [OR, hp] at hx ⊢; split <;> simp [hx]
    · simpa [OR, e] using hx
  | retNoproc r hp _ _ =>
    intro x; have hx := hO x
    by_cases e : x = r
    · subst e; simp [OR, hp] at hx ⊢; split <;> simp [hx]
    · simpa [OR, e] using hx
  | retDied r hp _ _ =>
    exact outc_finish hO (by simp [hp]) _ (upd s.first r false) s.call
  | retReoffer r hp _ _ _ =>
    intro x; have hx := hO x
    by_cases e : x = r
    · subst e; simp [OR, hp] at hx ⊢; exact hx
    · simpa [OR, e] using hx
  | timeout r _ hp _ => exact fin r (by simp [hp]) _
  | candsUp r _ hp _ _ =>
    intro x; have hx := hO x
    by_cases e : x = r
    · subst e; simp [OR, hp] at hx ⊢; exact hx
    · simpa [OR, e] using hx
  | candsGone r hp _ _ =>
    intro x; have hx := hO x
    by_cases e : x = r
    · subst e; simp [OR, hp] at hx ⊢; exact hx
    · simpa [OR, e] using hx
  | candsRaise r hp _ _ => exact fin r (by simp [hp]) _
  | nextCall r w l hp _ =>
    intro x; have hx := hO x
    by_cases e : x = r
    · subst e; simp [OR, hp] at hx ⊢; exact hx
    · simpa [OR, e] using hx
  | nextEmpty r hp _ => exact fin r (by simp [hp]) _
  | recv => exact hO
  | decideFull => exact hO
  | decideSend => exact hO
  | reply => exact hO
  | die => exact hO
  | restart => exact hO
  | setFull => exact hO
  | stop => exact hO
  | gone => exact hO

theorem outc_reach {P : Params} {s : St} (h : Reach P s) : Outc s := by
  induction h with
  | init => intro r; simp [OR, init]
  | step _ hs ih => exact outc_step ih hs

/-! ## At most once -/

/-- Request `r`'s part of `Once`. -/
def OnceR (pc : PC) (c : Call) (sent : Nat) (o : Outcome) : Prop :=
  sent = (if c.st = .sent ∨ c.st = .ok then 1 else 0) ∧
  ((pc = .cands ∨ pc = .next) → c.st = .overload ∨ c.st = .noproc) ∧
  (pc = .idle → c.st = .none) ∧
  (Refused o → c.st = .overload ∨ c.st = .noproc)

def Once (s : St) : Prop := ∀ r, OnceR (s.pc r) (s.call r) (s.sent r) (s.outcome r)

theorem res_overload {s : St} {c : Call} (h : res s c = .overload) : c.st = .overload := by
  unfold res at h; split at h <;> first | assumption | (split at h <;> cases h) | cases h

theorem res_noproc {s : St} {c : Call} (h : res s c = .noproc) : c.st = .noproc := by
  unfold res at h; split at h <;> first | assumption | (split at h <;> cases h) | cases h

theorem mkCall_st (s : St) (w : Nat) :
    (mkCall s w).st = .queued ∨ (mkCall s w).st = .noproc := by
  unfold mkCall; split <;> simp

/-- Only the caller's own components of request `r` change. -/
theorem once_upd {s t : St} (hI : Once s) (r : Nat)
    (hpc : ∀ x, x ≠ r → t.pc x = s.pc x) (hc : ∀ x, x ≠ r → t.call x = s.call x)
    (hs : ∀ x, x ≠ r → t.sent x = s.sent x) (ho : ∀ x, x ≠ r → t.outcome x = s.outcome x)
    (hr : OnceR (t.pc r) (t.call r) (t.sent r) (t.outcome r)) : Once t := by
  intro x
  by_cases e : x = r
  · subst e; exact hr
  · rw [hpc x e, hc x e, hs x e, ho x e]; exact hI x

theorem once_step {P : Params} (hP : P.reofferDied = false) {s t : St} (hI : Once s)
    (hO : Outc s) (h : Step P s t) : Once t := by
  cases h with
  | begin r w hp _ =>
    obtain ⟨h1, -, h3, h4⟩ := hI r
    have hn := h3 hp
    have hor := (hO r).2 (by simp [hp])
    refine once_upd hI r (fun x e => by simp [e]) (fun x e => by simp [e])
      (fun _ _ => rfl) (fun _ _ => rfl) ⟨?_, ?_, ?_, ?_⟩
    · rcases mkCall_st s w with h | h <;> simp [h1, hn, h]
    · simp
    · simp
    · simp [hor, Refused]
  | beginGone r hp _ =>
    obtain ⟨h1, -, h3, -⟩ := hI r
    refine once_upd hI r (fun x e => by simp [finish, e]) (fun _ _ => rfl)
      (fun _ _ => rfl) (fun x e => by simp [finish, e]) ⟨h1, by simp [finish], by simp [finish], ?_⟩
    simp [finish, Refused, h3 hp]
  | retOk r hp _ =>
    obtain ⟨h1, -, -, -⟩ := hI r
    refine once_upd hI r (fun x e => by simp [finish, e]) (fun _ _ => rfl)
      (fun _ _ => rfl) (fun x e => by simp [finish, e]) ⟨h1, by simp [finish], by simp [finish], ?_⟩
    simp [finish, Refused]
  | retOverload r hp hres =>
    obtain ⟨h1, -, -, h4⟩ := hI r
    have hst := res_overload hres
    refine once_upd hI r (fun x e => by simp [e]) (fun _ _ => rfl)
      (fun _ _ => rfl) (fun _ _ => rfl) ⟨h1, fun _ => Or.inl hst, ?_, h4⟩
    simp; split <;> simp
  | retNoproc r hp hres _ =>
    obtain ⟨h1, -, -, h4⟩ := hI r
    have hst := res_noproc hres
    refine once_upd hI r (fun x e => by simp [e]) (fun _ _ => rfl)
      (fun _ _ => rfl) (fun _ _ => rfl) ⟨h1, fun _ => Or.inr hst, ?_, h4⟩
    simp; split <;> simp
  | retDied r hp hres _ =>
    obtain ⟨h1, -, -, -⟩ := hI r
    refine once_upd hI r (fun x e => by simp [finish, e]) (fun _ _ => rfl)
      (fun _ _ => rfl) (fun x e => by simp [finish, e]) ⟨h1, by simp [finish], by simp [finish], ?_⟩
    intro hR
    simp only [finish, upd_same] at hR
    split at hR
    · next hn => exact Or.inr (res_noproc hn)
    · simp [Refused] at hR
  | retReoffer r _ _ _ h => simp [hP] at h
  | timeout r _ hp _ =>
    obtain ⟨h1, -, -, -⟩ := hI r
    refine once_upd hI r (fun x e => by simp [finish, e]) (fun _ _ => rfl)
      (fun _ _ => rfl) (fun x e => by simp [finish, e]) ⟨h1, by simp [finish], by simp [finish], ?_⟩
    simp [finish, Refused]
  | candsUp r l hp _ _ =>
    obtain ⟨h1, h2, -, h4⟩ := hI r
    refine once_upd hI r (fun x e => by simp [e]) (fun _ _ => rfl)
      (fun _ _ => rfl) (fun _ _ => rfl) ⟨h1, fun _ => h2 (Or.inl hp), by simp, h4⟩
  | candsGone r hp _ _ =>
    obtain ⟨h1, h2, -, h4⟩ := hI r
    refine once_upd hI r (fun x e => by simp [e]) (fun _ _ => rfl)
      (fun _ _ => rfl) (fun _ _ => rfl) ⟨h1, fun _ => h2 (Or.inl hp), by simp, h4⟩
  | candsRaise r hp _ _ =>
    obtain ⟨h1, -, -, -⟩ := hI r
    refine once_upd hI r (fun x e => by simp [finish, e]) (fun _ _ => rfl)
      (fun _ _ => rfl) (fun x e => by simp [finish, e]) ⟨h1, by simp [finish], by simp [finish], ?_⟩
    simp [finish, Refused]
  | nextCall r w l hp _ =>
    obtain ⟨h1, h2, -, -⟩ := hI r
    have hst := h2 (Or.inr hp)
    have hor := (hO r).2 (by simp [hp])
    refine once_upd hI r (fun x e => by simp [e]) (fun x e => by simp [e])
      (fun _ _ => rfl) (fun _ _ => rfl) ⟨?_, by simp, by simp, by simp [hor, Refused]⟩
    rcases hst with h | h <;> rcases mkCall_st s w with h' | h' <;> simp [h1, h, h']
  | nextEmpty r hp _ =>
    obtain ⟨h1, h2, -, -⟩ := hI r
    refine once_upd hI r (fun x e => by simp [finish, e]) (fun _ _ => rfl)
      (fun _ _ => rfl) (fun x e => by simp [finish, e])
      ⟨h1, by simp [finish], by simp [finish], fun _ => h2 (Or.inr hp)⟩
  | recv r hq _ =>
    obtain ⟨h1, h2, h3, h4⟩ := hI r
    refine once_upd hI r (fun _ _ => rfl) (fun x e => by simp [setSt, e])
      (fun _ _ => rfl) (fun _ _ => rfl) ⟨?_, ?_, ?_, ?_⟩
    · simp [setSt, h1, hq]
    · intro h; rcases h2 h with h | h <;> simp [hq] at h
    · intro h; have := h3 h; simp [hq] at this
    · intro h; rcases h4 h with h | h <;> simp [hq] at h
  | decideFull r hq _ _ =>
    obtain ⟨h1, h2, h3, h4⟩ := hI r
    refine once_upd hI r (fun _ _ => rfl) (fun x e => by simp [setSt, e])
      (fun _ _ => rfl) (fun _ _ => rfl) ⟨?_, by simp [setSt], ?_, by simp [setSt]⟩
    · simp [setSt, h1, hq]
    · intro h; have := h3 h; simp [hq] at this
  | decideSend r hq _ _ =>
    obtain ⟨h1, h2, h3, h4⟩ := hI r
    refine once_upd hI r (fun _ _ => rfl) (fun x e => by simp [setSt, e])
      (fun x e => by simp [e]) (fun _ _ => rfl) ⟨?_, ?_, ?_, ?_⟩
    · simp [setSt, h1, hq]
    · intro h; rcases h2 h with h | h <;> simp [hq] at h
    · intro h; have := h3 h; simp [hq] at this
    · intro h; rcases h4 h with h | h <;> simp [hq] at h
  | reply r hq _ =>
    obtain ⟨h1, h2, h3, h4⟩ := hI r
    refine once_upd hI r (fun _ _ => rfl) (fun x e => by simp [setSt, e])
      (fun _ _ => rfl) (fun _ _ => rfl) ⟨?_, ?_, ?_, ?_⟩
    · simp [setSt, h1, hq]
    · intro h; rcases h2 h with h | h <;> simp [hq] at h
    · intro h; have := h3 h; simp [hq] at this
    · intro h; rcases h4 h with h | h <;> simp [hq] at h
  | die => exact hI
  | restart => exact hI
  | setFull => exact hI
  | stop => exact hI
  | gone => exact hI

theorem once_reach {P : Params} (hP : P.reofferDied = false) {s : St} (h : Reach P s) :
    Once s := by
  induction h with
  | init => intro r; simp [OnceR, init, Refused]
  | step hr hs ih => exact once_step hP ih (outc_reach hr) hs

/-! ## Refused only when every worker was found unable -/

/-- Request `r`'s part of `Seen`. -/
def SeenR (P : Params) (pc : PC) (first : Bool) (c : Call) (cands : List Nat)
    (seen : Nat → Bool) (o : Outcome) : Prop :=
  (pc = .idle → first = true) ∧
  ((pc = .cands ∨ pc = .next) → first = false) ∧
  (pc = .next → ∀ w ∈ P.pool, seen w = true ∨ w ∈ cands) ∧
  (pc = .wait → first = false → ∀ w ∈ P.pool, seen w = true ∨ w ∈ cands ∨ w = c.w) ∧
  (Refused o → ∀ w ∈ P.pool, seen w = true)

structure Seen (P : Params) (s : St) : Prop where
  gone : s.poolUp = false → s.stopping = true ∧ ∀ w ∈ P.pool, s.up w = false
  req : ∀ r, SeenR P (s.pc r) (s.first r) (s.call r) (s.cands r) (s.seen r) (s.outcome r)

theorem seen_upd {P : Params} {s t : St} (hS : Seen P s) (r : Nat)
    (hg : t.poolUp = false → t.stopping = true ∧ ∀ w ∈ P.pool, t.up w = false)
    (hpc : ∀ x, x ≠ r → t.pc x = s.pc x) (hf : ∀ x, x ≠ r → t.first x = s.first x)
    (hc : ∀ x, x ≠ r → t.call x = s.call x) (hca : ∀ x, x ≠ r → t.cands x = s.cands x)
    (hs : ∀ x, x ≠ r → t.seen x = s.seen x) (ho : ∀ x, x ≠ r → t.outcome x = s.outcome x)
    (hr : SeenR P (t.pc r) (t.first r) (t.call r) (t.cands r) (t.seen r) (t.outcome r)) :
    Seen P t := by
  refine ⟨hg, fun x => ?_⟩
  by_cases e : x = r
  · subst e; exact hr
  · rw [hpc x e, hf x e, hc x e, hca x e, hs x e, ho x e]; exact hS.req x

/-- Steps that leave every caller alone. -/
theorem seen_env {P : Params} {s t : St} (hS : Seen P s)
    (hg : t.poolUp = false → t.stopping = true ∧ ∀ w ∈ P.pool, t.up w = false)
    (hpc : t.pc = s.pc) (hf : t.first = s.first) (hc : t.call = s.call)
    (hca : t.cands = s.cands) (hs : t.seen = s.seen) (ho : t.outcome = s.outcome) :
    Seen P t := ⟨hg, fun x => by rw [hpc, hf, hc, hca, hs, ho]; exact hS.req x⟩

theorem seen_finish {P : Params} {s : St} (hS : Seen P s) (r : Nat) (o : Outcome)
    (f : Nat → Bool) (hf : ∀ x, x ≠ r → f x = s.first x)
    (ho : Refused o → ∀ w ∈ P.pool, s.seen r w = true) :
    Seen P (finish { s with first := f } r o) := by
  refine seen_upd hS r hS.gone (fun x e => by simp [finish, e]) hf (fun _ _ => rfl)
    (fun _ _ => rfl) (fun _ _ => rfl) (fun x e => by simp [finish, e]) ?_
  refine ⟨by simp [finish], by simp [finish], by simp [finish], by simp [finish], ?_⟩
  simpa [finish] using ho

theorem seenR_call {P : Params} {pc : PC} {f : Bool} {c c' : Call} {l : List Nat}
    {sn : Nat → Bool} {o : Outcome} (hw : c'.w = c.w) (h : SeenR P pc f c l sn o) :
    SeenR P pc f c' l sn o := by
  obtain ⟨h1, h2, h3, h4, h5⟩ := h
  exact ⟨h1, h2, h3, by rw [hw]; exact h4, h5⟩

/-- The worker's steps change only how far a call got. -/
theorem seen_setSt {P : Params} {s : St} (hS : Seen P s) (r : Nat) (st : Stage) :
    Seen P { s with call := setSt s r st } := by
  refine ⟨hS.gone, fun x => ?_⟩
  by_cases e : x = r
  · subst e; exact seenR_call (by simp [setSt]) (hS.req x)
  · simpa [setSt, e] using hS.req x

theorem seen_step {P : Params} (hR : P.reofferDied = false) (hN : P.noprocSeen = true)
    {s t : St} (hS : Seen P s) (h : Step P s t) : Seen P t := by
  cases h with
  | begin r w hp _ =>
    obtain ⟨h1, -, -, -, h5⟩ := hS.req r
    refine seen_upd hS r hS.gone (fun x e => by simp [e]) (fun _ _ => rfl)
      (fun x e => by simp [e]) (fun _ _ => rfl) (fun _ _ => rfl) (fun _ _ => rfl) ?_
    refine ⟨by simp, by simp, by simp, ?_, h5⟩
    intro _ hf; simp [h1 hp] at hf
  | beginGone r _ _ =>
    have := seen_finish hS r .raised s.first (fun _ _ => rfl) (by simp [Refused])
    exact this
  | retOk r _ _ =>
    exact seen_finish hS r .ok (upd s.first r false) (fun x e => by simp [e]) (by simp [Refused])
  | retOverload r hp _ =>
    obtain ⟨-, -, -, h4, h5⟩ := hS.req r
    refine seen_upd hS r hS.gone (fun x e => by simp [e]) (fun x e => by simp [e])
      (fun _ _ => rfl) (fun _ _ => rfl) (fun x e => by simp [see, e]) (fun _ _ => rfl) ?_
    refine ⟨by simp; split <;> simp, by simp, ?_, by simp; split <;> simp, ?_⟩
    · intro hn w hw
      have hf : s.first r = false := by
        cases hfr : s.first r <;> simp_all
      rcases h4 hp hf w hw with h | h | h
      · simp [see, upd, h]
      · exact Or.inr h
      · simp [see, upd, h]
    · intro ho w hw; simp [see, upd, h5 ho w hw]
  | retNoproc r hp _ _ =>
    obtain ⟨-, -, -, h4, h5⟩ := hS.req r
    refine seen_upd hS r hS.gone (fun x e => by simp [e]) (fun x e => by simp [e])
      (fun _ _ => rfl) (fun _ _ => rfl) (fun x e => by simp [see, e]) (fun _ _ => rfl) ?_
    refine ⟨by simp; split <;> simp, by simp, ?_, by simp; split <;> simp, ?_⟩
    · intro hn w hw
      have hf : s.first r = false := by
        cases hfr : s.first r <;> simp_all
      rcases h4 hp hf w hw with h | h | h
      · simp [see, upd, h]
      · exact Or.inr h
      · simp [see, upd, h]
    · intro ho w hw; simp [see, upd, h5 ho w hw]
  | retDied r _ hres _ =>
    have hd : res s (s.call r) = .died := by
      rcases hres with h | ⟨-, h⟩
      · exact h
      · simp [hN] at h
    exact seen_finish hS r _ (upd s.first r false) (fun x e => by simp [e])
      (by simp [hd, Refused])
  | retReoffer _ _ _ _ h => simp [hR] at h
  | timeout r _ _ _ =>
    exact seen_finish hS r .timeout s.first (fun _ _ => rfl) (by simp [Refused])
  | candsUp r l hp _ hl =>
    obtain ⟨-, h2, -, -, h5⟩ := hS.req r
    refine seen_upd hS r hS.gone (fun x e => by simp [e]) (fun _ _ => rfl)
      (fun _ _ => rfl) (fun x e => by simp [e]) (fun x e => by simp [seeDown, e])
      (fun _ _ => rfl) ?_
    refine ⟨by simp, fun _ => h2 (Or.inl hp), ?_, by simp, ?_⟩
    · intro _ w hw
      rcases hl w hw with h | h | h
      · exact Or.inr (by simp [h])
      · simp [seeDown, h]
      · simp [seeDown, h]
    · intro ho w hw; simp [seeDown, h5 ho w hw]
  | candsGone r hp hg _ =>
    obtain ⟨-, h2, -, -, h5⟩ := hS.req r
    have hdown := (hS.gone hg).2
    refine seen_upd hS r hS.gone (fun x e => by simp [e]) (fun _ _ => rfl)
      (fun _ _ => rfl) (fun x e => by simp [e]) (fun x e => by simp [seeDown, e])
      (fun _ _ => rfl) ?_
    refine ⟨by simp, fun _ => h2 (Or.inl hp), ?_, by simp, ?_⟩
    · intro _ w hw; simp [seeDown, hdown w hw]
    · intro ho w hw; simp [seeDown, h5 ho w hw]
  | candsRaise r _ _ _ =>
    exact seen_finish hS r .raisedLate s.first (fun _ _ => rfl) (by simp [Refused])
  | nextCall r w l hp hc =>
    obtain ⟨-, h2, h3, -, h5⟩ := hS.req r
    refine seen_upd hS r hS.gone (fun x e => by simp [e]) (fun _ _ => rfl)
      (fun x e => by simp [e]) (fun x e => by simp [e]) (fun _ _ => rfl)
      (fun _ _ => rfl) ?_
    refine ⟨by simp, by simp, by simp, ?_, h5⟩
    intro _ _ v hv
    rcases h3 hp v hv with h | h
    · exact Or.inl h
    · rw [hc] at h
      rcases List.mem_cons.mp h with h | h
      · exact Or.inr (Or.inr (by simp [mkCall, h]))
      · exact Or.inr (Or.inl (by simp [h]))
  | nextEmpty r hp hc =>
    obtain ⟨-, -, h3, -, -⟩ := hS.req r
    refine seen_finish hS r _ s.first (fun _ _ => rfl) (fun _ w hw => ?_)
    rcases h3 hp w hw with h | h
    · exact h
    · simp [hc] at h
  | recv r _ _ => exact seen_setSt hS r _
  | decideFull r _ _ _ => exact seen_setSt hS r _
  | decideSend r _ _ _ =>
    have := seen_setSt hS r .sent
    exact ⟨this.gone, this.req⟩
  | reply r _ _ => exact seen_setSt hS r _
  | die w _ =>
    refine seen_env hS (fun hg => ?_) rfl rfl rfl rfl rfl rfl
    obtain ⟨h1, h2⟩ := hS.gone hg
    refine ⟨h1, fun v hv => ?_⟩
    by_cases e : v = w
    · subst e; simp
    · simp [e, h2 v hv]
  | restart w _ hst =>
    refine seen_env hS (fun hg => ?_) rfl rfl rfl rfl rfl rfl
    have := (hS.gone hg).1; simp [hst] at this
  | setFull => exact seen_env hS hS.gone rfl rfl rfl rfl rfl rfl
  | stop =>
    exact seen_env hS (fun hg => ⟨rfl, (hS.gone hg).2⟩) rfl rfl rfl rfl rfl rfl
  | gone hst hall => exact seen_env hS (fun _ => ⟨hst, hall⟩) rfl rfl rfl rfl rfl rfl

theorem seen_reach {P : Params} (hR : P.reofferDied = false) (hN : P.noprocSeen = true)
    {s : St} (h : Reach P s) : Seen P s := by
  induction h with
  | init =>
    refine ⟨fun h => by simp [init] at h, fun r => ?_⟩
    refine ⟨fun _ => rfl, ?_, ?_, ?_, ?_⟩ <;> simp [init, Refused]
  | step _ hs ih => exact seen_step hR hN ih hs

end KatipoProofs.Spillover
