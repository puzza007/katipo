import KatipoProofs.Framing.Model

/-!
# Frames from Erlang: proofs
-/

namespace KatipoProofs.Framing

theorem decode_header (n : Nat) (h : n < 2 ^ 32) : decode (header n) = n := by
  simp only [decode, header]
  omega

@[simp] theorem length_header (n : Nat) : (header n).length = 4 := rfl

theorem stream_append (a b : List Bytes) : stream (a ++ b) = stream a ++ stream b := by
  induction a with
  | nil => rfl
  | cons p ps ih => simp [stream, ih, List.append_assoc]

theorem stream_cons (p : Bytes) (ps : List Bytes) :
    stream (p :: ps) = header p.length ++ (p ++ stream ps) := by
  simp [stream, frame, List.append_assoc]

theorem length_stream_cons (p : Bytes) (ps : List Bytes) :
    4 + p.length ≤ (stream (p :: ps)).length := by
  simp [stream_cons]

theorem WF.drop {fs : List Bytes} (h : WF fs) (j : Nat) : WF (fs.drop j) :=
  fun p hp => h p (List.mem_of_mem_drop hp)

theorem WF.tail {p : Bytes} {ps : List Bytes} (h : WF (p :: ps)) : WF ps :=
  fun q hq => h q (List.mem_cons_of_mem _ hq)

/-- If `a ++ b = c ++ d` and `c` is no longer than `a`... -/
theorem append_split {a b c d : Bytes} (h : a ++ b = c ++ d) (hl : c.length ≤ a.length) :
    ∃ m, a = c ++ m ∧ d = m ++ b := by
  rcases List.append_eq_append_iff.1 h with ⟨m, h1, h2⟩ | ⟨m, h1, h2⟩
  · -- c = a ++ m
    have : m = [] := by
      have := congrArg List.length h1; simp at this
      exact List.eq_nil_of_length_eq_zero (by omega)
    subst this
    simp at h1; subst h1
    exact ⟨[], by simp, by simpa using h2.symm⟩
  · exact ⟨m, h1, h2⟩

/-- What is held and what follows, measured against the frames not yet
dispatched: `rbuf` holds less than a whole frame (and, if it holds a whole
header, of a frame that fits in it), or `fbuf` holds the start of a frame
too large for `rbuf`, with `rbuf` empty. -/
def Pending (R : Nat) (rbuf : Bytes) : Option (Nat × Bytes) → List Bytes → Prop
  | none, rest => ∀ p ps, rest = p :: ps →
      rbuf.length < 4 ∨ (rbuf.length < 4 + p.length ∧ p.length + 4 ≤ R)
  | some (flen, f), rest => rbuf = [] ∧ ∃ p ps, rest = p :: ps ∧ flen = p.length ∧
      f.length < flen ∧ R < flen + 4

/-- `take_frames`, on any bytes that start a stream of whole frames. -/
theorem takeFrames_spec (R : Nat) :
    ∀ m (bs t : Bytes) (rest : List Bytes), bs.length < m → WF rest →
      bs ++ t = stream rest →
      ∃ j, (takeFrames R bs).1 = rest.take j ∧
        heldOf (takeFrames R bs).2.1 (takeFrames R bs).2.2 ++ t = stream (rest.drop j) ∧
        Pending R (takeFrames R bs).2.1 (takeFrames R bs).2.2 (rest.drop j) := by
  intro m
  induction m with
  | zero => intro bs _ _ h; omega
  | succ m ih =>
    intro bs t rest hlen hwf heq
    rw [takeFrames]
    by_cases h4 : 4 ≤ bs.length
    · simp only [h4, ite_true]
      cases rest with
      | nil =>
        simp [stream] at heq; rw [heq.1] at h4; simp at h4
      | cons p ps =>
        rw [stream_cons] at heq
        obtain ⟨hd, hdh, hdt⟩ := append_split (b := t) heq (by simp; omega)
        -- bs = header ++ hd, hd ++ t = p ++ stream ps
        have htake : bs.take 4 = header p.length := by
          rw [hdh]; exact List.take_left' rfl
        have hdrop : bs.drop 4 = hd := by
          rw [hdh]; exact List.drop_left' rfl
        have hdec : decode (bs.take 4) = p.length := by
          rw [htake]; exact decode_header _ (hwf p List.mem_cons_self)
        rw [hdec, hdrop]
        have hhd : hd.length = bs.length - 4 := by rw [← hdrop]; simp
        by_cases hfit : p.length ≤ hd.length
        · simp only [hfit, ite_true]
          obtain ⟨a, ha, hat⟩ := append_split hdt.symm hfit
          -- hd = p ++ a, stream ps = a ++ t
          have hta : hd.take p.length = p := by rw [ha]; exact List.take_left' rfl
          have hda : hd.drop p.length = a := by rw [ha]; exact List.drop_left' rfl
          rw [hta, hda]
          have hal : a.length < m := by
            have := congrArg List.length ha; simp at this; omega
          obtain ⟨j, h1, h2, h3⟩ := ih a t ps hal hwf.tail hat.symm
          exact ⟨j + 1, by simp [h1], by simpa using h2, by simpa using h3⟩
        · simp only [hfit, ite_false]
          by_cases hbig : R < p.length + 4
          · simp only [hbig, ite_true]
            refine ⟨0, by simp, ?_, ?_⟩
            · simp [heldOf, stream_cons, hdt]
            · exact ⟨rfl, p, ps, by simp, rfl, by omega, hbig⟩
          · simp only [hbig, ite_false]
            refine ⟨0, by simp, ?_, ?_⟩
            · simp [heldOf, stream_cons, heq]
            · intro p' ps' hp
              simp at hp; obtain ⟨rfl, rfl⟩ := hp
              right; omega
    · simp only [h4, ite_false]
      refine ⟨0, by simp, by simpa [heldOf] using heq, ?_⟩
      intro _ _ _; left; omega

/-- The invariant: what has been dispatched is the first frames, and what
is held, in the pipe and still to be written is the rest, held bytes
falling short of a whole frame. -/
def Inv (C : Cfg) (fs : List Bytes) (s : St) : Prop :=
  ∃ rest, fs = s.out ++ rest ∧ WF rest ∧ held s ++ s.pipe ++ s.todo = stream rest ∧
    Pending C.rbufSize s.rbuf s.fbuf rest

theorem inv_init (C : Cfg) (fs : List Bytes) (hwf : WF fs) : Inv C fs (init fs) := by
  refine ⟨fs, by simp [init], hwf, by simp [init, held, heldOf], ?_⟩
  intro _ _ _; left; simp [init]

/-- One read of `n` bytes, `n` no more than `room`. -/
theorem inv_absorb (C : Cfg) (fs : List Bytes) (s : St) (n : Nat)
    (hi : Inv C fs s) (hn : n ≤ room C s) :
    Inv C fs (afterRead C s n) := by
  obtain ⟨rest, hfs, hwf, heq, hp⟩ := hi
  unfold afterRead absorb
  cases hfb : s.fbuf with
  | none =>
    simp only
    have heq' : (s.rbuf ++ s.pipe.take n) ++ (s.pipe.drop n ++ s.todo) = stream rest := by
      rw [← heq]; simp only [held, heldOf, hfb, List.append_assoc]
      rw [← List.append_assoc (List.take _ _), List.take_append_drop]
    obtain ⟨j, h1, h2, h3⟩ := takeFrames_spec C.rbufSize _ _ _ _ (Nat.lt_succ_self _) hwf heq'
    refine ⟨rest.drop j, ?_, hwf.drop j, ?_, h3⟩
    · simp only [h1, List.append_assoc, List.take_append_drop]; exact hfs
    · simpa [held, List.append_assoc] using h2
  | some fb =>
    obtain ⟨flen, f⟩ := fb
    rw [hfb] at hp
    obtain ⟨hr, p, ps, hrest, hflen, hf, hbig⟩ := hp
    subst hrest
    have hroom : n ≤ flen - f.length := by
      unfold room at hn; rw [hfb] at hn; simp at hn; omega
    have heq2 : (f ++ s.pipe.take n) ++ (s.pipe.drop n ++ s.todo) = p ++ stream ps := by
      rw [stream_cons, held, hfb] at heq
      simp only [heldOf, List.append_assoc] at heq
      rw [hflen] at heq
      have := List.append_cancel_left heq
      rw [← this]; simp only [List.append_assoc]
      rw [← List.append_assoc (List.take _ _), List.take_append_drop]
    have hlen : (f ++ s.pipe.take n).length ≤ p.length := by
      simp only [List.length_append, List.length_take]; omega
    obtain ⟨a, ha, hat⟩ := append_split heq2.symm hlen
    by_cases hfull : (f ++ s.pipe.take n).length = flen
    · simp only [hfull, ite_true]
      have : a = [] := by
        have := congrArg List.length ha; simp at this hfull; exact List.eq_nil_of_length_eq_zero (by omega)
      subst this
      simp at ha
      refine ⟨ps, ?_, hwf.tail, ?_, ?_⟩
      · rw [hfs]; simp [ha]
      · simp [held, heldOf, hr, hat]
      · intro _ _ _; left; simp [hr]
    · simp only [hfull, ite_false]
      refine ⟨p :: ps, hfs, hwf, ?_, ⟨hr, p, ps, rfl, hflen, ?_, hbig⟩⟩
      · rw [← heq]; simp [held, heldOf, hfb, List.append_assoc]
      · have : (f ++ s.pipe.take n).length ≤ flen := by omega
        omega

theorem room_pos (C : Cfg) (hC : C.OK) (fs : List Bytes) (s : St) (hi : Inv C fs s) :
    0 < room C s := by
  obtain ⟨rest, _, _, heq, hp⟩ := hi
  unfold room
  have := hC.intMax
  cases hfb : s.fbuf with
  | none =>
    rw [hfb] at hp
    have hR := hC.rbuf
    cases rest with
    | nil =>
      have : s.rbuf = [] := by
        simp [held, heldOf, hfb, stream] at heq; exact heq.1
      simp [this]; omega
    | cons p ps =>
      rcases hp p ps rfl with h | h <;> (simp; omega)
  | some fb =>
    obtain ⟨flen, f⟩ := fb
    rw [hfb] at hp
    obtain ⟨_, _, _, _, _, hf, _⟩ := hp
    simp; omega

theorem absorb_pipe (C : Cfg) (s : St) (b : Bytes) : (absorb C s b).pipe = s.pipe := by
  unfold absorb; split
  · rfl
  · split <;> rfl

theorem absorb_todo (C : Cfg) (s : St) (b : Bytes) : (absorb C s b).todo = s.todo := by
  unfold absorb; split
  · rfl
  · split <;> rfl

theorem absorb_closed (C : Cfg) (s : St) (b : Bytes) : (absorb C s b).closed = s.closed := by
  unfold absorb; split
  · rfl
  · split <;> rfl

theorem absorb_exited (C : Cfg) (s : St) (b : Bytes) : (absorb C s b).exited = s.exited := by
  unfold absorb; split
  · rfl
  · split <;> rfl

theorem readN_le (C : Cfg) (s : St) (k : Nat) :
    readN C s k ≤ room C s ∧ readN C s k ≤ s.pipe.length := by
  unfold readN; omega

theorem readN_pos (C : Cfg) (s : St) (k : Nat) (hr : 0 < room C s) (hp : s.pipe ≠ []) :
    0 < readN C s k := by
  have : 0 < s.pipe.length := by
    cases h : s.pipe with
    | nil => exact absurd h hp
    | cons _ _ => simp
  unfold readN; omega

theorem inv_loop (C : Cfg) (fs : List Bytes) (ch : Nat → Res) :
    ∀ fuel i taken s, Inv C fs s → Inv C fs (loop C ch fuel i taken s) := by
  intro fuel
  induction fuel with
  | zero => intro _ _ s hi; exact hi
  | succ fuel ih =>
    intro i taken s hi
    unfold loop
    split
    · exact hi
    · split
      · exact ih _ _ _ hi
      · exact hi
      · exact hi
      · rename_i k _
        have hs' := inv_absorb C fs s (readN C s k) hi (readN_le C s k).1
        split
        · exact hi
        · split
          · split <;> exact hi
          · split
            · exact hs'
            · exact ih _ _ _ hs'

theorem inv_step (C : Cfg) (fs : List Bytes) {s s' : St} (hi : Inv C fs s)
    (h : Step C s s') : Inv C fs s' := by
  cases h with
  | write n _ =>
    obtain ⟨rest, h1, h2, h3, h4⟩ := hi
    refine ⟨rest, h1, h2, ?_, h4⟩
    rw [← h3]; simp [held, List.append_assoc]
  | close =>
    obtain ⟨rest, h1, h2, h3, h4⟩ := hi
    exact ⟨rest, h1, h2, h3, h4⟩
  | fire ch =>
    unfold callback; split
    · exact hi
    · exact inv_loop C fs ch _ _ _ _ hi

theorem inv_reach (C : Cfg) (fs : List Bytes) (hwf : WF fs) {s : St}
    (h : Reach C fs s) : Inv C fs s := by
  induction h with
  | init => exact inv_init C fs hwf
  | step _ hst ih => exact inv_step C fs ih hst

/-! ## What is held -/

theorem held_short (C : Cfg) (fs : List Bytes) (s : St) (hi : Inv C fs s) :
    ∃ rest, fs = s.out ++ rest ∧ held s ++ s.pipe ++ s.todo = stream rest ∧
      (rest = [] → held s = []) ∧
      (∀ p ps, rest = p :: ps → (held s).length < (frame p).length) := by
  obtain ⟨rest, h1, _, h3, h4⟩ := hi
  refine ⟨rest, h1, h3, ?_, ?_⟩
  · intro hr; subst hr
    simp [stream] at h3; exact h3.1
  · intro p ps hr
    subst hr
    simp only [frame, List.length_append, length_header]
    unfold held
    cases hfb : s.fbuf with
    | none =>
      rw [hfb] at h4
      simp only [heldOf]
      rcases h4 p ps rfl with h | h <;> omega
    | some fb =>
      obtain ⟨flen, f⟩ := fb
      rw [hfb] at h4
      obtain ⟨_, p', ps', hr, hl, hf, _⟩ := h4
      simp at hr; obtain ⟨rfl, rfl⟩ := hr
      simp [heldOf]; omega

/-! ## Progress -/

theorem afterRead_pipe (C : Cfg) (s : St) (n : Nat) :
    (afterRead C s n).pipe = s.pipe.drop n ∧ (afterRead C s n).todo = s.todo ∧
      (afterRead C s n).exited = s.exited ∧ (afterRead C s n).closed = s.closed := by
  unfold afterRead
  exact ⟨absorb_pipe .., absorb_todo .., absorb_exited .., absorb_closed ..⟩

theorem loop_pipe_le (C : Cfg) (ch : Nat → Res) :
    ∀ fuel i taken s, (loop C ch fuel i taken s).pipe.length ≤ s.pipe.length ∧
      (loop C ch fuel i taken s).todo = s.todo := by
  intro fuel
  induction fuel with
  | zero => intro _ _ s; exact ⟨Nat.le_refl _, rfl⟩
  | succ fuel ih =>
    intro i taken s
    unfold loop
    split
    · exact ⟨Nat.le_refl _, rfl⟩
    · split
      · exact ih _ _ _
      · exact ⟨Nat.le_refl _, rfl⟩
      · exact ⟨Nat.le_refl _, rfl⟩
      · rename_i k _
        have ha := afterRead_pipe C s (readN C s k)
        split
        · exact ⟨Nat.le_refl _, rfl⟩
        · split
          · split <;> exact ⟨Nat.le_refl _, rfl⟩
          · split
            · rw [ha.1, ha.2.1]; simp
            · have := ih (i + 1) (takenAfter s taken (readN C s k)) (afterRead C s (readN C s k))
              rw [ha.1, ha.2.1] at this
              simp at this
              exact ⟨by omega, this.2⟩

/-- A callback whose first read sees the data there is reads some. -/
theorem callback_progress (C : Cfg) (hC : C.OK) (hr : 0 < C.maxReads) (fs : List Bytes)
    (s : St) (hi : Inv C fs s) (hx : s.exited = false) (hp : s.pipe ≠ [])
    (ch : Nat → Res) (k : Nat) (h0 : ch 0 = .data k) :
    (callback C ch s).pipe.length < s.pipe.length := by
  have hroom := room_pos C hC fs s hi
  have hR := hC.rbuf
  have hn := readN_pos C s k hroom hp
  have hle := readN_le C s k
  have ha := afterRead_pipe C s (readN C s k)
  unfold callback
  simp only [hx, Bool.false_eq_true, ite_false]
  obtain ⟨m, hm⟩ : ∃ m, C.maxReads = m + 1 := ⟨C.maxReads - 1, by omega⟩
  rw [hm]
  unfold loop
  simp only [show ¬ C.rbufSize ≤ 0 by omega, ite_false, h0,
    show ¬ room C s = 0 by omega, hp, Nat.zero_add]
  split
  · rw [ha.1]; simp; omega
  · have := (loop_pipe_le C ch m 1 (takenAfter s 0 (readN C s k))
      (afterRead C s (readN C s k))).1
    rw [ha.1] at this
    simp at this
    omega

/-- A read that sees no error (`EAGAIN` and `EINTR` aside). -/
def NoFail (ch : Nat → Res) : Prop := ∀ i, ch i ≠ .fail

/-- Without read errors the loop exits only at end of file, the pipe
drained. -/
theorem loop_exit_eof (C : Cfg) (hC : C.OK) (fs : List Bytes) (ch : Nat → Res)
    (hnf : NoFail ch) :
    ∀ fuel i taken s, Inv C fs s → s.exited = false →
      (loop C ch fuel i taken s).exited = true → (loop C ch fuel i taken s).pipe = [] := by
  intro fuel
  induction fuel with
  | zero => intro _ _ s _ hx h; simp [loop, hx] at h
  | succ fuel ih =>
    intro i taken s hi hx h
    unfold loop at h ⊢
    by_cases hb : C.rbufSize ≤ taken
    · simp only [hb, ite_true] at h; rw [hx] at h; simp at h
    · simp only [hb, ite_false] at h ⊢
      cases hc : ch i with
      | intr => rw [hc] at h; exact ih _ _ _ hi hx h
      | again => rw [hc] at h; rw [hx] at h; simp at h
      | fail => exact absurd hc (hnf i)
      | data k =>
        rw [hc] at h
        have hroom := room_pos C hC fs s hi
        have hs' := inv_absorb C fs s (readN C s k) hi (readN_le C s k).1
        have ha := afterRead_pipe C s (readN C s k)
        simp only [show ¬ room C s = 0 by omega, ite_false] at h ⊢
        by_cases hp : s.pipe = []
        · simp only [hp, ite_true] at h ⊢
          by_cases hcl : s.closed = true
          · simp [hcl]
          · simp [hcl, hx] at h
        · simp only [hp, ite_false] at h ⊢
          by_cases hs : readN C s k < room C s
          · simp only [hs, ite_true] at h; rw [ha.2.2.1, hx] at h; simp at h
          · simp only [hs, ite_false] at h ⊢
            exact ih _ _ _ hs' (by rw [ha.2.2.1]; exact hx) h

/-! ## Liveness -/

/-- The kernel had nothing left and Erlang nothing more to write: every
frame was dispatched, and nothing is held. -/
theorem all_delivered (C : Cfg) (fs : List Bytes) (s : St) (hi : Inv C fs s)
    (hp : s.pipe = []) (ht : s.todo = []) : s.out = fs ∧ held s = [] := by
  obtain ⟨rest, h1, h2, h3, h4⟩ := held_short C fs s hi
  rw [hp, ht] at h2
  simp only [List.append_nil] at h2
  cases rest with
  | nil => exact ⟨by simp [h1], h3 rfl⟩
  | cons p ps =>
    have := h4 p ps rfl
    have h5 := length_stream_cons p ps
    rw [← h2] at h5
    simp [frame] at this
    omega

theorem callback_mono (C : Cfg) (ch : Nat → Res) (s : St) :
    (callback C ch s).pipe.length ≤ s.pipe.length ∧ (callback C ch s).todo = s.todo := by
  unfold callback; split
  · exact ⟨Nat.le_refl _, rfl⟩
  · exact loop_pipe_le C ch _ _ _ _

/-- A callback libevent makes while the pipe is readable, in which `read`
behaves as POSIX says it does on a readable pipe: the first read returns
data, and no read fails outright. -/
def Good (ch : Nat → Res) : Prop := (∃ k, ch 0 = .data k) ∧ NoFail ch

/-- Run the callbacks in turn. -/
def fireAll (C : Cfg) (chs : List (Nat → Res)) (s : St) : St :=
  chs.foldl (fun s ch => callback C ch s) s

theorem drain (C : Cfg) (hC : C.OK) (hr : 0 < C.maxReads) (fs : List Bytes) (hwf : WF fs) :
    ∀ (chs : List (Nat → Res)) (s : St), Reach C fs s → s.todo = [] →
      (s.exited = false ∨ s.pipe = []) → s.pipe.length ≤ chs.length →
      (∀ ch ∈ chs, Good ch) →
      Reach C fs (fireAll C chs s) ∧ (fireAll C chs s).pipe = [] ∧
        (fireAll C chs s).todo = [] := by
  intro chs
  induction chs with
  | nil =>
    intro s hs ht _ hl _
    simp only [fireAll, List.foldl_nil, List.length_nil] at hl ⊢
    exact ⟨hs, List.eq_nil_of_length_eq_zero (by omega), ht⟩
  | cons ch chs ih =>
    intro s hs ht hxp hl hg
    simp only [fireAll, List.foldl_cons]
    have hs1 : Reach C fs (callback C ch s) := Reach.step hs (Step.fire s ch)
    have hm := callback_mono C ch s
    have hm1 := hm.1
    simp only [List.length_cons] at hl
    have hi := inv_reach C fs hwf hs
    have hgood := hg ch List.mem_cons_self
    apply ih _ hs1 (by rw [hm.2]; exact ht) _ _ (fun c hc => hg c (List.mem_cons_of_mem _ hc))
    · by_cases hp : s.pipe = []
      · right; rw [hp, List.length_nil] at hm1; exact List.eq_nil_of_length_eq_zero (by omega)
      · rcases hxp with hx | hp'
        · by_cases hx1 : (callback C ch s).exited = true
          · right
            unfold callback at hx1 ⊢
            simp only [hx, Bool.false_eq_true, ite_false] at hx1 ⊢
            exact loop_exit_eof C hC fs ch hgood.2 _ _ _ _ hi hx hx1
          · left; simpa using hx1
        · exact absurd hp' hp
    · by_cases hp : s.pipe = []
      · rw [hp, List.length_nil] at hm1; omega
      · rcases hxp with hx | hp'
        · obtain ⟨k, hk⟩ := hgood.1
          have := callback_progress C hC hr fs s hi hx hp ch k hk
          omega
        · exact absurd hp' hp

/-- At end of file the reader stops, dispatching nothing more. -/
theorem eof_exits (C : Cfg) (hC : C.OK) (hr : 0 < C.maxReads) (fs : List Bytes) (s : St)
    (hi : Inv C fs s) (hx : s.exited = false) (hp : s.pipe = []) (hc : s.closed = true)
    (ch : Nat → Res) (k : Nat) (h0 : ch 0 = .data k) :
    (callback C ch s).exited = true ∧ (callback C ch s).out = s.out := by
  have hroom := room_pos C hC fs s hi
  have hR := hC.rbuf
  unfold callback
  simp only [hx, Bool.false_eq_true, ite_false]
  obtain ⟨m, hm⟩ : ∃ m, C.maxReads = m + 1 := ⟨C.maxReads - 1, by omega⟩
  rw [hm]
  unfold loop
  simp [show ¬ C.rbufSize ≤ 0 by omega, h0, show ¬ room C s = 0 by omega, hp, hc]

end KatipoProofs.Framing
