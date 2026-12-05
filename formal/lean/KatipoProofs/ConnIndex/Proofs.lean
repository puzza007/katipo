import KatipoProofs.ConnIndex.Model

/-!
# The transfer hash: proofs
-/

namespace KatipoProofs.ConnIndex

/-! ## Trailing zeros -/

theorem mem_takeWhile {α : Type} {p : α → Bool} :
    ∀ {l : List α} {x : α}, x ∈ l.takeWhile p → p x = true
  | [], _, h => by simp at h
  | a :: l, x, h => by
    simp only [List.takeWhile_cons] at h
    split at h
    · rename_i ha
      rcases List.mem_cons.1 h with h | h
      · subst h; exact ha
      · exact mem_takeWhile h
    · simp at h

theorem flatMap_nil_fn {α : Type} (l : List Nat) :
    l.flatMap (fun _ => ([] : List α)) = [] := by
  induction l with
  | nil => rfl
  | cons _ _ ih => simp only [List.flatMap_cons, ih, List.append_nil]

theorem strip_append_zeros (w : List UInt32) (k : Nat) :
    strip (w ++ List.replicate k 0) = strip w := by
  unfold strip
  rw [List.reverse_append, List.reverse_replicate, List.dropWhile_append,
    List.dropWhile_replicate]
  simp

theorem eq_strip_append (w : List UInt32) :
    ∃ k, w = strip w ++ List.replicate k 0 := by
  refine ⟨(w.reverse.takeWhile (· == 0)).length, ?_⟩
  have hz : w.reverse.takeWhile (· == 0) =
      List.replicate (w.reverse.takeWhile (· == 0)).length 0 := by
    apply List.eq_replicate_iff.2
    refine ⟨rfl, fun x hx => ?_⟩
    have := mem_takeWhile hx
    simpa using this
  have h := @List.takeWhile_append_dropWhile _ (· == (0 : UInt32)) w.reverse
  unfold strip
  conv => lhs; rw [← List.reverse_reverse w, ← h]
  rw [List.reverse_append, ← List.reverse_replicate, ← hz]

theorem padEq_iff (a b : List UInt32) : padEq a b ↔ strip a = strip b := by
  constructor
  · rintro ⟨i, j, h⟩
    rw [← strip_append_zeros a i, h, strip_append_zeros]
  · intro h
    obtain ⟨ka, ha⟩ := eq_strip_append a
    obtain ⟨kb, hb⟩ := eq_strip_append b
    refine ⟨kb, ka, ?_⟩
    rw [ha, hb, h, List.append_assoc, List.append_assoc,
      List.replicate_append_replicate, List.replicate_append_replicate, Nat.add_comm]

theorem strip_take_strip (w : List UInt32) (n : Nat) :
    strip (w.take n) = strip ((strip w).take n) := by
  obtain ⟨k, hk⟩ := eq_strip_append w
  conv => lhs; rw [hk]
  rw [List.take_append, List.take_replicate, strip_append_zeros]

theorem refEq_strip {a b : Ref} (h : refEq a b = true) : strip a.words = strip b.words := by
  simp only [refEq, Bool.and_eq_true, beq_iff_eq] at h
  exact h.2

/-- The shipped `ref_bucket` puts refs `ei_cmp_refs` finds equal in the
same bucket, whatever their `len`. -/
theorem refBucket_resp (a b : Ref) (n : Nat) (h : refEq a b = true) :
    refBucket a n = refBucket b n := by
  unfold refBucket
  rw [strip_take_strip a.words, strip_take_strip b.words, refEq_strip h]

theorem refBucket_lt (r : Ref) (n : Nat) (hn : 0 < n) : refBucket r n < n := by
  simp only [refBucket]
  exact Nat.lt_of_le_of_lt Nat.and_le_right (by omega)

theorem refBucket_hash : Hash refBucket :=
  ⟨refBucket_lt, refBucket_resp⟩

/-! ## Buckets -/

theorem flatMap_upd_not_mem (B : Nat → List Conn) (i : Nat) (l : List Conn) :
    ∀ is : List Nat, i ∉ is → is.flatMap (upd B i l) = is.flatMap B
  | [], _ => rfl
  | h :: t, hi => by
    simp only [List.mem_cons, not_or] at hi
    simp only [List.flatMap_cons, upd, Ne.symm hi.1, ite_false]
    rw [flatMap_upd_not_mem B i l t hi.2]

theorem flatMap_upd_cons (B : Nat → List Conn) (i : Nat) (c : Conn) :
    ∀ is : List Nat, is.Nodup → i ∈ is →
      (is.flatMap (upd B i (c :: B i))).Perm (c :: is.flatMap B)
  | [], _, hi => by simp at hi
  | h :: t, hn, hi => by
    rw [List.nodup_cons] at hn
    by_cases hh : h = i
    · subst hh
      simp only [List.flatMap_cons, upd, ite_true]
      rw [flatMap_upd_not_mem B h _ t hn.1]
      exact List.Perm.refl _
    · have hit : i ∈ t := by
        rcases List.mem_cons.1 hi with h' | h'
        · exact absurd h'.symm hh
        · exact h'
      simp only [List.flatMap_cons]
      have e : upd B i (c :: B i) h = B h := by simp [upd, hh]
      rw [e]
      exact ((flatMap_upd_cons B i c t hn.2 hit).append_left (B h)).trans List.perm_middle

theorem flatMap_upd_erase (B : Nat → List Conn) (i : Nat) (c : Conn)
    (hc : c ∈ B i) :
    ∀ is : List Nat, is.Nodup → i ∈ is → (∀ j ∈ is, j ≠ i → c ∉ B j) →
      is.flatMap (upd B i ((B i).erase c)) = (is.flatMap B).erase c
  | [], _, hi, _ => by simp at hi
  | h :: t, hn, hi, hout => by
    rw [List.nodup_cons] at hn
    by_cases hh : h = i
    · subst hh
      simp only [List.flatMap_cons, upd, ite_true]
      rw [flatMap_upd_not_mem B h _ t hn.1, List.erase_append_left _ hc]
    · have hit : i ∈ t := by
        rcases List.mem_cons.1 hi with h' | h'
        · exact absurd h'.symm hh
        · exact h'
      simp only [List.flatMap_cons]
      have e : upd B i ((B i).erase c) h = B h := by simp [upd, hh]
      rw [e, flatMap_upd_erase B i c hc t hn.2 hit
        (fun j hj => hout j (List.mem_cons_of_mem _ hj)),
        List.erase_append_right _ (hout h List.mem_cons_self hh)]

theorem mem_contents {t : Table} {c : Conn} :
    c ∈ contents t ↔ ∃ j, j < t.nb ∧ c ∈ t.B j := by
  simp [contents, List.mem_flatMap]

/-- Every transfer sits in the bucket its ref hashes to. -/
def Placed (idx : Ref → Nat → Nat) (t : Table) : Prop :=
  ∀ j c, c ∈ t.B j → j < t.nb ∧ idx c.ref t.nb = j

section
variable {idx : Ref → Nat → Nat} (H : Hash idx)
include H

theorem contents_hashConn (t : Table) (c : Conn) (hn : 0 < t.nb) :
    (contents (hashConn idx t c)).Perm (c :: contents t) := by
  unfold contents hashConn
  exact flatMap_upd_cons t.B _ c _ List.nodup_range
    (List.mem_range.2 (H.lt _ _ hn))

theorem placed_hashConn (t : Table) (c : Conn) (hn : 0 < t.nb) (hp : Placed idx t) :
    Placed idx (hashConn idx t c) := by
  intro j x hx
  simp only [hashConn, upd] at hx ⊢
  split at hx
  · rename_i hj
    subst hj
    rcases List.mem_cons.1 hx with h | h
    · subst h; exact ⟨H.lt _ _ hn, rfl⟩
    · exact hp _ _ h
  · exact hp _ _ hx

theorem foldl_hashConn (L : List Conn) :
    ∀ t : Table, 0 < t.nb → Placed idx t →
      (L.foldl (hashConn idx) t).nb = t.nb ∧
      (L.foldl (hashConn idx) t).nconns = t.nconns ∧
      Placed idx (L.foldl (hashConn idx) t) ∧
      (contents (L.foldl (hashConn idx) t)).Perm (L.reverse ++ contents t) := by
  induction L with
  | nil => intro t _ hp; exact ⟨rfl, rfl, hp, by simp⟩
  | cons x xs ih =>
    intro t hn hp
    simp only [List.foldl_cons]
    obtain ⟨h1, h2, h3, h4⟩ := ih (hashConn idx t x) hn (placed_hashConn H t x hn hp)
    refine ⟨h1, h2, h3, ?_⟩
    refine h4.trans ?_
    rw [List.reverse_cons, List.append_assoc]
    exact (contents_hashConn H t x hn).append_left _ |>.trans (by simp)

theorem resize_spec (t : Table) (n : Nat) (hn : 0 < n) :
    (resize idx t n).nb = n ∧ (resize idx t n).nconns = t.nconns ∧
      Placed idx (resize idx t n) ∧ (contents (resize idx t n)).Perm (contents t) := by
  obtain ⟨h1, h2, h3, h4⟩ := foldl_hashConn H (contents t)
    { nb := n, B := fun _ => [], nconns := t.nconns } hn (by intro j c hc; simp at hc)
  refine ⟨h1, h2, h3, h4.trans ?_⟩
  simp only [contents, flatMap_nil_fn, List.append_nil]
  exact List.reverse_perm _

end

/-- The table stands for the list `live`. -/
structure Inv (idx : Ref → Nat → Nat) (t : Table) (live : List Conn) : Prop where
  pos : 0 < t.nb
  placed : Placed idx t
  perm : (contents t).Perm live
  count : t.nconns = live.length
  nodup : live.Nodup
  load : t.nconns ≤ t.nb

section
variable {idx : Ref → Nat → Nat} (H : Hash idx)
include H

theorem inv_init : Inv idx (init idx) [] := by
  obtain ⟨h1, h2, h3, h4⟩ := resize_spec H { nb := 0, B := fun _ => [], nconns := 0 } 256 (by decide)
  refine ⟨by unfold init; rw [h1]; decide, h3, ?_, h2, List.nodup_nil,
    by unfold init; rw [h1, h2]; decide⟩
  unfold init
  exact h4.trans (by simp [contents])

theorem inv_register (t : Table) (live : List Conn) (c : Conn)
    (hi : Inv idx t live) (hc : c ∉ live) :
    Inv idx (register idx t c) (c :: live) := by
  -- the table after the resize, if any
  have pre : ∃ t1 : Table, (if t.nb ≤ t.nconns then resize idx t (t.nb * 2) else t) = t1 ∧
      0 < t1.nb ∧ Placed idx t1 ∧ (contents t1).Perm live ∧ t1.nconns = live.length ∧
      t1.nconns + 1 ≤ t1.nb := by
    refine ⟨_, rfl, ?_⟩
    split
    · rename_i hle
      obtain ⟨h1, h2, h3, h4⟩ := resize_spec H t (t.nb * 2) (by have := hi.pos; omega)
      refine ⟨by rw [h1]; have := hi.pos; omega, h3, h4.trans hi.perm, by rw [h2]; exact hi.count, ?_⟩
      rw [h1, h2]; have := hi.load; have := hi.pos; omega
    · rename_i hlt
      exact ⟨hi.pos, hi.placed, hi.perm, hi.count, by omega⟩
  obtain ⟨t1, e, p1, p2, p3, p4, p5⟩ := pre
  unfold register
  simp only [e]
  refine ⟨p1, ?_, ?_, ?_, List.nodup_cons.2 ⟨hc, hi.nodup⟩, ?_⟩
  · exact placed_hashConn H t1 c p1 p2
  · exact (contents_hashConn H t1 c p1).trans (p3.cons c)
  · simp [p4]
  · simp only [hashConn]; omega

omit H in
theorem inv_unlink (t : Table) (live : List Conn) (c : Conn) (hi : Inv idx t live) :
    Inv idx (unlink idx t c) (live.erase c) := by
  unfold unlink
  dsimp only
  split
  · rename_i hc
    have hidx := hi.placed _ _ hc
    have hlive : c ∈ live := hi.perm.mem_iff.1 (mem_contents.2 ⟨_, hidx.1, hc⟩)
    have he : (List.range t.nb).flatMap
        (upd t.B (idx c.ref t.nb) ((t.B (idx c.ref t.nb)).erase c)) = (contents t).erase c := by
      exact flatMap_upd_erase t.B _ c hc _ List.nodup_range (List.mem_range.2 hidx.1)
        (fun j _ hj hcj => hj ((hi.placed _ _ hcj).2.symm))
    refine ⟨hi.pos, ?_, ?_, ?_, hi.nodup.erase c, ?_⟩
    · intro j x hx
      simp only [upd] at hx
      split at hx
      · rename_i hj
        subst hj
        exact hi.placed _ _ (List.mem_of_mem_erase hx)
      · exact hi.placed _ _ hx
    · show ((List.range t.nb).flatMap _).Perm _
      rw [he]; exact hi.perm.erase c
    · simp only; rw [List.length_erase_of_mem hlive, hi.count]
    · simp only; have := hi.load; omega
  · rename_i hc
    have hlive : c ∉ live := by
      intro hl
      obtain ⟨j, hj, hcj⟩ := mem_contents.1 (hi.perm.mem_iff.2 hl)
      have := (hi.placed _ _ hcj).2
      subst this
      exact hc hcj
    rw [List.erase_of_not_mem hlive]
    exact hi

theorem inv_run (ops : List Op) :
    ∀ t live, Inv idx t live → Fresh ops live → Inv idx (runT idx ops t) (runL ops live) := by
  induction ops with
  | nil => intro t live hi _; exact hi
  | cons o os ih =>
    intro t live hi hf
    cases o with
    | reg c => exact ih _ _ (inv_register H t live c hi hf.1) hf.2
    | unreg c => exact ih _ _ (inv_unlink t live c hi) hf

/-! ## Lookups -/

omit H in
theorem find_sound {t : Table} {live : List Conn} (hi : Inv idx t live)
    {p : Nat} {r : Ref} {c : Conn} (h : find idx t p r = some c) :
    c ∈ live ∧ hits p r c = true := by
  have hb := List.mem_of_find?_eq_some h
  have hp := hi.placed _ _ hb
  exact ⟨hi.perm.mem_iff.1 (mem_contents.2 ⟨_, hp.1, hb⟩), List.find?_some h⟩

/-- A live hit sits in the bucket `find_conn` walks. -/
theorem hit_in_bucket {t : Table} {live : List Conn} (hi : Inv idx t live)
    {p : Nat} {r : Ref} {c : Conn} (hc : c ∈ live) (hh : hits p r c = true) :
    c ∈ t.B (idx r t.nb) := by
  obtain ⟨j, _, hcj⟩ := mem_contents.1 (hi.perm.mem_iff.2 hc)
  have hj := (hi.placed _ _ hcj).2
  have hr : refEq c.ref r = true := by simp [hits] at hh; exact hh.1
  rw [← H.resp _ _ t.nb hr, hj]
  exact hcj

theorem find_complete {t : Table} {live : List Conn} (hi : Inv idx t live)
    {p : Nat} {r : Ref} {c : Conn} (hc : c ∈ live) (hh : hits p r c = true) :
    (find idx t p r).isSome := by
  unfold find
  cases h : (t.B (idx r t.nb)).find? (hits p r) with
  | some _ => rfl
  | none =>
    exact absurd hh (List.find?_eq_none.1 h c (hit_in_bucket H hi hc hh))

theorem find_agrees {t : Table} {live : List Conn} (hi : Inv idx t live)
    {p : Nat} {r : Ref}
    (huniq : ∀ a b, a ∈ live → b ∈ live → hits p r a = true → hits p r b = true → a = b) :
    find idx t p r = findL live p r := by
  cases hl : findL live p r with
  | some c =>
    have hc := List.mem_of_find?_eq_some hl
    have hh := List.find?_some hl
    have hs := find_complete H hi hc hh
    cases hf : find idx t p r with
    | none => rw [hf] at hs; simp at hs
    | some c' =>
      have := find_sound hi hf
      rw [huniq _ _ this.1 hc this.2 hh]
  | none =>
    cases hf : find idx t p r with
    | none => rfl
    | some c' =>
      have := find_sound hi hf
      exact absurd this.2 (List.find?_eq_none.1 hl c' this.1)

end

end KatipoProofs.ConnIndex
