import KatipoProofs.ConnIndex.Proofs

/-!
# The transfer hash: headline statements (frozen 2026-12-05)

For any sequence of transfers starting and ending, from `global_init`'s
empty table, and for any hash `idx` that respects `ei_cmp_refs` (`Hash`),
the shipped `ref_bucket` among them (`refBucket_hash`). Proofs live in
`ConnIndex/Proofs.lean`; this file pins what was agreed and only
delegates.
-/

namespace KatipoProofs.ConnIndex.Statements
open KatipoProofs.ConnIndex

/-- No two live transfers have the same `{pid, ref}` identity, as
`find_conn` compares them: Erlang makes a fresh ref per request. -/
def Distinct (live : List Conn) : Prop :=
  ∀ a b, a ∈ live → b ∈ live → a.pid = b.pid → refEq a.ref b.ref = true → a = b

/-- `refEq` is `ei_cmp_refs`'s equality: same node and creation, and id
words equal once missing ones are taken for zeros. -/
theorem refEq_is_ei_cmp_refs (a b : Ref) :
    refEq a b = true ↔
      a.node = b.node ∧ a.creation = b.creation ∧ padEq a.words b.words := by
  rw [padEq_iff]
  simp [refEq, and_assoc]

/-- The shipped `ref_bucket` sends refs `ei_cmp_refs` finds equal to the
same bucket, whatever their `len` (trailing zero words are left out)... -/
theorem same_bucket (a b : Ref) (n : Nat) (h : refEq a b = true) :
    refBucket a n = refBucket b n :=
  refBucket_resp a b n h

/-- ...and to one of the `nbuckets` there are. -/
theorem bucket_in_range (r : Ref) (n : Nat) (hn : 0 < n) : refBucket r n < n :=
  refBucket_lt r n hn

/-- After any operations, the buckets hold exactly the transfers the old
list would hold (as a permutation, each once), each in its own ref's
bucket, and `nconns` counts them and never exceeds `nbuckets`. -/
theorem table_is_list {idx : Ref → Nat → Nat} (H : Hash idx) (ops : List Op)
    (hf : Fresh ops []) :
    (contents (runT idx ops (init idx))).Perm (runL ops []) ∧
      Placed idx (runT idx ops (init idx)) ∧
      (runT idx ops (init idx)).nconns = (runL ops []).length ∧
      (runT idx ops (init idx)).nconns ≤ (runT idx ops (init idx)).nb := by
  have hi := inv_run H ops _ _ (inv_init H) hf
  exact ⟨hi.perm, hi.placed, hi.count, hi.load⟩

/-- `resize_buckets` keeps every transfer, each once, and puts each in its
ref's bucket among the new ones. -/
theorem resize_keeps {idx : Ref → Nat → Nat} (H : Hash idx) (t : Table) (n : Nat)
    (hn : 0 < n) :
    (contents (resize idx t n)).Perm (contents t) ∧ (resize idx t n).nb = n ∧
      Placed idx (resize idx t n) :=
  let h := resize_spec H t n hn
  ⟨h.2.2.2, h.1, h.2.2.1⟩

/-- Whatever `find_conn` returns is live and has that `{pid, ref}`... -/
theorem lookup_sound {idx : Ref → Nat → Nat} (H : Hash idx) (ops : List Op)
    (hf : Fresh ops []) (p : Nat) (r : Ref) (c : Conn)
    (h : find idx (runT idx ops (init idx)) p r = some c) :
    c ∈ runL ops [] ∧ c.pid = p ∧ refEq c.ref r = true := by
  have := find_sound (inv_run H ops _ _ (inv_init H) hf) h
  simp only [hits, Bool.and_eq_true, beq_iff_eq] at this
  exact ⟨this.1, this.2.2, this.2.1⟩

/-- ...and it finds one whenever one is live. -/
theorem lookup_complete {idx : Ref → Nat → Nat} (H : Hash idx) (ops : List Op)
    (hf : Fresh ops []) (c : Conn) (hc : c ∈ runL ops []) :
    (find idx (runT idx ops (init idx)) c.pid c.ref).isSome := by
  apply find_complete H (inv_run H ops _ _ (inv_init H) hf) hc
  simp [hits, refEq]

theorem hits_same {p : Nat} {r : Ref} {a b : Conn} (ha : hits p r a = true)
    (hb : hits p r b = true) : a.pid = b.pid ∧ refEq a.ref b.ref = true := by
  simp only [hits, refEq, Bool.and_eq_true, beq_iff_eq] at ha hb ⊢
  exact ⟨ha.2.trans hb.2.symm, ⟨ha.1.1.1.trans hb.1.1.1.symm,
    ha.1.1.2.trans hb.1.1.2.symm⟩, ha.1.2.trans hb.1.2.symm⟩

/-- The hash table answers every lookup as the list it replaced did, after
any operations, as long as live identities are distinct. -/
theorem lookup_agrees {idx : Ref → Nat → Nat} (H : Hash idx) (ops : List Op)
    (hf : Fresh ops []) (hd : Distinct (runL ops [])) (p : Nat) (r : Ref) :
    find idx (runT idx ops (init idx)) p r = findL (runL ops []) p r :=
  find_agrees H (inv_run H ops _ _ (inv_init H) hf) fun a b ha hb hpa hpb =>
    let h := hits_same hpa hpb
    hd a b ha hb h.1 h.2

/-- So a lookup returns exactly the transfer registered with that
`{pid, ref}` and not yet freed, and nothing once it is freed. -/
theorem lookup_exact {idx : Ref → Nat → Nat} (H : Hash idx) (ops : List Op)
    (hf : Fresh ops []) (hd : Distinct (runL ops [])) (c : Conn)
    (hc : c ∈ runL ops []) :
    find idx (runT idx ops (init idx)) c.pid c.ref = some c := by
  have hi := inv_run H ops _ _ (inv_init H) hf
  have hs := find_complete H hi hc (p := c.pid) (r := c.ref) (by simp [hits, refEq])
  cases hfc : find idx (runT idx ops (init idx)) c.pid c.ref with
  | none => rw [hfc] at hs; simp at hs
  | some c' =>
    have := find_sound hi hfc
    have h := hits_same this.2 (show hits c.pid c.ref c = true by simp [hits, refEq])
    rw [hd c' c this.1 hc h.1 h.2]

theorem lookup_none {idx : Ref → Nat → Nat} (H : Hash idx) (ops : List Op)
    (hf : Fresh ops []) (p : Nat) (r : Ref)
    (hn : ∀ c ∈ runL ops [], ¬(c.pid = p ∧ refEq c.ref r = true)) :
    find idx (runT idx ops (init idx)) p r = none := by
  cases hfc : find idx (runT idx ops (init idx)) p r with
  | none => rfl
  | some c => exact absurd (lookup_sound H ops hf p r c hfc).2 (hn c (lookup_sound H ops hf p r c hfc).1)

/-- The shipped `ref_bucket`, in particular. -/
theorem shipped_lookup_agrees (ops : List Op) (hf : Fresh ops [])
    (hd : Distinct (runL ops [])) (p : Nat) (r : Ref) :
    find refBucket (runT refBucket ops (init refBucket)) p r = findL (runL ops []) p r :=
  lookup_agrees refBucket_hash ops hf hd p r

/-! `refBucket` against `ref_bucket` itself: its body compiled with gcc
(x86-64) gives 187, 443, 55 and 893239 for these refs and bucket counts.
The second is the first with `len` 5, padded with zeros. -/
#guard refBucket ⟨0, 0, [123456, 4000000000, 77]⟩ 256 == 187
#guard refBucket ⟨0, 0, [123456, 4000000000, 77, 0, 0]⟩ 1024 == 443
#guard refBucket ⟨0, 0, [1, 2, 3, 4, 5]⟩ 256 == 55
#guard refBucket ⟨0, 0, [1, 2, 3, 4, 5]⟩ (2 ^ 20) == 893239

end KatipoProofs.ConnIndex.Statements
