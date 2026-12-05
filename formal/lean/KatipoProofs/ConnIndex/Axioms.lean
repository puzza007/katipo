import KatipoProofs.ConnIndex.Statements

/-!
# Axiom pins: `ConnIndex`

As `KatipoProofs/Axioms.lean`: each headline theorem may use only Lean's
standard axioms, so anything else fails the build. Kept beside the topic,
leaving the shared pin file alone.
-/

open KatipoProofs

/-- info: 'KatipoProofs.ConnIndex.Statements.refEq_is_ei_cmp_refs' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs (whitespace := lax) in #print axioms ConnIndex.Statements.refEq_is_ei_cmp_refs

/-- info: 'KatipoProofs.ConnIndex.Statements.same_bucket' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs (whitespace := lax) in #print axioms ConnIndex.Statements.same_bucket

/-- info: 'KatipoProofs.ConnIndex.Statements.bucket_in_range' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs (whitespace := lax) in #print axioms ConnIndex.Statements.bucket_in_range

/-- info: 'KatipoProofs.ConnIndex.Statements.table_is_list' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs (whitespace := lax) in #print axioms ConnIndex.Statements.table_is_list

/-- info: 'KatipoProofs.ConnIndex.Statements.resize_keeps' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs (whitespace := lax) in #print axioms ConnIndex.Statements.resize_keeps

/-- info: 'KatipoProofs.ConnIndex.Statements.lookup_sound' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs (whitespace := lax) in #print axioms ConnIndex.Statements.lookup_sound

/-- info: 'KatipoProofs.ConnIndex.Statements.lookup_complete' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs (whitespace := lax) in #print axioms ConnIndex.Statements.lookup_complete

/-- info: 'KatipoProofs.ConnIndex.Statements.lookup_agrees' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs (whitespace := lax) in #print axioms ConnIndex.Statements.lookup_agrees

/-- info: 'KatipoProofs.ConnIndex.Statements.lookup_exact' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs (whitespace := lax) in #print axioms ConnIndex.Statements.lookup_exact

/-- info: 'KatipoProofs.ConnIndex.Statements.lookup_none' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs (whitespace := lax) in #print axioms ConnIndex.Statements.lookup_none

/-- info: 'KatipoProofs.ConnIndex.Statements.shipped_lookup_agrees' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs (whitespace := lax) in #print axioms ConnIndex.Statements.shipped_lookup_agrees

