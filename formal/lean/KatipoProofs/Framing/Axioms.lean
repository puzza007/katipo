import KatipoProofs.Framing.Statements

/-!
# Axiom pins: `Framing`

As `KatipoProofs/Axioms.lean`: each headline theorem may use only Lean's
standard axioms, so anything else fails the build. Kept beside the topic,
leaving the shared pin file alone.
-/

open KatipoProofs

/-- info: 'KatipoProofs.Framing.Statements.shipped_ok' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms Framing.Statements.shipped_ok

/-- info: 'KatipoProofs.Framing.Statements.dispatched_are_frames' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs (whitespace := lax) in #print axioms Framing.Statements.dispatched_are_frames

/-- info: 'KatipoProofs.Framing.Statements.bytes_in_order' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs (whitespace := lax) in #print axioms Framing.Statements.bytes_in_order

/-- info: 'KatipoProofs.Framing.Statements.never_holds_a_frame' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs (whitespace := lax) in #print axioms Framing.Statements.never_holds_a_frame

/-- info: 'KatipoProofs.Framing.Statements.all_dispatched' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs (whitespace := lax) in #print axioms Framing.Statements.all_dispatched

/-- info: 'KatipoProofs.Framing.Statements.read_fits' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs (whitespace := lax) in #print axioms Framing.Statements.read_fits

/-- info: 'KatipoProofs.Framing.Statements.room_never_zero' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs (whitespace := lax) in #print axioms Framing.Statements.room_never_zero

/-- info: 'KatipoProofs.Framing.Statements.callback_progress' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs (whitespace := lax) in #print axioms Framing.Statements.callback_progress

/-- info: 'KatipoProofs.Framing.Statements.drains' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs (whitespace := lax) in #print axioms Framing.Statements.drains

/-- info: 'KatipoProofs.Framing.Statements.eof_stops' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs (whitespace := lax) in #print axioms Framing.Statements.eof_stops

/-- info: 'KatipoProofs.Framing.Statements.exited_inert' depends on axioms: [propext, Quot.sound] -/
#guard_msgs (whitespace := lax) in #print axioms Framing.Statements.exited_inert

