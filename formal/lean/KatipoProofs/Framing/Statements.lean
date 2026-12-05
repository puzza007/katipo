import KatipoProofs.Framing.Proofs

/-!
# Frames from Erlang: headline statements (frozen 2026-12-05)

For any frames Erlang sends (`WF`: each under 4 GB), any way it splits
its writes, any way `read()` splits them (including short reads, `EINTR`,
spurious `EAGAIN`, boundaries anywhere, a header split across reads), any
schedule of callbacks, and any `KATIPO_RBUF_SIZE ≥ 4`, `INT_MAX > 0` and
read budget. Proofs live in `Framing/Proofs.lean`; this file pins what was
agreed and only delegates.
-/

namespace KatipoProofs.Framing.Statements
open KatipoProofs.Framing

/-- The shipped constants satisfy what the code assumes. -/
theorem shipped_ok : shipped.OK := ⟨by decide, by decide⟩

/-- The payloads dispatched are the frames Erlang sent, in order, each
once and whole: always a prefix of the frames. -/
theorem dispatched_are_frames (C : Cfg) (fs : List Bytes) (hwf : WF fs) (s : St)
    (h : Reach C fs s) : ∃ rest, fs = s.out ++ rest := by
  obtain ⟨rest, h1, _⟩ := inv_reach C fs hwf h
  exact ⟨rest, h1⟩

/-- Every byte is accounted for, in order: the frames dispatched, then the
bytes held in `rbuf` or `fbuf`, then the pipe, then what Erlang has yet to
write. So a frame is dispatched only once all of it has been read... -/
theorem bytes_in_order (C : Cfg) (fs : List Bytes) (hwf : WF fs) (s : St)
    (h : Reach C fs s) : stream s.out ++ held s ++ s.pipe ++ s.todo = stream fs := by
  obtain ⟨rest, h1, h2, _⟩ := held_short C fs s (inv_reach C fs hwf h)
  rw [h1, stream_append, List.append_assoc, List.append_assoc, ← h2]
  simp [List.append_assoc]

/-- ...and once read, at once: between calls and between reads the port
never holds a whole frame it has not dispatched. What it holds falls short
of the next frame, so the rest of that frame is still in the pipe or not
yet written. The read budget only ever leaves bytes in the kernel. -/
theorem never_holds_a_frame (C : Cfg) (fs : List Bytes) (hwf : WF fs) (s : St)
    (h : Reach C fs s) :
    ∃ rest, fs = s.out ++ rest ∧ (rest = [] → held s = []) ∧
      ∀ p ps, rest = p :: ps → (held s).length < (frame p).length := by
  obtain ⟨rest, h1, _, h3, h4⟩ := held_short C fs s (inv_reach C fs hwf h)
  exact ⟨rest, h1, h3, h4⟩

/-- So whenever a frame is still to be dispatched, there are bytes in the
pipe or still to be written: once the pipe is empty and Erlang has written
everything, every frame has been dispatched. -/
theorem all_dispatched (C : Cfg) (fs : List Bytes) (hwf : WF fs) (s : St)
    (h : Reach C fs s) (hp : s.pipe = []) (ht : s.todo = []) :
    s.out = fs ∧ s.rbuf = [] ∧ s.fbuf = none := by
  obtain ⟨h1, h2⟩ := all_delivered C fs s (inv_reach C fs hwf h) hp ht
  refine ⟨h1, ?_⟩
  unfold held heldOf at h2
  split at h2
  · rename_i hfb; exact ⟨h2, hfb⟩
  · exact absurd (congrArg List.length (List.append_eq_nil_iff.1 h2).1) (by simp)

/-- No read asks for more than `INT_MAX`, or for more than is left of its
buffer (`rbuf` is never full, by `room_never_zero`), so none overruns... -/
theorem read_fits (C : Cfg) (s : St) (k : Nat) :
    readN C s k ≤ C.intMax ∧
      (s.fbuf = none → readN C s k ≤ C.rbufSize - s.rbuf.length) ∧
      (∀ flen f, s.fbuf = some (flen, f) → readN C s k ≤ flen - f.length) := by
  have := (readN_le C s k).1
  unfold room at this
  refine ⟨by omega, fun h => ?_, fun flen f h => ?_⟩ <;> rw [h] at this <;> simp at this <;> omega

/-- ...and none asks for 0 bytes, which `read` would answer as end of file:
`room` is never 0, `rbuf` never full, `fbuf` never full while held. -/
theorem room_never_zero (C : Cfg) (hC : C.OK) (fs : List Bytes) (hwf : WF fs) (s : St)
    (h : Reach C fs s) :
    0 < room C s ∧ (s.fbuf = none → s.rbuf.length < C.rbufSize) ∧
      (∀ flen f, s.fbuf = some (flen, f) →
        s.rbuf = [] ∧ f.length < flen ∧ C.rbufSize < flen + 4) := by
  have hi := inv_reach C fs hwf h
  refine ⟨room_pos C hC fs s hi, fun hfb => ?_, fun flen f hfb => ?_⟩
  · have := room_pos C hC fs s hi
    unfold room at this; rw [hfb] at this; simp at this; omega
  · obtain ⟨rest, _, _, _, hp⟩ := hi
    rw [hfb] at hp
    obtain ⟨hr, _, _, _, _, hf, hbig⟩ := hp
    exact ⟨hr, hf, hbig⟩

/-- No livelock: a callback whose first read sees the data the pipe holds
reads at least one byte. -/
theorem callback_progress (C : Cfg) (hC : C.OK) (hr : 0 < C.maxReads) (fs : List Bytes)
    (hwf : WF fs) (s : St) (h : Reach C fs s) (hx : s.exited = false) (hp : s.pipe ≠ [])
    (ch : Nat → Res) (k : Nat) (h0 : ch 0 = .data k) :
    (callback C ch s).pipe.length < s.pipe.length :=
  Framing.callback_progress C hC hr fs s (inv_reach C fs hwf h) hx hp ch k h0

/-- Every frame gets dispatched: once Erlang has written them all, as many
`Good` callbacks as there are bytes in the pipe (libevent calls
`erl_input` while stdin is readable) dispatch every frame, whatever each
callback's budget left for the next. -/
theorem drains (C : Cfg) (hC : C.OK) (hr : 0 < C.maxReads) (fs : List Bytes) (hwf : WF fs)
    (s : St) (h : Reach C fs s) (ht : s.todo = []) (hx : s.exited = false)
    (chs : List (Nat → Res)) (hl : s.pipe.length ≤ chs.length) (hg : ∀ ch ∈ chs, Good ch) :
    (fireAll C chs s).out = fs := by
  obtain ⟨h1, h2, h3⟩ := drain C hC hr fs hwf chs s h ht (Or.inl hx) hl hg
  exact (all_delivered C fs _ (inv_reach C fs hwf h1) h2 h3).1

/-- At end of file the reader exits, dispatching nothing more... -/
theorem eof_stops (C : Cfg) (hC : C.OK) (hr : 0 < C.maxReads) (fs : List Bytes) (hwf : WF fs)
    (s : St) (h : Reach C fs s) (hx : s.exited = false) (hp : s.pipe = [])
    (hc : s.closed = true) (ch : Nat → Res) (k : Nat) (h0 : ch 0 = .data k) :
    (callback C ch s).exited = true ∧ (callback C ch s).out = s.out :=
  eof_exits C hC hr fs s (inv_reach C fs hwf h) hx hp hc ch k h0

/-- ...and after exiting nothing happens. -/
theorem exited_inert (C : Cfg) (ch : Nat → Res) (s : St) (hx : s.exited = true) :
    callback C ch s = s := by
  simp [callback, hx]



/-! ## A run, evaluated

`KATIPO_RBUF_SIZE` of 8 (as small as the fuzz target makes it): a small
frame, a frame too large for `rbuf` read straight into `fbuf`, and an empty
one, written in two pieces and read 1, 3 and then as much as fits at a
time, with an `EINTR` and a spurious `EAGAIN` along the way, and a budget of
2 reads per callback. -/
namespace Run
open KatipoProofs.Framing

def C8 : Cfg := { rbufSize := 8, intMax := 5, maxReads := 2 }
def fs : List Bytes := [[131, 1], [131, 2, 3, 4, 5, 6, 7, 8, 9, 10], []]
def write (n : Nat) (s : St) : St :=
  { s with pipe := s.pipe ++ s.todo.take n, todo := s.todo.drop n }
def chs : List (Nat → Res) :=
  [fun i => if i = 0 then .data 1 else .data 3, fun _ => .intr,
   fun i => if i = 0 then .again else .data 100, fun _ => .data 100,
   fun _ => .data 100, fun _ => .data 100, fun _ => .data 100]

#guard (fireAll C8 chs (write 100 (fireAll C8 chs (write 9 (init fs))))).out == fs
#guard (fireAll C8 chs (write 9 (init fs))).out == [[131, 1]]

end Run

end KatipoProofs.Framing.Statements
