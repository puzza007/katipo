/-!
# Frames from Erlang: transcription of `take_frames` and `erl_input` in
# `c_src/katipo.c`

```c
static void take_frames(GlobalInfo *global) {
  size_t pos = 0;

  while (global->rlen - pos >= 4) {
    uint32_t len;
    size_t have = global->rlen - pos - 4;

    memcpy(&len, global->rbuf + pos, sizeof(len));
    len = ntohl(len);
    if (have >= len) {
      dispatch_frame(global, global->rbuf + pos + 4, len);
      pos += 4 + (size_t)len;
    } else if ((size_t)len + 4 > KATIPO_RBUF_SIZE) {
      global->fbuf = xmalloc(len);
      memcpy(global->fbuf, global->rbuf + pos + 4, have);
      global->flen = len;
      global->fhave = have;
      pos = global->rlen;
    } else {
      break;
    }
  }
  if (pos > 0) {
    memmove(global->rbuf, global->rbuf + pos, global->rlen - pos);
    global->rlen -= pos;
  }
}

static void erl_input(evutil_socket_t fd, short what, void *arg) {
  GlobalInfo *global = (GlobalInfo *)arg;
  size_t taken = 0;

  for (int reads = 0; reads < 16 && taken < KATIPO_RBUF_SIZE; reads++) {
    char *into;
    size_t room;
    ssize_t n;

    if (global->fbuf != NULL) {
      into = global->fbuf + global->fhave;
      room = global->flen - global->fhave;
    } else {
      into = global->rbuf + global->rlen;
      room = KATIPO_RBUF_SIZE - global->rlen;
    }
    if (room > INT_MAX) {
      room = INT_MAX;
    }
    n = read(fd, into, room);
    if (n == 0) {
      exit(-1);
    }
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      if (errno == EAGAIN || errno == EWOULDBLOCK) {
        return;
      }
      exit(-1);
    }

    if (global->fbuf == NULL) {
      global->rlen += (size_t)n;
      taken += (size_t)n;
      take_frames(global);
    } else {
      global->fhave += (size_t)n;
      if (global->fhave == global->flen) {
        char *buf = global->fbuf;

        global->fbuf = NULL;
        dispatch_frame(global, buf, global->flen);
        free(buf);
      }
    }
    if ((size_t)n < room) {
      return;
    }
  }
}
```

`erl_input_init` registers `erl_input` as an `EV_READ | EV_PERSIST` event
on stdin (made non-blocking), never deleted or re-added, with `rbuf` of
`KATIPO_RBUF_SIZE` bytes and `fbuf` NULL.

## Abstractions
* Bytes are `Nat`s. `rbuf[0 .. rlen)` is the list `rbuf`; `fbuf` with
  `fhave` of `flen` bytes is `some (flen, fbuf[0 .. fhave))`. `pos` and
  the `memmove` are `take_frames` returning what is left. Lengths are
  `Nat`: `size_t` is 64 bits, so `(size_t)len + 4` does not wrap.
* `dispatch_frame(global, p, len)` appends `p[0 .. len)` to `out`. What
  `handle_frame` then does (including `dispatch_frame` exiting on a payload
  that is not ETF) is not this model's business; it does not read or
  change `rbuf`, `fbuf` or the pipe.
* The pipe from Erlang is `pipe` (written, not yet read), `todo` (what
  Erlang has yet to write; a ghost) and `closed`. Erlang writes any
  prefix of `todo` at any time, and may close at any time.
* A `read()` is any `Res` the environment picks (`ch i` for the `i`th
  read of a callback): data (`data k`: any count from 1 up to what is
  available and what fits, which is all POSIX allows), `EINTR`, a
  spurious `EAGAIN` (even with data available), or another error. With
  `room = 0`, `read` returns 0; with nothing available it returns 0 at end
  of file and fails `EAGAIN` otherwise.
* `exit(-1)` sets `exited`; nothing happens after it.
* libevent may call `erl_input` at any time, as often as it likes,
  readable or not (`Step.fire`): safety needs nothing of libevent.
* `KATIPO_RBUF_SIZE`, `INT_MAX` and the 16 reads are parameters (`Cfg`).
-/

namespace KatipoProofs.Framing

abbrev Bytes := List Nat

/-- `ntohl` of the 4 bytes at the head of a frame. -/
def decode : Bytes → Nat
  | [a, b, c, d] => ((a * 256 + b) * 256 + c) * 256 + d
  | _ => 0

/-- The `{packet, 4}` header Erlang writes for a payload of `n` bytes. -/
def header (n : Nat) : Bytes :=
  [n / 16777216 % 256, n / 65536 % 256, n / 256 % 256, n % 256]

def frame (p : Bytes) : Bytes := header p.length ++ p

/-- What Erlang writes for these payloads, in order. -/
def stream : List Bytes → Bytes
  | [] => []
  | p :: ps => frame p ++ stream ps

/-- `{packet, 4}` payloads are under 4 GB. -/
def WF (fs : List Bytes) : Prop := ∀ p ∈ fs, p.length < 2 ^ 32

structure Cfg where
  /-- `KATIPO_RBUF_SIZE` -/
  rbufSize : Nat
  /-- `INT_MAX` -/
  intMax : Nat
  /-- reads per callback (16) -/
  maxReads : Nat

/-- What the C code assumes of its constants. -/
structure Cfg.OK (C : Cfg) : Prop where
  rbuf : 4 ≤ C.rbufSize
  intMax : 0 < C.intMax

/-- The shipped constants: 256 KB, `INT_MAX` of a 32-bit `int`, 16 reads. -/
def shipped : Cfg := { rbufSize := 256 * 1024, intMax := 2 ^ 31 - 1, maxReads := 16 }

/-- `take_frames` on `rbuf`: the payloads dispatched, in order, the bytes
left in `rbuf`, and `fbuf` if a large frame moved to it. -/
def takeFrames (R : Nat) (bs : Bytes) : List Bytes × Bytes × Option (Nat × Bytes) :=
  if 4 ≤ bs.length then
    if decode (bs.take 4) ≤ (bs.drop 4).length then
      let r := takeFrames R ((bs.drop 4).drop (decode (bs.take 4)))
      ((bs.drop 4).take (decode (bs.take 4)) :: r.1, r.2)
    else if R < decode (bs.take 4) + 4 then
      ([], [], some (decode (bs.take 4), bs.drop 4))
    else ([], bs, none)
  else ([], bs, none)
termination_by bs.length
decreasing_by simp; omega

structure St where
  rbuf : Bytes
  fbuf : Option (Nat × Bytes)
  out : List Bytes
  pipe : Bytes
  todo : Bytes
  closed : Bool
  exited : Bool

/-- What one `read()` does. -/
inductive Res
  | data (k : Nat)
  | intr
  | again
  | fail

/-- `room`, capped at `INT_MAX`. -/
def room (C : Cfg) (s : St) : Nat :=
  min C.intMax (match s.fbuf with
    | some (flen, f) => flen - f.length
    | none => C.rbufSize - s.rbuf.length)

/-- After a read of `bytes` (already taken off the pipe): into `rbuf` and
`take_frames`, or into `fbuf` and dispatched once full. -/
def absorb (C : Cfg) (s : St) (bytes : Bytes) : St :=
  match s.fbuf with
  | none =>
    let r := takeFrames C.rbufSize (s.rbuf ++ bytes)
    { s with out := s.out ++ r.1, rbuf := r.2.1, fbuf := r.2.2 }
  | some (flen, f) =>
    if (f ++ bytes).length = flen then { s with out := s.out ++ [f ++ bytes], fbuf := none }
    else { s with fbuf := some (flen, f ++ bytes) }

/-- How many bytes a read returns when the environment says `data k`:
at least 1, at most what is available and what fits. -/
def readN (C : Cfg) (s : St) (k : Nat) : Nat := min (max k 1) (min (room C s) s.pipe.length)

/-- The state after a read of `n` bytes. -/
def afterRead (C : Cfg) (s : St) (n : Nat) : St :=
  absorb C { s with pipe := s.pipe.drop n } (s.pipe.take n)

/-- `taken` after a read of `n` bytes: counted only if into `rbuf`. -/
def takenAfter (s : St) (taken n : Nat) : Nat :=
  if s.fbuf.isNone then taken + n else taken

/-- `erl_input`'s loop: `fuel` reads left, the `i`th read next, `taken`
bytes read into `rbuf` so far. A read that fills `room` goes round again;
a short one returns. -/
def loop (C : Cfg) (ch : Nat → Res) : Nat → Nat → Nat → St → St
  | 0, _, _, s => s
  | fuel + 1, i, taken, s =>
    if C.rbufSize ≤ taken then s
    else match ch i with
      | .intr => loop C ch fuel (i + 1) taken s
      | .again => s
      | .fail => { s with exited := true }
      | .data k =>
        if room C s = 0 then { s with exited := true }
        else if s.pipe = [] then (if s.closed then { s with exited := true } else s)
        else if readN C s k < room C s then afterRead C s (readN C s k)
        else loop C ch fuel (i + 1) (takenAfter s taken (readN C s k)) (afterRead C s (readN C s k))

/-- One call of `erl_input`. -/
def callback (C : Cfg) (ch : Nat → Res) (s : St) : St :=
  if s.exited then s else loop C ch C.maxReads 0 0 s

/-- What can happen: Erlang writes some of what it has left, or closes the
pipe, or libevent calls `erl_input`. -/
inductive Step (C : Cfg) : St → St → Prop
  | write (s : St) (n : Nat) (h : s.closed = false) :
      Step C s { s with pipe := s.pipe ++ s.todo.take n, todo := s.todo.drop n }
  | close (s : St) : Step C s { s with closed := true }
  | fire (s : St) (ch : Nat → Res) : Step C s (callback C ch s)

/-- The port at start, Erlang about to send the frames `fs`. -/
def init (fs : List Bytes) : St :=
  { rbuf := [], fbuf := none, out := [], pipe := [], todo := stream fs,
    closed := false, exited := false }

inductive Reach (C : Cfg) (fs : List Bytes) : St → Prop
  | init : Reach C fs (init fs)
  | step {s s' : St} : Reach C fs s → Step C s s' → Reach C fs s'

/-- The bytes read but not yet dispatched: `rbuf`, or the large frame's
header and what of it `fbuf` holds. -/
def heldOf (rbuf : Bytes) : Option (Nat × Bytes) → Bytes
  | none => rbuf
  | some (flen, f) => header flen ++ f

def held (s : St) : Bytes := heldOf s.rbuf s.fbuf

end KatipoProofs.Framing
