/-!
# The transfer hash: transcription of `ref_bucket`, `hash_conn`,
# `resize_buckets`, `register_conn`, `unlink_conn` and `find_conn` in
# `c_src/katipo.c`

```c
static ConnInfo **ref_bucket(GlobalInfo *global, const erlang_ref *ref) {
  uint64_t h = 14695981039346656037ULL;
  int words = ref->len;

  if (words > (int)(sizeof(ref->n) / sizeof(ref->n[0]))) {
    words = (int)(sizeof(ref->n) / sizeof(ref->n[0]));
  }
  while (words > 0 && ref->n[words - 1] == 0) {
    words--;
  }
  for (int i = 0; i < words; i++) {
    h = (h ^ ref->n[i]) * 1099511628211ULL;
  }
  return &global->buckets[(size_t)(h ^ (h >> 32)) & (global->nbuckets - 1)];
}

static void hash_conn(GlobalInfo *global, ConnInfo *conn) {
  ConnInfo **bucket = ref_bucket(global, conn->ref);
  conn->hnext = *bucket;
  *bucket = conn;
}

static void resize_buckets(GlobalInfo *global, size_t n) {
  ConnInfo **old = global->buckets;
  size_t oldn = global->nbuckets;
  global->buckets = xcalloc(n, sizeof(*global->buckets));
  global->nbuckets = n;
  for (size_t i = 0; i < oldn; i++) {
    for (ConnInfo *conn = old[i], *next; conn != NULL; conn = next) {
      next = conn->hnext;
      hash_conn(global, conn);
    }
  }
  free(old);
}

static void register_conn(GlobalInfo *global, ConnInfo *conn) {
  if (global->nconns >= global->nbuckets) {
    resize_buckets(global, global->nbuckets * 2);
  }
  hash_conn(global, conn);
  global->nconns++;
}

static void unlink_conn(GlobalInfo *global, ConnInfo *conn) {
  for (ConnInfo **p = ref_bucket(global, conn->ref); *p != NULL;
       p = &(*p)->hnext) {
    if (*p == conn) {
      *p = conn->hnext;
      global->nconns--;
      return;
    }
  }
}

static ConnInfo *find_conn(GlobalInfo *global, erlang_pid *pid,
                           erlang_ref *ref) {
  for (ConnInfo *conn = *ref_bucket(global, ref); conn; conn = conn->hnext) {
    if (ei_cmp_refs(conn->ref, ref) == 0 && ei_cmp_pids(conn->pid, pid) == 0) {
      return conn;
    }
  }
  return NULL;
}
```

`global_init` starts the table with `resize_buckets(global, 256)` from a
zeroed `GlobalInfo` (no buckets). `free_conn` calls `unlink_conn`.

The list it replaced (`active_conns`, before bb728ae) pushed a transfer on
its head in `register_conn`, unlinked it in `unlink_conn`, and `find_conn`
walked it from the head for the first `{pid, ref}` match.

## Abstractions
* A bucket's chain (`hnext` links from `buckets[i]`) is the list
  `B i`, head first. A table is its bucket count, its buckets and
  `nconns`.
* A transfer (`ConnInfo *`) is a `Conn`: its pointer `id`, its `pid` and
  its `ref`. Pointer comparison (`*p == conn`) is equality of `Conn`s;
  live transfers are distinct objects, so distinct `Conn`s.
* `ei_cmp_pids(a, b) == 0` is equality of an abstract pid.
* `ei_cmp_refs(a, b) == 0` is `refEq`: same node, same creation, and the
  id words equal once trailing zeros are dropped. `padEq` restates
  ei_cmp_refs's loop literally ("words past the shorter `len` are
  compared as zeros") and `Proofs.lean` shows the two agree.
* The bucket a ref goes to is any `idx : Ref → Nat → Nat` (`Hash idx`):
  below the bucket count, and equal for refs `ei_cmp_refs` finds equal.
  `refBucket` is the C function, with `size_t` 64 bits, and is proved to
  be such an `idx`.
* `xcalloc` and `free` cannot fail here (`xcalloc` exits on failure).
-/

namespace KatipoProofs.ConnIndex

/-- An `erlang_ref`: `node` and `creation` abstract, `words` = `n[0 .. len)`. -/
structure Ref where
  node : Nat
  creation : Nat
  words : List UInt32
deriving DecidableEq

/-- Drop trailing zero words. -/
def strip (w : List UInt32) : List UInt32 :=
  (w.reverse.dropWhile (· == 0)).reverse

/-- `ei_cmp_refs`'s comparison of the id words, read from
`erl_interface/src/misc/ei_cmp_nc.c`: the longer one's words past the
shorter's `len` must be zero, and the rest equal -- that is, the two are
equal once both are padded with zeros. -/
def padEq (a b : List UInt32) : Prop :=
  ∃ i j, a ++ List.replicate i 0 = b ++ List.replicate j 0

/-- `ei_cmp_refs(a, b) == 0`, decidably. -/
def refEq (a b : Ref) : Bool :=
  a.node == b.node && a.creation == b.creation && strip a.words == strip b.words

/-- A `ConnInfo *`. -/
structure Conn where
  id : Nat
  pid : Nat
  ref : Ref
deriving DecidableEq

/-- `find_conn`'s test. -/
def hits (p : Nat) (r : Ref) (c : Conn) : Bool :=
  refEq c.ref r && c.pid == p

/-- What `ref_bucket` needs of a hash, for any number of buckets. -/
structure Hash (idx : Ref → Nat → Nat) : Prop where
  lt : ∀ r n, 0 < n → idx r n < n
  resp : ∀ r r' n, refEq r r' = true → idx r n = idx r' n

/-- FNV-1a over the words, as `ref_bucket` folds it. -/
def fnv (w : List UInt32) : UInt64 :=
  w.foldl (fun h x => (h ^^^ x.toUInt64) * 1099511628211) 14695981039346656037

/-- `ref_bucket`'s index: at most 5 words (`sizeof(ref->n)`), trailing
zeros left out, then FNV-1a, folded, masked with `nbuckets - 1`. -/
def refBucket (r : Ref) (n : Nat) : Nat :=
  let h := fnv (strip (r.words.take 5))
  (h ^^^ (h >>> 32)).toNat &&& (n - 1)

/-- The buckets. -/
structure Table where
  nb : Nat
  B : Nat → List Conn
  nconns : Nat

/-- Bucket `i` replaced by `l`. -/
def upd (B : Nat → List Conn) (i : Nat) (l : List Conn) : Nat → List Conn :=
  fun j => if j = i then l else B j

/-- Every transfer in the table, bucket 0 first, each chain head first:
the order `resize_buckets` and the fuzz targets walk them in. -/
def contents (t : Table) : List Conn := (List.range t.nb).flatMap t.B

section
variable (idx : Ref → Nat → Nat)

/-- `hash_conn`: push on the head of its bucket's chain. -/
def hashConn (t : Table) (c : Conn) : Table :=
  { t with B := upd t.B (idx c.ref t.nb) (c :: t.B (idx c.ref t.nb)) }

/-- `resize_buckets(global, n)`: fresh empty buckets, then `hash_conn` on
each old transfer in walk order. `next` is read before `hash_conn`
overwrites `hnext`, so the walk is over the old chains as they were. -/
def resize (t : Table) (n : Nat) : Table :=
  (contents t).foldl (hashConn idx) { nb := n, B := fun _ => [], nconns := t.nconns }

/-- `register_conn`. -/
def register (t : Table) (c : Conn) : Table :=
  let t := if t.nb ≤ t.nconns then resize idx t (t.nb * 2) else t
  { hashConn idx t c with nconns := t.nconns + 1 }

/-- `unlink_conn`: the first `*p == conn` in its bucket is unlinked. -/
def unlink (t : Table) (c : Conn) : Table :=
  let i := idx c.ref t.nb
  if c ∈ t.B i then { t with B := upd t.B i ((t.B i).erase c), nconns := t.nconns - 1 }
  else t

/-- `find_conn`. -/
def find (t : Table) (p : Nat) (r : Ref) : Option Conn :=
  (t.B (idx r t.nb)).find? (hits p r)

/-- `global_init`'s `resize_buckets(global, 256)` on a zeroed table. -/
def init : Table := resize idx { nb := 0, B := fun _ => [], nconns := 0 } 256

/-- What the port does to the table: a transfer starts (`new_conn`) or
ends (`free_conn`). -/
inductive Op
  | reg (c : Conn)
  | unreg (c : Conn)

/-- The table after the operations, oldest first. -/
def runT : List Op → Table → Table
  | [], t => t
  | .reg c :: os, t => runT os (register idx t c)
  | .unreg c :: os, t => runT os (unlink idx t c)

end

/-! ## The list it replaced -/

/-- The old `active_conns` after the operations, oldest first. -/
def runL : List Op → List Conn → List Conn
  | [], l => l
  | .reg c :: os, l => runL os (c :: l)
  | .unreg c :: os, l => runL os (l.erase c)

/-- The old `find_conn`. -/
def findL (l : List Conn) (p : Nat) (r : Ref) : Option Conn := l.find? (hits p r)

/-- Every transfer registered is a new object: not already live. -/
def Fresh : List Op → List Conn → Prop
  | [], _ => True
  | .reg c :: os, l => c ∉ l ∧ Fresh os (c :: l)
  | .unreg c :: os, l => Fresh os (l.erase c)

end KatipoProofs.ConnIndex
