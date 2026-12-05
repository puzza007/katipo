# Changelog

All notable changes to this project are documented here. This project follows
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- The `decode` request option, `true` by default, may be `false` to get
  a response body as the server sent it, with its `content-encoding`,
  and to send no `accept-encoding` but the request's own.
- The `{stub, Handler}` pool option starts a pool that gives each
  request to `Handler`, a fun from `katipo:stub_request()` to
  `katipo:stub_response()`, instead of sending it, for tests. Only the C
  port is stood in for, by a process that takes the same commands and
  answers with the same messages, so defaults, `max_in_flight`,
  timeouts, `cancel/2`, retries, streaming in both directions and flow
  control work as on a real pool. A `Handler` that raises, exits or
  answers what is not a response fails its request with the new error
  code `stub_failed`. A response body in the `gzip`, `deflate` or
  `identity` coding its `content-encoding` names is decoded, as curl
  decodes it, unless the request has `decode => false`; any other coding
  fails the request with `bad_content_encoding`.
- The `{defaults, Opts}` pool option gives every request on the pool
  default options and a `base_url` that a relative `url` is resolved
  against, so `url` is now optional in `request()` and `sync_request()`.
  A request's own options win, and its headers replace default ones of
  the same name. Default headers, credentials and the client's TLS
  identity go only to `base_url`'s origin; a relative or default `url` is
  resolved as RFC 3986 has it, its bytes sent as curl would send them in
  an absolute one, and an absolute `url` is sent as given. The defaults are validated when the
  pool starts, `body`, `reply_to`, `stream` and `stream_window` being a
  request's alone, and kept in the pool's options, used only while it
  runs and not shown in `wpool:stats/1`. Each start makes a new
  generation that the pool's workers check, so a request is only ever
  served with its own pool's defaults, even one that races a restart or
  a stop and start under the same name, and should wpool lose the pool's
  options, requests ask a worker for them. The lifetime is modelled in
  `formal/KatipoPoolDefaults.tla` and proved for any number of requests
  and restarts, with the merge, in `formal/lean/KatipoProofs/Defaults`.
- The `{max_host_connections, N}` pool option caps each worker's
  connections to any one host (`CURLMOPT_MAX_HOST_CONNECTIONS`); further
  requests to that host wait in curl for a connection to free up, still
  bounded by their `timeout_ms`. The cap is per worker, and a request
  stays on the worker it was sent to.
- The `{maxconnects, N}` pool option exposes curl's idle-connection cache
  size (`CURLMOPT_MAXCONNECTS`), bounding the fd footprint of cached dead
  keepalive connections under sustained load. See the README for sizing
  guidance.
- `low_speed_limit` and `low_speed_time` fail a transfer that runs slower
  than the limit, in bytes per second, for that many seconds, with
  `operation_timedout`, so a stalled download is caught without a short
  `timeout_ms`. Each requires the other.
- `max_body_size` fails a response whose body is larger, with
  `filesize_exceeded`, streamed or not. The body is counted after
  decoding, so a small compressed body that inflates past the limit fails
  too, and only the final response's body counts, not a HEAD's or a
  redirect's. An uncompressed response whose `Content-Length` is over the
  limit fails before any of its body is read. Its counting is proved for
  any limit and chunk sizes in `formal/lean/KatipoProofs/Limit`.
- `retry => true | #{...}` sends a request again when an attempt fails:
  by default an idempotent request (GET, HEAD, OPTIONS, PUT, DELETE),
  up to 3 more times, after a connection error, a timeout, or a 429 or
  503. Each wait is a random time up to 100 ms doubled for each retry
  already sent, capped at 5 s, or as long as a `Retry-After` header asks
  (in seconds or as a date); a `Retry-After` past the cap returns the
  response. The methods, statuses, error codes, limit and delays are all
  settable. Retries happen in the worker, so an async request keeps one
  `Ref` and `cancel/2` works during a backoff. A streamed body or response
  cannot be retried, so `retry` with either is `bad_opts`. The protocol is
  modelled in `formal/KatipoRetry.tla` and its safety proved for any
  number of requests and retries in `formal/lean/KatipoProofs/Retry`.
- `body => {stream, #{}}` (async only) sends a request body the caller
  produces as the request goes: the C port asks for each chunk with a
  `{katipo_body_demand, Ref}` message once curl has sent the last, and
  `katipo:send_body/3` answers with the next chunk or `eof`, so at most
  one chunk waits in the port. With `#{length => N}` the body goes
  with that `Content-Length`, and one longer or shorter fails the request
  with `read_error`; without, it goes chunked, without `Expect:
  100-continue`. Anything after `eof` is ignored. A redirect or auth retry
  that would have to resend it fails with `send_fail_rewind`. The protocol
  is modelled in `formal/KatipoUpload.tla` and its safety proved for every
  size in `formal/lean/KatipoProofs/Upload`.
- `body => {file, Path}` uploads a file: the C port reads it as it sends
  it, so a large body is never held in memory, with `Content-Length` from
  the file's size when the request is made, and seeks back to its start
  to send it again after a redirect. A file the port cannot open, or one
  that is not a regular file, fails the request with
  `file_couldnt_read_file`, saying why; one that shrinks before it is sent
  fails it with `read_error`, and of one that grows only the declared
  length is sent. A relative path is taken from the VM's working
  directory. A `head` request refuses a file as it does any other body.
- `unix_socket_path` accepts a string as well as a binary, like the other
  path options, and like them fails with `bad_opts` for a path holding a
  NUL byte.
- `check_opts/2` validates options by the rules of the synchronous or the
  async API (`check_opts/1` keeps the async rules), and
  `partial_request()` types the options both take, with `url` and
  `method` optional.
- Exported types for what callers receive: `error()` for the error map,
  `response_map()` for a successful response, and `async_message()` for
  every message an async request can deliver, buffered or streamed.
  `check_opts/1` now takes bare options as well as a full request, and it
  and `katipo_pool:start/3` return `{error, error()}` rather than
  `{error, map()}`.

### Changed
- On Linux the C port is now built hardened whatever the compiler's
  defaults: with `-fstack-protector-strong`, `-fstack-clash-protection`
  where the compiler has it, `-D_FORTIFY_SOURCE=3` (2 on compilers older
  than gcc 12) when optimising, and linked as a PIE with full RELRO
  (`-Wl,-z,relro,-z,now`); Debian's gcc, for one, gave it only PIE and
  partial RELRO. `COVERAGE=1` and `SANITIZE=1` builds leave out
  `_FORTIFY_SOURCE`.
- A decoded response no longer has the `content-encoding` header, nor the
  `content-length` of its encoded body, so its headers describe the body
  it has and a decompression step after katipo does not decode it again.
  A response with no body (a HEAD's, a 204 or a 304) keeps them.
- `opentelemetry_api_experimental` is now required at `~> 0.6.0` (was
  `~> 0.5.1`). `worker_pool` stays on 6.x: 7.0.0 uses nominal types, so it
  does not compile on OTP 27, which katipo still supports.
- A request to a pool that is not running exits `no_workers` before its
  options are checked, as they depend on the pool's defaults; it used to
  be `bad_opts` when they were also invalid.
- Pool options curl cannot take, including integers above 2147483647, now
  fail `katipo_pool:start/3` with `bad_opts` naming them, as
  `max_in_flight` does, rather than crashing each worker as it starts.
- The synchronous API now rejects a `reply_to` other than the calling
  process with `bad_opts`, naming it, where before it ignored it and
  replied to the caller anyway; a bounded `stream_window` and
  `stream => true` stay rejected. The values that change nothing there
  (`reply_to` as the caller, `stream => false`,
  `stream_window => infinity`) are still accepted, so one options map
  can serve both APIs. The synchronous functions take the new
  `sync_opts()` and `sync_request()` types, which say the same, while
  `opts()` and `request()` keep every option, as the async functions
  take them. An invalid `reply_to` is reported with any other invalid
  option, named with its value, rather than as `[{reply_to,invalid}]` on
  its own.
- A `bad_opts` error now names every invalid option and every broken
  rule between options at once: a missing `url`, a body on a `head`
  request and a `stream_window` without `stream` used to be reported only
  once everything else was valid. A body that is neither iodata nor a
  form is named as the `body` option, where before `check_opts` passed it
  and the request failed in the C port, and a form with a pair that is
  not a key and value no longer crashes the caller.
- The C port ignores `SIGPIPE` once, and where curl resolves names
  asynchronously sets `CURLOPT_NOSIGNAL`, so curl no longer swaps signal
  handlers around each call it makes for a transfer.
- The C port reads frames from the VM itself rather than through a
  libevent bufferevent, which read 4 KB at a time: many small frames are
  read at once and handled in place, and a large one straight into its
  own buffer. Uploading 1 MB bodies is about twice as fast.
- The C port writes a large response body to the VM in fewer, larger
  writes, and on Linux makes its pipe to the VM 1 MB once it first sends
  one. Buffered 1 MB responses are about a third faster.
- The C port finds the transfer a cancel, flow grant or body chunk is
  for by hashing its ref rather than by scanning every transfer, which
  made many concurrent streams quadratic.
- A request leaves out of its command to the C port the options it does
  not set or sets to the port's own defaults, and the port encodes a
  response's metrics without `ei_x_format`: together, the port does 12%
  less work for a small request.

### Fixed
- A request taken by a worker that then died could be sent again by
  another worker of the pool: when the worker picked was full and the
  request spilled over to one that sent it and died before the response,
  it was offered to the next, so a POST could reach the server twice. It
  now fails with `worker_died`, as a request the first worker took does.
  A worker not running under its name, as while it restarts, never got
  the request, so the request goes to another worker instead, where
  before it failed with `worker_died` when that worker was the one
  picked at random.
- A request header whose name or value held a CR or LF was sent as
  given, so a value from outside could add headers of its own, or a
  whole request (header injection, request smuggling). One with a NUL
  was cut short there. Either is now `bad_opts`, naming the header's
  position.
- A NUL byte in the `url`, a cookie in the `cookiejar`, or the
  `username`, `password`, `userpwd`, `keypasswd`, `proxy`, `interface` or
  `doh_url` option now fails with `bad_opts`, as one in a path option
  does. Before, curl quietly used only the part before it, so
  `<<"http://h/a", 0, "/b">>` requested `/a`, and a password was sent cut
  short. The C port refuses such a string too.
- A message sent to a request's `Ref` that is not one of katipo's own,
  or a call a pool worker does not know, crashed the worker, failing
  every request in flight on it with `worker_died`. The `Ref` is an alias
  of the worker, so anything holding one could do it. The worker now logs
  such a message (at warning, only its outline) and drops it, and answers an
  unknown call `{error, unknown_call}`.
- An invalid `password`, `userpwd`, `keypasswd`, `sslkey_blob`, `url`,
  `proxy` or `doh_url` (each of which may hold a user and password, or a
  token in its query) or `cookiejar` is now named in
  `bad_opts` as `{Option, invalid}`, without its value, as headers
  already were: such errors are usually logged, and a string given where
  a binary is wanted is an easy mistake to make with a password.
- `katipo_pool:start/2,3` with a size of 0 started a pool with no
  workers, on which every request raised `badarg`; a negative size failed
  inside `wpool`. A size that is not a positive integer now fails with
  `function_clause`, as a size that is not an integer did.
- An async request whose admission raised, as one to a pool stopped
  while the request was being made does with `no_workers`, left its
  OpenTelemetry span open. It is now ended before the exception goes on
  to the caller.
- The C port did not check every allocation. Out of memory, a request
  body whose buffer could not be had was given to curl as none of a
  non-zero size, and curl would then have read the body from the port's
  standard input, which is the pipe from Erlang. The port now exits on
  any failed allocation, which its worker takes as any port death.
- `ca_cache_timeout => 0` did not turn off curl's CA cache, as documented:
  the port set `CURLOPT_CA_CACHE_TIMEOUT` only for a value other than 0,
  so 0 left curl's default of a day. It is now passed on.
- A request body of 2 GiB or more as iodata, or a `send_body/3` chunk of
  2 GiB or more, killed the worker's C port, and with it every request in
  flight on the worker: the port read a frame with a call that counts in
  a C `int`, and decoded the body with sizes that are. The port now reads
  a frame of any size `{packet, 4}` carries, so a chunk up to the
  documented 4 GiB (less 4 KiB, which the chunk's command takes) goes
  through, and a request whose body as iodata, url, headers and cookies
  come to over 2 GiB less 16 MiB encoded is `bad_opts`
  (`{request, too_large}`); a `{file, _}` or `{stream, _}` body does not
  count.
- A pool that sets neither `maxconnects` nor `max_total_connections` no
  longer closes idle connections it is about to use again. curl caps its
  connection cache at four times the transfers in flight, and on curl
  7.88 and 8.5 applies that as each request's transfer ends, so every dip
  in concurrency closed connections the next requests opened again: at
  16 concurrent requests, one in six opened a connection, and over TLS
  throughput more than halved. `maxconnects` now defaults to
  `max_total_connections`, or when that is not set either 1024 (or
  half the port's open-file limit, if less);
  `{maxconnects, 0}` still leaves curl's own default.
- A request is now bounded by its own `timeout_ms` alone. katipo's timer
  ran for the longer of `timeout_ms` and `connecttimeout_ms`, leaving the
  bound to curl, which up to at least 8.11 does not enforce it while a
  request waits for a connection, as one held by `max_host_connections`
  does.
- With libcurl 8.10.0 to 8.11.0, a request's timeout could fire late,
  not until some transfer on the same port next sent or received data,
  which for a lone request stuck on a slow server meant when the server
  finally answered. libcurl's timer could fire slightly early (after many
  transfers finished in one go, or because libevent reads a coarser clock
  than libcurl); libcurl then found nothing due and asked for no new
  timer. Other libcurl versions ask again themselves. The port now re-arms
  the timer whenever it fires before anything is due. Building katipo
  now needs libevent 2.1.1 or later.
- A request header name that is not valid UTF-8 crashed the calling
  process with `badarg` on any request whose body katipo labels, instead
  of being sent as given.
- A request header that is not a `{Name, Value}` pair of binaries or
  iolists now fails with `bad_opts`, naming its position in the list
  rather than the headers, which may hold credentials. Before, a bare binary crashed the
  caller or was silently dropped, and an integer value crashed it or was
  sent as a single byte.
- A `capath`, `cacert`, `sslcert` or `sslkey` string that is not valid
  text (such as a lone surrogate, or bytes that are not UTF-8) crashed the
  calling process with `try_clause` instead of returning `bad_opts`.
- A path option (`capath`, `cacert`, `sslcert` or `sslkey`) containing a
  NUL byte now fails with `bad_opts`; before, curl quietly used only the
  part before it.
- The `capath`, `cacert`, `sslcert` and `sslkey` types said binary,
  though katipo accepts strings too.
- An integer option larger than 2147483647 (`timeout_ms`,
  `connecttimeout_ms`, `maxredirs`, `dns_cache_timeout`,
  `ca_cache_timeout` or `stream_window`) failed with an unhelpful
  `"Couldn't read req"` from the C port, which reads only 32-bit integers.
  It now fails with `bad_opts` naming the option, and the option types
  give the bounds: `1..2147483647`, or from `-1` for `maxredirs`,
  `dns_cache_timeout` and `ca_cache_timeout`.
  `update_flow/3` clamps a grant above that to 2147483647 instead, since
  on a 32-bit build the port dropped a larger one and left the stream
  paused until it timed out, and repeated grants no longer overflow the
  port's count.
- `request()` required `method`, though katipo defaults it to `get`,
  so a spec relying on the default failed to type-check.
- `error_code()` lacked `unknown_error`, returned for a curl code katipo
  has no name for, and named only one of `ssl_cacert` and
  `peer_failed_verification`, chosen from the curl version the Erlang
  build saw, which could differ from the one the C port was built with
  (on libcurl older than 7.62 it named `ssl_cert` instead). It now lists
  both.
- Response headers were typed with `headers()`, whose values may be any
  iodata, though a response's are always binaries. Responses now use
  `resp_headers()`, and `headers()` stays the request header type, now
  also allowing the iodata names katipo accepts.
- `metrics()` was any proplist rather than libcurl's seven timings,
  each a float.

## [2.1.0] — 2026-10-21

Three fixes can change what an existing caller sees: a body passed to
`get`, `delete` or `options` is now sent rather than dropped, a `head`
request with a body now fails with `bad_opts`, and a `put` or `patch`
body sent without a `content-type` header no longer goes out as
`application/x-www-form-urlencoded`. Each is described below.

### Changed
- Buffered response bodies and streamed chunks now follow their term in
  the port frame instead of travelling inside it, so the worker takes the
  body as a sub-binary of the frame rather than the copy `binary_to_term`
  made: decoding a 1 MB body in the worker drops from about 430 µs to
  about 20 µs, and the worker's reductions per request no longer grow
  with body size. A body that is less than half its frame is still
  copied, so a kept body references at most twice its own size; call
  `binary:copy/1` on bodies you hold for a long time if even that
  matters. The port's wire format changed, so `priv/katipo` and the
  Erlang modules must be upgraded together: restart rather than
  hot-upgrade.
- A request body sent with any method but `post` no longer gets curl's
  default `Content-Type: application/x-www-form-urlencoded` unless it is
  a form body (a key/value list). Set a `content-type` header if a `put`
  or `patch` relied on that default.

### Fixed
- A request body given with `get`, `delete` or `options` was silently
  dropped: only `post`, `put` and `patch` sent one. Every method but
  `head` now sends its body; an empty body still sends nothing, so
  bodyless requests are unchanged. Code that passed a body to these
  methods (for instance one options map shared across methods) now puts
  it on the wire, and some intermediaries, such as CloudFront and Google
  Cloud load balancers, reject a GET with a body.
- With `followlocation`, a 301, 302 or 303 made a `put`, `patch` (and now
  `get`, `delete` or `options`) request lose its body while keeping its
  method. The body is now re-sent. A `post` still becomes a bodyless GET,
  as browsers do.
- A `head` request with a non-empty body now fails with `bad_opts`
  instead of silently dropping it.
- With an older libcurl (8.5, for one), a folded header (a line starting
  with a space or tab continuing the previous one) came back as an extra
  header named after the continuation text, and a bare CR in a header
  value was returned as is. Folded values are now joined with a single
  space, and CR, LF and NUL in a value are replaced with a space, as RFC
  9110 allows; newer libcurl already unfolds, and rejects those bytes.
- Trailers sent after a chunked (or HTTP/2 or HTTP/3) response body
  were appended to a buffered response's `headers`, and to a streamed
  one's when its body was empty, which RFC 9110 forbids. They are now
  dropped in both modes, so `headers` is only the header section.

## [2.0.1] — 2026-10-19

### Changed
- Buffered responses no longer copy the body in the C port: it is
  collected in an evbuffer, whose chains move to the pipe's output buffer
  and are freed once written, instead of being grown with realloc and then
  copied twice more. Ownership is modelled in `formal/KatipoBodyHandoff.tla`, and
  `bench/run.sh` measures buffered-response throughput.
- Response headers are encoded as they arrive instead of being collected
  in a curl list (two allocations and a temporary copy per header) and
  encoded at the end, and a new status line is recognised by its prefix
  rather than with `sscanf`.
- Response header values are trimmed byte-wise instead of with
  `string:trim/3`, whose Unicode handling made up most of the Erlang-side
  cost of a response with many headers: a response with 20 extra headers
  is now about as fast as one with none.

### Fixed
- A response header value starting with a byte that is not valid UTF-8
  (Latin-1 or other obs-text) crashed the worker, failing every request on
  it; `string:trim/3` raised `badarg` on it.
- Over HTTP/2 and HTTP/3, a followed redirect (or a 1xx, auth retry or
  proxy CONNECT) returned every hop's headers, plus a `{<<"HTTP/2 302 ">>,
  <<>>}` entry for each status line, because those status lines were not
  recognised. Only the final response's headers are returned now, as over
  HTTP/1.1.
- A response with no header lines at all was mis-encoded by the C port and
  crashed the worker.
- A buffered response body that would not fit in a 32-bit frame (about
  4 GiB) now fails that request with `write_error` instead of corrupting
  the port's output and taking down every request on the worker.
- `katipo_worker` no longer warns on OTP 29 (a variable bound inside a
  tuple and used afterwards).

## [2.0.0] — 2026-10-18

The first stable 2.0 release. It includes everything in 2.0.0-rc.1 and
2.0.0-rc.2 below, plus these changes since rc.2.

### Fixed
- An async request whose admission timed out (`{error, #{code =>
  admission_timeout}}`) could still be admitted later by the slow worker:
  the transfer ran and `reply_to` received a terminal message for a `Ref`
  the caller never saw, so a retry could perform the request twice. The
  request's span was also ended twice and its metrics recorded twice. Each
  admission attempt now carries a deadline (`?ADMISSION_SLACK` ahead of the
  caller's own 5s bound) that the worker checks before and after the port
  write, refusing a late admission without registering or delivering
  anything. Found by model checking (`formal/KatipoAdmissionTimeout.cfg`).
- HTTP/1.1 response headers with no space after the colon (`name:value`)
  came back with the whole line as the name and an empty value, and
  values padded with extra spaces or tabs kept the padding. Header values
  are now split on the first `:` and trimmed of optional whitespace.
- `await/2` no longer discards a response that arrives just as its timeout
  fires. `await_timeout` now only ends the wait, so the response can be
  collected by a later `await/2`; the docs spell out that the request
  keeps running until it completes or is cancelled with `cancel/2`.

### Added
- Lean 4 proofs (`formal/lean`) of the async admission/delivery contract
  for any number of requests, crashes and restarts, and of streaming flow
  control (credit conservation, at most `stream_window` chunks buffered,
  no lost chunks, termination) for every window and body size; plus a TLA+
  model of streaming flow control (`formal/KatipoFlow.tla`) whose state
  graph is mechanically checked identical to the Lean transcription.
  Also proved: no transfer the C port runs is ever orphaned, every async
  request is eventually answered or cancelled (given only that the worker
  runs and request timers fire), and a stream whose C port dies mid-body
  still ends with exactly one `worker_died`.
- Trace validation (`formal/trace.sh`): the test suites can record what the
  caller and each worker actually did and replay every run against the
  Lean admission model; `katipo_stress_SUITE` drives a randomized async
  workload with port deaths, a worker kill and a wedged worker for it.

### Documentation
- An admitted async request gets no message at all if its worker is killed
  outright (`exit(Pid, kill)` skips the cleanup that sends `worker_died`);
  keep a timeout on the wait.

## [2.0.0-rc.2] — 2026-07-18

### Changed
- Development and CI now build and test against the current dependency
  versions within the published ranges: `worker_pool` 6.5.3 and
  `opentelemetry_api` 1.5.0 (previously locked to 6.0.1 and 1.4.0).
- `cancel/2` and `update_flow/3` now route directly to the worker holding
  the request: the returned `Ref` is a process alias, so commands are a
  single O(1) send instead of a broadcast to every pool worker (each of
  which scanned its request table). The pool argument is retained for API
  compatibility and no longer used; late or unknown-Ref commands are
  dropped by the runtime, preserving the best-effort no-op contract.
- Dependency requirements are published as semver ranges (`~> 6.0` for
  `worker_pool`, `~> 1.4` for `opentelemetry_api`, `~> 0.5.1` for
  `opentelemetry_api_experimental`) instead of exact pins, so consumers can
  unify versions with the rest of their dependency tree.

### Added
- Request-side backpressure: the `{max_in_flight, N}` pool option caps
  in-flight requests per worker, with spillover to other workers before a
  fast `{error, #{code => overload}}` when the whole pool is full.
- Handing an async request to a worker is now bounded (5s): a wedged or
  deeply backed-up worker yields `{error, #{code => admission_timeout}}`
  instead of blocking the caller indefinitely.
- Streaming responses: pass `stream => true` to any async function to
  receive `{katipo_headers, Ref, _}`, then zero or more
  `{katipo_chunk, Ref, Bin}` messages, then a terminal
  `{katipo_done, Ref, _}` instead of one buffered body.
  `cancel/2`, timeouts, and worker-death handling behave as for buffered
  async requests; synchronous functions reject the option.
- Credit-based flow control for streamed responses: `stream_window => N`
  pauses the transfer after `N` outstanding chunk messages (propagating
  backpressure to the server) until `katipo:update_flow/3` grants more
  credits. Defaults to `infinity`, the previous behavior.
- `xref` and `lint` are now enforced in CI.
- A TLA+ model of the worker/port protocol under `formal/`, with configs
  covering delivery safety, the cancel contract, and request-outcome liveness.

### Fixed
- When the Erlang-side request timer fires (the backstop behind curl's own
  timeouts), the worker now aborts the still-running transfer in the C port
  instead of letting it hold a connection and a curl-multi slot until curl
  notices on its own.
- A synchronous request whose worker port dies mid-flight now returns
  `{error, #{code => worker_died}}` instead of crashing the caller, matching the
  async contract.
- Async requests can no longer be silently lost. Dispatch is now a synchronous
  admission call rather than a fire-and-forget cast, so a request sent while
  the worker is dead or restarting -- or one that reaches a worker whose port
  just died -- returns `{error, #{code => worker_died}}` immediately instead of
  returning `{ok, Ref}` and never delivering anything. An accepted async
  request now always produces exactly one terminal message. (Found by
  model-checking; see `formal/Katipo.tla`.)
- Cancelling an async request whose worker port has just died no longer
  crashes the worker via `port_command`, which previously also delivered a
  spurious `{katipo_error, Ref, worker_died}` message to the caller who
  cancelled.
- Metric emission no longer risks crashing application startup when no
  OpenTelemetry metrics SDK is configured, and the per-request "no SDK" overhead
  dropped from up to nine caught exceptions to one.
- The C port bounds its HTTP status-line scan and checks previously-unchecked
  allocations on the request-decode path.
- The exported `request()`/`opts()` types now include `keypasswd` and allow
  `-1` for `maxredirs`; `response()` no longer advertises a `metrics` field that
  responses do not carry.

## [2.0.0-rc.1] — 2026-02-15

### Added
- Asynchronous request API: `async_req/2` and `async_Method` wrappers return
  `{ok, Ref}` and deliver `{katipo_response, Ref, _}` / `{katipo_error, Ref, _}`
  messages, with `await/1,2` and `cancel/2`. A `reply_to` option redirects the
  response message to another process.
- OpenTelemetry tracing and metrics replace the previous `metrics`-library
  integration.
- Internally split the monolithic `katipo` module into `katipo_req`,
  `katipo_worker`, and `katipo_span` (public API unchanged).

### Changed / Removed (breaking)
- The `mod_metrics` application environment option has been removed.
- The `return_metrics` request option has been removed.
- The `metrics` field is no longer included in response maps. Configure an
  OpenTelemetry exporter to collect the equivalent timing data.

## Earlier releases
See the git history and tags (`1.0.x`, `1.1.0`, …) for pre-2.0 changes.
