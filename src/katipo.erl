-module(katipo).
-moduledoc """
An HTTP/HTTP2/HTTP3 client library for Erlang built around libcurl-multi and libevent.

## Quick Start

```erlang
{ok, _} = application:ensure_all_started(katipo).
{ok, _} = katipo_pool:start(my_pool, 2, [{pipelining, multiplex}]).
{ok, #{status := 200, body := Body}} = katipo:get(my_pool, <<"https://example.com">>).
```

## Request Options

Options can be passed as the third argument to HTTP method functions, or included
directly in the request map passed to `req/2`.

See `t:opts/0` for the options and `t:request/0` for the full request map
type, as the async API takes them. The synchronous API takes
`t:sync_opts/0` and `t:sync_request/0`: `reply_to`, `stream` and
`stream_window` there only take the values that change nothing (the
caller, `false`, `infinity`), and anything else is `bad_opts`.

## Responses

Synchronous request functions return `t:response/0`:

```erlang
{ok, #{status := pos_integer(), headers := resp_headers(),
       cookiejar := cookiejar(), body := body()}}
{error, #{code := error_code(), message := error_msg()}}
```

## Async Requests

Async functions (`async_get/2,3`, `async_req/2`, etc.) return `{ok, Ref}` immediately
and deliver the response as a message to the calling process (or the pid specified
by the `reply_to` option):

```erlang
{katipo_response, Ref, #{status := pos_integer(), headers := resp_headers(), ...}}
{katipo_error, Ref, #{code := error_code(), message := error_msg()}}
```

Use `await/1,2` to block until the response arrives, or `cancel/2` to abort an
in-flight request (no response is then delivered). `t:async_message/0` lists
every message an async request can deliver, so a receive clause can be typed
against it.

If the pool worker handling an in-flight async request dies (e.g. its port
crashes), a `{katipo_error, Ref, #{code => worker_died}}` message is delivered
so the caller fails fast instead of blocking until the request timeout. If the
request cannot be handed to a worker at all (the worker is dead or being
restarted), the async function returns `{error, #{code => worker_died}}`
instead of `{ok, Ref}` -- an accepted request always produces exactly one
terminal message, unless the worker is killed outright (`exit(Pid, kill)`
skips the cleanup that sends `worker_died`), so keep a timeout on the wait.
Handing an async request to a worker is itself bounded (5s): a wedged or
deeply backed-up worker yields
`{error, #{code => admission_timeout}}` rather than blocking the caller.
(Sync requests are bounded by the request timeout instead -- their single
call carries the whole response -- or, with `retry`, by one request timeout
per attempt plus the waits between them.)

With `retry` (see `t:retry/0`), a failed attempt is sent again in the
worker, after a backoff: the caller gets one `Ref` and one terminal
message, for the last attempt, and `cancel/2` also stops a request that is
waiting to be retried.

With `stream => true` the body is delivered incrementally as
`{katipo_headers, Ref, _}`, `{katipo_chunk, Ref, _}`* and a terminal
`{katipo_done, Ref, _}` instead of one buffered response; see `async_req/2`.

Async requests emit the same OTel span (`HTTP <METHOD>`, parented to the
caller's context) and metrics as their synchronous counterparts; the span
covers the full request and is finished when the response, a timeout, or a
worker failure arrives.
""".

-compile({no_auto_import, [put/2]}).

-export([req/2]).
-export([get/2]).
-export([get/3]).
-export([post/2]).
-export([post/3]).
-export([put/2]).
-export([put/3]).
-export([head/2]).
-export([head/3]).
-export([options/2]).
-export([options/3]).
-export([patch/2]).
-export([patch/3]).
-export([delete/2]).
-export([delete/3]).

-export([async_req/2]).
-export([async_get/2]).
-export([async_get/3]).
-export([async_post/2]).
-export([async_post/3]).
-export([async_put/2]).
-export([async_put/3]).
-export([async_head/2]).
-export([async_head/3]).
-export([async_options/2]).
-export([async_options/3]).
-export([async_patch/2]).
-export([async_patch/3]).
-export([async_delete/2]).
-export([async_delete/3]).
-export([await/1]).
-export([await/2]).
-export([cancel/2]).
-export([update_flow/3]).
-export([send_body/3]).

-export([check_opts/1]).
-export([check_opts/2]).

-export([tcp_fastopen_available/0]).
-export([unix_socket_path_available/0]).
-export([doh_url_available/0]).
-export([sslkey_blob_available/0]).
-export([http3_available/0]).

-include("katipo_internal.hrl").

-include("katipo_types.hrl").

-doc "Returns whether TCP Fast Open is available (curl >= 7.49.0).".
tcp_fastopen_available() ->
    ?TCP_FASTOPEN_AVAILABLE.

-doc "Returns whether Unix socket paths are available (curl >= 7.40.0).".
unix_socket_path_available() ->
    ?UNIX_SOCKET_PATH_AVAILABLE.

-doc "Returns whether DNS-over-HTTPS is available (curl >= 7.62.0).".
doh_url_available() ->
    ?DOH_URL_AVAILABLE.

-doc "Returns whether SSL key blob is available (curl >= 7.71.0).".
sslkey_blob_available() ->
    ?SSLKEY_BLOB_AVAILABLE.

-doc "Returns whether HTTP/3 is available (curl >= 7.66.0).".
http3_available() ->
    ?HTTP3_AVAILABLE.

-doc #{equiv => get/3}.
-spec get(katipo_pool:name(), url()) -> response().
get(PoolName, Url) ->
    req(PoolName, #{url => Url, method => get}).

-doc "Performs an HTTP GET request.".
-spec get(katipo_pool:name(), url(), sync_opts()) -> response().
get(PoolName, Url, Opts) ->
    req(PoolName, Opts#{url => Url, method => get}).

-doc #{equiv => post/3}.
-spec post(katipo_pool:name(), url()) -> response().
post(PoolName, Url) ->
    req(PoolName, #{url => Url, method => post}).

-doc "Performs an HTTP POST request.".
-spec post(katipo_pool:name(), url(), sync_opts()) -> response().
post(PoolName, Url, Opts) ->
    req(PoolName, Opts#{url => Url, method => post}).

-doc #{equiv => put/3}.
-spec put(katipo_pool:name(), url()) -> response().
put(PoolName, Url) ->
    req(PoolName, #{url => Url, method => put}).

-doc "Performs an HTTP PUT request.".
-spec put(katipo_pool:name(), url(), sync_opts()) -> response().
put(PoolName, Url, Opts) ->
    req(PoolName, Opts#{url => Url, method => put}).

-doc #{equiv => head/3}.
-spec head(katipo_pool:name(), url()) -> response().
head(PoolName, Url) ->
    req(PoolName, #{url => Url, method => head}).

-doc "Performs an HTTP HEAD request.".
-spec head(katipo_pool:name(), url(), sync_opts()) -> response().
head(PoolName, Url, Opts) ->
    req(PoolName, Opts#{url => Url, method => head}).

-doc #{equiv => options/3}.
-spec options(katipo_pool:name(), url()) -> response().
options(PoolName, Url) ->
    req(PoolName, #{url => Url, method => options}).

-doc "Performs an HTTP OPTIONS request.".
-spec options(katipo_pool:name(), url(), sync_opts()) -> response().
options(PoolName, Url, Opts) ->
    req(PoolName, Opts#{url => Url, method => options}).

-doc #{equiv => patch/3}.
-spec patch(katipo_pool:name(), url()) -> response().
patch(PoolName, Url) ->
    req(PoolName, #{url => Url, method => patch}).

-doc "Performs an HTTP PATCH request.".
-spec patch(katipo_pool:name(), url(), sync_opts()) -> response().
patch(PoolName, Url, Opts) ->
    req(PoolName, Opts#{url => Url, method => patch}).

-doc #{equiv => delete/3}.
-spec delete(katipo_pool:name(), url()) -> response().
delete(PoolName, Url) ->
    req(PoolName, #{url => Url, method => delete}).

-doc "Performs an HTTP DELETE request.".
-spec delete(katipo_pool:name(), url(), sync_opts()) -> response().
delete(PoolName, Url, Opts) ->
    req(PoolName, Opts#{url => Url, method => delete}).

-doc #{equiv => async_get/3}.
-spec async_get(katipo_pool:name(), url()) -> async_response().
async_get(PoolName, Url) ->
    async_req(PoolName, #{url => Url, method => get}).

-doc """
Performs an async HTTP GET request. Returns `{ok, Ref}` immediately. The
response is delivered as a `{katipo_response, Ref, Response}` message.
""".
-spec async_get(katipo_pool:name(), url(), opts()) -> async_response().
async_get(PoolName, Url, Opts) ->
    async_req(PoolName, Opts#{url => Url, method => get}).

-doc #{equiv => async_post/3}.
-spec async_post(katipo_pool:name(), url()) -> async_response().
async_post(PoolName, Url) ->
    async_req(PoolName, #{url => Url, method => post}).

-doc "Performs an async HTTP POST request. Returns `{ok, Ref}` immediately.".
-spec async_post(katipo_pool:name(), url(), opts()) -> async_response().
async_post(PoolName, Url, Opts) ->
    async_req(PoolName, Opts#{url => Url, method => post}).

-doc #{equiv => async_put/3}.
-spec async_put(katipo_pool:name(), url()) -> async_response().
async_put(PoolName, Url) ->
    async_req(PoolName, #{url => Url, method => put}).

-doc "Performs an async HTTP PUT request. Returns `{ok, Ref}` immediately.".
-spec async_put(katipo_pool:name(), url(), opts()) -> async_response().
async_put(PoolName, Url, Opts) ->
    async_req(PoolName, Opts#{url => Url, method => put}).

-doc #{equiv => async_head/3}.
-spec async_head(katipo_pool:name(), url()) -> async_response().
async_head(PoolName, Url) ->
    async_req(PoolName, #{url => Url, method => head}).

-doc "Performs an async HTTP HEAD request. Returns `{ok, Ref}` immediately.".
-spec async_head(katipo_pool:name(), url(), opts()) -> async_response().
async_head(PoolName, Url, Opts) ->
    async_req(PoolName, Opts#{url => Url, method => head}).

-doc #{equiv => async_options/3}.
-spec async_options(katipo_pool:name(), url()) -> async_response().
async_options(PoolName, Url) ->
    async_req(PoolName, #{url => Url, method => options}).

-doc "Performs an async HTTP OPTIONS request. Returns `{ok, Ref}` immediately.".
-spec async_options(katipo_pool:name(), url(), opts()) -> async_response().
async_options(PoolName, Url, Opts) ->
    async_req(PoolName, Opts#{url => Url, method => options}).

-doc #{equiv => async_patch/3}.
-spec async_patch(katipo_pool:name(), url()) -> async_response().
async_patch(PoolName, Url) ->
    async_req(PoolName, #{url => Url, method => patch}).

-doc "Performs an async HTTP PATCH request. Returns `{ok, Ref}` immediately.".
-spec async_patch(katipo_pool:name(), url(), opts()) -> async_response().
async_patch(PoolName, Url, Opts) ->
    async_req(PoolName, Opts#{url => Url, method => patch}).

-doc #{equiv => async_delete/3}.
-spec async_delete(katipo_pool:name(), url()) -> async_response().
async_delete(PoolName, Url) ->
    async_req(PoolName, #{url => Url, method => delete}).

-doc "Performs an async HTTP DELETE request. Returns `{ok, Ref}` immediately.".
-spec async_delete(katipo_pool:name(), url(), opts()) -> async_response().
async_delete(PoolName, Url, Opts) ->
    async_req(PoolName, Opts#{url => Url, method => delete}).

-doc "Performs an HTTP request using the full request map.".
-spec req(katipo_pool:name(), sync_request()) -> response().
req(PoolName, Opts0)
  when is_map(Opts0) ->
    maybe
        {ok, Opts, Gen} ?= katipo_defaults:merge_into(PoolName, Opts0),
        {ok, Req} ?= katipo_req:build_req(Opts, sync),
        do_req_with_span(PoolName, Req#req{gen = Gen})
    end.

-doc """
Performs an async HTTP request using the full request map.

Returns `{ok, Ref}` once a pool worker has accepted the request. The response
is delivered as a `{katipo_response, Ref, ResponseMap}` or
`{katipo_error, Ref, ErrorMap}` message to the process specified by the
`reply_to` option (defaults to `self()`). If no worker could accept the
request, returns `{error, #{code => worker_died | overload |
admission_timeout}}` (dead/restarting worker, pool at `max_in_flight`
capacity, or a wedged worker not answering the bounded admission call) and
no message is delivered.

Use `await/1,2` to block until the response arrives.

With `stream => true` the response body is delivered incrementally instead of
as one buffered binary. The message flow is:

```erlang
{katipo_headers, Ref, #{status := pos_integer(), headers := resp_headers()}}
{katipo_chunk, Ref, binary()}     %% zero or more, in order
{katipo_done, Ref, #{status := pos_integer(), cookiejar := cookiejar()}}
```

A `{katipo_error, Ref, ErrorMap}` message is terminal and can arrive at any
point, including after headers and chunks (e.g. a request timeout mid-body).
`cancel/2` works as for buffered async requests. `await/1,2` does not apply
to streamed requests; receive the messages directly. Streaming is only
available through the async API -- `req/2` and the synchronous wrappers
reject `stream => true`, a bounded `stream_window`, and a `reply_to`
other than the caller.

By default chunks are delivered as fast as the transfer produces them. Pass
`stream_window => N` to bound that: the transfer pauses (propagating
backpressure to the server via TCP or the HTTP/2/3 stream window) once `N`
chunk messages are outstanding, and `update_flow/3` grants more. The request
timer keeps running while a transfer is paused, so a consumer that stops
granting credits eventually receives `operation_timedout`.

Caveat shared with buffered mode: when following redirects
(`followlocation => true`), a redirect response that itself carries a body
surfaces that body through the write path -- in streaming form the
`katipo_headers` message may then describe the redirect response rather
than the final one. Real-world redirect responses rarely carry bodies.
""".
-spec async_req(katipo_pool:name(), request()) -> async_response().
async_req(PoolName, Opts0)
  when is_map(Opts0) ->
    maybe
        {ok, Opts, Gen} ?= katipo_defaults:merge_into(PoolName, Opts0),
        %% build_req validates reply_to along with every other option.
        {ok, Req} ?= katipo_req:build_req(Opts, async),
        ReplyTo = maps:get(reply_to, Opts, self()),
        Obs = katipo_span:start_async(katipo_req:method_int_to_binary(Req#req.method),
                                      Req#req.url),
        dispatch_async(PoolName, ReplyTo, Req#req{gen = Gen}, Obs)
    end.

%% Admission is a synchronous call, not a cast, so dispatch failures surface
%% immediately instead of losing the request: a cast to a dead or restarting
%% worker name is silently dropped, and a worker that crashes on port_command
%% before registering the request can notify nobody afterwards. pool_call
%% turns both into an immediate {error, worker_died} return. The returned
%% Ref is worker-minted (a process alias; see the worker's admission clause
%% for the full lifecycle). An exception from wpool, as for a pool stopped
%% since its defaults were read, is the caller's, but the span started for
%% the request is ended first: nothing else would end it.
dispatch_async(PoolName, ReplyTo, Req, Obs) ->
    try pool_call(PoolName, {async_req, ReplyTo, Req, Obs}) of
        {ok, UserRef} when is_reference(UserRef) ->
            {ok, UserRef};
        {error, Error} ->
            katipo_span:finish_async(Obs, error, Error, []),
            {error, Error}
    catch
        Class:Reason:Stacktrace ->
            katipo_span:end_async(Obs),
            erlang:raise(Class, Reason, Stacktrace)
    end.

-doc """
Grants `N` more chunk-message credits to the streaming request `Ref`, which
must have been started with a bounded `stream_window`. Routed like
`cancel/2` (directly to the owning worker; the pool argument is unused) and
equally best-effort: granting credits to an unknown, completed, or
unbounded-window request is a harmless no-op. Granting in batches (e.g.
half the window at a time) amortizes the per-grant messaging, but never
wait for more than `stream_window` chunks before granting: the transfer
is paused once the window is spent, so those chunks never arrive and the
request stalls until its timeout. A grant above 2147483647 counts as
2147483647, which is as good as unbounded.
""".
-spec update_flow(katipo_pool:name(), reference(), pos_integer()) -> ok.
update_flow(_PoolName, Ref, N) when is_reference(Ref) andalso
                                    is_integer(N) andalso N > 0 ->
    %% The port reads a grant as a C long, which may be 32 bits.
    Ref ! {flow, Ref, min(N, ?MAX_INT_OPT)},
    ok.

-doc """
Sends the next chunk of the streamed request body of `Ref` (started with
`body => {stream, _}`), or `eof` once the whole body is sent. Send one
chunk for each `{katipo_body_demand, Ref}` message: the C port asks for the
next chunk only once curl has sent the last, so at most one is buffered.
A chunk sent without a demand is buffered too, without bound. With a
declared `length`, no demand comes once that many bytes are sent, and no
eof is needed; a body longer or shorter fails the request with
`read_error`. Anything sent after `eof` is ignored. Routed like `cancel/2`
and equally best-effort: sending to an unknown or completed request is a
harmless no-op. `Data` must be iodata of at most 4 GiB less 4 KiB, which
one port frame carries; anything else raises `badarg`. An empty chunk sends nothing
and is answered with another demand.
""".
-spec send_body(katipo_pool:name(), reference(), iodata() | eof) -> ok.
send_body(_PoolName, Ref, eof) when is_reference(Ref) ->
    Ref ! {send_body, Ref, eof},
    ok;
send_body(_PoolName, Ref, Data) when is_reference(Ref) andalso
                                    (is_binary(Data) orelse is_list(Data)) ->
    iolist_size(Data) =< ?MAX_BODY_CHUNK orelse error(badarg),
    Ref ! {send_body, Ref, Data},
    ok.

-doc #{equiv => await/2}.
-spec await(reference()) -> response().
await(Ref) ->
    await(Ref, ?DEFAULT_REQ_TIMEOUT).

-doc """
Blocks until an async response for `Ref` arrives or the timeout expires.
Only for buffered async requests: a streamed response (`stream => true`)
arrives as a message sequence, which `await` does not understand -- receive
those messages directly.

`await/1` waits as long as one attempt's default `timeout_ms`; with
`retry`, give `await/2` a timeout that covers every attempt and the waits
between them.

`await_timeout` only ends the wait: the request is still in flight and its
response or error will still be delivered, so a later `await/2` on the same
`Ref` can collect it. To give up on the request, call `cancel/2` and be
prepared to flush a late message (see `cancel/2`).
""".
-spec await(reference(), timeout()) -> response().
await(Ref, Timeout) ->
    receive
        {katipo_response, Ref, Response} ->
            {ok, Response};
        {katipo_error, Ref, Error} ->
            {error, Error}
    after Timeout ->
        {error, #{code => await_timeout, message => <<>>}}
    end.

-doc """
Cancels the async request identified by `Ref` (returned by `async_get/2,3`,
`async_req/2`, etc.). The `Ref` routes directly to the worker holding the
request; the pool argument is retained for API compatibility and not used.

Best-effort: once the cancel takes effect no `{katipo_response, Ref, _}` or
`{katipo_error, Ref, _}` message is delivered. A message that was already
delivered before the cancel raced in may still be in the receiver's mailbox, so
callers should be prepared to flush a late one. Cancelling an unknown or
already-completed `Ref` is a harmless no-op.
""".
-spec cancel(katipo_pool:name(), reference()) -> ok.
cancel(_PoolName, Ref) when is_reference(Ref) ->
    ?TRACE({cancel, Ref}),
    Ref ! {cancel, Ref},
    ok.

-doc false.
do_req_with_span(PoolName, Req) ->
    #req{method = MethodInt, url = Url} = Req,
    Method = katipo_req:method_int_to_binary(MethodInt),
    katipo_span:with_client_span(Method, Url, fun(SpanCtx) ->
        Ts = os:timestamp(),
        {Result, Response, Metrics} = call_worker(PoolName, Req),
        katipo_span:record_outcome(SpanCtx, Method, Ts, Result, Response, Metrics),
        {Result, Response}
    end).

%% Invoke the pool worker for a sync request, unpacking the worker's reply so
%% req/2 honours its response() spec instead of crashing the caller.
call_worker(PoolName, Req) ->
    case pool_call(PoolName, Req) of
        {ok, {Result, {Response, Metrics}}} -> {Result, Response, Metrics};
        {error, Error} -> {error, Error, []}
    end.

%% The admission entry point for both request kinds: one wpool attempt,
%% then spillover across the remaining workers if the picked one is full,
%% or is not running (dead, or restarting under its name). A worker dying
%% with the call in flight (typically its C port died) is converted into
%% the shared {error, worker_died} contract, and the request is not offered
%% to another worker: it may have been sent already. Config errors such as
%% wpool's bare `no_workers` (unknown/unstarted pool) are left to propagate
%% -- mislabeling them worker_died would hide a naming/startup bug behind a
%% transient-looking error.
pool_call(PoolName, Msg) ->
    Bound = admission_bound(Msg),
    case attempt(fun(M) -> wpool:call(PoolName, M, random_worker, Bound) end,
                 Msg, Bound) of
        {overload, FullWorker} ->
            %% The randomly-picked worker is at max_in_flight; others may
            %% have room, so offer the request to each remaining worker.
            spillover(spillover_candidates(PoolName, FullWorker), Msg, Bound, overload);
        not_running ->
            %% The call never reached a worker, so the request was not
            %% sent: the others may take it. An unregistered name has no
            %% pid, so the dead one is not among them.
            spillover(spillover_candidates(PoolName, undefined), Msg, Bound, worker_died);
        {ok, Reply} ->
            {ok, Reply};
        stale ->
            stale_error();
        Err when Err =:= worker_died; Err =:= admission_timeout ->
            %% admission_timeout fails fast by design: a caller retry
            %% re-rolls onto a (likely healthy) random worker immediately.
            %% The worker refuses the abandoned request once it reaches it
            %% (see stamp/2), so the retry cannot duplicate it.
            {error, katipo_req:error_map(Err, <<>>)}
    end.

%% The bound on the pool call, derived from the message kind in one place:
%% async admission is an immediate ack, so it is bounded (see
%% ?ADMISSION_TIMEOUT); a sync request's single call carries the whole
%% response and is governed by the worker's request timer instead.
admission_bound({async_req, _ReplyTo, _Req, _Obs}) -> ?ADMISSION_TIMEOUT;
admission_bound(#req{}) -> infinity.

%% Stamp an async admission with the deadline after which the worker must
%% refuse it. A timed-out gen_server:call cannot withdraw its message, so
%% without this a worker that was merely slow would admit a request whose
%% caller was already told admission_timeout: the transfer would run and
%% message reply_to with a Ref the caller never saw. The deadline is
%% ?ADMISSION_SLACK ahead of the call timeout so an admitted request's reply
%% always beats the caller's timer. Stamped per attempt, since each
%% spillover attempt carries its own bound.
stamp({async_req, ReplyTo, Req, Obs}, Bound) ->
    Deadline = erlang:monotonic_time(millisecond) + Bound - ?ADMISSION_SLACK,
    {async_req, ReplyTo, Req, Obs, Deadline};
stamp(Req = #req{}, infinity) ->
    Req.

%% One admission attempt, however the worker is addressed. Of what can
%% come back, only worker_died may have sent the request: a sync request's
%% call lasts the whole transfer, and an async one is written to the port
%% before its reply. noproc (not_running) means the call found no process,
%% before any message was sent. The timeout mapping guards on the bound:
%% on an unbounded call a {timeout, _} exit can only be a worker that died
%% with exit reason `timeout`.
attempt(CallFun, Msg, Bound) ->
    try ?TRACE_ATTEMPT(Msg, CallFun(stamp(Msg, Bound))) of
        {overload, Pid} -> {overload, Pid};
        expired -> admission_timeout;
        stale -> stale;
        Reply -> {ok, Reply}
    catch
        exit:{timeout, {gen_server, call, _}} when Bound =/= infinity ->
            admission_timeout;
        exit:{noproc, {gen_server, call, _}} ->
            not_running;
        exit:{_Reason, {gen_server, call, _}} ->
            worker_died
    end.

%% A worker of another pool generation than the request's defaults: the
%% pool was replaced under its name while the request was being made.
stale_error() ->
    {error, katipo_req:error_map(worker_died, <<>>)}.

%% The rest of the pool in random-rotation order, minus the worker that just
%% rejected: rotation spreads spillover load, the exclusion avoids a
%% guaranteed-redundant call into the busiest worker's mailbox. Given
%% `undefined`, it leaves out every worker not running. A pool stopped
%% since the first attempt has none: that attempt's error stands.
spillover_candidates(PoolName, FullWorker) ->
    try wpool:get_workers(PoolName) of
        Workers ->
            {Front, Back} = lists:split(rand:uniform(length(Workers)) - 1, Workers),
            [W || W <- Back ++ Front, whereis(W) =/= FullWorker]
    catch
        exit:no_workers -> []
    end.

%% Offer the request to each candidate in turn until one takes it. NoRoom
%% is the error if none does: overload once any was full, else
%% worker_died, as none was running.
spillover([], _Msg, _Bound, NoRoom) ->
    {error, katipo_req:error_map(NoRoom, <<>>)};
spillover([Worker | Workers], Msg, Bound, NoRoom) ->
    case attempt(fun(M) -> wpool_process:call(Worker, M, Bound) end,
                 Msg, Bound) of
        {ok, Reply} ->
            {ok, Reply};
        {overload, _Pid} ->
            spillover(Workers, Msg, Bound, overload);
        not_running ->
            %% Dead or restarting: nothing to offer here, keep going.
            spillover(Workers, Msg, Bound, NoRoom);
        admission_timeout ->
            %% Same fail-fast rationale as the first attempt: at most one
            %% bounded wait per admission, never one per candidate.
            {error, katipo_req:error_map(admission_timeout, <<>>)};
        worker_died ->
            %% It died with the request, which it may have sent: offering
            %% it to another worker could send a POST twice.
            {error, katipo_req:error_map(worker_died, <<>>)};
        stale ->
            %% Another pool has the name now: none of its workers will
            %% take the request either.
            stale_error()
    end.

-doc """
Validates request options for the async API without performing the
request: `check_opts(Opts, async)`. The async rules accept everything
either API does, so use `check_opts/2` with `sync` for options meant for
`req/2` or `get/3`, which reject `stream => true`, a bounded
`stream_window`, and a `reply_to` other than the caller.
""".
-spec check_opts(partial_request()) -> ok | {error, error()}.
check_opts(Opts) when is_map(Opts) ->
    katipo_req:check_opts(Opts, async).

-doc """
Validates request options without performing the request, by the rules of
the synchronous API (`sync`: `req/2`, `get/3` and the rest) or the async
one (`async`), returning the same error the request would. `url` may be
left out. With `sync`, a `reply_to` is accepted only if it is the process
calling `check_opts/2`, so check options in the process that will send
the request.
""".
-spec check_opts(partial_request(), sync | async) -> ok | {error, error()}.
check_opts(Opts, Mode) when is_map(Opts) andalso (Mode =:= sync orelse Mode =:= async) ->
    katipo_req:check_opts(Opts, Mode).
