# katipo

[![build status](https://github.com/puzza007/katipo/actions/workflows/ci.yml/badge.svg)](https://github.com/puzza007/katipo/actions/workflows/ci.yml)
[![Hex pm](https://img.shields.io/hexpm/v/katipo.svg?style=flat)](https://hex.pm/packages/katipo)
[![Hex Docs](https://img.shields.io/badge/hex-docs-blue.svg)](https://hexdocs.pm/katipo)

An HTTP/1.1, HTTP/2 and HTTP/3 client for Erlang, built on libcurl's multi
interface and libevent: libcurl's protocol support, many concurrent
connections per worker.

## Install

```erlang
{deps, [{katipo, "2.1.0"}]}.
```

Building needs a C compiler, `make`, and the libcurl and libevent (2.1.1 or
later) headers:

```sh
apt-get install gcc make libcurl4-openssl-dev libevent-dev   # Debian/Ubuntu
brew install curl libevent pkg-config                        # macOS
```

On macOS the build prefers Homebrew's curl, which has HTTP/3.

## Quick start

```erlang
{ok, _} = application:ensure_all_started(katipo),
{ok, _} = katipo_pool:start(api, 2, [{pipelining, multiplex}]),

{ok, #{status := 200, body := Body}} = katipo:get(api, <<"https://example.com">>),

{ok, #{status := 200}} =
    katipo:post(api, <<"https://httpbin.org/post">>,
                #{headers => [{<<"content-type">>, <<"application/json">>}],
                  body => <<"{\"name\":\"katipo\"}">>,
                  timeout_ms => 5000}).
```

Every method has a function (`get`, `post`, `put`, `head`, `options`,
`patch`, `delete`) taking a pool, a URL and an optional options map.
`katipo:req(Pool, #{url => Url, method => post, ...})` takes the whole
request as one map.

## Responses

```erlang
{ok, #{status := pos_integer(), headers := [{binary(), binary()}],
       cookiejar := cookiejar(), body := binary()}}
{error, #{code := atom(), message := binary()}}
```

`code` is a curl error name (`couldnt_connect`, `operation_timedout`, ...)
or one of katipo's: `bad_opts`, `worker_died`, `overload`,
`admission_timeout`, `await_timeout`, and on a stub pool `stub_failed`. A
malformed response that libcurl rejects, such as one with an invalid
Content-Length, is `ftp_weird_server_reply`: curl's
`CURLE_WEIRD_SERVER_REPLY` under the name it had before curl 7.51, kept so
existing matches keep working.

curl asks for every content encoding it was built to decode, and decodes
the body, so a response's headers have no `content-encoding`, nor the
`content-length` of the encoded body: they describe the body you are
given. A response with no body (a HEAD's, a 204 or a 304) keeps them. With
`decode => false` the body is the bytes the server sent, the headers are
kept, and no `accept-encoding` is sent but one the request gives.

## Async requests

```erlang
{ok, Ref} = katipo:async_get(api, Url),
{ok, #{status := 200}} = katipo:await(Ref, 5000).
```

The result arrives as one message, `{katipo_response, Ref, Response}` or
`{katipo_error, Ref, Error}`, sent to the caller or to the `reply_to` pid.
`await/1,2` receives it for you; `await_timeout` only ends the wait, so a
later `await` can still collect it. `cancel(Pool, Ref)` aborts the request;
a message already sent before the cancel took effect may still be in the
mailbox.

An admitted request always gets exactly one message, including
`worker_died` if its worker's C port dies. If no worker can take the
request, `async_*` returns the error itself (`worker_died`, `overload` or
`admission_timeout`) and sends nothing. The one gap: a worker killed with
`exit(Pid, kill)` sends nothing, so keep a timeout on the wait.

A request goes on to another worker only from one that is full or not
running. One whose worker dies after taking it, sync or async, fails with
`worker_died` rather than be given to another worker, which would send it
again.

## Streaming

`stream => true` delivers the body as it arrives instead of buffering it.
`stream_window => N` pauses the transfer after `N` unacknowledged chunks,
which pushes back on the server, until `update_flow/3` grants more:

```erlang
download(Url) ->
    {ok, Ref} = katipo:async_get(api, Url, #{stream => true, stream_window => 8}),
    receive {katipo_headers, Ref, #{status := 200}} -> ok end,
    loop(Ref, []).

loop(Ref, Acc) ->
    receive
        {katipo_chunk, Ref, Bin} ->
            ok = katipo:update_flow(api, Ref, 1),
            loop(Ref, [Acc | Bin]);
        {katipo_done, Ref, _} -> {ok, iolist_to_binary(Acc)};
        {katipo_error, Ref, Error} -> {error, Error}
    end.
```

A `katipo_error` can arrive at any point, including mid-body. Grant at
least once every `N` chunks, or the transfer stays paused until
`timeout_ms` fires. Streaming is async-only and `await` does not apply.
With HTTP/2 or HTTP/3 multiplexing, use a recent libcurl: older versions
can stall other streams on the connection while one is paused.

### Streaming a request body

`body => {stream, #{}}` sends a body you produce as the request goes, for
proxying or for data too big to hold in memory. The C port asks for each
chunk with `{katipo_body_demand, Ref}` once curl has sent the last, and
`send_body/3` answers with the next chunk or `eof`, so at most one chunk
waits in the port:

```erlang
upload(Url, Fd) ->
    {ok, Ref} = katipo:async_put(api, Url, #{body => {stream, #{}}}),
    send(Ref, Fd).

send(Ref, Fd) ->
    receive
        {katipo_body_demand, Ref} ->
            case file:read(Fd, 65536) of
                {ok, Data} -> ok = katipo:send_body(api, Ref, Data);
                eof -> ok = katipo:send_body(api, Ref, eof)
            end,
            send(Ref, Fd);
        {katipo_response, Ref, Response} -> {ok, Response};
        {katipo_error, Ref, Error} -> {error, Error}
    end.
```

Without `length` the body goes chunked (or as HTTP/2 or 3 frames), sent
straight away rather than behind `Expect: 100-continue` unless you set that
header yourself. With `#{length => N}` it goes with that `Content-Length`:
no demand comes once `N` bytes are sent, so no `eof` is needed, and a body
longer or shorter fails the request with `read_error`. Anything sent after
`eof` is ignored. The request timer runs while the port waits for a chunk.
A streamed body cannot be sent twice, so a redirect, an auth retry
(digest, NTLM, Negotiate) or curl's retry on a reused connection the server
had closed fails with `send_fail_rewind`. For a body that is already in a
file, `body => {file, Path}` needs no messages at all. It combines with
`stream => true` for the response. Async only.

### Retries

`retry => true` sends a request again when an attempt fails with a
connection error, a timeout, or a 429 or 503, waiting a random backoff
between attempts, or as long as a `Retry-After` header asks:

```erlang
{ok, #{status := 200}} = katipo:get(api, Url, #{retry => true}).
{ok, _} = katipo:post(api, Url, #{body => Body,
                                  retry => #{methods => [post], max_retries => 5,
                                             statuses => [429, 502, 503, 504]}}).
```

By default only the idempotent methods (GET, HEAD, OPTIONS, PUT, DELETE)
are retried, up to 3 times, with waits of up to 100 ms doubled each retry
and capped at 5 s. A `Retry-After` longer than that cap returns the
response as it is. The caller sees only the last attempt; each attempt has
the whole `timeout_ms`, so give `await/2` a timeout that covers them all. A streamed body or response cannot be sent again,
so `retry` with either is `bad_opts`. See `t:katipo:retry/0` for every
setting.

## Pools

`katipo_pool:start(Name, Size, Opts)` starts `Size` workers, each owning
one curl multi handle. `katipo_pool:stop(Name)` stops them.

| Option                  | Type                          | Default      | Note                                                                                           |
|:------------------------|:------------------------------|:-------------|:-----------------------------------------------------------------------------------------------|
| `pipelining`            | `nothing` <br> `http1` <br> `multiplex` | `nothing`    | HTTP pipelining [CURLMOPT_PIPELINING](https://curl.se/libcurl/c/CURLMOPT_PIPELINING.html) |
| `max_total_connections` | `non_neg_integer()`           | 0 (no limit) | [docs](https://curl.se/libcurl/c/CURLMOPT_MAX_TOTAL_CONNECTIONS.html)                     |
| `max_concurrent_streams`| `non_neg_integer()`           | 100          | [docs](https://curl.se/libcurl/c/CURLMOPT_MAX_CONCURRENT_STREAMS.html) curl >= 7.67.0     |
| `maxconnects`           | `non_neg_integer()`           | `max_total_connections`, or 1024 (see below) | per worker, connections curl keeps, in use or idle [docs](https://curl.se/libcurl/c/CURLMOPT_MAXCONNECTS.html)    |
| `max_host_connections`  | `non_neg_integer()`           | 0 (no limit) | per worker, connections to one host; more requests wait for one [docs](https://curl.se/libcurl/c/CURLMOPT_MAX_HOST_CONNECTIONS.html) |
| `max_in_flight`         | `pos_integer()` \| `infinity` | `infinity`   | katipo's own: per-worker cap on in-flight requests                                             |

`maxconnects` counts every connection a worker's curl holds, busy or idle,
and closes the oldest idle one when a finished transfer takes it over the
limit. Size it above peak concurrent connections: an undersized cache
defeats connection reuse, and the resulting churn accumulates half-closed
sockets faster than curl's lazy reaping retires them. Unset, it is
`max_total_connections` when that is set and otherwise 1024, or half
the port's open-file limit if that is less. 0 leaves
curl's own default, four times the transfers in flight at the moment a
connection is cached, which curl 7.88 and 8.5 apply as each transfer
ends: with one transfer per request, every dip in concurrency closes
connections the next requests open again.

`max_host_connections` holds a request to a host whose connections on its
worker are all busy until one frees up, or its `timeout_ms` runs out.
Requests go to a random worker and stay there, so with several workers a
request can wait on a busy one while another has a free connection to the
same host: the pool as a whole may hold up to the cap on every worker.

With `max_in_flight`, a request that finds its worker full spills over to
another, and fails fast with `overload` when every worker is full.

### Default request options

`{defaults, Opts}` gives every request on a pool default options, plus a
`base_url` that a request's `url` is resolved against (RFC 3986), so a
relative one joins it and an absolute one stands:

```erlang
{ok, _} = katipo_pool:start(api, 4,
                            [{defaults, #{base_url => <<"https://api.example.com/v1/">>,
                                          headers => [{<<"authorization">>, Token}],
                                          timeout_ms => 5000}}]),
{ok, #{status := 200}} = katipo:get(api, <<"items">>).   %% .../v1/items
```

An option a request gives wins, and a request header replaces a default
one of the same name, in any case. A relative `url`'s path, or a default
`url`'s, is resolved against `base_url` as RFC 3986 has it; `base_url`
must be http or https with a host and no query. The query and fragment
are kept as given, and the bytes are not checked, as they are not in an
absolute `url`: curl sends both alike. An absolute `url` is sent as given.
A default `retry` is dropped for a request that streams.

Default headers, all of them, and `username`, `password`, `userpwd`, and
the client's TLS identity (`sslcert`, `sslkey`, `sslkey_blob`,
`keypasswd`) go only to requests for `base_url`'s scheme, host and port,
as they may be credentials for it; a request for another origin gets the
other defaults.
With no `base_url`, they go to every request. curl itself keeps sending
custom headers when it follows a redirect to another host, so a pool whose
defaults hold a key in a custom header should not also default to
`followlocation`.

The defaults are checked when the pool starts (`body`, `reply_to`,
`stream` and `stream_window` are a request's alone) and are used only while
the pool runs. They are not shown in `wpool:stats/1` or in an idle
worker's status, though a request carrying them shows in a worker's crash
report like any other. A request is only ever served with its own pool's
defaults; one that races a pool being restarted, or stopped and started
again under its name, fails with `worker_died` instead. Should wpool lose
a running pool's options, as it can when a request races the pool's first
start, requests ask a worker for the defaults, at the cost of a call each,
until the pool restarts. Running pools do not survive a hot upgrade of
katipo.

### Stubbing a pool in tests

`{stub, Handler}` starts a pool whose requests go to `Handler` instead of
over the network, so code under test can be given the pool it already
names:

```erlang
{ok, _} = katipo_pool:start(api, 1,
                            [{stub, fun(#{method := get, url := <<"https://api.example.com/v1/items">>}) ->
                                            #{status => 200, body => <<"[]">>};
                                       (#{method := post, body := Body}) ->
                                            #{status => 201, headers => [{<<"location">>, Body}]};
                                       (_) ->
                                            {error, couldnt_connect}
                                    end},
                             {defaults, #{base_url => <<"https://api.example.com/v1/">>}}]),
{ok, #{status := 200, body := <<"[]">>}} = katipo:get(api, <<"items">>).
```

`Handler` gets the request as it would be sent (`katipo:stub_request()`):
its `method`, its `url` resolved against any default `base_url`, the
`headers`, the pool's defaults and any `Content-Type` katipo or curl adds among
them, and the whole `body`, read from its file or collected from
`send_body/3`. It answers with a response map, whose `headers` and `body`
default to none, or `{error, Code}` or `{error, Code, Message}`. A
streamed response (`stream => true`) gets each element of a list `body`
as a chunk of its own.

Only the port is stood in for: the pool's workers, and with them the
defaults, `max_in_flight`, `timeout_ms`, `cancel/2`, `retry`, streaming
and `stream_window`, the body demand protocol and the telemetry, are the
real ones. `Handler` runs in a process of its own for each request, so it
can block, and receive whatever it is sent, until the request's
`timeout_ms` or a `cancel/2` ends it. One that raises, exits or answers
anything else fails that request, and no other, with `stub_failed` and
the reason as the error's message.

Of what curl itself does, the stub does what shows in a request or a
response: a header with a blank value is not sent, a POST is given
`Content-Type: application/x-www-form-urlencoded` unless it names its
own, a `body` in the `gzip`, `deflate` or `identity` coding its
`content-encoding` names is decoded unless the request has `decode =>
false` (any other coding fails with `bad_content_encoding`, as with a
curl built without it), a `body` over `max_body_size`, once decoded,
fails before any of the response is given, as one with a
`Content-Length` does, a `{file, Path}` body must be a regular file, and
CR, LF and NUL in response header values become spaces. It does not
follow redirects, authenticate, or act on the connection, TLS, proxy,
DNS or `low_speed_*` options. The response's `cookiejar` is the
request's, its metrics are empty, and the curl-multi options are checked
and then ignored.

## Request options

| Option                  | Type                                | Default     | Notes                                                                               |
|:------------------------|:------------------------------------|:------------|:------------------------------------------------------------------------------------|
| `headers`               | `[{iodata(), iodata()}]`            | `[]`        | a name or value holding a CR, LF or NUL is `bad_opts`. A header with an empty value (or only whitespace) is not sent: it removes curl's own header of that name, such as `{<<"Accept">>, <<>>}` for curl's `Accept: */*`, or `{<<"Expect">>, <<>>}` for its `Expect: 100-continue`, rather than sending an empty one |
| `cookiejar`             | opaque (returned in response)       | `[]`        |                                                                                     |
| `body`                  | `iodata()` \| `{file, Path}` \| `{stream, #{length => N}}` | `<<>>`      | sent with every method but `head` (an error there); a key/value list is form-encoded, `{file, Path}` is read from the file as it is sent, never held in memory, and `{stream, _}` is sent on demand (async only; see Streaming a request body). Iodata may be up to 2 GiB less 16 MiB, with the url, headers and cookies, past which the request is `bad_opts`; a larger body can go as a file or a stream. Without a `content-type` header, only POST and form bodies get `application/x-www-form-urlencoded` |
| `connecttimeout_ms`     | `1..2147483647`                     | 30000       | [docs](https://curl.se/libcurl/c/CURLOPT_CONNECTTIMEOUT.html)                  |
| `followlocation`        | `boolean()`                         | `false`     | [docs](https://curl.se/libcurl/c/CURLOPT_FOLLOWLOCATION.html)                  |
| `ssl_verifyhost`        | `boolean()`                         | `true`      | [docs](https://curl.se/libcurl/c/CURLOPT_SSL_VERIFYHOST.html)                  |
| `ssl_verifypeer`        | `boolean()`                         | `true`      | [docs](https://curl.se/libcurl/c/CURLOPT_SSL_VERIFYPEER.html)                  |
| `capath`                | `binary()` \| `string()`            | `undefined` | [docs](https://curl.se/libcurl/c/CURLOPT_CAPATH.html)                          |
| `cacert`                | `binary()` \| `string()`            | `undefined` | [docs](https://curl.se/libcurl/c/CURLOPT_CAINFO.html)                          |
| `ca_cache_timeout`      | `-1..2147483647`                    | 86400       | [docs](https://curl.se/libcurl/c/CURLOPT_CA_CACHE_TIMEOUT.html) curl >= 7.87.0 (0=disable, -1=forever) |
| `timeout_ms`            | `1..2147483647`                     | 30000       | [docs](https://curl.se/libcurl/c/CURLOPT_TIMEOUT_MS.html)                      |
| `dns_cache_timeout`     | `-1..2147483647`                    | 60          | [docs](https://curl.se/libcurl/c/CURLOPT_DNS_CACHE_TIMEOUT.html) (0=disable, -1=forever) |
| `maxredirs`             | `-1..2147483647`                    | 9           | [docs](https://curl.se/libcurl/c/CURLOPT_MAXREDIRS.html)                       |
| `proxy`                 | `binary()`                          | `undefined` | [docs](https://curl.se/libcurl/c/CURLOPT_PROXY.html)                           |
| `tcp_fastopen`          | `boolean()`                         | `false`     | [docs](https://curl.se/libcurl/c/CURLOPT_TCP_FASTOPEN.html) curl >= 7.49.0     |
| `pipewait`              | `boolean()`                         | `true`      | [docs](https://curl.se/libcurl/c/CURLOPT_PIPEWAIT.html) curl >= 7.43.0         |
| `low_speed_limit`       | `1..2147483647`                     | off         | [docs](https://curl.se/libcurl/c/CURLOPT_LOW_SPEED_LIMIT.html) bytes/s; with `low_speed_time`, a slower transfer fails with `operation_timedout` |
| `low_speed_time`        | `1..2147483647`                     | off         | [docs](https://curl.se/libcurl/c/CURLOPT_LOW_SPEED_TIME.html) seconds; requires `low_speed_limit` and vice versa |
| `max_body_size`         | `0..2147483647`                     | no limit    | bytes of the final response's body, after decoding; more fails with `filesize_exceeded`, streamed or not |
| `decode`                | `boolean()`                         | `true`      | decode a compressed response body, and drop the headers that describe the encoded one (see Responses) |
| `interface`             | `binary()`                          | `undefined` | [docs](https://curl.se/libcurl/c/CURLOPT_INTERFACE.html)                       |
| `unix_socket_path`      | `binary()` \| `string()`            | `undefined` | [docs](https://curl.se/libcurl/c/CURLOPT_UNIX_SOCKET_PATH.html) curl >= 7.40.0 |
| `doh_url`               | `binary()`                          | `undefined` | [docs](https://curl.se/libcurl/c/CURLOPT_DOH_URL.html) curl >= 7.62.0          |
| `http_version`          | `curl_http_version_none` <br> `curl_http_version_1_0` <br> `curl_http_version_1_1` <br> `curl_http_version_2_0` <br> `curl_http_version_2tls` <br> `curl_http_version_2_prior_knowledge` <br> `curl_http_version_3` | `curl_http_version_none` | [docs](https://curl.se/libcurl/c/CURLOPT_HTTP_VERSION.html) HTTP/3 requires curl >= 7.66.0 |
| `sslversion`            | `sslversion_default` <br> `sslversion_tlsv1` <br> `sslversion_tlsv1_0` <br> `sslversion_tlsv1_1` <br> `sslversion_tlsv1_2` <br> `sslversion_tlsv1_3` | `sslversion_default` | [docs](https://curl.se/libcurl/c/CURLOPT_SSLVERSION.html) |
| `sslcert`               | `binary()` \| `string()`            | `undefined` | [docs](https://curl.se/libcurl/c/CURLOPT_SSLCERT.html)                         |
| `sslkey`                | `binary()` \| `string()`            | `undefined` | [docs](https://curl.se/libcurl/c/CURLOPT_SSLKEY.html)                          |
| `sslkey_blob`           | `binary()` (DER format)             | `undefined` | [docs](https://curl.se/libcurl/c/CURLOPT_SSLKEY_BLOB.html) curl >= 7.71.0      |
| `keypasswd`             | `binary()`                          | `undefined` | [docs](https://curl.se/libcurl/c/CURLOPT_KEYPASSWD.html)                       |
| `http_auth`             | `basic` <br> `digest` <br> `ntlm` <br> `negotiate` | `undefined` | [docs](https://curl.se/libcurl/c/CURLOPT_HTTPAUTH.html)                        |
| `stream`                | `boolean()`                         | `false`     | async only (sync takes only `false`); deliver the body incrementally (see Streaming responses) |
| `stream_window`         | `1..2147483647` \| `infinity`       | `infinity`  | async only (sync takes only `infinity`); chunk credits before the transfer pauses awaiting `update_flow/3` |
| `username`              | `binary()`                          | `undefined` | [docs](https://curl.se/libcurl/c/CURLOPT_USERNAME.html)                        |
| `password`              | `binary()`                          | `undefined` | [docs](https://curl.se/libcurl/c/CURLOPT_PASSWORD.html)                        |
| `userpwd`               | `binary()`                          | `undefined` | [docs](https://curl.se/libcurl/c/CURLOPT_USERPWD.html)                         |
| `verbose`               | `boolean()`                         | `false`     | [docs](https://curl.se/libcurl/c/CURLOPT_VERBOSE.html)                         |
| `reply_to`              | `pid()`                             | `self()`    | async only (sync takes only the caller); process that receives the response message |
| `retry`                 | `boolean()` \| map (see Retries)    | `false`     | send the request again after a failed attempt, with backoff                          |

Some options depend on how libcurl was built. Check at runtime with
`katipo:http3_available/0`, `doh_url_available/0`,
`tcp_fastopen_available/0`, `unix_socket_path_available/0` and
`sslkey_blob_available/0`.

## Observability

katipo emits OpenTelemetry spans and metrics. Without an SDK they are
no-ops. Each request gets a span:

| Attribute | Description |
|:----------|:------------|
| `http.request.method` | HTTP method (GET, POST, etc.) |
| `url.full` | Request URL (query string, fragment and userinfo are stripped for security) |
| `server.address` | Target host |
| `http.response.status_code` | Response status code (on success) |

Metrics (histograms are in milliseconds and carry `http.request.method`):

| Metric | Type | Description |
|:-------|:-----|:------------|
| `http.client.requests` | Counter | Number of HTTP requests (with `result` and `http.response.status_code` attributes) |
| `http.client.duration` | Histogram | Total request duration (ms) |
| `http.client.curl_time` | Histogram | Curl total time (ms) |
| `http.client.namelookup_time` | Histogram | DNS lookup time (ms) |
| `http.client.connect_time` | Histogram | Connection time (ms) |
| `http.client.appconnect_time` | Histogram | SSL/TLS handshake time (ms) |
| `http.client.pretransfer_time` | Histogram | Pre-transfer time (ms) |
| `http.client.redirect_time` | Histogram | Redirect processing time (ms) |
| `http.client.starttransfer_time` | Histogram | Time to first byte (ms) |

To export them, add the SDK and an exporter:

```erlang
%% In rebar.config
{deps, [
    {opentelemetry, "1.7.0"},
    {opentelemetry_experimental, "0.6.0"},
    {opentelemetry_exporter, "1.11.0"}
]}.
```

Configure the exporter in your `sys.config`:

```erlang
[
 {opentelemetry, [
   {span_processor, batch},
   {traces_exporter, otlp}
 ]},
 {opentelemetry_experimental, [
   {readers, [
     #{module => otel_metric_reader,
       config => #{exporter => {opentelemetry_exporter, #{}}}}
   ]}
 ]},
 {opentelemetry_exporter, [
   {otlp_endpoint, "http://localhost:4318"}
 ]}
].
```

## Upgrading from 1.x

Metrics moved to OpenTelemetry: `mod_metrics`, the `return_metrics` option
and the `metrics` field in responses are gone, and the histograms above
carry the same timings. Everything else is additive; see the
[CHANGELOG](CHANGELOG.md).

## Development

The tests run against httpbin behind Caddy (HTTPS, HTTP/2 and HTTP/3 on
port 8443):

```sh
(cd test/http3-httpbin && docker compose up -d --build)
curl -k https://localhost:8443/get   # wait for a 200; a 502 means httpbin is down
rebar3 ct
```

The async admission and streaming flow-control protocols are modelled in
TLA+ and proved in Lean under [`formal/`](https://github.com/puzza007/katipo/tree/master/formal), and
`formal/trace.sh` checks the test runs against the Lean model.
