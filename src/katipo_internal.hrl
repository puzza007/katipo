%% Internal shared definitions for the katipo application: the request record
%% and the numeric option/method constants of the C port wire protocol. Included
%% by katipo, katipo_req, and katipo_worker. Not a public interface.

-ifndef(KATIPO_INTERNAL_HRL).
-define(KATIPO_INTERNAL_HRL, true).

%% Trace-validation hooks (formal/README.md, "Trace validation"): the test
%% profile defines KATIPO_TRACE and test/katipo_trace.erl records each event;
%% in every other build a hook is the atom ok, or the wrapped expression.
%% Binding the (side-effect-free) event to _ keeps its variables used, and
%% the compiler drops the unused term.
-ifdef(KATIPO_TRACE).
-define(TRACE(Event), katipo_trace:emit(Event)).
-define(TRACE_ATTEMPT(Msg, Expr), katipo_trace:attempt(Msg, fun() -> Expr end)).
-else.
-define(TRACE(Event), begin _ = Event, ok end).
-define(TRACE_ATTEMPT(Msg, Expr), Expr).
-endif.

%% Compile-time curl feature availability (flags set by rebar.config.script).
-ifdef(tcp_fastopen_available).
-define(TCP_FASTOPEN_AVAILABLE, true).
-else.
-define(TCP_FASTOPEN_AVAILABLE, false).
-endif.

-ifdef(unix_socket_path_available).
-define(UNIX_SOCKET_PATH_AVAILABLE, true).
-else.
-define(UNIX_SOCKET_PATH_AVAILABLE, false).
-endif.

-ifdef(doh_url_available).
-define(DOH_URL_AVAILABLE, true).
-else.
-define(DOH_URL_AVAILABLE, false).
-endif.

-ifdef(sslkey_blob_available).
-define(SSLKEY_BLOB_AVAILABLE, true).
-else.
-define(SSLKEY_BLOB_AVAILABLE, false).
-endif.

-ifdef(http3_available).
-define(HTTP3_AVAILABLE, true).
-else.
-define(HTTP3_AVAILABLE, false).
-endif.

%% HTTP method codes.
-define(GET, 0).
-define(POST, 1).
-define(PUT, 2).
-define(HEAD, 3).
-define(OPTIONS, 4).
-define(PATCH, 5).
-define(DELETE, 6).

%% Wire option indices (must match the K_CURLOPT_* values in c_src/katipo.c).
-define(CONNECTTIMEOUT_MS, 5).
-define(FOLLOWLOCATION, 6).
-define(SSL_VERIFYHOST, 7).
-define(TIMEOUT_MS, 8).
-define(MAXREDIRS, 9).
-define(SSL_VERIFYPEER, 10).
-define(CAPATH, 11).
-define(HTTP_AUTH, 12).
-define(USERNAME, 13).
-define(PASSWORD, 14).
-define(PROXY, 15).
-define(CACERT, 16).
-define(TCP_FASTOPEN, 17).
-define(INTERFACE, 18).
-define(UNIX_SOCKET_PATH, 19).
-define(DOH_URL, 21).
-define(HTTP_VERSION, 22).
-define(VERBOSE, 23).
-define(SSLCERT, 24).
-define(SSLKEY, 25).
-define(SSLKEY_BLOB, 26).
-define(KEYPASSWD, 27).
-define(USERPWD, 28).
-define(SSLVERSION, 29).
-define(DNS_CACHE_TIMEOUT, 31).
-define(CA_CACHE_TIMEOUT, 32).
-define(PIPEWAIT, 33).
-define(STREAM, 34).
-define(STREAM_WINDOW, 35).
-define(LOW_SPEED_LIMIT, 36).
-define(LOW_SPEED_TIME, 37).
-define(MAX_BODY_SIZE, 38).
-define(DECODE, 39).

-define(DEFAULT_REQ_TIMEOUT, 30000).

%% calendar:datetime_to_gregorian_seconds({{1970, 1, 1}, {0, 0, 0}}).
-define(UNIX_EPOCH_GREGORIAN, 62167219200).

%% The keys of ?KATIPO_ASYNC_OPTS_FIELDS (katipo_types.hrl): the options
%% only the async API acts on. Keep the two in step.
-define(KATIPO_ASYNC_OPTS, [reply_to, stream, stream_window]).

%% The largest integer option value the C port can read: parse_eopts
%% decodes only SMALL_INTEGER_EXT and INTEGER_EXT, a signed 32-bit int.
-define(MAX_INT_OPT, 2147483647).
%% The largest declared length of a streamed body: the port reads it as a
%% signed 64-bit curl_off_t.
-define(MAX_STREAM_LENGTH, 16#7fffffffffffffff).
%% The largest request, as encoded in its #req: the port decodes the frame
%% the worker makes of it with ei, which counts in C ints, and 16 MiB is
%% left for what the worker adds (the caller's pid and ref, the option
%% ids). A frame of 2 GiB or more would kill the port, and every request
%% in flight on it.
-define(MAX_REQ_SIZE, 16#7f000000).
%% The largest chunk send_body/3 takes: a port frame's 4-byte length, less
%% room for the term in front of the chunk, whose pid and ref each name
%% the node (an atom of up to 255 characters, 1020 bytes).
-define(MAX_BODY_CHUNK, 16#fffff000).
-define(IS_INT_OPT(X, Min),
        (is_integer(X) andalso X >= Min andalso X =< ?MAX_INT_OPT)).
%% Bound on the admission gen_server:call into a pool worker. Admission is a
%% port write plus a map insert, so a healthy worker answers in microseconds;
%% this only trips when a worker is wedged (e.g. its C port stopped draining
%% the pipe and port_command blocked it) or its mailbox is deeply backed up.
-define(ADMISSION_TIMEOUT, 5000).
%% The worker refuses an async admission whose deadline has passed, and the
%% caller stamps that deadline this much earlier than its own call timeout,
%% so a worker that admits a request always gets its reply to a caller that
%% is still waiting (formal/KatipoFixed.tla, ReplyWithinSlack). The segment
%% the slack must cover -- post-check to reply -- never blocks.
-define(ADMISSION_SLACK, 250).
-define(FOLLOWLOCATION_TRUE, 1).
-define(FOLLOWLOCATION_FALSE, 0).
-define(SSL_VERIFYHOST_TRUE, 2).
-define(SSL_VERIFYHOST_FALSE, 0).
-define(SSL_VERIFYPEER_TRUE, 1).
-define(SSL_VERIFYPEER_FALSE, 0).
-define(CURLAUTH_BASIC, 100).
-define(CURLAUTH_DIGEST, 101).
-define(CURLAUTH_UNDEFINED, 102).
-define(CURLAUTH_NTLM, 103).
-define(CURLAUTH_NEGOTIATE, 104).
-define(TCP_FASTOPEN_FALSE, 0).
-define(TCP_FASTOPEN_TRUE, 1).
-define(VERBOSE_TRUE, 1).
-define(VERBOSE_FALSE, 0).
-define(PIPEWAIT_TRUE, 1).
-define(PIPEWAIT_FALSE, 0).
-define(DECODE_TRUE, 1).
-define(DECODE_FALSE, 0).
-define(STREAM_TRUE, 1).
-define(STREAM_FALSE, 0).
-define(STREAM_WINDOW_UNLIMITED, -1).

%% The C port's defaults for the integer options: handle_frame's EasyOpts
%% initializer in c_src/katipo.c, where a field it does not name is 0, and
%% ?CURLAUTH_UNDEFINED leaves http_auth as it is. A command leaves out an
%% option at its default, and katipo_stub reads one left out as its
%% default. katipo_wire_SUITE checks this against the C source.
-define(PORT_DEFAULTS,
        #{?CONNECTTIMEOUT_MS => ?DEFAULT_REQ_TIMEOUT,
          ?FOLLOWLOCATION => ?FOLLOWLOCATION_FALSE,
          ?SSL_VERIFYHOST => ?SSL_VERIFYHOST_TRUE,
          ?SSL_VERIFYPEER => ?SSL_VERIFYPEER_TRUE,
          ?TIMEOUT_MS => ?DEFAULT_REQ_TIMEOUT,
          ?MAXREDIRS => 9,
          ?HTTP_AUTH => ?CURLAUTH_UNDEFINED,
          ?TCP_FASTOPEN => ?TCP_FASTOPEN_FALSE,
          ?HTTP_VERSION => ?CURL_HTTP_VERSION_NONE,
          ?SSLVERSION => ?CURL_SSLVERSION_DEFAULT,
          ?VERBOSE => ?VERBOSE_FALSE,
          ?DNS_CACHE_TIMEOUT => 60,
          ?CA_CACHE_TIMEOUT => 86400,
          ?PIPEWAIT => ?PIPEWAIT_TRUE,
          ?STREAM => ?STREAM_FALSE,
          ?STREAM_WINDOW => ?STREAM_WINDOW_UNLIMITED,
          ?LOW_SPEED_LIMIT => 0,
          ?LOW_SPEED_TIME => 0,
          ?MAX_BODY_SIZE => -1,
          ?DECODE => ?DECODE_TRUE}).

%% CURLOPT_HTTP_VERSION values
-define(CURL_HTTP_VERSION_NONE, 0).
-define(CURL_HTTP_VERSION_1_0, 1).
-define(CURL_HTTP_VERSION_1_1, 2).
-define(CURL_HTTP_VERSION_2_0, 3).
-define(CURL_HTTP_VERSION_2TLS, 4).
-define(CURL_HTTP_VERSION_2_PRIOR_KNOWLEDGE, 5).
-define(CURL_HTTP_VERSION_3, 30).

%% CURLOPT_SSLVERSION values
-define(CURL_SSLVERSION_DEFAULT, 0).
-define(CURL_SSLVERSION_TLSV1, 1).
-define(CURL_SSLVERSION_TLSV1_0, 4).
-define(CURL_SSLVERSION_TLSV1_1, 5).
-define(CURL_SSLVERSION_TLSV1_2, 6).
-define(CURL_SSLVERSION_TLSV1_3, 7).

-define(METHODS, [get, post, put, head, options, patch, delete]).

-type method_int() :: ?GET | ?POST | ?PUT | ?HEAD | ?OPTIONS | ?PATCH | ?DELETE.
-type http_auth_int() :: ?CURLAUTH_UNDEFINED
                       | ?CURLAUTH_BASIC
                       | ?CURLAUTH_DIGEST
                       | ?CURLAUTH_NTLM
                       | ?CURLAUTH_NEGOTIATE.

%% The validated request built from an options map (katipo_req) and consumed by
%% the worker (katipo_worker). The wire-value field types stay in this shared
%% header so the record and its validators (katipo_req:opt/3) draw from one
%% definition rather than two spellings that can drift.
-record(req, {
          method = ?GET :: method_int(),
          url :: undefined | binary(),
          headers = [] :: [binary()],
          cookiejar = [] :: [binary()],
          body = <<>> :: iodata() | {file, binary()} | {stream, -1 | non_neg_integer()},
          connecttimeout_ms = ?DEFAULT_REQ_TIMEOUT :: pos_integer(),
          followlocation = ?FOLLOWLOCATION_FALSE :: integer(),
          ssl_verifyhost = ?SSL_VERIFYHOST_TRUE :: integer(),
          ssl_verifypeer = ?SSL_VERIFYPEER_TRUE :: integer(),
          capath = undefined :: undefined | binary() | file:name_all(),
          cacert = undefined :: undefined | binary() | file:name_all(),
          timeout_ms = ?DEFAULT_REQ_TIMEOUT :: pos_integer(),
          maxredirs = 9 :: -1 | non_neg_integer(),
          timeout = ?DEFAULT_REQ_TIMEOUT :: pos_integer(),
          http_auth = ?CURLAUTH_UNDEFINED :: http_auth_int(),
          username = undefined :: undefined | binary(),
          password = undefined :: undefined | binary(),
          proxy = undefined :: undefined | binary(),
          tcp_fastopen = ?TCP_FASTOPEN_FALSE :: ?TCP_FASTOPEN_FALSE | ?TCP_FASTOPEN_TRUE,
          interface = undefined :: undefined | binary(),
          unix_socket_path = undefined :: undefined | binary(),
          doh_url = undefined :: undefined | binary(),
          http_version = ?CURL_HTTP_VERSION_NONE :: integer(),
          sslversion = ?CURL_SSLVERSION_DEFAULT :: integer(),
          verbose = ?VERBOSE_FALSE :: ?VERBOSE_FALSE | ?VERBOSE_TRUE,
          sslcert = undefined :: undefined | binary() | file:name_all(),
          sslkey = undefined :: undefined | binary() | file:name_all(),
          sslkey_blob = undefined :: undefined | binary(),
          keypasswd = undefined :: undefined | binary(),
          userpwd = undefined :: undefined | binary(),
          dns_cache_timeout = 60 :: integer(),
          ca_cache_timeout = 86400 :: integer(),
          pipewait = ?PIPEWAIT_TRUE :: ?PIPEWAIT_FALSE | ?PIPEWAIT_TRUE,
          stream = ?STREAM_FALSE :: ?STREAM_FALSE | ?STREAM_TRUE,
          stream_window = ?STREAM_WINDOW_UNLIMITED :: integer(),
          low_speed_limit = 0 :: non_neg_integer(),
          low_speed_time = 0 :: non_neg_integer(),
          max_body_size = -1 :: -1 | non_neg_integer(),
          decode = ?DECODE_TRUE :: ?DECODE_FALSE | ?DECODE_TRUE,
          retry = undefined :: undefined | katipo_retry:policy(),
          %% The generation of the pool whose defaults the request was given
          %% (katipo_defaults), which only that pool's workers admit.
          gen = undefined :: undefined | reference()
         }).

-endif.
