-module(katipo_SUITE).

-compile([{nowarn_export_all, true}]).
-compile(export_all).

-include_lib("common_test/include/ct.hrl").
-include_lib("stdlib/include/assert.hrl").
-include_lib("opentelemetry/include/otel_span.hrl").

-define(POOL, katipo_test_pool).
%% MD5 of /range/1024: 1024 bytes of repeating a-z (deterministic content,
%% unlike /bytes whose seeded RNG is shared server-global state).
-define(RANGE_1024_MD5,
        <<147,0,83,230,212,92,147,255,38,102,201,139,205,150,16,161>>).
-define(POOL_SIZE, 2).

%% Wire-protocol constants for the malformed_requests group, mirroring the
%% K_CURLOPT_* values in c_src/katipo.c. These tests talk to the compiled
%% port binary directly, so they can't reuse katipo.erl's ?GET/?HTTP_AUTH
%% etc. macros (those are only used on the always-well-typed encode path).
-define(RAW_GET, 0).
-define(RAW_OPT_HTTP_AUTH, 12).
-define(RAW_OPT_PASSWORD, 14).
-define(RAW_OPT_SSLKEY_BLOB, 26).
-define(RAW_AUTH_NTLM, 103).
-define(RAW_AUTH_NEGOTIATE, 104).

suite() ->
    [{timetrap, {seconds, 30}}].

init_per_suite(Config) ->
    %% Start OpenTelemetry SDKs for proper metrics/tracing support in tests
    application:ensure_all_started(opentelemetry),
    application:ensure_all_started(opentelemetry_experimental),
    application:ensure_all_started(katipo),
    application:ensure_all_started(meck),
    ok = katipo_trace:start(),
    {ok, _} = katipo_pool:start(?POOL, ?POOL_SIZE),
    DataDir = ?config(data_dir, Config),
    CACert = filename:join([DataDir, "tls", "ca.pem"]),
    %% Use local httpbin instance (must be started manually with docker-compose)
    HttpbinBase = <<"https://localhost:8443">>,
    HttpbinOpts = #{ssl_verifyhost => false, ssl_verifypeer => false},
    [{cacert_file, list_to_binary(CACert)},
     {httpbin_base, HttpbinBase},
     {httpbin_opts, HttpbinOpts} | start_tls_servers(Config)].

end_per_suite(Config) ->
    [ok = katipo_tls_server:stop(Pid) || {_, {Pid, _}} <- ?config(tls_servers, Config)],
    ok = application:stop(katipo),
    katipo_trace:dump(?MODULE).

%% The local HTTPS servers the TLS tests use in place of public sites, one
%% per kind of certificate: see katipo_tls_server. Leaves are signed by the
%% committed test CA unless the case is that they are not.
start_tls_servers(Config) ->
    CA = katipo_tls_server:ca(?config(data_dir, Config)),
    Good = katipo_tls_server:leaf(CA, #{names => ["localhost", "doh.katipo.test"]}),
    Client = katipo_tls_server:leaf(CA, #{key => {rsa, 2048, 65537}}),
    #{cert := CACertDer} = CA,
    Servers =
        [{good, Good},
         {expired, katipo_tls_server:leaf(CA, #{validity => {{2000, 1, 1}, {2001, 1, 1}}})},
         {wrong_host, katipo_tls_server:leaf(CA, #{names => ["wrong.host.invalid"]})},
         {self_signed, katipo_tls_server:self_signed()},
         {untrusted_root, katipo_tls_server:leaf([{key, {namedCurve, secp256r1}},
                                                  {digest, sha256}], #{})},
         {tls12_only, Good#{versions => ['tlsv1.2']}},
         {client_cert, Good#{client_cas => [CACertDer]}}],
    Started = [{Name, begin
                          {ok, Pid, Port} = katipo_tls_server:start(Opts),
                          {Pid, Port}
                      end} || {Name, Opts} <- Servers],
    #{key := {_, ClientKeyDer}} = Client,
    {CertFile, KeyFile} = katipo_tls_server:write_pem(?config(priv_dir, Config),
                                                      Client, "katipo"),
    [{tls_servers, Started},
     {cert_file, list_to_binary(CertFile)},
     {key_file, list_to_binary(KeyFile)},
     {decrypted_key_der, ClientKeyDer} | Config].

tls_url(Config, Name) ->
    {_, Port} = proplists:get_value(Name, ?config(tls_servers, Config)),
    iolist_to_binary(["https://localhost:", integer_to_list(Port), "/"]).

init_per_group(otel, Config) ->
    %% OTel tests will configure their own exporters since each test
    %% runs in its own process
    Config;
init_per_group(curl, Config) ->
    %% Serve a canned 200 on a unix socket for the unix_socket_path test with a
    %% tiny gen_tcp listener, rather than pulling in cowboy/cowlib/ranch (and
    %% their OTP-version churn) for one response. The server process owns the
    %% listen socket (accept must run in the owner) and signals readiness so the
    %% test can't race socket creation.
    Filename = "/tmp/katipo_unix_" ++ integer_to_list(erlang:unique_integer([positive])),
    Self = self(),
    Server = spawn(fun() -> unix_http_server(Self, Filename) end),
    receive
        {unix_ready, Server} -> ok
    after 5000 ->
        error(unix_http_server_timeout)
    end,
    [{unix_socket_file, Filename},
     {unix_socket_server, Server}] ++ Config;
init_per_group(pool, Config) ->
    application:ensure_all_started(meck),
    Config;
init_per_group(http1, Config) ->
    %% Use local httpbin instance for HTTP/1.1 tests
    [{httpbin_base, <<"https://localhost:8443">>},
     {req_opts, #{http_version => curl_http_version_1_1,
                  ssl_verifyhost => false,
                  ssl_verifypeer => false}}] ++ Config;
init_per_group(http2, Config) ->
    %% Use local httpbin instance for HTTP/2 tests
    [{httpbin_base, <<"https://localhost:8443">>},
     {req_opts, #{http_version => curl_http_version_2_prior_knowledge,
                  ssl_verifyhost => false,
                  ssl_verifypeer => false}}] ++ Config;
init_per_group(http3, Config) ->
    %% Use local httpbin instance for HTTP/3 tests
    %% Disable SSL verification since we use self-signed certs
    [{httpbin_base, <<"https://localhost:8443">>},
     {req_opts, #{http_version => curl_http_version_3,
                  ssl_verifyhost => false,
                  ssl_verifypeer => false}}] ++ Config;
init_per_group(digest, Config) ->
    %% Digest auth tests using local httpbin
    [{httpbin_base, <<"https://localhost:8443">>},
     {req_opts, #{http_version => curl_http_version_1_1,
                  ssl_verifyhost => false,
                  ssl_verifypeer => false}}] ++ Config;
init_per_group(async, Config) ->
    [{httpbin_base, <<"https://localhost:8443">>},
     {req_opts, #{ssl_verifyhost => false,
                  ssl_verifypeer => false}}] ++ Config;
init_per_group(_, Config) ->
    Config.

end_per_group(otel, Config) ->
    Config;
end_per_group(curl, Config) ->
    exit(?config(unix_socket_server, Config), kill),
    _ = file:delete(?config(unix_socket_file, Config)),
    Config;
end_per_group(pool, Config) ->
    application:stop(meck),
    Config;
end_per_group(_, Config) ->
    Config.

init_per_testcase(_, Config) ->
    Config.

end_per_testcase(_, Config) ->
    Config.

groups() ->
    [{http, [parallel],
      [get,
       get_http,
       get_req,
       head,
       post_body_binary,
       post_body_iolist,
       post_body_qs_vals,
       post_body_bad,
       post_arity_2,
       post_qs,
       post_qs_invalid,
       post_req,
       put_data,
       put_arity_2,
       put_qs,
       put_file,
       post_file_large,
       file_body_missing,
       file_body_invalid,
       file_body_fifo,
       file_body_grew,
       file_body_shrank,
       patch_data,
       patch_arity_2,
       patch_qs,
       options,
       headers,
       header_remove,
       delete,
       gzip,
       deflate,
       stream,
       statuses,
       cookies,
       cookies_delete,
       bytes,
       stream_bytes,
       utf8,
       redirect_to,
       connecttimeout_ms,
       followlocation_true,
       followlocation_false,
       timeout_ms,
       maxredirs,
       basic_unauthorised,
       basic_authorised,
       digest_unauthorised,
       digest_authorised,
       proxy_couldnt_connect,
       streaming_response,
       streaming_empty_body,
       streaming_flow_control]},
     {curl, [parallel],
      [url_missing,
       bad_method,
       couldnt_resolve_host,
       cookies_bad_cookie_jar,
       tcp_fastopen_true,
       tcp_fastopen_false,
       interface,
       interface_unknown,
       unix_socket_path,
       unix_socket_path_cant_connect,
       doh_url,
       badopts,
       protocol_restriction,
       dns_cache_timeout,
       ca_cache_timeout,
       pipewait,
       header_optional_whitespace,
       header_non_utf8_value,
       request_header_non_utf8_name,
       request_header_invalid,
       path_opts_not_text,
       string_opts_nul,
       secrets_not_shown,
       body_too_large,
       int_opts_out_of_range,
       bad_opts_names_everything,
       body_frame_shares_large_body,
       body_frame_copies_small_body,
       body_frame_chunk]},
     {malformed_requests, [],
      [malformed_identity_bad_method,
       malformed_url,
       malformed_headers,
       malformed_headers_not_list,
       malformed_cookies,
       malformed_body,
       malformed_opts_not_list,
       malformed_opts_entry_not_tuple,
       malformed_opts_value_type,
       malformed_http_auth_value,
       unknown_int_opt_ignored,
       unknown_binary_opt_ignored,
       http_auth_ntlm_accepted,
       http_auth_negotiate_accepted,
       malformed_nul_in_strings]},
     {digest, [],
      [basic_authorised,
       basic_authorised_userpwd,
       basic_unauthorised,
       digest_authorised,
       digest_authorised_userpwd,
       digest_unauthorised]},
     {pool, [],
      [pool_start_stop,
       worker_death,
       port_garbage_input,
       port_death,
       port_late_response,
       pool_opts,
       max_concurrent_streams]},
     {https, [parallel],
      [verify_host_verify_peer_ok,
       verify_host_verify_peer_error,
       cacert_self_signed,
       capath,
       capath_string,
       cacert_string,
       path_opts_bad_list,
       sslversion,
       badssl]},
     {https_mutual, [],
      [badssl_client_cert]},
     {port, [],
      [max_total_connections,
       max_in_flight_overload,
       max_in_flight_invalid]},
     {async, [parallel],
      [async_get,
       async_get_with_opts,
       async_post,
       async_req,
       async_reply_to,
       async_error,
       async_timeout,
       async_await,
       async_await_timeout,
       async_await_explicit_timeout,
       async_await_own_timeout,
       async_await_again_after_timeout,
       async_multiple_outstanding,
       async_put,
       async_head,
       async_options,
       async_patch,
       async_delete,
       async_invalid_reply_to,
       async_url_missing,
       async_worker_death,
       async_worker_death_reply_to,
       sync_worker_death,
       unknown_pool_not_worker_died,
       async_cancel,
       async_cancel_after_complete,
       streaming_cancel,
       streaming_timeout,
       streaming_connect_error,
       streaming_sync_rejected,
       sync_rejects_async_opts,
       streaming_window_invalid,
       streaming_worker_death,
       streaming_flow_starvation,
       streaming_error_mid_body,
       streaming_timeout_mid_body,
       streaming_cancel_mid_stream,
       streaming_worker_death_mid_body,
       stream_body_chunked,
       stream_body_length,
       stream_body_large,
       stream_body_http2,
       stream_body_streamed_response,
       stream_body_one_demand,
       stream_body_invalid,
       stream_body_cancel,
       stream_body_timeout,
       stream_body_redirect,
       stream_body_http1_chunked,
       stream_body_http1_length,
       stream_body_expect,
       stream_body_longer,
       stream_body_shorter,
       stream_body_after_eof,
       stream_body_backpressure]},
     {otel, [],
      [otel_span_created,
       otel_metrics_recorded,
       otel_async_span_created,
       otel_async_metrics_recorded,
       otel_async_span_ended_on_raise,
       otel_url_sanitization]},
     %% Alone: it changes the VM's working directory.
     {cwd, [], [file_body_relative]},
     {http1, [parallel],
      [{group, http},
       {group, https}]},
     {http2, [parallel],
      [{group, http},
       {group, https}]},
     {http3, [parallel],
      [{group, http},
       {group, https}]}].

all() ->
    BaseGroups = [{group, http1},
                  {group, curl},
                  {group, malformed_requests},
                  {group, digest},
                  {group, pool},
                  {group, https_mutual},
                  {group, port},
                  {group, async},
                  {group, otel},
                  {group, cwd}],
    %% HTTP/2 tests always run (local httpbin supports HTTP/2)
    Http2Groups = [{group, http2}],
    %% HTTP/3 tests run when KATIPO_TEST_HTTP3 is set
    %% (requires curl with HTTP/3 support)
    Http3Groups = case os:getenv("KATIPO_TEST_HTTP3") of
        false -> [];
        _ -> [{group, http3}]
    end,
    BaseGroups ++ Http2Groups ++ Http3Groups.

get(Config) ->
    {req_opts, Opts} = lists:keyfind(req_opts, 1, Config),
    {ok, #{status := 200, body := Body}} =
        katipo:get(?POOL, httpbin_url(Config, <<"/get?a=%21%40%23%24%25%5E%26%2A%28%29_%2B">>), Opts),
    Json = json:decode(Body),
    ?assertEqual(<<"!@#$%^&*()_+">>, maps:get(<<"a">>, maps:get(<<"args">>, Json))).

get_http(Config) ->
    {req_opts, Opts} = lists:keyfind(req_opts, 1, Config),
    {ok, #{status := 200, body := Body}} =
        katipo:get(?POOL, httpbin_url(Config, <<"/get?a=%21%40%23%24%25%5E%26%2A%28%29_%2B">>), Opts),
    Json = json:decode(Body),
    ?assertEqual(<<"!@#$%^&*()_+">>, maps:get(<<"a">>, maps:get(<<"args">>, Json))).

get_req(Config) ->
    {req_opts, Opts} = lists:keyfind(req_opts, 1, Config),
    Url = httpbin_url(Config, <<"/get?a=%21%40%23%24%25%5E%26%2A%28%29_%2B">>),
    {ok, #{status := 200, body := Body}} =
        katipo:req(?POOL, Opts#{url => Url}),
    Json = json:decode(Body),
    ?assertEqual(<<"!@#$%^&*()_+">>, maps:get(<<"a">>, maps:get(<<"args">>, Json))).

head(Config) ->
    {req_opts, Opts} = lists:keyfind(req_opts, 1, Config),
    {ok, #{status := 200}} =
        katipo:head(?POOL, httpbin_url(Config, <<"/get">>), Opts).

post_body_binary(Config) ->
    {req_opts, Opts} = lists:keyfind(req_opts, 1, Config),
    {ok, #{status := 200, body := Body}} =
        katipo:post(?POOL, httpbin_url(Config, <<"/post">>),
                    Opts#{headers => [{<<"Content-Type">>, <<"application/json">>}],
                          body => <<"!@#$%^&*()">>}),
    Json = json:decode(Body),
    ?assertEqual(<<"!@#$%^&*()">>, maps:get(<<"data">>, Json)).

post_body_iolist(Config) ->
    {req_opts, Opts} = lists:keyfind(req_opts, 1, Config),
    {ok, #{status := 200, body := Body}} =
        katipo:post(?POOL, httpbin_url(Config, <<"/post">>),
                    Opts#{headers => [{<<"Content-Type">>, <<"application/json">>}],
                          body => ["foo", $b, $a, $r, <<"baz">>]}),
    Json = json:decode(Body),
    ?assertEqual(<<"foobarbaz">>, maps:get(<<"data">>, Json)).

post_body_qs_vals(Config) ->
    {req_opts, Opts} = lists:keyfind(req_opts, 1, Config),
    {ok, #{status := 200, body := Body}} =
        katipo:post(?POOL, httpbin_url(Config, <<"/post">>),
                    Opts#{headers => [{<<"Content-Type">>, <<"application/json">>}],
                          body => [<<"!@#$%">>, <<"^&*()">>]}),
    Json = json:decode(Body),
    ?assertEqual(<<"!@#$%^&*()">>, maps:get(<<"data">>, Json)).

post_body_bad(_) ->
    Message = [{body, {invalid_body, should_not_be_an_atom}}],
    BinaryMessage = iolist_to_binary(io_lib:format("~p", [Message])),
    %% URL doesn't matter - request fails during option validation
    {error, #{code := bad_opts, message := BinaryMessage}} =
        katipo:post(?POOL, <<"https://localhost/post">>,
                    #{headers => [{<<"Content-Type">>, <<"application/json">>}],
                      body => should_not_be_an_atom}).

post_arity_2(Config) ->
    {req_opts, Opts} = lists:keyfind(req_opts, 1, Config),
    {ok, #{status := 200, body := Body}} =
        katipo:post(?POOL, httpbin_url(Config, <<"/post">>), Opts),
    Json = json:decode(Body),
    ?assertNot(maps:is_key(<<>>, Json)).

post_qs(Config) ->
    {req_opts, Opts} = lists:keyfind(req_opts, 1, Config),
    QsVals = [{<<"foo">>, <<"bar">>}, {<<"baz">>, true}],
    {ok, #{status := 200, body := Body}} =
        katipo:post(?POOL, httpbin_url(Config, <<"/post">>), Opts#{body => QsVals}),
    Json = json:decode(Body),
    Form = maps:get(<<"form">>, Json),
    ?assertEqual(<<>>, maps:get(<<"baz">>, Form)),
    ?assertEqual(<<"bar">>, maps:get(<<"foo">>, Form)).

post_qs_invalid(_) ->
    QsVals = [{hi, <<"bar">>}],
    %% URL doesn't matter - request fails during option validation
    {error, #{code := bad_opts}} =
        katipo:post(?POOL, <<"https://localhost/post">>, #{body => QsVals}).

post_req(Config) ->
    {req_opts, Opts} = lists:keyfind(req_opts, 1, Config),
    {ok, #{status := 200, body := Body}} =
        katipo:req(?POOL, Opts#{url => httpbin_url(Config, <<"/post">>),
                                method => post,
                                headers => [{<<"Content-Type">>, <<"application/json">>}],
                                body => <<"!@#$%^&*()">>}),
    Json = json:decode(Body),
    ?assertEqual(<<"!@#$%^&*()">>, maps:get(<<"data">>, Json)).

url_missing(_) ->
    Message = [{url, undefined}],
    BinaryMessage = iolist_to_binary(io_lib:format("~p", [Message])),
    {error, #{code := bad_opts, message := BinaryMessage}} =
        katipo:req(?POOL, #{method => post,
                            headers => [{<<"Content-Type">>, <<"application/json">>}],
                            body => <<"!@#$%^&*()">>}).

bad_method(_) ->
    Message = [{method, toast}],
    BinaryMessage = iolist_to_binary(io_lib:format("~p", [Message])),
    {error, #{code := bad_opts, message := BinaryMessage}} =
        katipo:req(?POOL, #{url => <<"http://192.0.2.1">>,
                            method => toast,
                            headers => [{<<"Content-Type">>, <<"application/json">>}],
                            body => <<"!@#$%^&*()">>}).

put_data(Config) ->
    {req_opts, Opts} = lists:keyfind(req_opts, 1, Config),
    Headers = [{<<"Content-Type">>, <<"application/json">>}],
    {ok, #{status := 200, body := Body}} =
        katipo:put(?POOL, httpbin_url(Config, <<"/put">>),
                   Opts#{headers => Headers, body => <<"!@#$%^&*()">>}),
    Json = json:decode(Body),
    ?assertEqual(<<"!@#$%^&*()">>, maps:get(<<"data">>, Json)).

put_arity_2(Config) ->
    {req_opts, Opts} = lists:keyfind(req_opts, 1, Config),
    {ok, #{status := 200, body := Body}} =
        katipo:put(?POOL, httpbin_url(Config, <<"/put">>), Opts),
    Json = json:decode(Body),
    ?assertNot(maps:is_key(<<>>, Json)).

put_qs(Config) ->
    {req_opts, Opts} = lists:keyfind(req_opts, 1, Config),
    QsVals = [{<<"foo">>, <<"bar">>}, {<<"baz">>, true}],
    {ok, #{status := 200, body := Body}} =
        katipo:put(?POOL, httpbin_url(Config, <<"/put">>), Opts#{body => QsVals}),
    Json = json:decode(Body),
    Form = maps:get(<<"form">>, Json),
    ?assertEqual(<<>>, maps:get(<<"baz">>, Form)),
    ?assertEqual(<<"bar">>, maps:get(<<"foo">>, Form)).

%% A {file, Path} body is read by the C port as it is sent, as a path
%% string or binary.
put_file(Config) ->
    {req_opts, Opts} = lists:keyfind(req_opts, 1, Config),
    File = filename:join(?config(priv_dir, Config), "put_file.txt"),
    ok = file:write_file(File, <<"!@#$%^&*() from a file">>),
    [begin
         {ok, #{status := 200, body := Body}} =
             katipo:put(?POOL, httpbin_url(Config, <<"/put">>),
                        Opts#{body => {file, Path}}),
         Json = json:decode(Body),
         ?assertEqual(<<"!@#$%^&*() from a file">>, maps:get(<<"data">>, Json)),
         ?assertEqual(<<"22">>,
                      maps:get(<<"Content-Length">>, maps:get(<<"headers">>, Json)))
     end || Path <- [File, list_to_binary(File)]],
    ok.

%% Large enough for curl to send Expect: 100-continue first, and sent
%% through the async API too.
post_file_large(Config) ->
    {req_opts, Opts} = lists:keyfind(req_opts, 1, Config),
    File = filename:join(?config(priv_dir, Config), "post_file_large.txt"),
    Data = binary:copy(<<"0123456789abcdef">>, 200000),
    ok = file:write_file(File, Data),
    Headers = [{<<"Content-Type">>, <<"text/plain">>}],
    {ok, Ref} = katipo:async_post(?POOL, httpbin_url(Config, <<"/post">>),
                                  Opts#{headers => Headers, body => {file, File}}),
    {ok, #{status := 200, body := Body}} = katipo:await(Ref, 30000),
    ?assertEqual(Data, maps:get(<<"data">>, json:decode(Body))).

%% A file the port cannot open fails the request, saying why.
file_body_missing(Config) ->
    Missing = filename:join(?config(priv_dir, Config), "no_such_file"),
    {error, #{code := file_couldnt_read_file, message := Message}} =
        katipo:put(?POOL, <<"http://192.0.2.1">>, #{body => {file, Missing}}),
    {match, _} = re:run(Message, <<"no_such_file">>),
    {error, #{code := file_couldnt_read_file, message := NotFile}} =
        katipo:put(?POOL, <<"http://192.0.2.1">>,
                   #{body => {file, ?config(priv_dir, Config)}}),
    {match, _} = re:run(NotFile, <<"not a regular file">>),
    %% A path longer than curl's 256-byte error buffer still comes back
    %% whole, with its reason.
    Long = filename:join([?config(priv_dir, Config) | lists:duplicate(3, lists:duplicate(100, $a))]),
    {error, #{code := file_couldnt_read_file, message := LongMessage}} =
        katipo:put(?POOL, <<"http://192.0.2.1">>, #{body => {file, Long}}),
    {match, _} = re:run(LongMessage, <<"a: No such file or directory$">>).

%% The path must be valid text without a NUL, and a HEAD cannot send a
%% file any more than another body.
file_body_invalid(_Config) ->
    [{error, #{code := bad_opts}} = katipo:check_opts(#{body => {file, Path}})
     || Path <- [123, "a\0b", [16#D800]]],
    {error, #{message := <<"[{body,not_allowed_with_head}]">>}} =
        katipo:check_opts(#{method => head, body => {file, "/etc/hosts"}}),
    ok.

%% A relative path is taken from the VM's working directory when the
%% request is made, not the port's, fixed when it started.
file_body_relative(Config) ->
    Dir = ?config(priv_dir, Config),
    ok = file:write_file(filename:join(Dir, "relative.txt"), <<"relative">>),
    {Server, Port} = upload_server(#{}),
    {ok, Cwd} = file:get_cwd(),
    ok = file:set_cwd(Dir),
    try
        {ok, #{status := 200}} =
            katipo:put(?POOL, katipo_upload_server:url(Port),
                       #{body => {file, "relative.txt"}}),
        receive {upload_body, Server, Body} -> ?assertEqual(<<"relative">>, Body) end
    after
        ok = file:set_cwd(Cwd),
        katipo_upload_server:stop(Server)
    end.

%% A fifo fails like any other file that is not a regular one, without
%% the port blocking in open until a writer comes.
file_body_fifo(Config) ->
    Fifo = filename:join(?config(priv_dir, Config), "fifo"),
    _ = file:delete(Fifo),
    "" = os:cmd("mkfifo " ++ Fifo),
    {error, #{code := file_couldnt_read_file, message := Message}} =
        katipo:put(?POOL, <<"http://192.0.2.1">>, #{body => {file, Fifo}}),
    {match, _} = re:run(Message, <<"not a regular file">>).

%% The body is the file as it was when the request was made: if it grows
%% before curl reads it (here, while curl waits for 100 Continue), only
%% the declared length is sent...
file_body_grew(Config) ->
    File = filename:join(?config(priv_dir, Config), "grew.txt"),
    Data = binary:copy(<<"x">>, 1000),
    ok = file:write_file(File, Data),
    {Server, Port} = upload_server(#{continue => ask}),
    {ok, Ref} = katipo:async_put(?POOL, katipo_upload_server:url(Port),
                                 #{body => {file, File},
                                   headers => [{<<"Expect">>, <<"100-continue">>}]}),
    receive {upload_head, Server, _} -> ok end,
    ok = file:write_file(File, <<"more">>, [append]),
    Server ! continue,
    receive {upload_body, Server, Sent} -> ?assertEqual(Data, Sent) end,
    {ok, #{status := 200}} = katipo:await(Ref),
    ok = katipo_upload_server:stop(Server).

%% ...and if it shrinks, the request fails rather than leave the server
%% waiting for the rest.
file_body_shrank(Config) ->
    File = filename:join(?config(priv_dir, Config), "shrank.txt"),
    ok = file:write_file(File, binary:copy(<<"x">>, 1000)),
    {Server, Port} = upload_server(#{continue => ask}),
    {ok, Ref} = katipo:async_put(?POOL, katipo_upload_server:url(Port),
                                 #{body => {file, File},
                                   headers => [{<<"Expect">>, <<"100-continue">>}]}),
    receive {upload_head, Server, _} -> ok end,
    ok = file:write_file(File, <<"short">>),
    Server ! continue,
    {error, #{code := read_error, message := Message}} = katipo:await(Ref),
    {match, _} = re:run(Message, <<"shrank">>),
    ok = katipo_upload_server:stop(Server).

%% Both directions pushing back at once: a server that reads the upload a
%% piece at a time and echoes each piece straight back, against a caller
%% that grants response credits one at a time and slowly. The upload's pause
%% and the response's share one curl handle; each must resume only its own
%% direction for the transfer to finish, with the body intact both ways and
%% exactly one demand per chunk.
stream_body_backpressure(_Config) ->
    {Server, Port} = upload_server(#{echo => {16384, 1}}),
    Chunks = [binary:copy(<<(I rem 26 + $a)>>, 65536) || I <- lists:seq(1, 32)],
    Body = iolist_to_binary(Chunks),
    {ok, Ref} = katipo:async_put(?POOL, katipo_upload_server:url(Port),
                                 #{body => {stream, #{length => byte_size(Body)}},
                                   stream => true, stream_window => 1,
                                   http_version => curl_http_version_1_1,
                                   timeout_ms => 60000}),
    {Echoed, Demands} = echo_loop(Ref, Chunks, [], 0),
    ?assertEqual(Body, Echoed),
    ?assertEqual(length(Chunks), Demands),
    receive {upload_body, Server, Sent} -> ?assertEqual(Body, Sent) end,
    ok = katipo_upload_server:stop(Server).

echo_loop(Ref, Chunks, Acc, Demands) ->
    receive
        {katipo_body_demand, Ref} ->
            [C | Cs] = Chunks,
            ok = katipo:send_body(?POOL, Ref, C),
            echo_loop(Ref, Cs, Acc, Demands + 1);
        {katipo_headers, Ref, #{status := 200}} ->
            echo_loop(Ref, Chunks, Acc, Demands);
        {katipo_chunk, Ref, Data} ->
            timer:sleep(1),
            ok = katipo:update_flow(?POOL, Ref, 1),
            echo_loop(Ref, Chunks, [Data | Acc], Demands);
        {katipo_done, Ref, _} ->
            {iolist_to_binary(lists:reverse(Acc)), Demands};
        {katipo_error, Ref, Error} ->
            ct:fail({backpressure_error, Error})
    after 30000 ->
            ct:fail({backpressure_stalled, mailbox()})
    end.

upload_server(Opts) ->
    {ok, Server, Port} = katipo_upload_server:start(Opts),
    {Server, Port}.

patch_data(Config) ->
    {req_opts, Opts} = lists:keyfind(req_opts, 1, Config),
    Headers = [{<<"Content-Type">>, <<"application/json">>}],
    {ok, #{status := 200, body := Body}} =
        katipo:patch(?POOL, httpbin_url(Config, <<"/patch">>),
                   Opts#{headers => Headers, body => <<"!@#$%^&*()">>}),
    Json = json:decode(Body),
    ?assertEqual(<<"!@#$%^&*()">>, maps:get(<<"data">>, Json)).

patch_arity_2(Config) ->
    {req_opts, Opts} = lists:keyfind(req_opts, 1, Config),
    {ok, #{status := 200, body := Body}} =
        katipo:patch(?POOL, httpbin_url(Config, <<"/patch">>), Opts),
    Json = json:decode(Body),
    ?assertEqual(<<>>, maps:get(<<"data">>, Json)).

patch_qs(Config) ->
    {req_opts, Opts} = lists:keyfind(req_opts, 1, Config),
    QsVals = [{<<"foo">>, <<"bar">>}, {<<"baz">>, true}],
    {ok, #{status := 200, body := Body}} =
        katipo:patch(?POOL, httpbin_url(Config, <<"/patch">>), Opts#{body => QsVals}),
    Json = json:decode(Body),
    Form = maps:get(<<"form">>, Json),
    ?assertEqual(<<>>, maps:get(<<"baz">>, Form)),
    ?assertEqual(<<"bar">>, maps:get(<<"foo">>, Form)).

options(Config) ->
    {req_opts, Opts} = lists:keyfind(req_opts, 1, Config),
    {ok, #{status := 200, headers := Headers}} = katipo:options(?POOL, httpbin_url(Config, <<"/get">>), Opts),
    HeadersMap = maps:from_list([{string:lowercase(K), V} || {K, V} <- Headers]),
    %% Different httpbin servers have different header capitalisations
    ?assertEqual(<<"GET, POST, PUT, DELETE, PATCH, OPTIONS">>,
                 maps:get(<<"access-control-allow-methods">>, HeadersMap)).

delete(Config) ->
    {req_opts, Opts} = lists:keyfind(req_opts, 1, Config),
    {ok, #{status := 200}} = katipo:delete(?POOL, httpbin_url(Config, <<"/delete">>), Opts).

headers(Config) ->
    {req_opts, Opts} = lists:keyfind(req_opts, 1, Config),
    Url = httpbin_url(Config, <<"/gzip">>),
    Parsed = uri_string:parse(Url),
    Host = maps:get(host, Parsed),
    %% Include port in expected Host header when non-standard port is used
    ExpectedHost = case maps:find(port, Parsed) of
        {ok, Port} when Port =/= 443 andalso Port =/= 80 ->
            iolist_to_binary([Host, ":", integer_to_list(Port)]);
        _ ->
            Host
    end,
    Headers = [{<<"header1">>, <<"!@#$%^&*()">>}],
    {ok, #{status := 200, body := Body}} =
        katipo:get(?POOL, Url, Opts#{headers => Headers}),
    Json = json:decode(Body),
    RespHeaders = maps:get(<<"headers">>, Json),
    ?assertEqual(<<"*/*">>, maps:get(<<"Accept">>, RespHeaders)),
    ?assertEqual(<<"!@#$%^&*()">>, maps:get(<<"Header1">>, RespHeaders)),
    ?assertEqual(ExpectedHost, maps:get(<<"Host">>, RespHeaders)).

header_remove(Config) ->
    {req_opts, Opts} = lists:keyfind(req_opts, 1, Config),
    Url = httpbin_url(Config, <<"/get">>),
    Parsed = uri_string:parse(Url),
    Host = maps:get(host, Parsed),
    %% Include port in expected Host header when non-standard port is used
    ExpectedHost = case maps:find(port, Parsed) of
        {ok, Port} when Port =/= 443 andalso Port =/= 80 ->
            iolist_to_binary([Host, ":", integer_to_list(Port)]);
        _ ->
            Host
    end,
    Headers = [{<<"Accept-Encoding">>, <<>>}],
    {ok, #{status := 200, body := Body}} =
        katipo:get(?POOL, Url, Opts#{headers => Headers}),
    Json = json:decode(Body),
    RespHeaders = maps:get(<<"headers">>, Json),
    ?assertEqual(<<"*/*">>, maps:get(<<"Accept">>, RespHeaders)),
    ?assertEqual(ExpectedHost, maps:get(<<"Host">>, RespHeaders)).

gzip(Config) ->
    {req_opts, Opts} = lists:keyfind(req_opts, 1, Config),
    {ok, #{status := 200, body := Body}} = katipo:get(?POOL, httpbin_url(Config, <<"/gzip">>), Opts),
    Json = json:decode(Body),
    ?assert(maps:get(<<"gzipped">>, Json)).

deflate(Config) ->
    {req_opts, Opts} = lists:keyfind(req_opts, 1, Config),
    {ok, #{status := 200, body := Body}} = katipo:get(?POOL, httpbin_url(Config, <<"/deflate">>), Opts),
    Json = json:decode(Body),
    ?assert(maps:get(<<"deflated">>, Json)).

%% Use /range rather than /bytes: httpbin's /bytes seeds Python's global
%% RNG, so concurrent requests from parallel test groups can interleave
%% random.randint calls and produce different bytes for the same seed.
%% /range content (repeating a-z) is deterministic regardless of concurrency.
bytes(Config) ->
    {req_opts, Opts} = lists:keyfind(req_opts, 1, Config),
    {ok, #{status := 200, body := Body}} = katipo:get(?POOL, httpbin_url(Config, <<"/range/1024">>), Opts),
    1024 = byte_size(Body),
    ?RANGE_1024_MD5 = crypto:hash(md5, Body).

stream_bytes(Config) ->
    {req_opts, Opts} = lists:keyfind(req_opts, 1, Config),
    {ok, #{status := 200, body := Body}} = katipo:get(?POOL, httpbin_url(Config, <<"/range/1024?chunk_size=8">>), Opts),
    1024 = byte_size(Body),
    ?RANGE_1024_MD5 = crypto:hash(md5, Body).

utf8(Config) ->
    {req_opts, Opts} = lists:keyfind(req_opts, 1, Config),
    {ok, #{status := 200, body := Body}} = katipo:get(?POOL, httpbin_url(Config, <<"/encoding/utf8">>), Opts),
    case xmerl_ucs:from_utf8(Body) of
        [_|_] -> ok
    end.

stream(Config) ->
    {req_opts, Opts} = lists:keyfind(req_opts, 1, Config),
    {ok, #{status := 200, body := Body}} = katipo:get(?POOL, httpbin_url(Config, <<"/stream/20">>), Opts),
    20 = length(binary:split(Body, <<"\n">>, [global, trim])).

statuses(Config) ->
    {req_opts, Opts} = lists:keyfind(req_opts, 1, Config),
    %% Test a subset of status codes sequentially to avoid overwhelming
    %% the httpbin server and test framework. Previously used rpc:parallel_eval
    %% which caused test framework crashes when running in parallel groups.
    StatusCodes = [200, 201, 204, 301, 302, 400, 401, 404, 500, 502],
    Results = [begin
                   B = integer_to_binary(S),
                   Url = httpbin_url(Config, <<"/status/",B/binary>>),
                   {ok, #{status := S}} = katipo:get(?POOL, Url, Opts),
                   S
               end || S <- StatusCodes],
    ?assertEqual(StatusCodes, Results).

cookies(Config) ->
    {req_opts, Opts} = lists:keyfind(req_opts, 1, Config),
    Url = httpbin_url(Config, <<"/cookies/set?cname=cvalue">>),
    {ok, #{status := 200, body := Body}} = katipo:get(?POOL, Url, Opts#{followlocation => true}),
    Json = json:decode(Body),
    ?assertEqual(#{<<"cname">> => <<"cvalue">>}, maps:get(<<"cookies">>, Json)).

cookies_delete(Config) ->
    {req_opts, Opts} = lists:keyfind(req_opts, 1, Config),
    GetUrl = httpbin_url(Config, <<"/cookies/set?cname=cvalue">>),
    {ok, #{status := 200, cookiejar := CookieJar}} = katipo:get(?POOL, GetUrl, Opts#{followlocation => true}),
    DeleteUrl = httpbin_url(Config, <<"/cookies/delete?cname">>),
    {ok, #{status := 200, body := Body}} =
        katipo:get(?POOL, DeleteUrl, Opts#{cookiejar => CookieJar, followlocation => true}),
    Json = json:decode(Body),
    ?assertEqual(#{}, maps:get(<<"cookies">>, Json)).

cookies_bad_cookie_jar(_) ->
    %% URL doesn't matter - request fails during option validation
    Url = <<"https://localhost/cookies/delete?cname">>,
    CookieJar = ["has to be a binary"],
    %% Named without its value, as cookies may hold a session.
    Message = <<"[{cookiejar,invalid}]">>,
    {error, #{code := bad_opts, message := Message}} =
        katipo:get(?POOL, Url, #{cookiejar => CookieJar}).

redirect_to(Config) ->
    {req_opts, Opts} = lists:keyfind(req_opts, 1, Config),
    {ok, #{status := 302}} = katipo:get(?POOL, httpbin_url(Config, <<"/redirect-to?url=https://google.com">>), Opts).

connecttimeout_ms(_) ->
    %% Use TEST-NET-1 (RFC 5737) — guaranteed non-routable, so connect always times out
    {error, #{code := operation_timedout}} =
        katipo:get(?POOL, <<"http://192.0.2.1">>, #{connecttimeout_ms => 1}).

%% Only the final response's headers come back: the redirect hops' status
%% lines and Location headers are dropped, over HTTP/2 and HTTP/3 too.
followlocation_true(Config) ->
    {req_opts, Opts} = lists:keyfind(req_opts, 1, Config),
    {ok, #{status := 200, headers := Headers}} =
        katipo:get(?POOL, httpbin_url(Config, <<"/redirect/6">>), Opts#{followlocation => true}),
    Names = [string:lowercase(K) || {K, _} <- Headers],
    ?assertNot(lists:member(<<"location">>, Names)),
    ?assertEqual([], [K || K <- Names, binary:match(K, <<"http/">>) =/= nomatch]).

followlocation_false(Config) ->
    {req_opts, Opts} = lists:keyfind(req_opts, 1, Config),
    {ok, #{status := 302}} =
        katipo:get(?POOL, httpbin_url(Config, <<"/redirect/6">>), Opts#{followlocation => false}).

tcp_fastopen_true(Config) ->
    Url = httpbin_url(Config, <<"/get">>),
    BaseOpts = ?config(httpbin_opts, Config),
    case katipo:get(?POOL, Url, BaseOpts#{tcp_fastopen => true}) of
        {ok, #{}} ->
            ok;
        {error, #{code := bad_opts}} ->
            ct:pal("tcp_fastopen not supported by installed version of curl"),
            ok
    end.


tcp_fastopen_false(Config) ->
    Url = httpbin_url(Config, <<"/get">>),
    BaseOpts = ?config(httpbin_opts, Config),
    case katipo:get(?POOL, Url, BaseOpts#{tcp_fastopen => false}) of
        {ok, #{}} ->
            ok;
        {error, #{code := bad_opts}} ->
            ct:pal("tcp_fastopen not supported by installed version of curl"),
            ok
    end.

interface(Config) ->
    %% Bind to the loopback interface by its discovered name and talk to
    %% the local httpbin over it: deterministic positive coverage (binding
    %% to a physical interface black-holes against local destinations on
    %% Linux, and the public internet is too flaky a CI dependency). That
    %% the option is genuinely passed through is proven by
    %% interface_unknown's rejection of a bogus name.
    Url = httpbin_url(Config, <<"/get">>),
    BaseOpts = ?config(httpbin_opts, Config),
    {ok, #{status := 200}} =
        katipo:get(?POOL, Url, BaseOpts#{interface => loopback_interface()}).

%% The loopback interface's actual name (lo, lo0, ...), discovered rather
%% than hardcoded per platform.
loopback_interface() ->
    {ok, Ifs} = inet:getifaddrs(),
    hd([list_to_binary(Name)
        || {Name, Props} <- Ifs,
           lists:member(loopback, proplists:get_value(flags, Props, []))]).

interface_unknown(Config) ->
    Url = httpbin_url(Config, <<"/get">>),
    BaseOpts = ?config(httpbin_opts, Config),
    {error, #{code := interface_failed}} =
        katipo:get(?POOL, Url, BaseOpts#{interface => <<"cannot_be_an_interface">>}).

unix_socket_path(Config) ->
    Filename = ?config(unix_socket_file, Config),
    Available = katipo:unix_socket_path_available(),
    [case katipo:get(?POOL, <<"http://localhost/unix">>, #{unix_socket_path => Path}) of
         {ok, #{status := 200, headers := Headers}} when Available ->
             HeadersMap = maps:from_list(Headers),
             ?assertEqual(<<"katipo-test">>, maps:get(<<"server">>, HeadersMap));
         {error, #{code := bad_opts}} when not Available ->
             ct:pal("unix_socket_path not supported by installed version of curl")
     end || Path <- [list_to_binary(Filename), Filename]],
    ok.

unix_socket_path_cant_connect(_) ->
    case katipo:get(?POOL, <<"http://localhost/images/json">>, #{unix_socket_path => <<"4e199b4a1c40b497a95fcd1cd896351733849949">>}) of
        {error, #{code := couldnt_connect}} ->
            ok;
        {error, #{code := bad_opts}} ->
            ct:pal("unix_socket_path not supported by installed version of curl"),
            ok
    end.

maxredirs(Config) ->
    {req_opts, Opts} = lists:keyfind(req_opts, 1, Config),
    %% Message may include SSL warnings with self-signed certs, so just check the code
    {error, #{code := too_many_redirects}} =
        katipo:get(?POOL, httpbin_url(Config, <<"/redirect/6">>), Opts#{followlocation => true, maxredirs => 2}).

basic_unauthorised(Config) ->
    {req_opts, Opts} = lists:keyfind(req_opts, 1, Config),
    {ok, #{status := 401}} =
        katipo:get(?POOL, httpbin_url(Config, <<"/basic-auth/johndoe/p455w0rd">>), Opts).

basic_authorised(Config) ->
    {req_opts, Opts} = lists:keyfind(req_opts, 1, Config),
    Username = <<"johndoe">>,
    Password = <<"p455w0rd">>,
    {ok, #{status := 200, body := Body}} =
        katipo:get(?POOL, httpbin_url(Config, <<"/basic-auth/johndoe/p455w0rd">>),
                  Opts#{http_auth => basic, username => Username, password => Password}),
    Json = json:decode(Body),
    ?assert(maps:get(<<"authenticated">>, Json)),
    ?assertEqual(Username, maps:get(<<"user">>, Json)).

basic_authorised_userpwd(Config) ->
    BaseOpts = ?config(httpbin_opts, Config),
    Username = <<"johndoe">>,
    Password = <<"p455w0rd">>,
    {ok, #{status := 200, body := Body}} =
        katipo:get(?POOL, httpbin_url(Config, <<"/basic-auth/johndoe/p455w0rd">>),
                  BaseOpts#{http_auth => basic, userpwd => <<Username/binary,":",Password/binary>>}),
    Json = json:decode(Body),
    ?assert(maps:get(<<"authenticated">>, Json)),
    ?assertEqual(Username, maps:get(<<"user">>, Json)).

digest_unauthorised(Config) ->
    {req_opts, Opts} = lists:keyfind(req_opts, 1, Config),
    {ok, #{status := 401}} =
        katipo:get(?POOL, httpbin_url(Config, <<"/digest-auth/auth/johndoe/p455w0rd">>), Opts).

digest_authorised(Config) ->
    {req_opts, Opts} = lists:keyfind(req_opts, 1, Config),
    Username = <<"johndoe">>,
    Password = <<"p455w0rd">>,
    {ok, #{status := 200, body := Body}} =
        katipo:get(?POOL, httpbin_url(Config, <<"/digest-auth/auth/johndoe/p455w0rd">>),
                  Opts#{http_auth => digest, username => Username, password => Password}),
    Json = json:decode(Body),
    ?assert(maps:get(<<"authenticated">>, Json)),
    ?assertEqual(Username, maps:get(<<"user">>, Json)).

digest_authorised_userpwd(Config) ->
    BaseOpts = ?config(httpbin_opts, Config),
    Username = <<"johndoe">>,
    Password = <<"p455w0rd">>,
    {ok, #{status := 200, body := Body}} =
        katipo:get(?POOL, httpbin_url(Config, <<"/digest-auth/auth/johndoe/p455w0rd">>),
                  BaseOpts#{http_auth => digest, userpwd => <<Username/binary,":",Password/binary>>}),
    Json = json:decode(Body),
    ?assert(maps:get(<<"authenticated">>, Json)),
    ?assertEqual(Username, maps:get(<<"user">>, Json)).

%% doh.katipo.test exists only in the local DoH server's answers.
doh_url(Config) ->
    case katipo:doh_url_available() of
        true ->
            Good = tls_url(Config, good),
            <<"https://localhost:", Rest/binary>> = Good,
            {ok, #{status := 200}} =
                katipo:get(?POOL, <<"https://doh.katipo.test:", Rest/binary>>,
                           #{doh_url => <<Good/binary, "dns-query">>,
                             cacert => ?config(cacert_file, Config)});
        false ->
            ok
    end.

badopts(Config) ->
    Url = httpbin_url(Config, <<"/get">>),
    BaseOpts = ?config(httpbin_opts, Config),
    {error, #{code := bad_opts, message := Message}} =
        katipo:get(?POOL, Url, BaseOpts#{timeout_ms => <<"wrong">>, what => not_even_close}),
    {ok, Tokens, _} = erl_scan:string(binary_to_list(Message) ++ "."),
    {ok, L} = erl_parse:parse_term(Tokens),
    [] = L -- [{what, not_even_close}, {timeout_ms, <<"wrong">>}].

proxy_couldnt_connect(Config) ->
    Url = httpbin_url(Config, <<"/get">>),
    BaseOpts = ?config(httpbin_opts, Config),
    {error, #{code := couldnt_connect}} =
        katipo:get(?POOL, Url, BaseOpts#{proxy => <<"http://localhost:3128">>}).

protocol_restriction(_) ->
    {error, #{code := unsupported_protocol}} = katipo:get(?POOL, <<"dict.org">>).

%% Malformed-request tests
%%
%% katipo:req/2 and friends validate every option in Erlang (see opt/3)
%% before a request is ever encoded, so it's impossible to make the public
%% API hand the C port a badly-typed request. These tests instead talk to
%% the compiled port binary directly -- the same executable katipo.erl
%% spawns -- and feed it well-formed ETF terms with the wrong shape, the
%% way a version-skewed or buggy client might. That's exactly the
%% scenario the port's graceful cleanup path (added to stop crashes on
%% malformed input) is meant to survive.

open_raw_port() ->
    Prog = filename:join([code:priv_dir(katipo), "katipo"]),
    open_port({spawn, Prog}, [{packet, 4}, binary]).

close_raw_port(Port) ->
    catch port_close(Port),
    ok.

raw_send(Port, Command) ->
    true = port_command(Port, term_to_binary(Command)),
    ok.

raw_recv(Port, Timeout) ->
    receive
        {Port, {data, Data}} -> {ok, katipo_worker:decode(Data)}
    after Timeout ->
        timeout
    end.

%% Body frames as the C port writes them: the term, with an empty-binary
%% placeholder for the body, followed by the body's raw bytes.
ok_frame(Headers, Body) ->
    Term = {ok, {{self(), make_ref()}, {200, Headers, [], <<>>, []}}},
    <<(term_to_binary(Term))/binary, Body/binary>>.

body_frame_shares_large_body(_Config) ->
    Body = binary:copy(<<"x">>, 4096),
    Frame = ok_frame([<<"a: b">>], Body),
    {ok, {_, {200, [<<"a: b">>], [], Body, []}}} = katipo_worker:decode(Frame),
    {ok, {_, {_, _, _, Decoded, _}}} = katipo_worker:decode(Frame),
    %% A sub-binary of the frame, not a copy.
    true = binary:referenced_byte_size(Decoded) =:= byte_size(Frame).

body_frame_copies_small_body(_Config) ->
    %% 100 bytes is past the 64-byte heap binary limit, so a copy is a
    %% refc binary of its own and referenced_byte_size counts bytes.
    Body = binary:copy(<<"x">>, 100),
    Headers = [binary:copy(<<"h">>, 200)],
    Frame = ok_frame(Headers, Body),
    {ok, {_, {200, Headers, [], Decoded, []}}} = katipo_worker:decode(Frame),
    Body = Decoded,
    100 = binary:referenced_byte_size(Decoded).

body_frame_chunk(_Config) ->
    From = {self(), make_ref()},
    Body = binary:copy(<<"y">>, 16384),
    Frame = <<(term_to_binary({chunk, {From, <<>>}}))/binary, Body/binary>>,
    {chunk, {From, Body}} = katipo_worker:decode(Frame),
    Empty = term_to_binary({chunk, {From, <<>>}}),
    {chunk, {From, <<>>}} = katipo_worker:decode(Empty).

bad_opts_response(Self, Ref) ->
    {ok, {error, {{Self, Ref}, {bad_opts, <<"Couldn't read req">>, []}}}}.

malformed_identity_bad_method(_Config) ->
    Port = open_raw_port(),
    Self = self(),
    Ref = make_ref(),
    %% Method is decoded before the port knows it can address a response
    %% back to us, so a bad method leaves it unable to reply -- it logs to
    %% stderr and moves on to the next request instead of crashing.
    ok = raw_send(Port, {Self, Ref, not_an_integer, <<"http://localhost/">>,
                          [], [], <<>>, []}),
    timeout = raw_recv(Port, 1000),
    %% Prove the port is still alive and processing requests normally.
    Ref2 = make_ref(),
    ok = raw_send(Port, {Self, Ref2, ?RAW_GET, not_a_binary_url, [], [], <<>>, []}),
    Expected = bad_opts_response(Self, Ref2),
    Expected = raw_recv(Port, 5000),
    close_raw_port(Port).

malformed_url(_Config) ->
    Port = open_raw_port(),
    Self = self(),
    Ref = make_ref(),
    ok = raw_send(Port, {Self, Ref, ?RAW_GET, not_a_binary_url, [], [], <<>>, []}),
    Expected = bad_opts_response(Self, Ref),
    Expected = raw_recv(Port, 5000),
    close_raw_port(Port).

malformed_headers(_Config) ->
    Port = open_raw_port(),
    Self = self(),
    Ref = make_ref(),
    ok = raw_send(Port, {Self, Ref, ?RAW_GET, <<"http://localhost/">>,
                          [12345], [], <<>>, []}),
    Expected = bad_opts_response(Self, Ref),
    Expected = raw_recv(Port, 5000),
    close_raw_port(Port).

malformed_headers_not_list(_Config) ->
    Port = open_raw_port(),
    Self = self(),
    Ref = make_ref(),
    ok = raw_send(Port, {Self, Ref, ?RAW_GET, <<"http://localhost/">>,
                          not_a_list, [], <<>>, []}),
    Expected = bad_opts_response(Self, Ref),
    Expected = raw_recv(Port, 5000),
    close_raw_port(Port).

malformed_cookies(_Config) ->
    Port = open_raw_port(),
    Self = self(),
    Ref = make_ref(),
    ok = raw_send(Port, {Self, Ref, ?RAW_GET, <<"http://localhost/">>,
                          [], [not_a_binary], <<>>, []}),
    Expected = bad_opts_response(Self, Ref),
    Expected = raw_recv(Port, 5000),
    close_raw_port(Port).

malformed_body(_Config) ->
    Port = open_raw_port(),
    Self = self(),
    Ref = make_ref(),
    ok = raw_send(Port, {Self, Ref, ?RAW_GET, <<"http://localhost/">>,
                          [], [], {bad, iodata}, []}),
    Expected = bad_opts_response(Self, Ref),
    Expected = raw_recv(Port, 5000),
    close_raw_port(Port).

malformed_opts_not_list(_Config) ->
    Port = open_raw_port(),
    Self = self(),
    Ref = make_ref(),
    ok = raw_send(Port, {Self, Ref, ?RAW_GET, <<"http://localhost/">>,
                          [], [], <<>>, not_a_list}),
    Expected = bad_opts_response(Self, Ref),
    Expected = raw_recv(Port, 5000),
    close_raw_port(Port).

malformed_opts_entry_not_tuple(_Config) ->
    Port = open_raw_port(),
    Self = self(),
    Ref = make_ref(),
    ok = raw_send(Port, {Self, Ref, ?RAW_GET, <<"http://localhost/">>,
                          [], [], <<>>, [not_a_tuple]}),
    Expected = bad_opts_response(Self, Ref),
    Expected = raw_recv(Port, 5000),
    close_raw_port(Port).

malformed_opts_value_type(_Config) ->
    Port = open_raw_port(),
    Self = self(),
    Ref = make_ref(),
    %% CURLOPT_CONNECTTIMEOUT_MS (5) expects an integer, not a list.
    ok = raw_send(Port, {Self, Ref, ?RAW_GET, <<"http://localhost/">>,
                          [], [], <<>>, [{5, [1, 2, 3]}]}),
    Expected = bad_opts_response(Self, Ref),
    Expected = raw_recv(Port, 5000),
    close_raw_port(Port).

malformed_http_auth_value(_Config) ->
    Port = open_raw_port(),
    Self = self(),
    Ref = make_ref(),
    %% 999 isn't BASIC/DIGEST/NTLM/NEGOTIATE/UNDEFINED.
    ok = raw_send(Port, {Self, Ref, ?RAW_GET, <<"http://localhost/">>,
                          [], [], <<>>, [{?RAW_OPT_HTTP_AUTH, 999}]}),
    Expected = bad_opts_response(Self, Ref),
    Expected = raw_recv(Port, 5000),
    close_raw_port(Port).

%% These four exercise the "successfully parsed" side of parse_eopts: an
%% unrecognised option key is silently ignored rather than rejected, and
%% NTLM/NEGOTIATE are accepted values for http_auth (neither is reachable
%% via katipo:req/2 today since opt/3 only maps `basic`/`digest`). Port 1
%% on loopback refuses connections immediately, so these stay hermetic
%% and fast while still proving the request made it past option parsing.
raw_probe(Opts) ->
    Port = open_raw_port(),
    Self = self(),
    Ref = make_ref(),
    Url = <<"http://127.0.0.1:1/">>,
    ok = raw_send(Port, {Self, Ref, ?RAW_GET, Url, [], [], <<>>, Opts}),
    Result = raw_recv(Port, 5000),
    close_raw_port(Port),
    {ok, {error, {{Self, Ref}, {Code, _Msg, _Metrics}}}} = Result,
    Code.

%% The port refuses a string with a NUL, at which curl would end it, as
%% katipo_req does before it: the url, a header, a cookie, a file body's
%% path and a string option. A key blob is bytes, not a string.
malformed_nul_in_strings(_Config) ->
    Nul = <<"a", 0, "b">>,
    Url = <<"http://127.0.0.1:1/">>,
    [begin
         Port = open_raw_port(),
         Self = self(),
         Ref = make_ref(),
         ok = raw_send(Port, {Self, Ref, ?RAW_GET, U, Hs, Cs, Body, Opts}),
         Expected = bad_opts_response(Self, Ref),
         Expected = raw_recv(Port, 5000),
         close_raw_port(Port)
     end || {U, Hs, Cs, Body, Opts} <- [{<<Url/binary, Nul/binary>>, [], [], <<>>, []},
                                        {Url, [<<"X-A: ", Nul/binary>>], [], <<>>, []},
                                        {Url, [], [Nul], <<>>, []},
                                        {Url, [], [], {file, Nul}, []},
                                        {Url, [], [], <<>>, [{?RAW_OPT_PASSWORD, Nul}]}]],
    true = raw_probe([{?RAW_OPT_SSLKEY_BLOB, Nul}]) =/= bad_opts.

unknown_int_opt_ignored(_Config) ->
    Code = raw_probe([{9999, 42}]),
    true = Code =/= bad_opts.

unknown_binary_opt_ignored(_Config) ->
    Code = raw_probe([{9998, <<"ignored">>}]),
    true = Code =/= bad_opts.

http_auth_ntlm_accepted(_Config) ->
    Code = raw_probe([{?RAW_OPT_HTTP_AUTH, ?RAW_AUTH_NTLM}]),
    true = Code =/= bad_opts.

http_auth_negotiate_accepted(_Config) ->
    Code = raw_probe([{?RAW_OPT_HTTP_AUTH, ?RAW_AUTH_NEGOTIATE}]),
    true = Code =/= bad_opts.

dns_cache_timeout(Config) ->
    Url = httpbin_url(Config, <<"/get">>),
    BaseOpts = ?config(httpbin_opts, Config),
    %% cache disabled
    {ok, #{status := 200}} = katipo:get(?POOL, Url, BaseOpts#{dns_cache_timeout => 0}),
    %% 120 second cache
    {ok, #{status := 200}} = katipo:get(?POOL, Url, BaseOpts#{dns_cache_timeout => 120}),
    %% forever cache
    {ok, #{status := 200}} = katipo:get(?POOL, Url, BaseOpts#{dns_cache_timeout => -1}).

ca_cache_timeout(Config) ->
    Url = httpbin_url(Config, <<"/get">>),
    BaseOpts = ?config(httpbin_opts, Config),
    %% cache disabled
    {ok, #{status := 200}} = katipo:get(?POOL, Url, BaseOpts#{ca_cache_timeout => 0}),
    %% 1 hour cache
    {ok, #{status := 200}} = katipo:get(?POOL, Url, BaseOpts#{ca_cache_timeout => 3600}),
    %% forever cache
    {ok, #{status := 200}} = katipo:get(?POOL, Url, BaseOpts#{ca_cache_timeout => -1}).

pipewait(Config) ->
    Url = httpbin_url(Config, <<"/get">>),
    BaseOpts = ?config(httpbin_opts, Config),
    %% pipewait enabled (default)
    {ok, #{status := 200}} = katipo:get(?POOL, Url, BaseOpts#{pipewait => true}),
    %% pipewait disabled
    {ok, #{status := 200}} = katipo:get(?POOL, Url, BaseOpts#{pipewait => false}).

timeout_ms(Config) ->
    {req_opts, Opts} = lists:keyfind(req_opts, 1, Config),
    ok = case katipo:get(?POOL, httpbin_url(Config, <<"/delay/1">>), Opts#{timeout_ms => 500}) of
             {error, #{code := operation_timedout}} ->
                 ok;
             %% http2 seems to return this when it times out
             {error, #{code := couldnt_connect}} ->
                 ok
         end.

couldnt_resolve_host(_) ->
    %% The exact curl message wording varies by version, so assert on the code
    %% (the stable contract) and that a message binary is present.
    {error, #{code := couldnt_resolve_host, message := Message}} =
        katipo:get(?POOL, <<"http://abadhostnamethatdoesnotexist">>),
    ?assert(is_binary(Message)).

pool_start_stop(_) ->
    PoolName = start_stop_pool,
    PoolSize = 2,
    {ok, Pid} = katipo_pool:start(PoolName, PoolSize, []),
    ok = katipo_pool:stop(PoolName),
    receive
    after 2500 ->
            ok
    end,
    {ok, Pid2} = katipo_pool:start(PoolName, PoolSize, []),
    ok = katipo_pool:stop(PoolName),
    true = Pid =/= Pid2.

active_workers() ->
    Pids = [begin
                Name = lists:flatten(io_lib:format("wpool_pool-~s-~B", [?POOL, N])),
                NameAtom = list_to_existing_atom(Name),
                whereis(NameAtom)
            end || N <- lists:seq(1, ?POOL_SIZE)],
    [P || P <- Pids, P /= undefined].

worker_death(Config) ->
    Url = httpbin_url(Config, <<"/get">>),
    BaseOpts = ?config(httpbin_opts, Config),
    Active = active_workers(),
    _ = [exit(W, kill) || W <- Active],
    Fun = fun() ->
                  Active2 = active_workers(),
                  [] == Active2 -- (Active2 -- Active)
          end,
    true = repeat_until_true(Fun),
    Fun2 = fun() ->
                  length(Active) == length(active_workers())
          end,
    true = repeat_until_true(Fun2),
    Fun3 = fun() ->
                   {ok, #{status := 200}} = katipo:get(?POOL, Url, BaseOpts),
                   true
           end,
    true = repeat_until_true(Fun3).

port_garbage_input(Config) ->
    %% Send non-ETF garbage to the port (still framed by {packet, 4}, which
    %% port_command/2 always applies). The payload isn't a valid Erlang term,
    %% so the port treats the stream as corrupt and exits; the supervisor
    %% restarts it and the pool recovers.
    Url = httpbin_url(Config, <<"/get">>),
    BaseOpts = ?config(httpbin_opts, Config),
    PoolName = port_garbage_test,
    PoolSize = 1,
    {ok, _} = katipo_pool:start(PoolName, PoolSize),
    {Port, _} = worker_state(PoolName),
    true = port_command(Port, <<"hdfjkshkjsdfgjsgafdjgsdjgfj">>),
    Fun = fun() ->
                  case worker_state(PoolName) of
                      {Port2, _} when Port =/= Port2 ->
                          {ok, #{status := 200}} =
                              katipo:get(PoolName, Url, BaseOpts),
                          true
                  end
          end,
    true = repeat_until_true(Fun),
    ok = katipo_pool:stop(PoolName).

port_death(Config) ->
    %% Killing the port OS process should be recovered by the supervisor
    Url = httpbin_url(Config, <<"/get">>),
    BaseOpts = ?config(httpbin_opts, Config),
    PoolName = port_death_test,
    PoolSize = 1,
    {ok, _} = katipo_pool:start(PoolName, PoolSize),
    Port = kill_worker_port(PoolName),
    Fun = fun() ->
                  case worker_state(PoolName) of
                      {Port2, _} when Port =/= Port2 ->
                          {ok, #{status := 200}} =
                              katipo:get(PoolName, Url, BaseOpts),
                          true
                  end
          end,
    true = repeat_until_true(Fun),
    ok = katipo_pool:stop(PoolName).

port_late_response(Config) ->
    Url = httpbin_url(Config, <<"/delay/1">>),
    BaseOpts = ?config(httpbin_opts, Config),
    ok = meck:new(katipo_req, [passthrough]),
    meck:expect(katipo_req, get_timeout, fun(_) -> 100 end),
    {error, #{code := operation_timedout, message := <<>>}} =
        katipo:get(?POOL, Url, BaseOpts),
    meck:unload(katipo_req).

pool_opts(_) ->
    PoolName = pool_opts,
    PoolSize = 1,
    PoolOpts = [{pipelining, multiplex},
                {max_total_connections, 10},
                {ignore_junk_opt, hithere}],
    {error, _} = katipo_pool:start(PoolName, PoolSize, PoolOpts),
    ok = katipo_pool:stop(PoolName).

max_concurrent_streams(_) ->
    PoolName = pool_max_streams,
    PoolSize = 1,
    PoolOpts = [{pipelining, multiplex},
                {max_concurrent_streams, 50}],
    {ok, _} = katipo_pool:start(PoolName, PoolSize, PoolOpts),
    ok = katipo_pool:stop(PoolName).

verify_host_verify_peer_ok(Config) ->
    CACert = ?config(cacert_file, Config),
    Opts = [#{ssl_verifyhost => true, ssl_verifypeer => true},
            #{ssl_verifyhost => false, ssl_verifypeer => true},
            #{ssl_verifyhost => true, ssl_verifypeer => false},
            #{ssl_verifyhost => false, ssl_verifypeer => false}],
    [{ok, #{status := 200}} = katipo:get(?POOL, tls_url(Config, good), O#{cacert => CACert})
     || O <- Opts].

verify_host_verify_peer_error(Config) ->
    Url = tls_url(Config, self_signed),
    {error, #{code := peer_failed_verification}} =
         katipo:get(?POOL, Url, #{ssl_verifyhost => true, ssl_verifypeer => true}),
    {error, #{code := peer_failed_verification}} =
         katipo:get(?POOL, Url, #{ssl_verifyhost => false, ssl_verifypeer => true}),
    {ok, #{status := 200}} =
        katipo:get(?POOL, Url, #{ssl_verifyhost => true, ssl_verifypeer => false}),
    {ok, #{status := 200}} =
        katipo:get(?POOL, Url, #{ssl_verifyhost => false, ssl_verifypeer => false}).

%% The test CA is no system's, so only the cacert or capath options make
%% the good server's certificate verify.
cacert_self_signed(Config) ->
    {error, #{code := peer_failed_verification}} =
        katipo:get(?POOL, tls_url(Config, good), #{}),
    {ok, #{status := 200}} =
        katipo:get(?POOL, tls_url(Config, good),
                   #{ssl_verifyhost => true, ssl_verifypeer => true,
                     cacert => ?config(cacert_file, Config)}).

capath(Config) ->
    %% The capath directory holds the test CA under its OpenSSL subject
    %% hash, so no openssl rehash is needed at runtime.
    DataDir = ?config(data_dir, Config),
    CAPath = list_to_binary(filename:join(DataDir, "capath")),
    {ok, #{status := 200}} =
        katipo:get(?POOL, tls_url(Config, good),
                   #{ssl_verifyhost => true,
                     ssl_verifypeer => true,
                     capath => CAPath}).

capath_string(Config) ->
    %% Test that capath accepts string (charlist) paths, not just binaries
    DataDir = ?config(data_dir, Config),
    CAPath = filename:join(DataDir, "capath"),  %% string, not binary
    {ok, #{status := 200}} =
        katipo:get(?POOL, tls_url(Config, good),
                   #{ssl_verifyhost => true,
                     ssl_verifypeer => true,
                     capath => CAPath}).

cacert_string(Config) ->
    %% Test that cacert accepts string (charlist) paths, not just binaries
    CACert = binary_to_list(?config(cacert_file, Config)),  %% string, not binary
    {ok, #{status := 200}} =
        katipo:get(?POOL, tls_url(Config, good),
                   #{ssl_verifyhost => true,
                     ssl_verifypeer => true,
                     cacert => CACert}).

path_opts_bad_list(_) ->
    %% Test that invalid lists for path options return bad_opts error
    InvalidList = [invalid, {tuple, data}, 12345],
    {error, #{code := bad_opts}} =
        katipo:get(?POOL, <<"https://localhost/">>,
                   #{capath => InvalidList}),
    {error, #{code := bad_opts}} =
        katipo:get(?POOL, <<"https://localhost/">>,
                   #{cacert => InvalidList}),
    {error, #{code := bad_opts}} =
        katipo:get(?POOL, <<"https://localhost/">>,
                   #{sslcert => InvalidList}),
    {error, #{code := bad_opts}} =
        katipo:get(?POOL, <<"https://localhost/">>,
                   #{sslkey => InvalidList}).

%% Integer options the C port cannot read (above a signed 32-bit int) are
%% rejected in Erlang, naming the option, rather than by the port with a
%% generic "Couldn't read req"; the largest it can read still goes through.
int_opts_out_of_range(_) ->
    Max = 2147483647,
    Opts = [connecttimeout_ms, timeout_ms, maxredirs, dns_cache_timeout,
            ca_cache_timeout, max_body_size],
    [{error, #{code := bad_opts, message := Message}} =
         katipo:check_opts(#{Opt => Max + 1})
     || Opt <- Opts,
        Message <- [iolist_to_binary(io_lib:format("~p", [[{Opt, Max + 1}]]))]],
    {error, #{code := bad_opts}} =
        katipo:check_opts(#{stream => true, stream_window => Max + 1}),
    [ok = katipo:check_opts(#{Opt => Max}) || Opt <- Opts],
    {error, #{code := bad_opts}} =
        katipo:check_opts(#{low_speed_limit => Max + 1, low_speed_time => 1}),
    {error, #{code := bad_opts}} =
        katipo:check_opts(#{low_speed_limit => 1, low_speed_time => Max + 1}),
    ok = katipo:check_opts(#{low_speed_limit => Max, low_speed_time => Max}),
    %% A grant is clamped, not rejected: it means "plenty".
    ok = katipo:update_flow(?POOL, make_ref(), Max),
    ok = katipo:update_flow(?POOL, make_ref(), 1 bsl 64),
    {error, #{code := Code}} =
        katipo:get(?POOL, <<"http://127.0.0.1:1/">>,
                   #{dns_cache_timeout => Max, connecttimeout_ms => 1000}),
    true = Code =/= bad_opts,
    ok.

%% A body that is not iodata or a form, a form with a bad pair, and the
%% rules between options are all named with every other invalid option,
%% by check_opts/2 as by the request itself.
bad_opts_names_everything(_) ->
    {error, #{code := bad_opts}} = katipo:check_opts(#{body => [foo]}, sync),
    {error, #{code := bad_opts}} =
        katipo:check_opts(#{method => post, body => [{<<"a">>, <<"b">>}, foo]}, sync),
    Opts = #{method => head, body => <<"x">>, timeout_ms => 0},
    {error, #{code := bad_opts, message := Message} = Error} = katipo:check_opts(Opts, sync),
    {error, Error} = katipo:req(?POOL, Opts#{url => <<"http://192.0.2.1">>}),
    {match, _} = re:run(Message, <<"timeout_ms">>),
    {match, _} = re:run(Message, <<"not_allowed_with_head">>),
    {error, #{code := bad_opts, message := Both}} =
        katipo:req(?POOL, #{timeout_ms => 0}),
    {match, _} = re:run(Both, <<"url">>),
    {match, _} = re:run(Both, <<"timeout_ms">>),
    %% A list body, which may be large, is not echoed.
    {error, #{message := <<"[{body,{invalid_body,not_iodata}}]">>}} =
        katipo:check_opts(#{body => [binary:copy(<<"a">>, 100000), foo]}, sync),
    {error, #{message := <<"[{body,{invalid_body,not_a_form}}]">>}} =
        katipo:check_opts(#{method => post, body => [{<<"a">>, <<"b">>}, foo]}, sync),
    %% A rule is not broken by an option that is itself invalid.
    {error, #{message := <<"[{url,invalid}]">>}} =
        katipo:req(?POOL, #{url => "http://x"}),
    {error, #{message := <<"[{stream,yes}]">>}} =
        katipo:check_opts(#{stream => yes, stream_window => 8}, async),
    ok.

%% Strings that are not valid text: unicode:characters_to_binary/1 returns
%% {error, _, _} or {incomplete, _, _} for these rather than raising, which
%% must still be bad_opts, not a crash in the caller. A NUL, in a string or
%% a binary, would cut the path short in the C port.
path_opts_not_text(_) ->
    [{error, #{code := bad_opts}} = katipo:check_opts(#{Opt => Value})
     || Opt <- [capath, cacert, sslcert, sslkey, unix_socket_path],
        Value <- [[16#D800], [<<255>>], [<<195>>],
                  "/certs/a.pem\0junk", <<"/certs/a.pem", 0, "junk">>]],
    ok = katipo:check_opts(#{capath => [<<"/certs/"/utf8>>, "\x{e9}.pem"]}),
    ok.

%% The C port hands curl each string as a C string, which a NUL would end:
%% the url would name another resource, a password would be cut short. A
%% NUL in any of them, or in a cookie, is bad_opts, as in a path option.
string_opts_nul(_) ->
    Nul = <<"a", 0, "b">>,
    Opts = [url, username, password, proxy, interface, keypasswd, userpwd] ++
        [doh_url || katipo:doh_url_available()],
    [{error, #{code := bad_opts}} = katipo:check_opts(#{Opt => Nul}) || Opt <- Opts],
    {error, #{code := bad_opts}} = katipo:check_opts(#{cookiejar => [<<"c">>, Nul]}),
    {ok, Server, Port} = katipo_script_server:start([]),
    Url = katipo_script_server:url(Port),
    {error, #{code := bad_opts}} = katipo:get(?POOL, <<Url/binary, "echo", 0, "/rest">>),
    {error, #{code := bad_opts}} =
        katipo:get(?POOL, Url, #{username => <<"user">>, password => <<"pa", 0, "ss">>}),
    receive {script_request, Server, _, _} -> ct:fail(sent) after 100 -> ok end,
    ok = katipo_script_server:stop(Server).

%% An invalid option that may hold a secret is named without its value,
%% by check_opts/2, by a request and by a pool given it as a default: the
%% error is usually logged.
secrets_not_shown(_) ->
    Secret = "hunter2",
    Opts = #{password => Secret, userpwd => "bob:" ++ Secret, keypasswd => Secret,
             sslkey_blob => Secret, proxy => "http://bob:" ++ Secret ++ "@proxy",
             cookiejar => [Secret]},
    {error, #{code := bad_opts, message := Checked}} = katipo:check_opts(Opts),
    {error, #{code := bad_opts, message := Sent}} =
        katipo:get(?POOL, <<"http://192.0.2.1">>, Opts),
    {error, #{code := bad_opts, message := Default}} =
        katipo_pool:start(secrets_not_shown, 1, [{defaults, Opts}]),
    {error, #{code := bad_opts, message := Nul}} =
        katipo:check_opts(#{password => <<"hunter2", 0>>}),
    {error, #{code := bad_opts, message := <<"[{url,invalid}]">> = Url}} =
        katipo:get(?POOL, <<"http://bob:hunter2@h/a", 0, "b">>),
    {error, #{code := bad_opts, message := <<"[{doh_url,invalid}]">> = Doh}} =
        katipo:check_opts(#{doh_url => "https://bob:hunter2@doh/"}),
    [nomatch = binary:match(M, <<"hunter2">>) || M <- [Checked, Sent, Default, Nul, Url, Doh]],
    {ok, Tokens, _} = erl_scan:string(binary_to_list(Checked) ++ "."),
    {ok, Named} = erl_parse:parse_term(Tokens),
    [] = Named -- [{K, invalid} || K <- maps:keys(Opts)],
    <<"[{password,invalid}]">> = Nul.

%% A request the port could not take in one frame -- it decodes the frame
%% with sizes that are C ints, and would die on one of 2 GiB, failing every
%% request in flight on it -- is bad_opts. What counts is the request as
%% encoded: an iolist's elements each add to it, and so do the headers.
%% The pieces are one binary referenced again and again, so nothing that
%% large is made.
body_too_large(_) ->
    TooLarge = <<"[{request,too_large}]">>,
    Piece = binary:copy(<<"x">>, 16 bsl 20),
    Most = lists:duplicate(126, Piece),
    ok = katipo:check_opts(#{method => post, body => Most}),
    {error, #{code := bad_opts, message := TooLarge}} =
        katipo:check_opts(#{method => post, body => [Piece, Piece | Most]}),
    Header = {<<"X-Big">>, binary:copy(<<"y">>, 32 bsl 20)},
    {error, #{code := bad_opts, message := TooLarge}} =
        katipo:check_opts(#{method => post, body => Most, headers => [Header]}),
    Small = lists:duplicate(4200000, binary:copy(<<"z">>, 507)),
    true = iolist_size(Small) < 16#7f000000,
    {error, #{code := bad_opts, message := TooLarge}} =
        katipo:check_opts(#{method => post, body => Small}),
    {error, #{code := bad_opts, message := TooLarge}} =
        katipo:req(?POOL, #{url => <<"http://192.0.2.1">>, method => post,
                            body => lists:duplicate(256, Piece)}).

sslversion(Config) ->
    CACert = ?config(cacert_file, Config),
    %% The good server speaks TLS 1.2 and 1.3; requiring either works.
    [{ok, #{status := 200}} =
         katipo:get(?POOL, tls_url(Config, good), #{sslversion => V, cacert => CACert})
     || V <- [sslversion_tlsv1_2, sslversion_tlsv1_3]],
    %% Requiring TLS 1.3 fails against a server that only speaks 1.2.
    {error, #{code := ssl_connect_error}} =
        katipo:get(?POOL, tls_url(Config, tls12_only),
                   #{sslversion => sslversion_tlsv1_3,
                     ssl_verifyhost => false,
                     ssl_verifypeer => false}).

%% Each defect fails verification even with the test CA trusted, so it is
%% the defect, not the CA, that fails it.
badssl(Config) ->
    CACert = ?config(cacert_file, Config),
    [{error, #{code := peer_failed_verification}} =
         katipo:get(?POOL, tls_url(Config, Name), #{cacert => CACert})
     || Name <- [expired, wrong_host, self_signed, untrusted_root]],
    ok.

%% The server asks for a client certificate signed by the test CA, and
%% answers 400 when none is sent.
badssl_client_cert(Config) ->
    Url = tls_url(Config, client_cert),
    Base = #{ssl_verifyhost => true, ssl_verifypeer => true,
             cacert => ?config(cacert_file, Config)},
    {ok, #{status := 400}} = katipo:get(?POOL, Url, Base),
    CertFile = ?config(cert_file, Config),
    KeyFile = ?config(key_file, Config),
    %% Certificate provided but no key - different curl versions return different errors
    {error, #{code := Code1}} =
        katipo:get(?POOL, Url, Base#{sslcert => CertFile}),
    ?assert(Code1 =:= ssl_certproblem orelse Code1 =:= bad_function_argument),
    %% This key requires a passphrase - different curl versions return different errors
    {error, #{code := Code2}} =
        katipo:get(?POOL, Url, Base#{sslcert => CertFile, sslkey => KeyFile}),
    ?assert(Code2 =:= ssl_certproblem orelse Code2 =:= bad_function_argument),
    {ok, #{status := 200}} =
        katipo:get(?POOL, Url, Base#{sslcert => CertFile, sslkey => KeyFile,
                                     keypasswd => <<"katipo">>}),
    case katipo:sslkey_blob_available() of
        true ->
            KeyDer = ?config(decrypted_key_der, Config),
            {ok, #{status := 200}} =
                katipo:get(?POOL, Url, Base#{sslcert => CertFile,
                                             sslkey_blob => KeyDer});
        false ->
            ok
    end,
    ok.

%% With max_in_flight => 1 and two workers, two slow requests fill the pool
%% (the second admitted via spillover even if random routing repeats the
%% first worker); further admissions -- sync and async -- reject with
%% overload, and cancelling one request frees capacity again.
max_in_flight_overload(Config) ->
    PoolName = max_in_flight_overload,
    {ok, _} = katipo_pool:start(PoolName, 2, [{max_in_flight, 1}]),
    Url = httpbin_url(Config, <<"/delay/5">>),
    Opts = ?config(httpbin_opts, Config),
    {ok, _Ref1} = katipo:async_get(PoolName, Url, Opts),
    {ok, Ref2} = katipo:async_get(PoolName, Url, Opts),
    {error, #{code := overload}} = katipo:get(PoolName, Url, Opts),
    {error, #{code := overload}} = katipo:async_get(PoolName, Url, Opts),
    ok = katipo:cancel(PoolName, Ref2),
    true = repeat_until_true(fun() ->
                                     case katipo:async_get(PoolName, Url, Opts) of
                                         {ok, _} -> true;
                                         {error, #{code := overload}} -> false
                                     end
                             end),
    ok = katipo_pool:stop(PoolName).

%% An invalid max_in_flight is rejected by katipo_pool:start/3 itself,
%% before any workers are started.
max_in_flight_invalid(_Config) ->
    {error, #{code := bad_opts}} =
        katipo_pool:start(max_in_flight_invalid, 1, [{max_in_flight, 0}]).

max_total_connections(Config) ->
    PoolName = max_total_connections,
    {ok, _} = katipo_pool:start(PoolName, 1, [{pipelining, nothing}, {max_total_connections, 1}]),
    Url = httpbin_url(Config, <<"/delay/5">>),
    BaseOpts = ?config(httpbin_opts, Config),
    Self = self(),
    Fun = fun() ->
                  {ok, #{status := 200}} =
                      katipo:get(PoolName, Url, BaseOpts),
                  Self ! ok
          end,
    spawn(Fun),
    spawn(Fun),
    Start = erlang:system_time(seconds),
    [receive ok -> ok end || _ <- [1, 2]],
    Diff = erlang:system_time(seconds) - Start,
    ok = katipo_pool:stop(PoolName),
    true = Diff >= 10.

repeat_until_true(Fun) ->
    try
        case Fun() of
            true ->
                true;
            _ ->
                timer:sleep(100),
                repeat_until_true(Fun)
        end
    catch _:_ ->
            timer:sleep(100),
            repeat_until_true(Fun)
    end.

httpbin_url(Config, Path) ->
    Base = ?config(httpbin_base, Config),
    <<Base/binary, Path/binary>>.

%% -- streaming responses (stream => true) ---------------------------------

%% Same deterministic /range content as bytes/stream_bytes, delivered as
%% headers -> chunks -> done instead of one buffered body.
streaming_response(Config) ->
    {req_opts, Opts} = lists:keyfind(req_opts, 1, Config),
    Url = httpbin_url(Config, <<"/range/1024?chunk_size=8">>),
    {ok, Ref} = katipo:async_req(?POOL, Opts#{url => Url,
                                              method => get,
                                              stream => true}),
    {200, Headers, Body} = collect_stream(Ref),
    true = length(Headers) > 0,
    1024 = byte_size(Body),
    ?RANGE_1024_MD5 = crypto:hash(md5, Body).

%% stream_window => 1 delivers exactly one chunk then pauses the transfer
%% (client-side, so independent of server pacing) until update_flow/3
%% grants another credit; the reassembled body must still be complete.
streaming_flow_control(Config) ->
    {req_opts, Opts} = lists:keyfind(req_opts, 1, Config),
    Url = httpbin_url(Config, <<"/range/65536">>),
    {ok, Ref} = katipo:async_req(?POOL, Opts#{url => Url,
                                              method => get,
                                              stream => true,
                                              stream_window => 1}),
    ok = expect_stream_headers(Ref),
    %% The 64k body spans several curl write buffers, so with one credit
    %% exactly one chunk arrives and the transfer pauses.
    Chunk1 = expect_first_chunk(Ref),
    receive
        {katipo_chunk, Ref, _} -> ct:fail(chunk_beyond_window);
        {katipo_done, Ref, Done} -> ct:fail({done_beyond_window, Done})
    after 500 ->
            ok
    end,
    Grant = fun() -> katipo:update_flow(?POOL, Ref, 1) end,
    {200, [], Body} = collect_chunks(Ref, 200, [], Grant, [Chunk1]),
    65536 = byte_size(Body),
    <<186,131,222,164,69,192,190,233,191,135,112,45,73,76,148,71>> =
        crypto:hash(md5, Body),
    %% Granting credits to an unknown Ref is a harmless no-op.
    ok = katipo:update_flow(?POOL, make_ref(), 1).

%% stream_window must be a positive integer or infinity, and only means
%% something on a streaming request.
streaming_window_invalid(_Config) ->
    {error, #{code := bad_opts}} =
        katipo:async_get(?POOL, <<"http://192.0.2.1">>,
                         #{stream => true, stream_window => 0}),
    {error, #{code := bad_opts}} =
        katipo:async_get(?POOL, <<"http://192.0.2.1">>,
                         #{stream_window => 4}),
    %% check_opts agrees with the request entry points on cross-field rules.
    {error, #{code := bad_opts}} = katipo:check_opts(#{url => <<"http://x">>,
                                                       stream_window => 4}),
    ok = katipo:check_opts(#{url => <<"http://x">>,
                             stream => true,
                             stream_window => 4}).

%% A bodyless response still delivers headers, then done, with no chunks.
streaming_empty_body(Config) ->
    {req_opts, Opts} = lists:keyfind(req_opts, 1, Config),
    Url = httpbin_url(Config, <<"/status/204">>),
    {ok, Ref} = katipo:async_req(?POOL, Opts#{url => Url,
                                              method => get,
                                              stream => true}),
    {204, _Headers, <<>>} = collect_stream(Ref).

%% Cancelling an in-flight streaming request stops delivery entirely: no
%% headers, chunks, or terminal message ever arrive. (Cancel between
%% headers and done is covered by streaming_cancel_mid_stream against the
%% drip server; this covers cancel-before-response.)
streaming_cancel(Config) ->
    {req_opts, Opts} = lists:keyfind(req_opts, 1, Config),
    PoolName = streaming_cancel_test,
    {ok, _} = katipo_pool:start(PoolName, 1),
    Url = httpbin_url(Config, <<"/delay/3">>),
    {ok, Ref} = katipo:async_req(PoolName, Opts#{url => Url,
                                                 method => get,
                                                 stream => true}),
    ok = wait_for_inflight(PoolName),
    ok = katipo:cancel(PoolName, Ref),
    ok = wait_for_no_inflight(PoolName),
    %% Require silence well past the /delay/3 completion time.
    ok = assert_stream_stopped(Ref, 4000),
    katipo_pool:stop(PoolName).

%% A timeout on a streaming request is delivered as the same terminal
%% katipo_error as for buffered requests.
streaming_timeout(Config) ->
    {req_opts, Opts} = lists:keyfind(req_opts, 1, Config),
    Url = httpbin_url(Config, <<"/delay/3">>),
    {ok, Ref} = katipo:async_req(?POOL, Opts#{url => Url,
                                              method => get,
                                              stream => true,
                                              timeout_ms => 1000}),
    ok = expect_stream_error(Ref, operation_timedout, 5000).

%% A connect failure before any response arrives delivers a single
%% katipo_error and no headers.
streaming_connect_error(_Config) ->
    {ok, Ref} = katipo:async_req(?POOL, #{url => <<"http://192.0.2.1">>,
                                          method => get,
                                          stream => true,
                                          connecttimeout_ms => 1,
                                          timeout_ms => 2000}),
    receive
        {katipo_error, Ref, #{code := operation_timedout}} -> ok;
        {katipo_error, Ref, Error} -> ct:fail({unexpected_error, Error});
        {katipo_headers, Ref, Headers} -> ct:fail({unexpected_headers, Headers})
    after 10000 ->
            ct:fail({no_error, mailbox()})
    end.

%% Streaming has no meaning for the synchronous API.
streaming_sync_rejected(_Config) ->
    {error, #{code := bad_opts}} =
        katipo:get(?POOL, <<"http://192.0.2.1">>, #{stream => true}).

%% The synchronous API rejects an async-only option it would not act on,
%% naming it: stream => true, a bounded stream_window, and a reply_to other
%% than the caller, which used to be silently ignored.
sync_rejects_async_opts(_Config) ->
    Self = self(),
    Other = spawn(fun() -> ok end),
    [{error, #{code := bad_opts, message := Message}} =
         katipo:get(?POOL, <<"http://192.0.2.1">>, #{Opt => Value})
     || {Opt, Value} <- [{reply_to, Other}, {stream, true},
                         {stream_window, 8}],
        Message <- [iolist_to_binary(io_lib:format("~p", [[{Opt, Value}]]))]],
    {error, #{code := bad_opts}} =
        katipo:req(?POOL, #{url => <<"http://192.0.2.1">>, reply_to => Other}),
    %% The values that change nothing on a sync call are accepted, so one
    %% options map can serve both APIs.
    Shared = #{reply_to => Self, stream => false, stream_window => infinity},
    ok = katipo:check_opts(Shared#{url => <<"http://192.0.2.1">>}, sync),
    {error, #{code := Code}} =
        katipo:get(?POOL, <<"http://127.0.0.1:1/">>, Shared#{connecttimeout_ms => 1000}),
    true = Code =/= bad_opts,
    %% They are reported along with any other invalid option, not instead.
    {error, #{code := bad_opts, message := Both}} =
        katipo:get(?POOL, <<"http://192.0.2.1">>, #{reply_to => Other, timeout_ms => 0}),
    {match, _} = re:run(Both, <<"reply_to">>),
    {match, _} = re:run(Both, <<"timeout_ms">>),
    %% check_opts/2 applies the same rules; check_opts/1 is the async ones.
    {error, #{code := bad_opts}} =
        katipo:check_opts(#{reply_to => Other, stream => true}, sync),
    ok = katipo:check_opts(#{reply_to => Other, stream => true}, async),
    ok = katipo:check_opts(#{reply_to => Other, stream => true}),
    ok = katipo:check_opts(#{method => post, body => <<"x">>}, sync).

%% -- streamed request bodies ---------------------------------------------

%% Answer each demand for Ref with the next chunk, then eof, and return
%% the buffered response.
send_on_demand(Ref, Chunks) ->
    receive
        {katipo_body_demand, Ref} ->
            case Chunks of
                [C | Cs] -> ok = katipo:send_body(?POOL, Ref, C), send_on_demand(Ref, Cs);
                [] -> ok = katipo:send_body(?POOL, Ref, eof), send_on_demand(Ref, done)
            end;
        {katipo_response, Ref, Response} -> {ok, Response};
        {katipo_error, Ref, Error} -> {error, Error}
    after 30000 ->
            ct:fail({no_demand_or_response, mailbox()})
    end.

%% Without a length the body goes chunked: iolists, and an empty chunk,
%% which sends nothing and is answered with another demand.
stream_body_chunked(Config) ->
    {req_opts, Opts} = lists:keyfind(req_opts, 1, Config),
    {ok, Ref} = katipo:async_put(?POOL, httpbin_url(Config, <<"/put">>),
                                 Opts#{body => {stream, #{}}}),
    {ok, #{status := 200, body := Body}} =
        send_on_demand(Ref, [<<"hello ">>, ["wor", <<"ld">>], <<>>, <<"!">>]),
    Json = json:decode(Body),
    ?assertEqual(<<"hello world!">>, maps:get(<<"data">>, Json)),
    ?assertEqual(<<"chunked">>,
                 maps:get(<<"Transfer-Encoding">>, maps:get(<<"headers">>, Json))).

%% With a length, that is the Content-Length.
stream_body_length(Config) ->
    {req_opts, Opts} = lists:keyfind(req_opts, 1, Config),
    Headers = [{<<"Content-Type">>, <<"text/plain">>}],
    {ok, Ref} = katipo:async_post(?POOL, httpbin_url(Config, <<"/post">>),
                                  Opts#{headers => Headers,
                                        body => {stream, #{length => 11}}}),
    {ok, #{status := 200, body := Body}} = send_on_demand(Ref, [<<"hello ">>, <<"world">>]),
    Json = json:decode(Body),
    ?assertEqual(<<"hello world">>, maps:get(<<"data">>, Json)),
    ?assertEqual(<<"11">>, maps:get(<<"Content-Length">>, maps:get(<<"headers">>, Json))).

%% Many chunks larger than curl's upload buffer, so the upload pauses and
%% resumes over and over.
stream_body_large(Config) ->
    {req_opts, Opts} = lists:keyfind(req_opts, 1, Config),
    Chunks = [binary:copy(<<(I rem 26 + $a)>>, 100000) || I <- lists:seq(1, 40)],
    Headers = [{<<"Content-Type">>, <<"text/plain">>}],
    {ok, Ref} = katipo:async_post(?POOL, httpbin_url(Config, <<"/post">>),
                                  Opts#{headers => Headers, timeout_ms => 60000,
                                        body => {stream, #{}}}),
    {ok, #{status := 200, body := Body}} = send_on_demand(Ref, Chunks),
    ?assertEqual(iolist_to_binary(Chunks), maps:get(<<"data">>, json:decode(Body))).

stream_body_http2(Config) ->
    {req_opts, Opts} = lists:keyfind(req_opts, 1, Config),
    {ok, Ref} = katipo:async_put(?POOL, httpbin_url(Config, <<"/put">>),
                                 Opts#{http_version => curl_http_version_2_prior_knowledge,
                                       body => {stream, #{}}}),
    {ok, #{status := 200, body := Body}} = send_on_demand(Ref, [<<"over ">>, <<"h2">>]),
    ?assertEqual(<<"over h2">>, maps:get(<<"data">>, json:decode(Body))).

%% A streamed body with a streamed response under a window of one: the
%% upload's pause and the response's share one curl handle.
stream_body_streamed_response(Config) ->
    {req_opts, Opts} = lists:keyfind(req_opts, 1, Config),
    Chunks = [binary:copy(<<"x">>, 50000) || _ <- lists:seq(1, 4)],
    {ok, Ref} = katipo:async_put(?POOL, httpbin_url(Config, <<"/put">>),
                                 Opts#{body => {stream, #{}}, stream => true,
                                       stream_window => 1}),
    Received = both_ways(Ref, Chunks, []),
    ?assertEqual(iolist_to_binary(Chunks), maps:get(<<"data">>, json:decode(Received))).

both_ways(Ref, Chunks, Acc) ->
    receive
        {katipo_body_demand, Ref} ->
            case Chunks of
                [C | Cs] -> ok = katipo:send_body(?POOL, Ref, C), both_ways(Ref, Cs, Acc);
                [] -> ok = katipo:send_body(?POOL, Ref, eof), both_ways(Ref, done, Acc)
            end;
        {katipo_headers, Ref, #{status := 200}} -> both_ways(Ref, Chunks, Acc);
        {katipo_chunk, Ref, Bin} ->
            ok = katipo:update_flow(?POOL, Ref, 1),
            both_ways(Ref, Chunks, [Acc, Bin]);
        {katipo_done, Ref, _} -> iolist_to_binary(Acc);
        {katipo_error, Ref, Error} -> ct:fail({stream_body_error, Error})
    after 30000 ->
            ct:fail({stalled, mailbox()})
    end.

%% One demand at a time: none follows until the first is answered.
stream_body_one_demand(Config) ->
    {req_opts, Opts} = lists:keyfind(req_opts, 1, Config),
    {ok, Ref} = katipo:async_put(?POOL, httpbin_url(Config, <<"/put">>),
                                 Opts#{body => {stream, #{}}}),
    receive {katipo_body_demand, Ref} -> ok after 10000 -> ct:fail(no_demand) end,
    receive {katipo_body_demand, Ref} -> ct:fail(second_demand) after 500 -> ok end,
    {ok, #{status := 200}} = send_on_demand_answered(Ref, [<<"a">>]).

%% As send_on_demand/2, with the first demand already received.
send_on_demand_answered(Ref, [C | Cs]) ->
    ok = katipo:send_body(?POOL, Ref, C),
    send_on_demand(Ref, Cs).

%% Only the async API streams a body, a HEAD refuses one, and the length
%% must be a non-negative integer.
stream_body_invalid(_Config) ->
    Url = <<"http://192.0.2.1">>,
    {error, #{code := bad_opts, message := <<"[{body,stream_requires_async}]">>}} =
        katipo:put(?POOL, Url, #{body => {stream, #{}}}),
    {error, #{code := bad_opts}} = katipo:check_opts(#{body => {stream, #{}}}, sync),
    ok = katipo:check_opts(#{body => {stream, #{length => 5}}}),
    {error, #{message := <<"[{body,not_allowed_with_head}]">>}} =
        katipo:check_opts(#{method => head, body => {stream, #{}}}),
    [{error, #{code := bad_opts}} = katipo:check_opts(#{body => {stream, O}})
     || O <- [#{length => -1}, #{length => 1.5}, #{length => 1 bsl 63}, #{other => 1}, []]],
    ?assertError(badarg, katipo:send_body(?POOL, make_ref(), [foo])),
    %% More than one port frame carries: 4097 references to one MiB.
    ?assertError(badarg, katipo:send_body(?POOL, make_ref(),
                                          lists:duplicate(4097, <<0:(8 * 1048576)>>))),
    ok.

%% A cancel mid-upload ends it with nothing more delivered.
stream_body_cancel(Config) ->
    {req_opts, Opts} = lists:keyfind(req_opts, 1, Config),
    {ok, Ref} = katipo:async_put(?POOL, httpbin_url(Config, <<"/put">>),
                                 Opts#{body => {stream, #{}}}),
    receive {katipo_body_demand, Ref} -> ok after 10000 -> ct:fail(no_demand) end,
    ok = katipo:cancel(?POOL, Ref),
    ok = katipo:send_body(?POOL, Ref, <<"late">>),
    receive
        {katipo_body_demand, Ref} -> ct:fail(demand_after_cancel);
        {katipo_response, Ref, R} -> ct:fail({response_after_cancel, R});
        {katipo_error, Ref, E} -> ct:fail({error_after_cancel, E})
    after 1000 -> ok
    end.

%% A caller that never answers: the request times out, and no demand
%% arrives after the error.
stream_body_timeout(Config) ->
    {req_opts, Opts} = lists:keyfind(req_opts, 1, Config),
    {ok, Ref} = katipo:async_put(?POOL, httpbin_url(Config, <<"/put">>),
                                 Opts#{body => {stream, #{}}, timeout_ms => 500}),
    receive {katipo_body_demand, Ref} -> ok after 10000 -> ct:fail(no_demand) end,
    receive
        {katipo_error, Ref, #{code := operation_timedout}} -> ok
    after 5000 -> ct:fail({no_timeout, mailbox()})
    end,
    receive
        {katipo_body_demand, Ref} -> ct:fail(demand_after_error)
    after 500 -> ok
    end.

%% A streamed body cannot be sent twice, so a redirect that would resend
%% it fails rather than sending an empty or partial body. The server reads
%% the whole body before it redirects, so curl has always sent it.
stream_body_redirect(_Config) ->
    {Server, Port} = upload_server(
                       #{response => <<"HTTP/1.1 307 Temporary Redirect\r\n"
                                       "location: /again\r\ncontent-length: 0\r\n"
                                       "connection: close\r\n\r\n">>}),
    {ok, Ref} = katipo:async_put(?POOL, katipo_upload_server:url(Port),
                                 #{body => {stream, #{length => 4}},
                                   followlocation => true}),
    {error, #{code := send_fail_rewind}} = send_on_demand(Ref, [<<"once">>]),
    receive {upload_body, Server, <<"once">>} -> ok end,
    ok = katipo_upload_server:stop(Server).

%% What curl puts on the wire over HTTP/1.1, which the proxy in front of
%% httpbin re-frames: chunked encoding, without Expect: 100-continue, which
%% would hold back the first demand until the server answered or a second
%% passed.
stream_body_http1_chunked(_Config) ->
    {Server, Port} = upload_server(#{}),
    T0 = erlang:monotonic_time(millisecond),
    {ok, Ref} = katipo:async_put(?POOL, katipo_upload_server:url(Port),
                                 #{body => {stream, #{}},
                                   http_version => curl_http_version_1_1}),
    receive {katipo_body_demand, Ref} -> ok after 10000 -> ct:fail(no_demand) end,
    ?assert(erlang:monotonic_time(millisecond) - T0 < 500),
    {ok, #{status := 200}} =
        send_on_demand_answered(Ref, [<<"hello ">>, ["wor", <<"ld">>], <<>>, <<"!">>]),
    receive
        {upload_head, Server, Head} ->
            Lower = string:lowercase(Head),
            {match, _} = re:run(Lower, <<"\r\ntransfer-encoding: chunked">>),
            nomatch = re:run(Lower, <<"\r\nexpect:">>)
    end,
    receive {upload_body, Server, Body} -> ?assertEqual(<<"hello world!">>, Body) end,
    ok = katipo_upload_server:stop(Server).

%% With a length: that Content-Length, no eof asked for, nothing more.
stream_body_http1_length(_Config) ->
    {Server, Port} = upload_server(#{}),
    {ok, Ref} = katipo:async_put(?POOL, katipo_upload_server:url(Port),
                                 #{body => {stream, #{length => 11}},
                                   http_version => curl_http_version_1_1}),
    {ok, #{status := 200}} = send_on_demand(Ref, [<<"hello ">>, <<"world">>]),
    receive
        {upload_head, Server, Head} ->
            {match, _} = re:run(string:lowercase(Head), <<"\r\ncontent-length: 11\\b">>)
    end,
    receive {upload_body, Server, Body} -> ?assertEqual(<<"hello world">>, Body) end,
    ok = katipo_upload_server:stop(Server).

%% A caller that asks for Expect: 100-continue gets it: no demand until
%% the server says to go on.
stream_body_expect(_Config) ->
    {Server, Port} = upload_server(#{continue => ask}),
    {ok, Ref} = katipo:async_put(?POOL, katipo_upload_server:url(Port),
                                 #{body => {stream, #{}},
                                   headers => [{<<"Expect">>, <<"100-continue">>}],
                                   http_version => curl_http_version_1_1}),
    receive {upload_head, Server, _} -> ok end,
    receive {katipo_body_demand, Ref} -> ct:fail(demand_before_continue) after 300 -> ok end,
    Server ! continue,
    {ok, #{status := 200}} = send_on_demand(Ref, [<<"go">>]),
    receive {upload_body, Server, Body} -> ?assertEqual(<<"go">>, Body) end,
    ok = katipo_upload_server:stop(Server).

%% The port holds a body to its declared length, as curl before 8.7 does
%% not: a chunk past it fails the request before any of it is sent...
stream_body_longer(_Config) ->
    {Server, Port} = upload_server(#{}),
    {ok, Ref} = katipo:async_put(?POOL, katipo_upload_server:url(Port),
                                 #{body => {stream, #{length => 4}},
                                   http_version => curl_http_version_1_1}),
    {error, #{code := read_error, message := Message}} =
        send_on_demand(Ref, [<<"too long">>]),
    {match, _} = re:run(Message, <<"longer than its declared 4 bytes">>),
    receive {upload_closed, Server, Partial} -> ?assertEqual(<<>>, Partial) end,
    ok = katipo_upload_server:stop(Server).

%% ...and so does eof short of it, rather than leave the server waiting.
stream_body_shorter(_Config) ->
    {Server, Port} = upload_server(#{}),
    {ok, Ref} = katipo:async_put(?POOL, katipo_upload_server:url(Port),
                                 #{body => {stream, #{length => 10}},
                                   http_version => curl_http_version_1_1}),
    {error, #{code := read_error, message := Message}} =
        send_on_demand(Ref, [<<"short">>]),
    {match, _} = re:run(Message, <<"ended after 5 of its declared 10 bytes">>),
    receive {upload_closed, Server, Partial} -> ?assertEqual(<<"short">>, Partial) end,
    ok = katipo_upload_server:stop(Server).

%% A chunk sent after eof is no part of the body, even if it reaches the
%% port before curl has read the eof. (Sent without waiting, eof may cross
%% the demand the port sends when curl, done with the first chunk, finds
%% nothing more.)
stream_body_after_eof(_Config) ->
    {Server, Port} = upload_server(#{}),
    {ok, Ref} = katipo:async_put(?POOL, katipo_upload_server:url(Port),
                                 #{body => {stream, #{}},
                                   http_version => curl_http_version_1_1}),
    receive {katipo_body_demand, Ref} -> ok after 10000 -> ct:fail(no_demand) end,
    [ok = katipo:send_body(?POOL, Ref, C) || C <- [<<"body">>, eof, <<"stray">>]],
    {ok, #{status := 200}} = send_on_demand(Ref, []),
    receive {upload_body, Server, Body} -> ?assertEqual(<<"body">>, Body) end,
    ok = katipo_upload_server:stop(Server).

%% The request timer keeps running while a transfer is paused awaiting
%% credits: a consumer that stops granting eventually gets the same
%% terminal operation_timedout as any stalled request. Both curl-side and
%% Erlang-side timers are capped so whichever fires first ends the test.
streaming_flow_starvation(Config) ->
    {req_opts, Opts} = lists:keyfind(req_opts, 1, Config),
    Url = httpbin_url(Config, <<"/range/65536">>),
    {ok, Ref} = katipo:async_req(?POOL, Opts#{url => Url,
                                              method => get,
                                              stream => true,
                                              stream_window => 1,
                                              connecttimeout_ms => 1500,
                                              timeout_ms => 1500}),
    ok = expect_stream_error(Ref, operation_timedout, 5000).

%% Worker death mid-stream delivers the same prompt terminal worker_died
%% as it does for buffered async requests.
streaming_worker_death(Config) ->
    {req_opts, Opts} = lists:keyfind(req_opts, 1, Config),
    PoolName = streaming_worker_death_test,
    {ok, _} = katipo_pool:start(PoolName, 1),
    Url = httpbin_url(Config, <<"/delay/5">>),
    {ok, Ref} = katipo:async_req(PoolName, Opts#{url => Url,
                                                 method => get,
                                                 stream => true}),
    ok = wait_for_inflight(PoolName),
    _ = kill_worker_port(PoolName),
    receive
        {katipo_error, Ref, #{code := worker_died}} -> ok
    after 5000 ->
            ct:fail({no_worker_died, mailbox()})
    end,
    ok = katipo_pool:stop(PoolName).

%% HTTP/1.1 allows any amount of optional whitespace (or none) around a
%% header value, and libcurl passes HTTP/1.1 header lines through verbatim.
header_optional_whitespace(_Config) ->
    {ok, Drip, Port} = katipo_drip_server:start(
                         #{content_length => 0,
                           pieces => [],
                           finish => close,
                           headers => [<<"x-tight:bar">>,
                                       <<"x-loose: \tqux \t">>,
                                       <<"x-empty:">>,
                                       <<"x-colon: a:b">>]}),
    {ok, #{headers := Headers}} =
        katipo:get(?POOL, katipo_drip_server:url(Port)),
    ?assertEqual(<<"bar">>, proplists:get_value(<<"x-tight">>, Headers)),
    ?assertEqual(<<"qux">>, proplists:get_value(<<"x-loose">>, Headers)),
    ?assertEqual(<<>>, proplists:get_value(<<"x-empty">>, Headers)),
    ?assertEqual(<<"a:b">>, proplists:get_value(<<"x-colon">>, Headers)),
    ok = katipo_drip_server:stop(Drip).

%% Header values are octets (RFC 9110 obs-text), not UTF-8: a Latin-1 value
%% comes back as-is instead of crashing the worker in string:trim/3.
header_non_utf8_value(_Config) ->
    {ok, Drip, Port} = katipo_drip_server:start(
                         #{content_length => 0,
                           pieces => [],
                           finish => close,
                           headers => [<<"x-latin1: ", 16#C9, "mile ">>]}),
    {ok, #{headers := Headers}} =
        katipo:get(?POOL, katipo_drip_server:url(Port)),
    ?assertEqual(<<16#C9, "mile">>, proplists:get_value(<<"x-latin1">>, Headers)),
    ok = katipo_drip_server:stop(Drip).

%% A request header name that is not UTF-8 is still valid iodata, so
%% checking for a Content-Type header must not crash on it.
request_header_non_utf8_name(_Config) ->
    ok = katipo:check_opts(#{url => <<"http://192.0.2.1">>, method => put,
                             body => <<"x">>,
                             headers => [{<<255, "X-A">>, <<"v">>}]}).

%% Headers that are not {Name, Value} pairs of binaries or iolists are
%% invalid options, not a crash or a header silently dropped or mangled.
request_header_invalid(_Config) ->
    [{error, #{code := bad_opts}} =
         katipo:check_opts(#{url => <<"http://192.0.2.1">>, method => M,
                             body => <<"x">>, headers => Hs})
     || M <- [get, put],
        Hs <- [[<<"X: y">>], [{<<"x">>, 1000}], [{<<"X-Retry">>, 3}],
               [{x, <<"y">>}]]],
    %% Named by position, so the other headers' values stay out of the log.
    {error, #{message := <<"[{headers,{invalid_header,2}}]">>}} =
        katipo:check_opts(#{headers => [{<<"Authorization">>, <<"Bearer s3cr3t">>},
                                        {<<"X-Retry">>, 3}]}),
    {error, #{message := <<"[{headers,{invalid_header,2}}]">>}} =
        katipo:check_opts(#{headers => [{<<"a">>, <<"b">>} | bad]}),
    %% A CR or LF would let a header add headers, or a request, of its
    %% own, and the C port would end a header at a NUL; in a name as in a
    %% value, given as a binary or as an iolist.
    Bad = [{<<"X-A">>, <<"v\r\nX-Injected: yes">>}, {<<"X-A">>, <<"v\nX-B: c">>},
           {<<"X-A">>, <<"v\r">>}, {<<"X-A">>, [<<"1">>, 0, <<"2">>]},
           {<<"X-A\r\nX-B">>, <<"v">>}, {"X-A\0", <<"v">>}],
    [{error, #{code := bad_opts, message := <<"[{headers,{invalid_header,2}}]">>}} =
         katipo:req(?POOL, #{url => <<"http://192.0.2.1">>,
                             headers => [{<<"Authorization">>, <<"Bearer s3cr3t">>}, H]})
     || H <- Bad],
    {error, #{code := bad_opts}} =
        katipo_pool:start(request_header_invalid, 1,
                          [{defaults, #{headers => [{<<"X-A">>, <<"v\r\nX-B: c">>}]}}]),
    ok.

%% -- drip-server streaming tests -----------------------------------------
%% The local httpbin stack buffers whole responses, so these mid-response
%% behaviors need katipo_drip_server: a real socket that is still open,
%% with body bytes already delivered, when the interesting event happens.

%% A transfer that dies mid-body -- the server advertised more than it
%% sent, then closed -- delivers its terminal error AFTER the headers and
%% chunks that already arrived.
streaming_error_mid_body(_Config) ->
    {ok, Drip, Port} = katipo_drip_server:start(
                         #{content_length => 100,
                           pieces => [{0, <<"01234567890123456789">>}],
                           finish => close}),
    {ok, Ref} = katipo:async_req(?POOL,
                                 #{url => katipo_drip_server:url(Port),
                                   method => get,
                                   stream => true}),
    ok = expect_stream_headers(Ref),
    _ = expect_first_chunk(Ref),
    ok = expect_stream_error(Ref, partial_file, 5000),
    ok = katipo_drip_server:stop(Drip).

%% A request timeout mid-body is the same terminal error, after the
%% headers and chunks that already arrived.
streaming_timeout_mid_body(_Config) ->
    {ok, Drip, Port} = katipo_drip_server:start(
                         #{content_length => 100,
                           pieces => [{0, <<"early bytes">>}],
                           finish => stall}),
    {ok, Ref} = katipo:async_req(?POOL,
                                 #{url => katipo_drip_server:url(Port),
                                   method => get,
                                   stream => true,
                                   connecttimeout_ms => 500,
                                   timeout_ms => 500}),
    ok = expect_stream_headers(Ref),
    _ = expect_first_chunk(Ref),
    ok = expect_stream_error(Ref, operation_timedout, 5000),
    ok = katipo_drip_server:stop(Drip).

%% Cancel between headers and done: chunks already in flight may still
%% arrive, but no terminal message ever does -- and the server observes
%% the connection close, proving the C port really aborted the transfer
%% rather than silently discarding its output.
streaming_cancel_mid_stream(_Config) ->
    {ok, Drip, Port} = katipo_drip_server:start(
                         #{content_length => 100,
                           pieces => [{0, <<"aa">>}],
                           finish => stall}),
    {ok, Ref} = katipo:async_req(?POOL,
                                 #{url => katipo_drip_server:url(Port),
                                   method => get,
                                   stream => true}),
    ok = expect_stream_headers(Ref),
    _ = expect_first_chunk(Ref),
    ok = katipo:cancel(?POOL, Ref),
    %% The stalled server's recv observes curl closing the connection.
    receive
        {drip_peer_closed, Drip} -> ok
    after 3000 ->
            ct:fail(transfer_not_aborted)
    end,
    ok = assert_cancelled_stream_silent(Ref),
    ok = katipo_drip_server:stop(Drip).

%% KatipoFlowCrash.cfg: the C port dying mid-body ends the stream with one
%% worker_died, after the headers and chunks that already arrived, and
%% nothing follows it.
streaming_worker_death_mid_body(_Config) ->
    PoolName = streaming_worker_death_mid_body_test,
    {ok, _} = katipo_pool:start(PoolName, 1),
    {ok, Drip, Port} = katipo_drip_server:start(
                         #{content_length => 100,
                           pieces => [{0, <<"early bytes">>}],
                           finish => stall}),
    {ok, Ref} = katipo:async_req(PoolName,
                                 #{url => katipo_drip_server:url(Port),
                                   method => get,
                                   stream => true}),
    ok = expect_stream_headers(Ref),
    _ = expect_first_chunk(Ref),
    _ = kill_worker_port(PoolName),
    ok = expect_stream_error(Ref, worker_died, 5000),
    ok = assert_stream_stopped(Ref, 300),
    ok = katipo_drip_server:stop(Drip),
    ok = katipo_pool:stop(PoolName).

%% Drain progress messages already in flight at cancel time, then require
%% the same silence as any cancelled stream.
assert_cancelled_stream_silent(Ref) ->
    receive
        {katipo_chunk, Ref, _} ->
            assert_cancelled_stream_silent(Ref)
    after 100 ->
            assert_stream_stopped(Ref, 300)
    end.

expect_stream_headers(Ref) ->
    receive
        {katipo_headers, Ref, #{status := 200}} -> ok;
        {katipo_headers, Ref, #{status := Status}} ->
            ct:fail({unexpected_status, Status});
        {katipo_error, Ref, Error} ->
            ct:fail({stream_error, Error})
    after 5000 ->
            ct:fail({no_stream_headers, mailbox()})
    end.

expect_first_chunk(Ref) ->
    receive
        {katipo_chunk, Ref, Chunk} -> Chunk
    after 5000 ->
            ct:fail({no_first_chunk, mailbox()})
    end.

%% Collect one full stream: headers, any chunks, then done. Errors and
%% out-of-order messages fail the test.
collect_stream(Ref) ->
    receive
        {katipo_headers, Ref, #{status := Status, headers := Headers}} ->
            collect_chunks(Ref, Status, Headers, fun() -> ok end, [])
    after 10000 ->
            ct:fail({no_stream_headers, mailbox()})
    end.

%% Grant runs before every receive: fun() -> ok end for unbounded streams,
%% or an update_flow call when driving a bounded stream_window.
collect_chunks(Ref, Status, Headers, Grant, Acc) ->
    ok = Grant(),
    receive
        {katipo_chunk, Ref, Bin} ->
            collect_chunks(Ref, Status, Headers, Grant, [Bin | Acc]);
        {katipo_done, Ref, #{status := Status}} ->
            {Status, Headers, iolist_to_binary(lists:reverse(Acc))};
        {katipo_error, Ref, Error} ->
            ct:fail({stream_error, Error})
    after 10000 ->
            ct:fail({stream_stalled, mailbox()})
    end.

%% Require complete silence for the cancelled stream: no headers, chunks,
%% or terminal message.
assert_stream_stopped(Ref, Timeout) ->
    receive
        {katipo_headers, Ref, Headers} ->
            ct:fail({headers_after_cancel, Headers});
        {katipo_chunk, Ref, _} ->
            ct:fail(chunk_after_cancel);
        {katipo_done, Ref, Done} ->
            ct:fail({done_after_cancel, Done});
        {katipo_error, Ref, Error} ->
            ct:fail({error_after_cancel, Error})
    after Timeout ->
            ok
    end.

%% Drain headers/chunks until the expected terminal error arrives within
%% Timeout ms. A failure lists what arrived for Ref, with the ms since the
%% wait began, and tells an error that came late from one that never came.
expect_stream_error(Ref, Code, Timeout) ->
    Start = erlang:monotonic_time(millisecond),
    expect_stream_error(Ref, Code, Start, Start + Timeout, []).

expect_stream_error(Ref, Code, Start, Deadline, Seen) ->
    Now = erlang:monotonic_time(millisecond),
    receive
        {katipo_headers, Ref, #{status := Status}} ->
            expect_stream_error(Ref, Code, Start, Deadline,
                                [{since(Start), headers, Status} | Seen]);
        {katipo_chunk, Ref, Chunk} ->
            expect_stream_error(Ref, Code, Start, Deadline,
                                [{since(Start), chunk, byte_size(Chunk)} | Seen]);
        {katipo_error, Ref, #{code := Code}} ->
            ok;
        {katipo_error, Ref, Error} ->
            ct:fail({unexpected_error, Code, Error, lists:reverse(Seen)});
        {katipo_done, Ref, Done} ->
            ct:fail({unexpected_done, Done, lists:reverse(Seen)})
    after max(0, Deadline - Now) ->
            receive
                {katipo_error, Ref, #{code := Code}} ->
                    ct:fail({late_stream_error, Code, since(Start), lists:reverse(Seen)})
            after 2000 ->
                    ct:fail({no_stream_error, Code, lists:reverse(Seen), mailbox()})
            end
    end.

%% Read when a message is taken, not before the receive waits for it.
since(Start) ->
    erlang:monotonic_time(millisecond) - Start.

%% Whatever is waiting in the test process's mailbox, to show in a failure.
mailbox() ->
    {messages, Msgs} = process_info(self(), messages),
    Msgs.

%% OpenTelemetry integration tests

otel_span_created(_Config) ->
    ok = setup_span_exporter(),
    {ok, #{status := 200}} =
        katipo:get(?POOL, <<"https://localhost:8443/get">>,
                   #{ssl_verifyhost => false, ssl_verifypeer => false}),
    assert_span_name(<<"HTTP GET">>).

otel_metrics_recorded(_Config) ->
    ok = setup_metric_reader(),
    flush_otel_metrics(),
    {ok, #{status := 200}} =
        katipo:get(?POOL, <<"https://localhost:8443/get">>,
                   #{ssl_verifyhost => false, ssl_verifypeer => false}),
    assert_request_counter().

otel_async_span_created(_Config) ->
    ok = setup_span_exporter(),
    {ok, Ref} =
        katipo:async_get(?POOL, <<"https://localhost:8443/get">>,
                         #{ssl_verifyhost => false, ssl_verifypeer => false}),
    {ok, #{status := 200}} = katipo:await(Ref),
    assert_span_name(<<"HTTP GET">>).

otel_async_metrics_recorded(_Config) ->
    ok = setup_metric_reader(),
    flush_otel_metrics(),
    {ok, Ref} =
        katipo:async_get(?POOL, <<"https://localhost:8443/get">>,
                         #{ssl_verifyhost => false, ssl_verifypeer => false}),
    {ok, #{status := 200}} = katipo:await(Ref),
    assert_request_counter().

%% A pool stopped between the request reading its defaults and its
%% admission makes wpool exit no_workers in the caller; the async span
%% started for the request is still ended, not left open.
otel_async_span_ended_on_raise(_Config) ->
    ok = setup_span_exporter(),
    Pool = otel_async_span_ended_on_raise,
    {ok, _} = katipo_pool:start(Pool, 1),
    ok = meck:new(katipo_defaults, [passthrough]),
    try
        meck:expect(katipo_defaults, merge_into,
                    fun(P, Opts) ->
                            Merged = meck:passthrough([P, Opts]),
                            ok = katipo_pool:stop(P),
                            Merged
                    end),
        {'EXIT', no_workers} = (catch katipo:async_get(Pool, <<"http://192.0.2.1/">>))
    after
        meck:unload(katipo_defaults)
    end,
    assert_span_name(<<"HTTP GET">>).

%% Point the OTel span/metric exporters at this (the test) process so it can
%% receive {span, _} / {otel_metric, _} messages.
setup_span_exporter() ->
    application:set_env(opentelemetry, processors,
                        [{otel_simple_processor, #{exporter => {otel_exporter_pid, self()}}}]),
    application:stop(opentelemetry),
    {ok, _} = application:ensure_all_started(opentelemetry),
    ok.

setup_metric_reader() ->
    ReadersConfig = [#{module => otel_metric_reader,
                       config => #{exporter => {otel_metric_exporter_pid, self()},
                                  export_interval_ms => 100}}],
    application:set_env(opentelemetry_experimental, readers, ReadersConfig),
    application:stop(opentelemetry_experimental),
    {ok, _} = application:ensure_all_started(opentelemetry_experimental),
    %% Re-register instruments with the new meter provider
    ok = katipo_metrics:init().

assert_span_name(Expected) ->
    receive
        {span, #span{name = SpanName}} ->
            ?assertEqual(Expected, SpanName)
    after 5000 ->
        ct:fail("Timeout waiting for span")
    end.

assert_request_counter() ->
    ok = otel_meter_server:force_flush(),
    timer:sleep(300),
    Metrics = collect_otel_metrics(),
    ?assert(length(Metrics) > 0),
    HasRequestCounter = lists:any(
        fun(Metric) ->
            case Metric of
                {Name, _, _, _} when Name =:= 'http.client.requests' -> true;
                _ -> metric_contains_name(Metric, 'http.client.requests')
            end
        end, Metrics),
    ?assert(HasRequestCounter).

flush_otel_metrics() ->
    receive
        {otel_metric, _} -> flush_otel_metrics()
    after 0 -> ok
    end.

collect_otel_metrics() ->
    collect_otel_metrics([]).

collect_otel_metrics(Acc) ->
    receive
        {otel_metric, Metric} ->
            collect_otel_metrics([Metric | Acc])
    after 100 ->
        lists:reverse(Acc)
    end.

metric_contains_name(Metric, Name) when is_tuple(Metric) ->
    metric_contains_name(tuple_to_list(Metric), Name);
metric_contains_name([Name | _], Name) when is_atom(Name) ->
    true;
metric_contains_name([H | T], Name) ->
    metric_contains_name(H, Name) orelse metric_contains_name(T, Name);
metric_contains_name(_, _) ->
    false.

otel_url_sanitization(_Config) ->
    %% Test that query strings are stripped (prevents leaking API keys, tokens, etc.)
    {Url1, Host1} = katipo_span:parse_url_for_span(<<"https://api.example.com/users?api_key=secret123&token=abc">>),
    ?assertEqual(<<"https://api.example.com/users">>, Url1),
    ?assertEqual(<<"api.example.com">>, Host1),

    %% Test that fragments are stripped
    {Url2, Host2} = katipo_span:parse_url_for_span(<<"https://example.com/page#section">>),
    ?assertEqual(<<"https://example.com/page">>, Url2),
    ?assertEqual(<<"example.com">>, Host2),

    %% Test that both query and fragment are stripped
    {Url3, Host3} = katipo_span:parse_url_for_span(<<"https://example.com/path?foo=bar#anchor">>),
    ?assertEqual(<<"https://example.com/path">>, Url3),
    ?assertEqual(<<"example.com">>, Host3),

    %% Test URL without query or fragment is unchanged
    {Url4, Host4} = katipo_span:parse_url_for_span(<<"https://example.com/path">>),
    ?assertEqual(<<"https://example.com/path">>, Url4),
    ?assertEqual(<<"example.com">>, Host4),

    %% Test URL with port
    {Url5, Host5} = katipo_span:parse_url_for_span(<<"https://example.com:8443/api?secret=value">>),
    ?assertEqual(<<"https://example.com:8443/api">>, Url5),
    ?assertEqual(<<"example.com">>, Host5),

    %% Test URL with userinfo - credentials are stripped for security
    {Url6, Host6} = katipo_span:parse_url_for_span(<<"https://user:pass@example.com/path?token=x">>),
    ?assertEqual(<<"https://example.com/path">>, Url6),
    ?assertEqual(<<"example.com">>, Host6),

    %% Punycode/IDN host is preserved verbatim (ASCII, no unicode conversion)
    {Url7, Host7} = katipo_span:parse_url_for_span(<<"https://xn--mnchen-3ya.de/p">>),
    ?assertEqual(<<"https://xn--mnchen-3ya.de/p">>, Url7),
    ?assertEqual(<<"xn--mnchen-3ya.de">>, Host7),

    %% A raw (non-punycode) unicode host is rejected by uri_string and sanitised
    %% away rather than leaking undecoded bytes into the span.
    ?assertEqual({<<>>, <<>>},
                 katipo_span:parse_url_for_span(<<"https://例え.テスト/p"/utf8>>)),

    %% Malformed URLs must never crash the span code -- uri_string:parse/1
    %% *throws* on some raw byte sequences, and this runs in the worker process
    %% on the async path. Both must yield the empty sentinel, not an exception.
    ?assertEqual({<<>>, <<>>},
                 katipo_span:parse_url_for_span(<<"https://ex", 255, "ample.com/">>)),
    ?assertEqual({<<>>, <<>>},
                 katipo_span:parse_url_for_span(<<"::::not a url::::">>)),

    ok.

%% Async API tests

async_get(Config) ->
    {req_opts, Opts} = lists:keyfind(req_opts, 1, Config),
    Url = httpbin_url(Config, <<"/get">>),
    {ok, Ref} = katipo:async_get(?POOL, Url, Opts),
    {ok, #{status := 200}} = katipo:await(Ref).

async_get_with_opts(Config) ->
    {req_opts, Opts} = lists:keyfind(req_opts, 1, Config),
    Url = httpbin_url(Config, <<"/get?a=1">>),
    {ok, Ref} = katipo:async_get(?POOL, Url, Opts),
    {ok, #{status := 200, body := Body}} = katipo:await(Ref),
    Json = json:decode(Body),
    ?assertEqual(<<"1">>, maps:get(<<"a">>, maps:get(<<"args">>, Json))).

async_post(Config) ->
    {req_opts, Opts} = lists:keyfind(req_opts, 1, Config),
    Url = httpbin_url(Config, <<"/post">>),
    {ok, Ref} = katipo:async_post(?POOL, Url,
                                  Opts#{headers => [{<<"Content-Type">>, <<"application/json">>}],
                                        body => <<"hello">>}),
    {ok, #{status := 200, body := Body}} = katipo:await(Ref),
    Json = json:decode(Body),
    ?assertEqual(<<"hello">>, maps:get(<<"data">>, Json)).

async_req(Config) ->
    {req_opts, Opts} = lists:keyfind(req_opts, 1, Config),
    Url = httpbin_url(Config, <<"/get">>),
    {ok, Ref} = katipo:async_req(?POOL, Opts#{url => Url, method => get}),
    {ok, #{status := 200}} = katipo:await(Ref).

async_reply_to(Config) ->
    {req_opts, Opts} = lists:keyfind(req_opts, 1, Config),
    Url = httpbin_url(Config, <<"/get">>),
    Self = self(),
    Pid = spawn_link(fun() ->
        receive
            {katipo_response, _Ref, #{status := 200}} ->
                Self ! async_reply_to_ok
        after 10000 ->
            Self ! async_reply_to_fail
        end
    end),
    {ok, _Ref} = katipo:async_get(?POOL, Url, Opts#{reply_to => Pid}),
    receive
        async_reply_to_ok -> ok;
        async_reply_to_fail -> ct:fail(reply_to_timeout)
    after 15000 ->
        ct:fail(timeout)
    end.

async_error(_Config) ->
    {error, #{code := bad_opts}} =
        katipo:async_get(?POOL, <<"https://localhost">>, #{bad_option => bad_value}).

async_timeout(_Config) ->
    %% Cap timeout_ms so katipo's own timeout deterministically delivers the
    %% error in ~2s. Relying on curl's connecttimeout_ms=1 alone is flaky under
    %% load; the 30s default backstop would race the suite timetrap. Manual
    %% receive (not await/1) to exercise the raw async message path.
    {ok, Ref} = katipo:async_get(?POOL, <<"http://192.0.2.1">>,
                                 #{connecttimeout_ms => 1, timeout_ms => 2000}),
    receive
        {katipo_error, Ref, #{code := operation_timedout}} -> ok
    after 10000 ->
        ct:fail(timeout)
    end.

async_await(Config) ->
    {req_opts, Opts} = lists:keyfind(req_opts, 1, Config),
    Url = httpbin_url(Config, <<"/get">>),
    {ok, Ref} = katipo:async_get(?POOL, Url, Opts),
    {ok, #{status := 200}} = katipo:await(Ref).

async_await_timeout(_Config) ->
    %% Request itself times out — await collects the error. Cap timeout_ms so
    %% the timeout is delivered deterministically in ~2s rather than relying on
    %% curl's flaky 1ms connecttimeout and racing the suite timetrap.
    {ok, Ref} = katipo:async_get(?POOL, <<"http://192.0.2.1">>,
                                 #{connecttimeout_ms => 1, timeout_ms => 2000}),
    {error, #{code := operation_timedout}} = katipo:await(Ref).

async_await_explicit_timeout(Config) ->
    %% await/2 with an explicit timeout that is long enough
    {req_opts, Opts} = lists:keyfind(req_opts, 1, Config),
    Url = httpbin_url(Config, <<"/get">>),
    {ok, Ref} = katipo:async_get(?POOL, Url, Opts),
    {ok, #{status := 200}} = katipo:await(Ref, 10000).

async_await_own_timeout(_Config) ->
    %% await/2 timeout fires before the response arrives
    {ok, Ref} = katipo:async_get(?POOL, <<"http://192.0.2.1">>,
                                 #{timeout_ms => 30000, connecttimeout_ms => 30000}),
    {error, #{code := await_timeout}} = katipo:await(Ref, 1),
    ok = katipo:cancel(?POOL, Ref).

async_await_again_after_timeout(Config) ->
    %% await_timeout only ends the wait; the response can still be collected
    {req_opts, Opts} = lists:keyfind(req_opts, 1, Config),
    Url = httpbin_url(Config, <<"/delay/1">>),
    {ok, Ref} = katipo:async_get(?POOL, Url, Opts),
    {error, #{code := await_timeout}} = katipo:await(Ref, 0),
    {ok, #{status := 200}} = katipo:await(Ref, 10000).

async_multiple_outstanding(Config) ->
    {req_opts, Opts} = lists:keyfind(req_opts, 1, Config),
    Urls = [httpbin_url(Config, <<"/get?n=", (integer_to_binary(N))/binary>>)
            || N <- lists:seq(1, 5)],
    Refs = [{N, begin
                    {ok, Ref} = katipo:async_get(?POOL, Url, Opts),
                    Ref
                end}
            || {N, Url} <- lists:zip(lists:seq(1, 5), Urls)],
    Results = [{N, katipo:await(Ref)} || {N, Ref} <- Refs],
    lists:foreach(fun({N, {ok, #{status := 200, body := Body}}}) ->
        Json = json:decode(Body),
        Expected = integer_to_binary(N),
        ?assertEqual(Expected, maps:get(<<"n">>, maps:get(<<"args">>, Json)))
    end, Results).

async_put(Config) ->
    {req_opts, Opts} = lists:keyfind(req_opts, 1, Config),
    Url = httpbin_url(Config, <<"/put">>),
    {ok, Ref} = katipo:async_put(?POOL, Url, Opts#{body => <<"data">>}),
    {ok, #{status := 200}} = katipo:await(Ref).

async_head(Config) ->
    {req_opts, Opts} = lists:keyfind(req_opts, 1, Config),
    Url = httpbin_url(Config, <<"/get">>),
    {ok, Ref} = katipo:async_head(?POOL, Url, Opts),
    {ok, #{status := 200}} = katipo:await(Ref).

async_options(Config) ->
    {req_opts, Opts} = lists:keyfind(req_opts, 1, Config),
    Url = httpbin_url(Config, <<"/get">>),
    {ok, Ref} = katipo:async_options(?POOL, Url, Opts),
    {ok, #{status := 200}} = katipo:await(Ref).

async_patch(Config) ->
    {req_opts, Opts} = lists:keyfind(req_opts, 1, Config),
    Url = httpbin_url(Config, <<"/patch">>),
    {ok, Ref} = katipo:async_patch(?POOL, Url, Opts#{body => <<"data">>}),
    {ok, #{status := 200}} = katipo:await(Ref).

async_delete(Config) ->
    {req_opts, Opts} = lists:keyfind(req_opts, 1, Config),
    Url = httpbin_url(Config, <<"/delete">>),
    {ok, Ref} = katipo:async_delete(?POOL, Url, Opts),
    {ok, #{status := 200}} = katipo:await(Ref).

%% An invalid reply_to is named like any other invalid option, alongside
%% the others, and check_opts/2 gives the same error.
async_invalid_reply_to(_Config) ->
    {error, #{code := bad_opts, message := <<"[{reply_to,not_a_pid}]">>}} =
        katipo:async_get(?POOL, <<"https://localhost">>, #{reply_to => not_a_pid}),
    Opts = #{reply_to => not_a_pid, timeout_ms => 0},
    {error, Error} = katipo:async_get(?POOL, <<"https://localhost">>, Opts),
    {error, Error} = katipo:check_opts(Opts, async),
    #{message := Both} = Error,
    {match, _} = re:run(Both, <<"reply_to">>),
    {match, _} = re:run(Both, <<"timeout_ms">>).

async_url_missing(_Config) ->
    {error, #{code := bad_opts}} =
        katipo:async_req(?POOL, #{method => get}).

async_worker_death(Config) ->
    %% A worker dying (port killed) while an async request is in flight must
    %% deliver worker_died promptly, not leave the caller blocked until its
    %% await/request timeout.
    {req_opts, Opts} = lists:keyfind(req_opts, 1, Config),
    PoolName = async_worker_death_test,
    {ok, _} = katipo_pool:start(PoolName, 1),
    %% /delay keeps the request in flight so it's still registered on the
    %% worker when we kill the port.
    Url = httpbin_url(Config, <<"/delay/5">>),
    {ok, Ref} = katipo:async_get(PoolName, Url, Opts),
    ok = wait_for_inflight(PoolName),
    _ = kill_worker_port(PoolName),
    %% Prompt worker_died (well under /delay/5 and the 30s default) proves
    %% terminate/2 pushed the error rather than us hitting a timeout.
    {error, #{code := worker_died}} = katipo:await(Ref, 5000),
    ok = katipo_pool:stop(PoolName).

sync_worker_death(Config) ->
    %% A worker dying (port killed) while a *synchronous* request is in flight
    %% must return {error, worker_died} -- honouring req/2's response() spec --
    %% rather than propagating the worker's exit and crashing the caller.
    {req_opts, Opts} = lists:keyfind(req_opts, 1, Config),
    PoolName = sync_worker_death_test,
    {ok, _} = katipo_pool:start(PoolName, 1),
    Url = httpbin_url(Config, <<"/delay/5">>),
    Self = self(),
    %% Run the blocking call in a helper so we can kill the port mid-flight;
    %% `catch` captures either the proper {error, _} return or, on regression,
    %% an {'EXIT', _} that the assertion below will reject.
    _ = spawn(fun() -> Self ! {result, catch katipo:get(PoolName, Url, Opts)} end),
    ok = wait_for_inflight(PoolName),
    _ = kill_worker_port(PoolName),
    receive
        {result, Result} ->
            {error, #{code := worker_died}} = Result
    after 10000 ->
            ct:fail(no_sync_result)
    end,
    ok = katipo_pool:stop(PoolName).

unknown_pool_not_worker_died(_Config) ->
    %% A request to a pool that was never started is a config error (wpool
    %% exits no_workers), not a transient worker death. It must propagate rather
    %% than be relabeled {error, worker_died}, which would hide the misnamed
    %% pool behind a transient-looking error.
    Result = try katipo:get(nonexistent_katipo_pool, <<"http://localhost/">>)
             catch Class:Reason -> {caught, Class, Reason} end,
    ?assertMatch({caught, _, _}, Result),
    ?assertNotMatch({error, #{code := worker_died}}, Result).

async_worker_death_reply_to(Config) ->
    %% The death notification must reach a third-party reply_to, not just an
    %% awaiter -- a plain message consumer gets worker_died pushed to it.
    {req_opts, Opts} = lists:keyfind(req_opts, 1, Config),
    PoolName = async_worker_death_reply_to_test,
    {ok, _} = katipo_pool:start(PoolName, 1),
    Self = self(),
    Collector = spawn_link(fun() ->
        receive
            {katipo_error, _Ref, #{code := worker_died}} ->
                Self ! worker_died_seen
        after 5000 ->
            Self ! worker_died_missing
        end
    end),
    Url = httpbin_url(Config, <<"/delay/5">>),
    {ok, _Ref} = katipo:async_get(PoolName, Url, Opts#{reply_to => Collector}),
    ok = wait_for_inflight(PoolName),
    _ = kill_worker_port(PoolName),
    receive
        worker_died_seen -> ok;
        worker_died_missing -> ct:fail(no_worker_died_message)
    after 10000 ->
        ct:fail(timeout)
    end,
    ok = katipo_pool:stop(PoolName).

async_cancel(Config) ->
    {req_opts, Opts} = lists:keyfind(req_opts, 1, Config),
    PoolName = async_cancel_test,
    {ok, _} = katipo_pool:start(PoolName, 1),
    %% A slow request so it's genuinely in flight when we cancel it.
    Url = httpbin_url(Config, <<"/delay/3">>),
    {ok, Ref} = katipo:async_get(PoolName, Url, Opts),
    ok = wait_for_inflight(PoolName),
    ok = katipo:cancel(PoolName, Ref),
    %% The worker drops the request (and tells the port to abort the transfer).
    ok = wait_for_no_inflight(PoolName),
    %% No response or error is delivered for a cancelled request, even past the
    %% original /delay/3 completion time.
    receive
        {katipo_response, Ref, _} -> ct:fail(got_response_after_cancel);
        {katipo_error, Ref, _} -> ct:fail(got_error_after_cancel)
    after 5000 ->
        ok
    end,
    %% The port/worker is still healthy after a cancel.
    {ok, #{status := 200}} =
        katipo:get(PoolName, httpbin_url(Config, <<"/get">>), Opts),
    ok = katipo_pool:stop(PoolName).

async_cancel_after_complete(Config) ->
    {req_opts, Opts} = lists:keyfind(req_opts, 1, Config),
    Url = httpbin_url(Config, <<"/get">>),
    {ok, Ref} = katipo:async_get(?POOL, Url, Opts),
    {ok, #{status := 200}} = katipo:await(Ref),
    %% Cancelling an already-completed request is a harmless no-op.
    ok = katipo:cancel(?POOL, Ref).

%% Block until the (size-1) pool's worker has a request registered, so a
%% subsequent port kill happens with the request genuinely in flight.
wait_for_inflight(PoolName) ->
    wait_for_reqs(PoolName, fun(N) -> N > 0 end).

%% Poll until the (size-1) pool's worker has no requests registered.
wait_for_no_inflight(PoolName) ->
    wait_for_reqs(PoolName, fun(N) -> N =:= 0 end).

wait_for_reqs(PoolName, Pred) ->
    Fun = fun() ->
                  {_Port, Reqs} = worker_state(PoolName),
                  Pred(map_size(Reqs))
          end,
    true = repeat_until_true(Fun),
    ok.

%% Kill the (size-1) pool's worker OS process and return the killed Port.
kill_worker_port(PoolName) ->
    {Port, _Reqs} = worker_state(PoolName),
    {os_pid, OsPid} = erlang:port_info(Port, os_pid),
    _ = os:cmd("kill -9 " ++ integer_to_list(OsPid)),
    Port.

%% A size-1 pool's single worker's {Port, Reqs}.
worker_state(PoolName) ->
    katipo_test_util:worker_state(whereis(wpool_pool:best_worker(PoolName))).

%% Minimal unix-socket HTTP/1.1 server for the unix_socket_path test: accept a
%% connection, discard the request, reply 200 with a recognisable Server header.
unix_http_server(Parent, Filename) ->
    {ok, LSock} = gen_tcp:listen(0, [{ifaddr, {local, Filename}},
                                     binary, {active, false}]),
    Parent ! {unix_ready, self()},
    unix_http_loop(LSock).

unix_http_loop(LSock) ->
    case gen_tcp:accept(LSock) of
        {ok, Sock} ->
            _ = gen_tcp:recv(Sock, 0, 5000),
            _ = gen_tcp:send(Sock,
                             [<<"HTTP/1.1 200 OK\r\n">>,
                              <<"server: katipo-test\r\n">>,
                              <<"content-length: 0\r\n">>,
                              <<"connection: close\r\n\r\n">>]),
            _ = gen_tcp:close(Sock),
            unix_http_loop(LSock);
        {error, _} ->
            ok
    end.
