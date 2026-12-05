-module(katipo_pool_SUITE).

%% Pool options that bound curl's connections: max_host_connections and
%% maxconnects, observed through what a test server sees; how a request
%% is offered to a pool's workers; and what a worker shrugs off. No
%% httpbin server is required.

-export([all/0]).
-export([init_per_suite/1]).
-export([end_per_suite/1]).
-export([end_per_testcase/2]).

-export([bad_values/1]).
-export([one_connection_per_host/1]).
-export([two_connections_per_host/1]).
-export([held_request_times_out/1]).
-export([cap_is_per_worker/1]).
-export([cache_evicts/1]).
-export([cache_keeps/1]).
-export([dead_worker_passed_over/1]).
-export([worker_death_not_resent/1]).
-export([pool_gone_mid_admission/1]).
-export([stray_messages_ignored/1]).
-export([cache_default_keeps/1]).

-include_lib("common_test/include/ct.hrl").

-define(WAIT, 5000).
%% How long a request held back by a cap is given to show up anyway.
-define(HELD, 500).

all() ->
    [bad_values, one_connection_per_host, two_connections_per_host,
     held_request_times_out, cap_is_per_worker, cache_evicts, cache_keeps,
     dead_worker_passed_over, worker_death_not_resent, pool_gone_mid_admission,
     stray_messages_ignored, cache_default_keeps].

init_per_suite(Config) ->
    {ok, _} = application:ensure_all_started(katipo),
    Config.

end_per_suite(Config) ->
    Config.

end_per_testcase(TestCase, _Config) ->
    _ = katipo_pool:stop(TestCase),
    ok.

bad_values(_Config) ->
    [{error, #{code := bad_opts}} = katipo_pool:start(bad_values, 1, [{Opt, V}])
     || Opt <- [max_host_connections, maxconnects], V <- [-1, 1.5, foo, 2147483648]],
    {error, #{code := bad_opts}} = katipo_pool:start(bad_values, 1, [maxconnects]),
    {ok, _} = katipo_pool:start(bad_values, 1, [{max_host_connections, 0}, {maxconnects, 0}]),
    %% A pool of no workers could take no request: each would raise.
    [{'EXIT', {function_clause, [{katipo_pool, start, _, _} | _]}} =
         (catch katipo_pool:start(no_workers, Size)) || Size <- [0, -1, 1.0]],
    undefined = whereis(no_workers).

%% With one connection allowed to the host, a second request waits for the
%% first, which the server never answers, to time out before it is sent.
%% Requests go without pipewait, so that curl would otherwise open another
%% connection at once rather than wait to see whether the first can
%% multiplex.
one_connection_per_host(_Config) ->
    held(one_connection_per_host, 1, [{max_host_connections, 1}]).

two_connections_per_host(_Config) ->
    held(two_connections_per_host, 2, [{max_host_connections, 2}]).

%% Cap requests to `Cap` hanging requests then one more: the first `Cap`
%% reach the server at once, the last only once one of them has timed out.
held(Pool, Cap, PoolOpts) ->
    {ok, _} = katipo_pool:start(Pool, 1, PoolOpts),
    {ok, Server, Port} = katipo_script_server:start(lists:duplicate(Cap, hang)),
    Url = katipo_script_server:url(Port),
    Hung = [begin
                {ok, Ref} = katipo:async_get(Pool, Url, #{timeout_ms => 2000,
                                                          pipewait => false}),
                Ref
            end || _ <- lists:seq(1, Cap)],
    {ok, Last} = katipo:async_get(Pool, Url, #{pipewait => false}),
    [request(Server) || _ <- Hung],
    no_request(Server),
    [{error, #{code := operation_timedout}} = katipo:await(Ref, ?WAIT) || Ref <- Hung],
    request(Server),
    {ok, #{status := 200}} = katipo:await(Last, ?WAIT).

%% A request held back by the cap still times out on its own timeout_ms,
%% not when the request ahead of it lets go of the connection.
held_request_times_out(_Config) ->
    {ok, _} = katipo_pool:start(held_request_times_out, 1, [{max_host_connections, 1}]),
    {ok, Server, Port} = katipo_script_server:start([hang]),
    Url = katipo_script_server:url(Port),
    {ok, Hung} = katipo:async_get(held_request_times_out, Url,
                                  #{timeout_ms => 4000, pipewait => false}),
    request(Server),
    T0 = erlang:monotonic_time(millisecond),
    {error, #{code := operation_timedout}} =
        katipo:get(held_request_times_out, Url, #{timeout_ms => 500, pipewait => false}),
    true = erlang:monotonic_time(millisecond) - T0 < 2000,
    {error, #{code := operation_timedout}} = katipo:await(Hung, ?WAIT).

%% The cap is per worker, not per pool: two workers, each holding one
%% hanging request, have a connection to the host each. max_in_flight 1
%% sends the second request to the other worker. That the cap holds a
%% request back at all is the tests above.
cap_is_per_worker(_Config) ->
    {ok, _} = katipo_pool:start(cap_is_per_worker, 2, [{max_host_connections, 1},
                                                       {max_in_flight, 1}]),
    {ok, Server, Port} = katipo_script_server:start([hang, hang]),
    Url = katipo_script_server:url(Port),
    Refs = [begin
                {ok, Ref} = katipo:async_get(cap_is_per_worker, Url,
                                             #{timeout_ms => 1000, pipewait => false}),
                Ref
            end || _ <- [1, 2]],
    [request(Server) || _ <- Refs],
    [{error, #{code := operation_timedout}} = katipo:await(Ref, ?WAIT) || Ref <- Refs].

%% A cache of one connection: after requests to A then B, B's connection
%% has taken A's place, so A gets a new one. curl evicts the oldest idle
%% connection, and up to 8.11 tells their ages apart only in whole
%% milliseconds, so the requests are a few apart. Checked with curl 8.5,
%% 8.11 and 8.23.
cache_evicts(_Config) ->
    2 = connections_to_a(cache_evicts, [{maxconnects, 1}]).

%% The same with room for both: A's connection is used again.
cache_keeps(_Config) ->
    1 = connections_to_a(cache_keeps, [{maxconnects, 2}]).

%% With maxconnects unset, A's connection outlasts requests to five other
%% hosts in between. curl's own cache, four times the transfers in flight,
%% would hold only four connections here, and curl 7.88 and 8.5 would
%% close A's.
cache_default_keeps(_Config) ->
    1 = connections_to_a(cache_default_keeps, [], 5).

connections_to_a(Pool, PoolOpts) ->
    connections_to_a(Pool, PoolOpts, 1).

%% Requests to A, then to Others other hosts, then to A again: how many
%% connections A saw.
connections_to_a(Pool, PoolOpts, Others) ->
    {ok, _} = katipo_pool:start(Pool, 1, PoolOpts),
    {ok, A, PortA} = katipo_script_server:start([keepalive, keepalive]),
    Servers = [katipo_script_server:start([keepalive]) || _ <- lists:seq(1, Others)],
    Ports = [P || {ok, _, P} <- Servers],
    Others = length(Ports),
    [begin
         {ok, #{status := 200}} = katipo:get(Pool, katipo_script_server:url(P)),
         timer:sleep(5)
     end || P <- [PortA] ++ Ports ++ [PortA]],
    N = length([x || {script_connection, Server} <- flush(), Server =:= A]),
    [katipo_script_server:stop(S) || S <- [A | [Pid || {ok, Pid, _} <- Servers]]],
    N.

%% A worker not running under its name -- dead, or restarting -- never
%% got the request, so another worker is given it, sync or async, whether
%% it was the one picked or one spilled over to. Unregistering a worker's
%% name stands in for its death, without the restart that would race the
%% requests. Only with no worker running is the request worker_died.
dead_worker_passed_over(_Config) ->
    Pool = dead_worker_passed_over,
    {ok, _} = katipo_pool:start(Pool, 2),
    {ok, _Server, Port} = katipo_script_server:start([]),
    Url = katipo_script_server:url(Port),
    [W1, W2] = wpool:get_workers(Pool),
    Pid1 = whereis(W1),
    true = unregister(W1),
    [{ok, #{status := 200}} = katipo:get(Pool, Url) || _ <- lists:seq(1, 20)],
    [{ok, #{status := 200}} = katipo:await(Ref, ?WAIT)
     || {ok, Ref} <- [katipo:async_get(Pool, Url) || _ <- lists:seq(1, 20)]],
    Pid2 = whereis(W2),
    true = unregister(W2),
    {error, #{code := worker_died}} = katipo:get(Pool, Url),
    {error, #{code := worker_died}} = katipo:async_get(Pool, Url),
    true = register(W1, Pid1),
    true = register(W2, Pid2).

%% A worker that dies with a request it took may have sent it, so the
%% request is not offered to another worker, which would send it again:
%% the caller gets worker_died and the server sees the POST once. The
%% first pick is made to report itself full, so the POST is taken by a
%% worker it spilled over to, and the other worker has room.
worker_death_not_resent(_Config) ->
    Pool = worker_death_not_resent,
    {ok, _} = katipo_pool:start(Pool, 3, [{max_in_flight, 1}]),
    {ok, Server, Port} = katipo_script_server:start([hang, hang]),
    Workers = [whereis(W) || W <- wpool:get_workers(Pool)],
    [Full | _] = Workers,
    ok = meck:new(wpool, [passthrough]),
    try
        meck:expect(wpool, call,
                    fun(P, _Msg, random_worker, _Bound) when P =:= Pool -> {overload, Full};
                       (P, Msg, Strategy, Bound) -> meck:passthrough([P, Msg, Strategy, Bound])
                    end),
        Self = self(),
        _ = spawn_link(fun() ->
                               Self ! {posted, katipo:post(Pool, katipo_script_server:url(Port),
                                                           #{body => <<"once">>})}
                       end),
        request(Server),
        [Admitter] = [W || W <- Workers, map_size(element(2, katipo_test_util:worker_state(W))) =:= 1],
        true = Admitter =/= Full,
        exit(element(1, katipo_test_util:worker_state(Admitter)), kill),
        receive
            {posted, Result} -> {error, #{code := worker_died}} = Result
        after ?WAIT -> ct:fail(no_result)
        end,
        no_request(Server)
    after
        meck:unload(wpool)
    end.

%% A pool stopped between a request's first attempt, which found its worker
%% gone, and the search for another leaves no worker to try: the request
%% is worker_died, as the first attempt had it, rather than an exit.
pool_gone_mid_admission(_Config) ->
    Pool = pool_gone_mid_admission,
    {ok, _} = katipo_pool:start(Pool, 2),
    ok = meck:new(wpool, [passthrough]),
    try
        meck:expect(wpool, call,
                    fun(P, _Msg, random_worker, _Bound) when P =:= Pool ->
                            exit({noproc, {gen_server, call, []}});
                       (P, Msg, Strategy, Bound) -> meck:passthrough([P, Msg, Strategy, Bound])
                    end),
        meck:expect(wpool, get_workers,
                    fun(P) when P =:= Pool -> exit(no_workers);
                       (P) -> meck:passthrough([P])
                    end),
        {error, #{code := worker_died}} = katipo:get(Pool, <<"http://192.0.2.1/">>),
        {error, #{code := worker_died}} = katipo:async_get(Pool, <<"http://192.0.2.1/">>)
    after
        meck:unload(wpool)
    end.

%% A message to a request's Ref that is not one of katipo's, which the
%% Ref, an alias of the worker, lets anyone send, and a call or cast the
%% worker does not know, leave it and the request in flight on it alone.
stray_messages_ignored(_Config) ->
    Pool = stray_messages_ignored,
    Self = self(),
    {ok, _} = katipo_pool:start(Pool, 1,
                                [{stub, fun(_) ->
                                                Self ! {handler, self()},
                                                receive go -> #{status => 200} end
                                        end}]),
    [Worker] = [whereis(W) || W <- wpool:get_workers(Pool)],
    {ok, Ref} = katipo:async_get(Pool, <<"http://example.com/">>),
    Handler = receive {handler, H} -> H after ?WAIT -> ct:fail(no_handler) end,
    Ref ! {hello, Ref},
    Ref ! binary:copy(<<"x">>, 1 bsl 20),
    {error, unknown_call} = wpool:call(Pool, ping),
    ok = wpool:cast(Pool, ping),
    Handler ! go,
    {ok, #{status := 200}} = katipo:await(Ref, ?WAIT),
    [Worker] = [whereis(W) || W <- wpool:get_workers(Pool)].

request(Server) ->
    receive {script_request, Server, _, _} -> ok after ?WAIT -> ct:fail(no_request) end.

no_request(Server) ->
    receive {script_request, Server, _, _} -> ct:fail(not_held) after ?HELD -> ok end.

flush() ->
    receive M -> [M | flush()] after 0 -> [] end.
