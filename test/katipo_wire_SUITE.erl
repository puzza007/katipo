-module(katipo_wire_SUITE).

%% The command a worker sends its C port leaves out every option at the
%% port's own default (?PORT_DEFAULTS), so the two must agree. The port's
%% defaults are read from c_src/katipo.c: handle_frame's EasyOpts
%% initializer, a field it does not name being 0, and parse_eopts, which
%% says which field each K_CURLOPT_* option sets. No server is required.

-export([all/0]).
-export([port_defaults_match_c/1]).

-include_lib("common_test/include/ct.hrl").
-include("../src/katipo_internal.hrl").

all() ->
    [port_defaults_match_c].

port_defaults_match_c(_Config) ->
    Src = c_source(),
    Keys = maps:from_list([{list_to_integer(N), Name}
                           || [Name, N] <- matches(Src, "#define K_CURLOPT_(\\w+) (\\d+)")]),
    Fields = maps:from_list([{Name, Field}
                             || [Name, Field] <- matches(Src, "case K_CURLOPT_(\\w+):\\s*"
                                                              "eopts->(curlopt_\\w+) = eopt_long;")]),
    [_, Init0] = string:split(Src, "eopts = (EasyOpts){"),
    [Init, _] = string:split(Init0, "};"),
    Inits = maps:from_list([{Field, list_to_integer(V)}
                            || [Field, V] <- matches(Init, "\\.(curlopt_\\w+) = (-?\\d+),")]),
    %% Every field the initializer names must be read, or one set to
    %% anything but an integer literal would pass here as 0.
    true = map_size(Inits) > 0,
    Named = length(matches(Init, "\\.(curlopt_\\w+) =")),
    Named = map_size(Inits),
    Mismatches =
        [{maps:get(K, Keys), V, C}
         || K := V <- ?PORT_DEFAULTS,
            C <- [case maps:get(K, Keys) of
                      %% K_CURLAUTH_UNDEFINED leaves curlopt_http_auth unset.
                      "HTTP_AUTH" when V =:= ?CURLAUTH_UNDEFINED ->
                          case maps:get("curlopt_http_auth", Inits) of
                              -1 -> V;
                              Other -> Other
                          end;
                      Name ->
                          maps:get(maps:get(Name, Fields), Inits, 0)
                  end],
            C =/= V],
    [] = Mismatches.

c_source() ->
    Beam = proplists:get_value(source, katipo_worker:module_info(compile)),
    Path = filename:join([filename:dirname(Beam), "..", "c_src", "katipo.c"]),
    {ok, Src} = file:read_file(Path),
    binary_to_list(Src).

matches(Subject, Re) ->
    case re:run(Subject, Re, [global, {capture, all_but_first, list}]) of
        {match, Ms} -> Ms;
        nomatch -> ct:fail({no_match, Re})
    end.
