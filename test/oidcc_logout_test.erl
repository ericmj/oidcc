%% SPDX-FileCopyrightText: 2023 Erlang Ecosystem Foundation
%% SPDX-License-Identifier: Apache-2.0

-module(oidcc_logout_test).

-include_lib("eunit/include/eunit.hrl").
-include_lib("oidcc/include/oidcc_provider_configuration.hrl").
-include_lib("oidcc/include/oidcc_token.hrl").

initiate_url_test() ->
    PrivDir = code:priv_dir(oidcc),

    {ok, ValidConfigString} = file:read_file(PrivDir ++ "/test/fixtures/example-metadata.json"),
    {ok, Configuration} = oidcc_provider_configuration:decode_configuration(
        json:decode(ValidConfigString)
    ),
    Jwks = jose_jwk:from_pem_file(PrivDir ++ "/test/fixtures/jwk.pem"),

    NormalConfiguration = Configuration#oidcc_provider_configuration{
        end_session_endpoint = <<"https://example.provider/logout">>
    },
    NormalClientContext = oidcc_client_context:from_manual(
        NormalConfiguration, Jwks, <<"client_id">>, unauthenticated
    ),

    QueryParamConfiguration = Configuration#oidcc_provider_configuration{
        end_session_endpoint = <<"https://example.provider/logout?query=param">>
    },
    QueryParamClientContext = oidcc_client_context:from_manual(
        QueryParamConfiguration, Jwks, <<"client_id">>, unauthenticated
    ),

    NoEndSessionEndpointConfiguration = Configuration#oidcc_provider_configuration{
        end_session_endpoint = undefined
    },
    NoEndSessionEndpointClientContext = oidcc_client_context:from_manual(
        NoEndSessionEndpointConfiguration, Jwks, <<"client_id">>, unauthenticated
    ),

    ?assertMatch(
        {error, end_session_endpoint_not_supported},
        oidcc_logout:initiate_url(<<"id_token">>, NoEndSessionEndpointClientContext, #{})
    ),

    {ok, NormalUri0} = oidcc_logout:initiate_url(
        #oidcc_token{id = #oidcc_token_id{token = <<"id_token">>}}, NormalClientContext, #{}
    ),
    ?assertEqual(
        <<"https://example.provider/logout?id_token_hint=id_token&client_id=client_id">>,
        iolist_to_binary(NormalUri0)
    ),

    {ok, NormalUri1} = oidcc_logout:initiate_url(undefined, NormalClientContext, #{}),
    ?assertEqual(
        <<"https://example.provider/logout?client_id=client_id">>, iolist_to_binary(NormalUri1)
    ),

    {ok, QueryParamsUri} = oidcc_logout:initiate_url(undefined, QueryParamClientContext, #{}),
    ?assertEqual(
        <<"https://example.provider/logout?query=param&client_id=client_id">>,
        iolist_to_binary(QueryParamsUri)
    ),

    ok.

validate_logout_token_test() ->
    {ClientContext, SignToken, Claims} = logout_token_fixture(),

    ?assertMatch(
        {ok, #{<<"sub">> := <<"sub">>}},
        oidcc_logout:validate_logout_token(SignToken(Claims), ClientContext, #{})
    ),

    %% Either `sub' or `sid' identifies the session, and both together are fine.
    ?assertMatch(
        {ok, _Claims},
        oidcc_logout:validate_logout_token(
            SignToken(maps:remove(<<"sub">>, Claims#{<<"sid">> => <<"session">>})),
            ClientContext,
            #{}
        )
    ),
    ?assertMatch(
        {ok, _Claims},
        oidcc_logout:validate_logout_token(
            SignToken(Claims#{<<"sid">> => <<"session">>}), ClientContext, #{}
        )
    ),
    ?assertEqual(
        {error, sub_or_sid_required},
        oidcc_logout:validate_logout_token(
            SignToken(maps:remove(<<"sub">>, Claims)), ClientContext, #{}
        )
    ),

    %% A null `sub' would have the caller correlating a session against nothing.
    ?assertEqual(
        {error, sub_or_sid_required},
        oidcc_logout:validate_logout_token(
            SignToken(Claims#{<<"sub">> => null}), ClientContext, #{}
        )
    ),

    ok.

validate_logout_token_events_test() ->
    {ClientContext, SignToken, Claims} = logout_token_fixture(),

    ?assertMatch(
        {error, {missing_claim, <<"events">>, _Claims}},
        oidcc_logout:validate_logout_token(
            SignToken(maps:remove(<<"events">>, Claims)), ClientContext, #{}
        )
    ),

    ?assertMatch(
        {error, {invalid_claim, <<"events">>, _Claims}},
        oidcc_logout:validate_logout_token(
            SignToken(Claims#{<<"events">> => #{<<"http://example.com/other">> => #{}}}),
            ClientContext,
            #{}
        )
    ),

    ?assertMatch(
        {error, {invalid_claim, <<"events">>, _Claims}},
        oidcc_logout:validate_logout_token(
            SignToken(Claims#{<<"events">> => <<"backchannel-logout">>}), ClientContext, #{}
        )
    ),

    %% Section 2.4 and RFC 8417 both require the member value to be an object.
    lists:foreach(
        fun(Member) ->
            ?assertMatch(
                {error, {invalid_claim, <<"events">>, _Claims}},
                oidcc_logout:validate_logout_token(
                    SignToken(Claims#{
                        <<"events">> => #{
                            <<"http://schemas.openid.net/event/backchannel-logout">> => Member
                        }
                    }),
                    ClientContext,
                    #{}
                )
            )
        end,
        [<<"not an object">>, null, [], 1]
    ),

    ok.

validate_logout_token_nonce_prohibited_test() ->
    {ClientContext, SignToken, Claims} = logout_token_fixture(),

    ?assertEqual(
        {error, nonce_prohibited},
        oidcc_logout:validate_logout_token(
            SignToken(Claims#{<<"nonce">> => <<"nonce">>}), ClientContext, #{}
        )
    ),

    ok.

validate_logout_token_required_claims_test() ->
    {ClientContext, SignToken, Claims} = logout_token_fixture(),

    %% `jti' is required for a logout token even though an ID Token does not
    %% carry it.
    ?assertMatch(
        {error, {missing_claim, <<"jti">>, _Claims}},
        oidcc_logout:validate_logout_token(
            SignToken(maps:remove(<<"jti">>, Claims)), ClientContext, #{}
        )
    ),

    ?assertEqual(
        {error, token_expired},
        oidcc_logout:validate_logout_token(
            SignToken(Claims#{<<"exp">> => erlang:system_time(second) - 10}), ClientContext, #{}
        )
    ),

    ?assertMatch(
        {error, {missing_claim, {<<"iss">>, _Issuer}, _Claims}},
        oidcc_logout:validate_logout_token(
            SignToken(Claims#{<<"iss">> => <<"https://other.provider">>}), ClientContext, #{}
        )
    ),

    ?assertMatch(
        {error, {missing_claim, {<<"aud">>, <<"client_id">>}, _Claims}},
        oidcc_logout:validate_logout_token(
            SignToken(Claims#{<<"aud">> => <<"other_client">>}), ClientContext, #{}
        )
    ),

    ok.

%% Section 2.4: a Logout Token MUST be signed. Decrypting proves only that the
%% sender had the RP's public encryption key, which is published, so an
%% encrypted-but-unsigned token is an unauthenticated forgery.
validate_logout_token_unsigned_jwe_test() ->
    PrivDir = code:priv_dir(oidcc),

    {ok, ConfigurationBinary} = file:read_file(PrivDir ++ "/test/fixtures/example-metadata.json"),
    {ok, #oidcc_provider_configuration{issuer = Issuer} = Configuration0} = oidcc_provider_configuration:decode_configuration(
        json:decode(ConfigurationBinary)
    ),
    Configuration = Configuration0#oidcc_provider_configuration{
        id_token_encryption_alg_values_supported = [<<"RSA-OAEP">>],
        id_token_encryption_enc_values_supported = [<<"A256GCM">>]
    },

    Jwk = jose_jwk:from_pem_file(PrivDir ++ "/test/fixtures/jwk.pem"),
    ClientId = <<"client_id">>,
    ClientContext =
        oidcc_client_context:from_manual(Configuration, Jwk, ClientId, <<"client_secret">>),

    Claims =
        #{
            <<"iss">> => Issuer,
            <<"sub">> => <<"victim">>,
            <<"aud">> => ClientId,
            <<"iat">> => erlang:system_time(second),
            <<"exp">> => erlang:system_time(second) + 10,
            <<"jti">> => <<"jti">>,
            <<"events">> => #{
                <<"http://schemas.openid.net/event/backchannel-logout">> => #{}
            }
        },

    %% Encrypted with the published key, signed by nobody.
    {_Jwe, Forged} =
        jose_jwe:compact(
            jose_jwk:block_encrypt(
                iolist_to_binary(json:encode(Claims)),
                #{<<"alg">> => <<"RSA-OAEP">>, <<"enc">> => <<"A256GCM">>},
                Jwk
            )
        ),

    ?assertEqual(
        {error, not_signed},
        oidcc_logout:validate_logout_token(Forged, ClientContext, #{})
    ),

    %% Signed then encrypted is the shape the spec allows, and still works.
    {_InnerJws, Signed} =
        jose_jws:compact(jose_jwt:sign(Jwk, #{<<"alg">> => <<"RS256">>}, jose_jwt:from(Claims))),
    {_OuterJwe, SignedThenEncrypted} =
        jose_jwe:compact(
            jose_jwk:block_encrypt(
                Signed, #{<<"alg">> => <<"RSA-OAEP">>, <<"enc">> => <<"A256GCM">>}, Jwk
            )
        ),

    ?assertMatch(
        {ok, #{<<"sub">> := <<"victim">>}},
        oidcc_logout:validate_logout_token(SignedThenEncrypted, ClientContext, #{})
    ),

    ok.

validate_logout_token_none_alg_test() ->
    {ClientContext, _SignToken, Claims} = logout_token_fixture(),

    Encode = fun(Term) ->
        base64:encode(iolist_to_binary(json:encode(Term)), #{mode => urlsafe, padding => false})
    end,
    Header = Encode(#{<<"alg">> => <<"none">>, <<"typ">> => <<"logout+jwt">>}),
    Payload = Encode(Claims),
    Token = <<Header/binary, ".", Payload/binary, ".">>,

    ?assertMatch(
        {error, {none_alg_used, _Claims}},
        oidcc_logout:validate_logout_token(Token, ClientContext, #{})
    ),

    ok.

logout_token_fixture() ->
    PrivDir = code:priv_dir(oidcc),

    {ok, ConfigurationBinary} = file:read_file(PrivDir ++ "/test/fixtures/example-metadata.json"),
    {ok, #oidcc_provider_configuration{issuer = Issuer} = Configuration} = oidcc_provider_configuration:decode_configuration(
        json:decode(ConfigurationBinary)
    ),

    Jwk = jose_jwk:from_pem_file(PrivDir ++ "/test/fixtures/jwk.pem"),
    ClientId = <<"client_id">>,

    ClientContext =
        oidcc_client_context:from_manual(Configuration, Jwk, ClientId, <<"client_secret">>),

    Claims =
        #{
            <<"iss">> => Issuer,
            <<"sub">> => <<"sub">>,
            <<"aud">> => ClientId,
            <<"iat">> => erlang:system_time(second),
            <<"exp">> => erlang:system_time(second) + 10,
            <<"jti">> => <<"jti">>,
            <<"events">> => #{
                <<"http://schemas.openid.net/event/backchannel-logout">> => #{}
            }
        },

    SignToken =
        fun(TokenClaims) ->
            {_Jws, Token} =
                jose_jws:compact(
                    jose_jwt:sign(Jwk, #{<<"alg">> => <<"RS256">>}, jose_jwt:from(TokenClaims))
                ),
            Token
        end,

    {ClientContext, SignToken, Claims}.
