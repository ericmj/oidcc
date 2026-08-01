%% SPDX-FileCopyrightText: 2023 Erlang Ecosystem Foundation
%% SPDX-License-Identifier: Apache-2.0

-module(oidcc_client_context_test).

-include_lib("eunit/include/eunit.hrl").
-include_lib("jose/include/jose_jwk.hrl").
-include_lib("jose/include/jose_jws.hrl").
-include_lib("jose/include/jose_jwt.hrl").
-include_lib("oidcc/include/oidcc_client_context.hrl").
-include_lib("oidcc/include/oidcc_provider_configuration.hrl").

provider_not_running_test() ->
    ?assertMatch(
        {error, provider_not_ready},
        oidcc_client_context:from_configuration_worker(
            invalid,
            <<"client_id">>,
            <<"client_secret">>
        )
    ),
    ok.

apply_profiles_fapi2_security_profile_test() ->
    ClientContext0 = client_context_fixture(),
    Opts0 = #{
        profiles => [fapi2_security_profile]
    },

    ProfileResult = oidcc_client_context:apply_profiles(ClientContext0, Opts0),

    ?assertMatch(
        {ok, #oidcc_client_context{}, #{}},
        ProfileResult
    ),

    {ok, ClientContext, Opts} = ProfileResult,

    ?assertMatch(
        #oidcc_client_context{
            provider_configuration = #oidcc_provider_configuration{
                response_types_supported = [<<"code">>],
                id_token_signing_alg_values_supported = [<<"EdDSA">>],
                userinfo_signing_alg_values_supported = [
                    <<"PS256">>,
                    <<"PS384">>,
                    <<"PS512">>,
                    <<"ES256">>,
                    <<"ES384">>,
                    <<"ES512">>,
                    <<"EdDSA">>
                ],
                code_challenge_methods_supported = [<<"S256">>],
                require_pushed_authorization_requests = true,
                authorization_response_iss_parameter_supported = true
            }
        },
        ClientContext
    ),

    ?assertMatch(
        #{
            preferred_auth_methods := [private_key_jwt, tls_client_auth],
            require_pkce := true,
            trusted_audiences := [],
            request_opts := #{
                ssl := _
            }
        },
        Opts
    ),

    #{request_opts := #{ssl := SslOpts}} = Opts,

    ?assertEqual(
        {ciphers, [
            #{
                cipher => 'aes_128_gcm',
                mac => aead,
                key_exchange => dhe_rsa,
                prf => sha256
            },
            #{
                cipher => 'aes_128_gcm',
                mac => aead,
                key_exchange => ecdhe_rsa,
                prf => sha256
            },
            #{
                cipher => 'aes_256_gcm',
                mac => aead,
                key_exchange => dhe_rsa,
                prf => sha384
            },
            #{
                cipher => 'aes_256_gcm',
                mac => aead,
                key_exchange => ecdhe_rsa,
                prf => sha384
            }
        ]},
        lists:keyfind(ciphers, 1, SslOpts)
    ),

    ?assertEqual(
        {verify, verify_peer},
        lists:keyfind(verify, 1, SslOpts)
    ),

    ?assertMatch(
        {cacerts, _},
        lists:keyfind(cacerts, 1, SslOpts)
    ),

    ok.

apply_profiles_fapi2_message_signing_test() ->
    ClientContext0 = client_context_fixture(),
    Opts0 = #{
        profiles => [fapi2_message_signing]
    },

    ProfileResult = oidcc_client_context:apply_profiles(ClientContext0, Opts0),

    ?assertMatch(
        {ok, #oidcc_client_context{}, #{}},
        ProfileResult
    ),

    {ok, ClientContext, Opts} = ProfileResult,

    ?assertMatch(
        #oidcc_client_context{
            provider_configuration = #oidcc_provider_configuration{
                response_types_supported = [<<"code">>],
                response_modes_supported = [<<"jwt">>, <<"query.jwt">>],
                id_token_signing_alg_values_supported = [<<"EdDSA">>],
                userinfo_signing_alg_values_supported = [
                    <<"PS256">>,
                    <<"PS384">>,
                    <<"PS512">>,
                    <<"ES256">>,
                    <<"ES384">>,
                    <<"ES512">>,
                    <<"EdDSA">>
                ],
                code_challenge_methods_supported = [<<"S256">>],
                require_pushed_authorization_requests = true,
                authorization_response_iss_parameter_supported = true
            }
        },
        ClientContext
    ),

    ?assertMatch(
        #{
            preferred_auth_methods := [private_key_jwt, tls_client_auth],
            require_pkce := true,
            trusted_audiences := [],
            request_opts := #{
                ssl := _
            }
        },
        Opts
    ),

    ok.

apply_profiles_mtls_constrain_test() ->
    ClientContext0 = client_context_fixture(),
    Opts0 = #{
        profiles => [mtls_constrain]
    },

    ProfileResult = oidcc_client_context:apply_profiles(ClientContext0, Opts0),

    ?assertMatch(
        {ok, #oidcc_client_context{}, #{}},
        ProfileResult
    ),

    {ok, ClientContext, Opts} = ProfileResult,

    ?assertMatch(
        #oidcc_client_context{
            provider_configuration = #oidcc_provider_configuration{
                token_endpoint = <<"https://my.provider/tls/token">>,
                userinfo_endpoint = <<"https://my.provider/tls/userinfo">>
            }
        },
        ClientContext
    ),

    ?assertEqual(
        #{},
        Opts
    ),

    ok.

apply_profiles_fapi2_connectid_au_test() ->
    ClientContext0 = client_context_fixture(),
    Opts0 = #{
        profiles => [fapi2_connectid_au]
    },

    ProfileResult = oidcc_client_context:apply_profiles(ClientContext0, Opts0),

    ?assertMatch(
        {ok, #oidcc_client_context{}, #{}},
        ProfileResult
    ),

    {ok, ClientContext, Opts} = ProfileResult,

    ?assertMatch(
        #oidcc_client_context{
            provider_configuration = #oidcc_provider_configuration{
                token_endpoint = <<"https://my.provider/tls/token">>,
                userinfo_endpoint = <<"https://my.provider/tls/userinfo">>,
                response_types_supported = [<<"code">>],
                response_modes_supported = [<<"jwt">>, <<"query.jwt">>],
                id_token_signing_alg_values_supported = [<<"EdDSA">>],
                userinfo_signing_alg_values_supported = [
                    <<"PS256">>,
                    <<"PS384">>,
                    <<"PS512">>,
                    <<"ES256">>,
                    <<"ES384">>,
                    <<"ES512">>,
                    <<"EdDSA">>
                ],
                code_challenge_methods_supported = [<<"S256">>],
                require_pushed_authorization_requests = true,
                pushed_authorization_request_endpoint = undefined,
                authorization_response_iss_parameter_supported = true
            }
        },
        ClientContext
    ),

    ?assertMatch(
        #{
            preferred_auth_methods := [private_key_jwt, tls_client_auth],
            require_pkce := true,
            require_purpose := true,
            trusted_audiences := [],
            request_opts := #{
                ssl := _
            }
        },
        Opts
    ),

    ok.

apply_profiles_unknown_test() ->
    ClientContext = client_context_fixture(),
    Opts = #{
        profiles => [unknown]
    },

    ?assertMatch(
        {error, {unknown_profile, unknown}},
        oidcc_client_context:apply_profiles(ClientContext, Opts)
    ),

    ok.

client_context_fixture() ->
    PrivDir = code:priv_dir(oidcc),

    {ok, ConfigurationBinary} = file:read_file(PrivDir ++ "/test/fixtures/fapi2-metadata.json"),
    {ok, #oidcc_provider_configuration{} = Configuration} =
        oidcc_provider_configuration:decode_configuration(json:decode(ConfigurationBinary)),

    Jwks = jose_jwk:from_pem_file(PrivDir ++ "/test/fixtures/jwk-ed25519.pem"),

    ClientId = <<"client_id">>,
    ClientSecret = <<"client_secret">>,

    oidcc_client_context:from_manual(Configuration, Jwks, ClientId, ClientSecret).

apply_profiles_restrict_unknown_key_test() ->
    ClientContext = client_context_fixture(),

    %% A typo'd key used to reach a function clause and crash out of a function
    %% specced to return an error tuple.
    ?assertEqual(
        {error, {unknown_restriction, require_par}},
        oidcc_client_context:apply_profiles(ClientContext, #{
            profiles => [{restrict, #{require_par => true}}]
        })
    ),

    ?assertEqual(
        {error, {unknown_profile, {restrict, not_a_map}}},
        oidcc_client_context:apply_profiles(ClientContext, #{
            profiles => [{restrict, not_a_map}]
        })
    ),

    ?assertEqual(
        {ok, ClientContext, #{}},
        oidcc_client_context:apply_profiles(ClientContext, #{profiles => [{restrict, #{}}]})
    ),

    ok.

%% Each restriction is asserted on the request it produces, not on the record
%% field it writes. A field nothing reads back would otherwise look like
%% hardening while changing nothing.
apply_profiles_restrict_forbids_par_test() ->
    #oidcc_client_context{provider_configuration = Configuration0} =
        ClientContext0 =
        client_context_fixture(),

    Configuration = Configuration0#oidcc_provider_configuration{
        require_pushed_authorization_requests = true,
        pushed_authorization_request_endpoint = <<"https://my.provider/par">>,
        mtls_endpoint_aliases = #{
            <<"pushed_authorization_request_endpoint">> => <<"https://my.provider/tls/par">>
        }
    },
    ClientContext1 = ClientContext0#oidcc_client_context{provider_configuration = Configuration},

    {ok, ClientContext, Opts} =
        oidcc_client_context:apply_profiles(ClientContext1, #{
            profiles => [{restrict, #{pushed_authorization_requests => forbidden}}, mtls_constrain]
        }),

    %% No PAR request is made, and a later mtls_constrain cannot reinstate the
    %% endpoint from the aliases.
    ok = meck:new(httpc, [no_link]),
    try
        ok = meck:expect(httpc, request, fun(_M, _R, _H, _O, _P) ->
            ct:fail(par_request_was_made)
        end),

        {ok, Url} =
            oidcc_authorization:create_redirect_url(
                ClientContext, maps:merge(Opts, #{redirect_uri => <<"https://my.server/return">>})
            ),

        ?assertMatch(<<"https://my.provider/auth?", _/binary>>, iolist_to_binary(Url)),
        ?assertEqual(0, meck:num_calls(httpc, request, '_'))
    after
        meck:unload(httpc)
    end,

    ok.

apply_profiles_restrict_forbids_request_object_test() ->
    #oidcc_client_context{provider_configuration = Configuration0} =
        ClientContext0 =
        client_context_fixture(),

    Configuration = Configuration0#oidcc_provider_configuration{
        request_parameter_supported = true,
        request_object_signing_alg_values_supported = [<<"HS256">>]
    },
    ClientContext1 = ClientContext0#oidcc_client_context{provider_configuration = Configuration},

    {ok, WithObject, _Opts0} = oidcc_client_context:apply_profiles(ClientContext1, #{profiles => []}),
    {ok, WithoutObject, _Opts1} =
        oidcc_client_context:apply_profiles(ClientContext1, #{
            profiles => [{restrict, #{request_object => forbidden}}]
        }),

    RedirectUrl = fun(Context) ->
        {ok, Url} =
            oidcc_authorization:create_redirect_url(Context, #{
                redirect_uri => <<"https://my.server/return">>
            }),
        iolist_to_binary(Url)
    end,

    ?assertMatch(<<"https://my.provider/auth?request=", _/binary>>, RedirectUrl(WithObject)),
    ?assertEqual(nomatch, binary:match(RedirectUrl(WithoutObject), <<"request=">>)),

    ok.

apply_profiles_restrict_pkce_s256_test() ->
    #oidcc_client_context{provider_configuration = Configuration0} =
        ClientContext0 =
        client_context_fixture(),

    %% A provider offering only `plain'. Limiting the method alone would leave
    %% the deployment with no PKCE at all, so the restriction requires it too.
    Configuration = Configuration0#oidcc_provider_configuration{
        code_challenge_methods_supported = [<<"plain">>]
    },
    ClientContext1 = ClientContext0#oidcc_client_context{provider_configuration = Configuration},

    {ok, ClientContext, Opts} =
        oidcc_client_context:apply_profiles(ClientContext1, #{
            profiles => [{restrict, #{require_pkce_s256 => true}}]
        }),

    ?assertMatch(#{require_pkce := true}, Opts),
    ?assertEqual(
        {error, no_supported_code_challenge},
        oidcc_authorization:create_redirect_url(
            ClientContext,
            maps:merge(Opts, #{
                redirect_uri => <<"https://my.server/return">>,
                pkce_verifier => <<"verifier">>
            })
        )
    ),

    ok.

apply_profiles_restrict_signing_algs_test() ->
    #oidcc_client_context{provider_configuration = OriginalConfiguration} =
        ClientContext0 =
        client_context_fixture(),

    #oidcc_provider_configuration{
        token_endpoint_auth_methods_supported = OriginalAuthMethods,
        token_endpoint_auth_signing_alg_values_supported = OriginalAuthAlgs
    } = OriginalConfiguration,

    {ok, ClientContext, _Opts} =
        oidcc_client_context:apply_profiles(ClientContext0, #{
            profiles => [{restrict, #{token_signing_alg_values => [<<"EdDSA">>]}}]
        }),

    #oidcc_client_context{
        client_id = ClientId,
        provider_configuration = #oidcc_provider_configuration{
            issuer = Issuer,
            id_token_signing_alg_values_supported = IdAlgs,
            token_endpoint_auth_methods_supported = AuthMethods,
            token_endpoint_auth_signing_alg_values_supported = AuthAlgs
        }
    } = ClientContext,

    ?assertEqual([<<"EdDSA">>], IdAlgs),

    %% Client authentication is deliberately untouched: narrowing it downgrades
    %% to client_secret_basic or none rather than failing closed.
    ?assertEqual(OriginalAuthAlgs, AuthAlgs),
    ?assertEqual(OriginalAuthMethods, AuthMethods),

    %% An excluded algorithm is rejected end to end, not merely un-advertised.
    Claims = #{
        <<"iss">> => Issuer,
        <<"sub">> => <<"sub">>,
        <<"aud">> => ClientId,
        <<"iat">> => erlang:system_time(second),
        <<"exp">> => erlang:system_time(second) + 10
    },
    {_Jws, Hs256Token} =
        jose_jws:compact(
            jose_jwt:sign(
                jose_jwk:from_oct(<<"client_secret">>),
                #{<<"alg">> => <<"HS256">>},
                jose_jwt:from(Claims)
            )
        ),

    ?assertMatch({ok, _Claims}, oidcc_token:validate_id_token(Hs256Token, ClientContext0, #{})),
    ?assertMatch({error, _Reason}, oidcc_token:validate_id_token(Hs256Token, ClientContext, #{})),

    ok.
