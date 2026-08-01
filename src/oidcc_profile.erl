%% SPDX-FileCopyrightText: 2023 Erlang Ecosystem Foundation
%% SPDX-License-Identifier: Apache-2.0

-module(oidcc_profile).

-feature(maybe_expr, enable).

-moduledoc "OpenID Profile Utilities".
-moduledoc #{since => <<"3.2.0">>}.

-include("oidcc_client_context.hrl").
-include("oidcc_provider_configuration.hrl").

-export([apply_profiles/2]).

-export_type([profile/0]).
-export_type([restrict_opts/0]).
-export_type([opts/0]).
-export_type([opts_no_profiles/0]).
-export_type([error/0]).

-doc """
Hardening to apply to a client context.

The named profiles apply a fixed set of rules from their specification.
`{restrict, t:restrict_opts/0}` applies individual rules, for deployments that
cannot adopt a whole profile.
""".
-doc #{since => <<"3.2.0">>}.
-type profile() ::
    mtls_constrain
    | fapi2_security_profile
    | fapi2_message_signing
    | fapi2_connectid_au
    | {restrict, restrict_opts()}.

-doc """
Hardening to apply without adopting a whole profile.

Every key is optional and an absent key changes nothing. Only rules `oidcc`
actually enforces are offered: restricting a value the library never reads back
would look like hardening while doing nothing.

## Parameters

* `token_signing_alg_values` - algorithms accepted when verifying a signature
  the provider produced: ID tokens, userinfo, JARM responses and DPoP proofs.
  Intersected with what the provider advertises, so naming an algorithm it does
  not support cannot add one. Client authentication signing is deliberately not
  included, see below.
* `require_pkce_s256` - require PKCE and allow only the `S256` challenge method.
  The two go together: limiting the method without requiring PKCE would let a
  provider that offers only `plain` end up with no PKCE at all.
* `pushed_authorization_requests` - `required` to force PAR, `forbidden` to
  reject it even when the provider advertises it as required.
* `request_object` - `required` to force a signed request object, `forbidden` to
  reject one.

## Client authentication

Restricting `token_endpoint_auth_signing_alg_values_supported` is not offered.
`oidcc_auth_util` responds to an unusable authentication method by trying the
next one in its preference list, which ends at `client_secret_basic` and then
`none`, so narrowing the signing algorithms silently downgrades client
authentication instead of failing. Use `preferred_auth_methods` to constrain
that, which fails closed with `no_supported_auth_method`.
""".
-doc #{since => <<"3.9.0">>}.
-type restrict_opts() :: #{
    token_signing_alg_values => [binary()],
    require_pkce_s256 => boolean(),
    pushed_authorization_requests => required | forbidden,
    request_object => required | forbidden
}.

-doc #{since => <<"3.2.0">>}.
-type opts() :: #{
    profiles => [profile()],
    require_pkce => boolean(),
    trusted_audiences => [binary()] | any,
    preferred_auth_methods => [oidcc_auth_util:auth_method()],
    request_opts => oidcc_http_util:request_opts()
}.

-doc #{since => <<"3.2.0">>}.
-type opts_no_profiles() :: #{
    require_pkce => boolean(),
    trusted_audiences => [binary()] | any,
    preferred_auth_methods => [oidcc_auth_util:auth_method()],
    request_opts => oidcc_http_util:request_opts()
}.

-doc #{since => <<"3.2.0">>}.
-type error() :: {unknown_profile, profile() | term()} | {unknown_restriction, term()}.

-doc false.
-spec apply_profiles(ClientContext, opts()) ->
    {ok, ClientContext, opts_no_profiles()} | {error, error()}
when
    ClientContext :: oidcc_client_context:t().
apply_profiles(
    #oidcc_client_context{} = ClientContext0,
    #{profiles := [fapi2_security_profile | RestProfiles]} = Opts0
) ->
    %% FAPI2 Security Profile
    %% - https://openid.bitbucket.io/fapi/fapi-security-profile-2_0.html
    {ClientContext1, Opts1} = enforce_s256_pkce(ClientContext0, Opts0),
    ClientContext2 = limit_response_types([<<"code">>], ClientContext1),
    ClientContext3 = enforce_par(ClientContext2),
    ClientContext4 = enforce_iss_parameter(ClientContext3),
    ClientContext = limit_signing_alg_values(
        [
            <<"PS256">>,
            <<"PS384">>,
            <<"PS512">>,
            <<"ES256">>,
            <<"ES384">>,
            <<"ES512">>,
            <<"EdDSA">>
        ],
        ClientContext4
    ),
    Opts2 = Opts1#{profiles => RestProfiles},
    Opts3 = map_put_new(trusted_audiences, [], Opts2),
    Opts4 = map_put_new(preferred_auth_methods, [private_key_jwt, tls_client_auth], Opts3),
    Opts5 = put_tls_defaults(Opts4),
    Opts = limit_tls_ciphers(
        [
            "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
            "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"
        ],
        Opts5
    ),
    apply_profiles(ClientContext, Opts);
apply_profiles(
    #oidcc_client_context{} = ClientContext0,
    #{profiles := [fapi2_message_signing | RestProfiles]} = Opts0
) ->
    %% FAPI2 Message Signing:
    %% - https://openid.bitbucket.io/fapi/fapi-2_0-message-signing.html

    ClientContext = limit_response_modes(
        [<<"jwt">>, <<"query.jwt">>, <<"form_post.jwt">>], ClientContext0
    ),

    %% TODO force require_signed_request_object once the conformance suite can
    %% validate it (currently, the suite fails if this is enabled)
    %% TODO require signed token introspection responses

    %% Also require everything from FAPI2 Security Profile
    Opts = Opts0#{profiles => [fapi2_security_profile | RestProfiles]},
    apply_profiles(ClientContext, Opts);
apply_profiles(
    #oidcc_client_context{} = ClientContext0,
    #{profiles := [fapi2_connectid_au | RestProfiles]} = Opts0
) ->
    %% FAPI2 ConnectID profile
    maybe
        %% Require everything from FAPI2 Message Signing, and use mTLS
        %% sender-constrained tokens
        {ok, ClientContext1, Opts1} ?=
            apply_profiles(ClientContext0, Opts0#{
                profiles => [fapi2_message_signing, mtls_constrain | RestProfiles]
            }),
        %% Require `purpose' field
        Opts2 = Opts1#{require_purpose => true},
        {ok, ClientContext1, Opts2}
    end;
apply_profiles(
    #oidcc_client_context{} = ClientContext0,
    #{profiles := [mtls_constrain | RestProfiles]} = Opts0
) ->
    %% If a PAR endpoint is present in the mTLS aliases, use that as the default
    #oidcc_client_context{provider_configuration = Configuration0} = ClientContext0,
    Configuration1 =
        case Configuration0#oidcc_provider_configuration.mtls_endpoint_aliases of
            #{
                <<"pushed_authorization_request_endpoint">> := MtlsParEndpoint
            } ->
                Configuration0#oidcc_provider_configuration{
                    pushed_authorization_request_endpoint = MtlsParEndpoint
                };
            _ ->
                Configuration0
        end,
    %% If the token endpoint is present in the mTLS aliases, use that as the default
    Configuration2 =
        case Configuration1#oidcc_provider_configuration.mtls_endpoint_aliases of
            #{
                <<"token_endpoint">> := MtlsTokenEndpoint
            } ->
                Configuration1#oidcc_provider_configuration{
                    token_endpoint = MtlsTokenEndpoint
                };
            _ ->
                Configuration1
        end,
    %% If the userinfo endpoint is present in the mTLS aliases, use that as the default
    Configuration3 =
        case Configuration2#oidcc_provider_configuration.mtls_endpoint_aliases of
            #{
                <<"userinfo_endpoint">> := MtlsUserinfoEndpoint
            } ->
                Configuration2#oidcc_provider_configuration{
                    userinfo_endpoint = MtlsUserinfoEndpoint
                };
            _ ->
                Configuration2
        end,
    %% If the introspection endpoint is present in the mTLS aliases, use that as the default
    Configuration4 =
        case Configuration3#oidcc_provider_configuration.mtls_endpoint_aliases of
            #{
                <<"introspection_endpoint">> := MtlsIntrospectionEndpoint
            } ->
                Configuration3#oidcc_provider_configuration{
                    introspection_endpoint = MtlsIntrospectionEndpoint
                };
            _ ->
                Configuration3
        end,
    ClientContext1 = ClientContext0#oidcc_client_context{
        provider_configuration = Configuration4
    },
    Opts1 = Opts0#{profiles := RestProfiles},
    apply_profiles(ClientContext1, Opts1);
apply_profiles(
    #oidcc_client_context{} = ClientContext0,
    #{profiles := [{restrict, RestrictOpts} | RestProfiles]} = Opts0
) when is_map(RestrictOpts) ->
    maybe
        {ok, ClientContext, Opts1} ?= apply_restrictions(ClientContext0, Opts0, RestrictOpts),
        apply_profiles(ClientContext, Opts1#{profiles => RestProfiles})
    end;
apply_profiles(#oidcc_client_context{}, #{profiles := [UnknownProfile | _]}) ->
    {error, {unknown_profile, UnknownProfile}};
apply_profiles(#oidcc_client_context{} = ClientContext, #{profiles := []} = Opts0) ->
    Opts = maps:remove(profiles, Opts0),
    apply_profiles(ClientContext, Opts);
apply_profiles(#oidcc_client_context{} = ClientContext, #{} = Opts) ->
    {ok, ClientContext, Opts}.

enforce_s256_pkce(ClientContext0, Opts0) ->
    #oidcc_client_context{
        provider_configuration =
            ProviderConfiguration0 = #oidcc_provider_configuration{
                code_challenge_methods_supported = CodeChallengeMethodsSupported
            }
    } = ClientContext0,
    ProviderConfiguration = ProviderConfiguration0#oidcc_provider_configuration{
        code_challenge_methods_supported = limit_values([<<"S256">>], CodeChallengeMethodsSupported)
    },
    ClientContext = ClientContext0#oidcc_client_context{
        provider_configuration = ProviderConfiguration
    },
    Opts = Opts0#{require_pkce => true},
    {ClientContext, Opts}.

limit_response_types(Types, ClientContext0) ->
    #oidcc_client_context{provider_configuration = ProviderConfiguration0} = ClientContext0,
    #oidcc_provider_configuration{
        response_types_supported = ResponseTypes
    } = ProviderConfiguration0,
    ProviderConfiguration = ProviderConfiguration0#oidcc_provider_configuration{
        response_types_supported = limit_values(Types, ResponseTypes)
    },
    ClientContext = ClientContext0#oidcc_client_context{
        provider_configuration = ProviderConfiguration
    },
    ClientContext.

limit_response_modes(Modes, ClientContext0) ->
    #oidcc_client_context{provider_configuration = ProviderConfiguration0} = ClientContext0,
    #oidcc_provider_configuration{
        response_modes_supported = ResponseModes
    } = ProviderConfiguration0,
    ProviderConfiguration = ProviderConfiguration0#oidcc_provider_configuration{
        response_modes_supported = limit_values(Modes, ResponseModes)
    },
    ClientContext = ClientContext0#oidcc_client_context{
        provider_configuration = ProviderConfiguration
    },
    ClientContext.

enforce_par(ClientContext0) ->
    #oidcc_client_context{provider_configuration = ProviderConfiguration0} = ClientContext0,
    ProviderConfiguration = ProviderConfiguration0#oidcc_provider_configuration{
        require_pushed_authorization_requests = true
    },
    ClientContext = ClientContext0#oidcc_client_context{
        provider_configuration = ProviderConfiguration
    },
    ClientContext.

enforce_iss_parameter(ClientContext0) ->
    #oidcc_client_context{provider_configuration = ProviderConfiguration0} = ClientContext0,
    ProviderConfiguration = ProviderConfiguration0#oidcc_provider_configuration{
        authorization_response_iss_parameter_supported = true
    },
    ClientContext = ClientContext0#oidcc_client_context{
        provider_configuration = ProviderConfiguration
    },
    ClientContext.

limit_signing_alg_values(AlgSupported, ClientContext0) ->
    #oidcc_client_context{provider_configuration = ProviderConfiguration0} = ClientContext0,
    #oidcc_provider_configuration{
        id_token_signing_alg_values_supported = IdAlg,
        userinfo_signing_alg_values_supported = UserinfoAlg,
        request_object_signing_alg_values_supported = RequestObjectAlg,
        token_endpoint_auth_signing_alg_values_supported = TokenAlg,
        revocation_endpoint_auth_signing_alg_values_supported = RevocationAlg,
        introspection_endpoint_auth_signing_alg_values_supported = IntrospectionAlg,
        authorization_signing_alg_values_supported = AuthorizationAlg,
        dpop_signing_alg_values_supported = DpopAlg
    } = ProviderConfiguration0,
    ProviderConfiguration = ProviderConfiguration0#oidcc_provider_configuration{
        id_token_signing_alg_values_supported = limit_values(AlgSupported, IdAlg),
        userinfo_signing_alg_values_supported = limit_values(AlgSupported, UserinfoAlg),
        request_object_signing_alg_values_supported = limit_values(AlgSupported, RequestObjectAlg),
        token_endpoint_auth_signing_alg_values_supported = limit_values(AlgSupported, TokenAlg),
        revocation_endpoint_auth_signing_alg_values_supported = limit_values(
            AlgSupported, RevocationAlg
        ),
        introspection_endpoint_auth_signing_alg_values_supported = limit_values(
            AlgSupported, IntrospectionAlg
        ),
        authorization_signing_alg_values_supported = limit_values(AlgSupported, AuthorizationAlg),
        dpop_signing_alg_values_supported = limit_values(AlgSupported, DpopAlg)
    },
    ClientContext = ClientContext0#oidcc_client_context{
        provider_configuration = ProviderConfiguration
    },
    ClientContext.

put_tls_defaults(Opts) ->
    RequestOpts0 = maps:get(request_opts, Opts, #{}),
    SslOpts0 = maps:get(ssl, RequestOpts0, []),
    SslOpts1 = SslOpts0 ++ httpc:ssl_verify_host_options(true),
    SslOpts = lists:ukeysort(1, SslOpts1),
    RequestOpts = RequestOpts0#{ssl => SslOpts},
    Opts#{request_opts => RequestOpts}.

limit_tls_ciphers(SupportedCipherStrs, Opts) ->
    RequestOpts0 = maps:get(request_opts, Opts, #{}),
    SslOpts0 = maps:get(ssl, RequestOpts0, []),
    SupportedCiphers = lists:map(fun ssl:str_to_suite/1, SupportedCipherStrs),
    SslOpts1 = [{ciphers, SupportedCiphers} | SslOpts0],
    SslOpts = lists:ukeysort(1, SslOpts1),
    RequestOpts = RequestOpts0#{ssl => SslOpts},
    Opts#{request_opts => RequestOpts}.

%% `maps:fold/3' would apply these in an unspecified order. Restrictions are
%% independent today, but relying on that silently is how a future key that is
%% not independent gets missed, so the order is written down here instead.
-spec apply_restrictions(ClientContext, Opts, restrict_opts()) ->
    {ok, ClientContext, Opts} | {error, error()}
when
    ClientContext :: oidcc_client_context:t(), Opts :: opts().
apply_restrictions(ClientContext, Opts, RestrictOpts) ->
    Known = [
        token_signing_alg_values,
        require_pkce_s256,
        pushed_authorization_requests,
        request_object
    ],
    case maps:keys(maps:without(Known, RestrictOpts)) of
        [] ->
            {Context, NewOpts} = lists:foldl(
                fun(Key, Acc) -> apply_restriction(Key, RestrictOpts, Acc) end,
                {ClientContext, Opts},
                Known
            ),
            {ok, Context, NewOpts};
        [Unknown | _Rest] ->
            {error, {unknown_restriction, Unknown}}
    end.

-spec apply_restriction(Key, restrict_opts(), {ClientContext, Opts}) -> {ClientContext, Opts} when
    Key :: atom(), ClientContext :: oidcc_client_context:t(), Opts :: opts().
apply_restriction(token_signing_alg_values, #{token_signing_alg_values := Algs}, {Context, Opts}) ->
    {limit_token_signing_alg_values(Algs, Context), Opts};
apply_restriction(require_pkce_s256, #{require_pkce_s256 := true}, {Context, Opts}) ->
    enforce_s256_pkce(Context, Opts);
apply_restriction(pushed_authorization_requests, #{pushed_authorization_requests := required}, {
    Context, Opts
}) ->
    {enforce_par(Context), Opts};
apply_restriction(pushed_authorization_requests, #{pushed_authorization_requests := forbidden}, {
    Context, Opts
}) ->
    {forbid_par(Context), Opts};
apply_restriction(request_object, #{request_object := required}, {Context, Opts}) ->
    {enforce_request_object(Context), Opts};
apply_restriction(request_object, #{request_object := forbidden}, {Context, Opts}) ->
    {forbid_request_object(Context), Opts};
apply_restriction(_Key, _RestrictOpts, Acc) ->
    Acc.

%% Deliberately narrower than `limit_signing_alg_values/2', which also covers the
%% client authentication and endpoint auth algorithms. See the `restrict_opts()'
%% documentation for why those are not offered here.
limit_token_signing_alg_values(AlgSupported, ClientContext0) ->
    #oidcc_client_context{provider_configuration = ProviderConfiguration0} = ClientContext0,
    #oidcc_provider_configuration{
        id_token_signing_alg_values_supported = IdAlg,
        userinfo_signing_alg_values_supported = UserinfoAlg,
        authorization_signing_alg_values_supported = AuthorizationAlg,
        dpop_signing_alg_values_supported = DpopAlg
    } = ProviderConfiguration0,
    ProviderConfiguration = ProviderConfiguration0#oidcc_provider_configuration{
        id_token_signing_alg_values_supported = limit_values(AlgSupported, IdAlg),
        userinfo_signing_alg_values_supported = limit_values(AlgSupported, UserinfoAlg),
        authorization_signing_alg_values_supported = limit_values(AlgSupported, AuthorizationAlg),
        dpop_signing_alg_values_supported = limit_values(AlgSupported, DpopAlg)
    },
    ClientContext0#oidcc_client_context{provider_configuration = ProviderConfiguration}.

%% Dropping the endpoint and the mTLS alias as well as the flag, because
%% `oidcc_authorization' pushes whenever an endpoint is present and
%% `mtls_constrain' would otherwise reinstate one from the aliases.
forbid_par(ClientContext0) ->
    #oidcc_client_context{provider_configuration = ProviderConfiguration0} = ClientContext0,
    #oidcc_provider_configuration{mtls_endpoint_aliases = Aliases} = ProviderConfiguration0,
    ProviderConfiguration = ProviderConfiguration0#oidcc_provider_configuration{
        require_pushed_authorization_requests = false,
        pushed_authorization_request_endpoint = undefined,
        mtls_endpoint_aliases = maps:remove(
            <<"pushed_authorization_request_endpoint">>, Aliases
        )
    },
    ClientContext0#oidcc_client_context{provider_configuration = ProviderConfiguration}.

enforce_request_object(ClientContext0) ->
    #oidcc_client_context{provider_configuration = ProviderConfiguration0} = ClientContext0,
    ProviderConfiguration = ProviderConfiguration0#oidcc_provider_configuration{
        request_parameter_supported = true,
        require_signed_request_object = true
    },
    ClientContext0#oidcc_client_context{provider_configuration = ProviderConfiguration}.

forbid_request_object(ClientContext0) ->
    #oidcc_client_context{provider_configuration = ProviderConfiguration0} = ClientContext0,
    ProviderConfiguration = ProviderConfiguration0#oidcc_provider_configuration{
        request_parameter_supported = false,
        require_signed_request_object = false
    },
    ClientContext0#oidcc_client_context{provider_configuration = ProviderConfiguration}.

limit_values(_Limit, undefined) ->
    undefined;
limit_values(Limit, Values) ->
    [V || V <- Values, lists:member(V, Limit)].

map_put_new(Key, Value, Map) ->
    case Map of
        #{Key := _} ->
            Map;
        _ ->
            Map#{Key => Value}
    end.
