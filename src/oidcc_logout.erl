%% SPDX-FileCopyrightText: 2023 Erlang Ecosystem Foundation
%% SPDX-License-Identifier: Apache-2.0

-module(oidcc_logout).

-feature(maybe_expr, enable).

-moduledoc "Logout from the OpenID Provider.".
-moduledoc #{since => <<"3.0.0">>}.

-include("oidcc_client_context.hrl").
-include("oidcc_provider_configuration.hrl").
-include("oidcc_token.hrl").

-export([initiate_url/3]).
-export([validate_logout_token/3]).

-export_type([error/0]).
-export_type([initiate_url_opts/0]).
-export_type([validate_logout_token_opts/0]).

-doc #{since => <<"3.0.0">>}.
-type error() ::
    end_session_endpoint_not_supported
    | {missing_claim, Claim :: binary(), Claims :: oidcc_jwt_util:claims()}
    | {invalid_claim, Claim :: binary(), Claims :: oidcc_jwt_util:claims()}
    | sub_or_sid_required
    | nonce_prohibited
    | {invalid_typ, Typ :: binary()}
    | oidcc_token:error().

-doc """
Configure logout token validation.

## Parameters

* `refresh_jwks` - How to handle tokens with an unknown `kid`.
  See `t:oidcc_jwt_util:refresh_jwks_for_unknown_kid_fun/0`.
* `trusted_audiences` - if present, a list of additional audience values to
  accept. Defaults to `any` which allows any additional values.
""".
-doc #{since => <<"3.9.0">>}.
-type validate_logout_token_opts() :: #{
    refresh_jwks => oidcc_jwt_util:refresh_jwks_for_unknown_kid_fun(),
    trusted_audiences => [binary()] | any
}.

-define(BACKCHANNEL_LOGOUT_EVENT, <<"http://schemas.openid.net/event/backchannel-logout">>).

-doc """
Configure Relaying Party initiated Logout URI.

See https://openid.net/specs/openid-connect-rpinitiated-1_0.html#RPLogout.

## Parameters

* `logout_hint` - logout_hint to pass to the provider
* `post_logout_redirect_uri` - Post Logout Redirect URI to pass to the provider
* `state` - state to pass to the provider
* `ui_locales` - UI locales to pass to the provider
* `extra_query_params` - extra query params to add to the URI
""".
-doc #{since => <<"3.0.0">>}.
-type initiate_url_opts() :: #{
    logout_hint => binary(),
    post_logout_redirect_uri => uri_string:uri_string(),
    state => binary(),
    ui_locales => binary(),
    extra_query_params => oidcc_http_util:query_params()
}.

-doc """
Initiate URI for Relaying Party initiated Logout.

See https://openid.net/specs/openid-connect-rpinitiated-1_0.html#RPLogout.

For a high level interface using `m:oidcc_provider_configuration_worker`
see `oidcc:initiate_logout_url/4`.

## Examples

```erlang
{ok, ClientContext} = oidcc_client_context:from_configuration_worker(
  provider_name,
  <<"client_id">>,
  unauthenticated
),

%% Get `Token` from `oidcc_token`

{ok, RedirectUri} =
  oidcc_logout:initiate_url(
    Token,
    ClientContext,
    #{post_logout_redirect_uri: <<"https://my.server/return">}
),

%% RedirectUri = https://my.provider/logout?id_token_hint=IDToken&client_id=ClientId&post_logout_redirect_uri=https%3A%2F%2Fmy.server%2Freturn
```
""".
-doc #{since => <<"3.0.0">>}.
-spec initiate_url(Token, ClientContext, Opts) ->
    {ok, uri_string:uri_string()} | {error, error()}
when
    Token :: IdToken | oidcc_token:t() | undefined,
    IdToken :: binary(),
    ClientContext :: oidcc_client_context:t(),
    Opts :: initiate_url_opts().
initiate_url(#oidcc_token{id = #oidcc_token_id{token = IdToken}}, ClientContext, Opts) ->
    initiate_url(IdToken, ClientContext, Opts);
initiate_url(IdToken, ClientContext, Opts) ->
    #oidcc_client_context{
        provider_configuration = Configuration,
        client_id = ClientId
    } = ClientContext,
    #oidcc_provider_configuration{end_session_endpoint = EndSessionEndpoint} =
        Configuration,

    QueryParams0 = [
        {"id_token_hint", IdToken},
        {"logout_hint", maps:get(logout_hint, Opts, undefined)},
        {"client_id", ClientId},
        {"post_logout_redirect_uri", maps:get(post_logout_redirect_uri, Opts, undefined)},
        {"state", maps:get(state, Opts, undefined)},
        {"ui_locales", maps:get(ui_locales, Opts, undefined)}
        | maps:get(extra_query_params, Opts, [])
    ],
    QueryParams1 = lists:filter(
        fun
            ({_Name, undefined}) -> false;
            ({_Name, _Value}) -> true
        end,
        QueryParams0
    ),

    case EndSessionEndpoint of
        undefined ->
            {error, end_session_endpoint_not_supported};
        Uri0 ->
            UriMap0 = uri_string:parse(Uri0),
            QueryString0 = maps:get(query, UriMap0, <<"">>),
            QueryParams = uri_string:dissect_query(QueryString0) ++ QueryParams1,
            QueryString = uri_string:compose_query(QueryParams),
            UriMap = maps:put(query, QueryString, UriMap0),
            Uri = uri_string:recompose(UriMap),
            {ok, Uri}
    end.

-doc """
Validate a Back-Channel Logout Token.

See https://openid.net/specs/openid-connect-backchannel-1_0.html#Validation.

The signature, `iss`, `aud`, `exp` and `iat` are validated the same way an ID
Token is, using the provider's ID Token signing and encryption algorithms. On
top of that, `jti` is required, `events` must carry the back-channel logout
member, at least one of `sub` and `sid` must be present, and `nonce` must not
be.

Two of the optional checks in section 2.6 are the Relying Party's, because they
need session state the library does not hold: that no logout token with the same
`jti` was recently accepted, and that `iss` and `sid` match a session this client
actually has. Do both against the returned claims.

## Examples

```erlang
{ok, ClientContext} = oidcc_client_context:from_manual(
  Configuration,
  Jwks,
  <<"client_id">>,
  <<"client_secret">>
),

{ok, #{<<"sid">> := SessionId}} =
  oidcc_logout:validate_logout_token(LogoutToken, ClientContext, #{}).
```
""".
-doc #{since => <<"3.9.0">>}.
-spec validate_logout_token(LogoutToken, ClientContext, Opts) ->
    {ok, Claims} | {error, error()}
when
    LogoutToken :: binary(),
    ClientContext :: oidcc_client_context:t(),
    Opts :: validate_logout_token_opts(),
    Claims :: oidcc_jwt_util:claims().
validate_logout_token(LogoutToken, ClientContext, Opts) ->
    #oidcc_client_context{provider_configuration = Configuration} = ClientContext,
    #oidcc_provider_configuration{
        id_token_signing_alg_values_supported = SigningAlgs,
        id_token_encryption_alg_values_supported = EncryptionAlgs,
        id_token_encryption_enc_values_supported = EncryptionEncs
    } = Configuration,

    ValidateOpts = maps:merge(Opts, #{
        signing_algs => SigningAlgs,
        encryption_algs => EncryptionAlgs,
        encryption_encs => EncryptionEncs,
        %% A logout token has no `sub' when it identifies the session by `sid',
        %% so the ID Token set does not apply.
        required_claims => [<<"iss">>, <<"aud">>, <<"exp">>, <<"iat">>, <<"jti">>]
    }),

    maybe
        {ok, Claims} ?= oidcc_token:validate_jwt(LogoutToken, ClientContext, ValidateOpts),
        ok ?= verify_typ_header(LogoutToken),
        ok ?= verify_events_claim(Claims),
        ok ?= verify_subject_claims(Claims),
        ok ?= verify_nonce_prohibited(Claims),
        {ok, Claims}
    end.

%% Section 2.4 recommends typing a logout token as `logout+jwt'. Section 2.6
%% does not make checking it a validation step, and the generic `JWT' type of
%% RFC 7519 is what most signers emit, so both are accepted along with an absent
%% header. A token announcing some other type, `at+jwt' say, is a different kind
%% of token and is rejected. The header is covered by the signature, which has
%% been verified by the time this runs. An encrypted token hides the inner
%% header, so it is skipped there.
-spec verify_typ_header(LogoutToken :: binary()) -> ok | {error, error()}.
verify_typ_header(LogoutToken) ->
    case binary:split(iolist_to_binary(LogoutToken), <<".">>, [global]) of
        [Protected, _Payload, _Signature] ->
            case protected_typ(Protected) of
                undefined -> ok;
                <<"jwt">> -> ok;
                <<"application/jwt">> -> ok;
                <<"logout+jwt">> -> ok;
                <<"application/logout+jwt">> -> ok;
                Typ -> {error, {invalid_typ, Typ}}
            end;
        _Encrypted ->
            ok
    end.

-spec protected_typ(Protected :: binary()) -> binary() | undefined.
protected_typ(Protected) ->
    try json:decode(base64:decode(Protected, #{mode => urlsafe, padding => false})) of
        #{<<"typ">> := Typ} when is_binary(Typ) -> string:lowercase(Typ);
        #{} -> undefined
    catch
        _:_ -> undefined
    end.

-spec verify_events_claim(Claims :: oidcc_jwt_util:claims()) -> ok | {error, error()}.
verify_events_claim(#{<<"events">> := #{?BACKCHANNEL_LOGOUT_EVENT := _Member}}) ->
    ok;
verify_events_claim(#{<<"events">> := _Events} = Claims) ->
    {error, {invalid_claim, <<"events">>, Claims}};
verify_events_claim(Claims) ->
    {error, {missing_claim, <<"events">>, Claims}}.

-spec verify_subject_claims(Claims :: oidcc_jwt_util:claims()) -> ok | {error, error()}.
verify_subject_claims(#{<<"sub">> := _Sub}) ->
    ok;
verify_subject_claims(#{<<"sid">> := _Sid}) ->
    ok;
verify_subject_claims(_Claims) ->
    {error, sub_or_sid_required}.

-spec verify_nonce_prohibited(Claims :: oidcc_jwt_util:claims()) -> ok | {error, error()}.
verify_nonce_prohibited(#{<<"nonce">> := _Nonce}) ->
    {error, nonce_prohibited};
verify_nonce_prohibited(_Claims) ->
    ok.
