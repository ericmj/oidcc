# SPDX-FileCopyrightText: 2023 Erlang Ecosystem Foundation
# SPDX-License-Identifier: Apache-2.0

defmodule Oidcc.Logout do
  @moduledoc """
  Logout from the OpenID Provider
  """
  @moduledoc since: "3.0.0"

  alias Oidcc.ClientContext
  alias Oidcc.Token

  @doc """
  Initiate URI for Relaying Party initiated Logout

  See https://openid.net/specs/openid-connect-rpinitiated-1_0.html#RPLogout

  For a high level interface using `Oidcc.ProviderConfiguration.Worker`
  see `Oidcc.initiate_logout_url/4`.

  ## Examples

      iex> {:ok, pid} =
      ...>   Oidcc.ProviderConfiguration.Worker.start_link(%{
      ...>     issuer: "https://erlef-test-w4a8z2.zitadel.cloud"
      ...>   })
      ...>
      ...> {:ok, client_context} =
      ...>   Oidcc.ClientContext.from_configuration_worker(
      ...>     pid,
      ...>     "client_id",
      ...>     :unauthenticated
      ...>   )
      ...>
      ...> # Get `token` from `Oidcc.retrieve_token/5`
      ...> token = "token"
      ...>
      ...> {:ok, _redirect_uri} =
      ...>   Oidcc.Logout.initiate_url(
      ...>     token,
      ...>     client_context,
      ...>     %{post_logout_redirect_uri: "https://my.server/return"}
      ...>   )
  """
  @doc since: "3.0.0"
  @spec initiate_url(
          token :: id_token | Token.t() | :undefined,
          client_context :: ClientContext.t(),
          opts :: :oidcc_logout.initiate_url_opts()
        ) ::
          {:ok, :uri_string.uri_string()}
          | {:error, :oidcc_logout.error()}
        when id_token: String.t()
  def initiate_url(token, client_context, opts \\ %{}) do
    client_context = ClientContext.struct_to_record(client_context)

    token =
      case token do
        token when is_binary(token) -> token
        %Token{} = token -> Token.struct_to_record(token)
      end

    :oidcc_logout.initiate_url(token, client_context, opts)
  end

  @doc """
  Validate a Back-Channel Logout Token

  See https://openid.net/specs/openid-connect-backchannel-1_0.html#Validation.

  The token must be signed. The signature, `iss`, `aud` and `exp` are validated
  the way an ID Token's are, using the provider's ID Token signing and
  encryption algorithms; `iat` is required to be present but its value is not
  checked for freshness. On top of that, `jti` is required, `events` must carry
  the back-channel logout member, at least one of `sub` and `sid` must be
  present, and `nonce` must not be.

  The optional checks in section 2.6 are the Relying Party's, because they need
  session state the library does not hold: that no logout token with the same
  `jti` was recently accepted, and that `iss` and any `sub` or `sid` match a
  session this client actually has. Do them against the returned claims.

  ## Examples

      iex> {:ok, pid} =
      ...>   Oidcc.ProviderConfiguration.Worker.start_link(%{
      ...>     issuer: "https://erlef-test-w4a8z2.zitadel.cloud"
      ...>   })
      ...>
      ...> {:ok, client_context} =
      ...>   Oidcc.ClientContext.from_configuration_worker(
      ...>     pid,
      ...>     "client_id",
      ...>     :unauthenticated
      ...>   )
      ...>
      ...> # Get `logout_token` from the back-channel logout request body
      ...> logout_token = "logout_token"
      ...>
      ...> {:error, _reason} =
      ...>   Oidcc.Logout.validate_logout_token(logout_token, client_context, %{})

  """
  @doc since: "3.9.0"
  @spec validate_logout_token(
          logout_token :: String.t(),
          client_context :: ClientContext.t(),
          opts :: :oidcc_logout.validate_logout_token_opts()
        ) ::
          {:ok, :oidcc_jwt_util.claims()}
          | {:error, :oidcc_logout.error()}
  def validate_logout_token(logout_token, client_context, opts \\ %{}) do
    :oidcc_logout.validate_logout_token(
      logout_token,
      ClientContext.struct_to_record(client_context),
      opts
    )
  end
end
