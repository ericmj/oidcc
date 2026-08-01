# SPDX-FileCopyrightText: 2023 Erlang Ecosystem Foundation
# SPDX-License-Identifier: Apache-2.0

defmodule Oidcc.LogoutTest do
  use ExUnit.Case, async: true

  alias Oidcc.Logout
  alias Oidcc.Token

  doctest Logout

  describe inspect(&Logout.create_redirect_url/3) do
    test "works with token string" do
      pid =
        start_supervised!(
          {Oidcc.ProviderConfiguration.Worker,
           %{issuer: "https://erlef-test-w4a8z2.zitadel.cloud"}}
        )

      {:ok, client_context} =
        Oidcc.ClientContext.from_configuration_worker(
          pid,
          "client_id",
          :unauthenticated
        )

      assert {:ok, _redirect_uri} =
               Logout.initiate_url(
                 "token",
                 client_context,
                 %{post_logout_redirect_uri: "https://my.server/return"}
               )
    end

    test "works with token struct" do
      pid =
        start_supervised!(
          {Oidcc.ProviderConfiguration.Worker,
           %{issuer: "https://erlef-test-w4a8z2.zitadel.cloud"}}
        )

      {:ok, client_context} =
        Oidcc.ClientContext.from_configuration_worker(
          pid,
          "client_id",
          :unauthenticated
        )

      token = %Token{
        id: %Token.Id{
          token: "token",
          claims: %{}
        },
        access: %Token.Access{token: "access_token", expires: :undefined},
        refresh: %Token.Refresh{token: "refresh_token"},
        scope: ["profile", "openid"]
      }

      assert {:ok, _redirect_uri} =
               Logout.initiate_url(
                 token,
                 client_context,
                 %{post_logout_redirect_uri: "https://my.server/return"}
               )
    end
  end

  describe inspect(&Logout.validate_logout_token/3) do
    test "works" do
      {client_context, sign_token, claims} = logout_token_fixture()

      assert {:ok, %{"sub" => "sub"}} =
               Logout.validate_logout_token(sign_token.(claims), client_context, %{})
    end

    test "rejects a token without sub or sid" do
      {client_context, sign_token, claims} = logout_token_fixture()

      assert {:error, :sub_or_sid_required} =
               Logout.validate_logout_token(
                 sign_token.(Map.delete(claims, "sub")),
                 client_context,
                 %{}
               )
    end

    test "rejects a token carrying a nonce" do
      {client_context, sign_token, claims} = logout_token_fixture()

      assert {:error, :nonce_prohibited} =
               Logout.validate_logout_token(
                 sign_token.(Map.put(claims, "nonce", "nonce")),
                 client_context,
                 %{}
               )
    end
  end

  defp logout_token_fixture do
    {:ok, configuration} =
      :oidcc
      |> Application.app_dir("priv/test/fixtures/example-metadata.json")
      |> File.read!()
      |> JOSE.decode()
      |> Oidcc.ProviderConfiguration.decode_configuration()

    jwk = :oidcc |> Application.app_dir("priv/test/fixtures/jwk.pem") |> JOSE.JWK.from_pem_file()

    client_context =
      Oidcc.ClientContext.from_manual(configuration, jwk, "client_id", "client_secret")

    claims = %{
      "iss" => configuration.issuer,
      "sub" => "sub",
      "aud" => "client_id",
      "iat" => System.system_time(:second),
      "exp" => System.system_time(:second) + 10,
      "jti" => "jti",
      "events" => %{"http://schemas.openid.net/event/backchannel-logout" => %{}}
    }

    sign_token = fn token_claims ->
      {_jws, token} =
        jwk
        |> JOSE.JWT.sign(%{"alg" => "RS256"}, JOSE.JWT.from(token_claims))
        |> JOSE.JWS.compact()

      token
    end

    {client_context, sign_token, claims}
  end
end
