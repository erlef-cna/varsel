# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Cases.GitHubAdvisory.RefusalTest do
  use ExUnit.Case, async: true

  alias Varsel.Cases.GitHubAdvisory.Refusal

  @not_found "was refused: GitHub shows you no such advisory"
  @attempt [by: :user, to: "update the advisory", on: "acme/acme_lib"]

  test "an advisory or repository GitHub does not show the caller is stated in the action's terms" do
    assert Refusal.message(:not_found, @not_found, @attempt) == @not_found
  end

  test "a token GitHub no longer accepts asks for a new sign-in" do
    assert Refusal.message({:error, :unauthorized}, @not_found, @attempt) ==
             "needs you to sign in with GitHub again"
  end

  test "a 403 names the person's account, the attempt and the repository" do
    assert Refusal.message(
             {:error, {:http, 403, %{"message" => "Resource not accessible by integration"}}},
             @not_found,
             @attempt
           ) ==
             "was refused: your GitHub account does not have permission to update the advisory on " <>
               "acme/acme_lib (GitHub: Resource not accessible by integration)"
  end

  test "a 403 to the installation token names the App" do
    assert Refusal.message(
             {:error, {:http, 403, "<html>Forbidden</html>"}},
             @not_found,
             Keyword.put(@attempt, :by, :installation)
           ) ==
             "was refused: the EEF CNA app does not have permission to update the advisory on acme/acme_lib"
  end

  test "a used-up rate limit is no missing permission" do
    assert Refusal.message({:error, :rate_limited}, @not_found, @attempt) ==
             "was refused: the GitHub rate limit of your GitHub account is used up. Try again later"
  end

  test "a 422 carries what GitHub says to fix" do
    body = %{
      "message" => "Validation Failed",
      "errors" => [
        %{"resource" => "RepositoryAdvisory", "field" => "summary", "code" => "missing_field"},
        %{"message" => "The advisory is already published"},
        "cvss_vector_string is invalid"
      ]
    }

    assert Refusal.message({:error, {:http, 422, body}}, @not_found, @attempt) ==
             "was refused by GitHub: Validation Failed. summary: missing_field. " <>
               "The advisory is already published. cvss_vector_string is invalid"
  end

  test "what GitHub says is bounded" do
    body = %{"message" => String.duplicate("a", 1000)}

    message = Refusal.message({:error, {:http, 422, body}}, @not_found, @attempt)

    assert String.length(message) < 350
  end

  test "a refusal without a JSON message names the status" do
    assert Refusal.message({:error, {:http, 409, "<html>Conflict</html>"}}, @not_found, @attempt) ==
             "was refused by GitHub (HTTP 409)"
  end

  test "an error at GitHub is stated as such" do
    assert Refusal.message(
             {:error, {:http, 503, "<html>Unavailable</html>"}},
             @not_found,
             @attempt
           ) ==
             "failed: GitHub had an error (HTTP 503). Try again later"
  end

  test "a GitHub that cannot be reached is stated as such" do
    assert Refusal.message(
             {:error, %Req.TransportError{reason: :econnrefused}},
             @not_found,
             @attempt
           ) ==
             "could not reach GitHub"
  end
end
