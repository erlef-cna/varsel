# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Cases.Derivation.GitFailureTest do
  use ExUnit.Case, async: true

  alias Varsel.Cases.Derivation.GitFailure

  # The error terms are the ones `Exgit.Transport.HTTP` answers with: discovery
  # gives `{:discovery_failed, status}`, a later request `{:http_error, status,
  # body}`. `GitRepo.Server` puts the stage around them.
  describe "an HTTP answer of the repository host" do
    test "404 says the repository was not found" do
      error = {:clone_failed, {:http_error, 404, "Not Found"}}

      assert GitFailure.reason(error) == :not_found
      assert GitFailure.message(error) == "the repository was not found at this URL (HTTP 404)"
    end

    test "401 says the host asks for credentials" do
      error = {:clone_failed, {:http_error, 401, "Repository not found."}}

      assert GitFailure.reason(error) == :credentials_required

      assert GitFailure.message(error) ==
               "the host asks for credentials (HTTP 401): the repository is not public, " <>
                 "or it does not exist at this URL"
    end

    test "403 says the host refuses access" do
      error = {:fetch_failed, {:http_error, 403, "Forbidden"}}

      assert GitFailure.reason(error) == :forbidden
      assert GitFailure.message(error) == "the host refuses access to the repository (HTTP 403)"
    end

    test "5xx says the host had an error" do
      for error <- [
            {:clone_failed, {:http_error, 502, ""}},
            {:clone_failed, {:discovery_failed, 503}}
          ] do
        assert GitFailure.reason(error) == :host_error

        assert GitFailure.message(error) ==
                 "the repository host had an error (HTTP 5xx). Try again later"
      end
    end

    test "a redirect says the URL moved" do
      error = {:clone_failed, {:http_error, 302, ""}}

      assert GitFailure.reason(error) == :redirected

      assert GitFailure.message(error) ==
               "the URL redirects to another address, and redirects are not followed. " <>
                 "Enter the URL the repository has now"
    end

    test "another status is named" do
      error = {:clone_failed, {:http_error, 429, ""}}

      assert GitFailure.reason(error) == {:http_status, 429}
      assert GitFailure.message(error) == "the repository host answered HTTP 429"
    end
  end

  describe "an answer that is not git" do
    test "a body that is no pkt-line stream says the URL serves no repository" do
      for detail <- [:invalid_length, {:truncated, 12}] do
        error = {:clone_failed, {:malformed_response, detail}}

        assert GitFailure.reason(error) == :not_git
        assert GitFailure.message(error) == "the URL does not serve a git repository"
      end
    end

    test "a stream that ends early says the same" do
      assert GitFailure.reason({:fetch_failed, {:truncated, 4}}) == :not_git
    end

    test "a host without protocol version 2 is named" do
      error = {:clone_failed, :server_does_not_support_v2}

      assert GitFailure.reason(error) == :protocol_unsupported

      assert GitFailure.message(error) ==
               "the host does not offer git protocol version 2, which reading the repository needs"
    end
  end

  describe "a host that is not reached" do
    test "a name that does not resolve" do
      assert GitFailure.message({:clone_failed, :unresolvable}) ==
               "the host name of the repository URL does not resolve"
    end

    test "a name that resolves to a non-public address" do
      assert GitFailure.message({:clone_failed, :private_address}) ==
               "the host of the repository URL resolves to a non-public address"
    end

    test "a refused connection" do
      error = {:clone_failed, %Req.TransportError{reason: :econnrefused}}

      assert GitFailure.reason(error) == {:connection_failed, "connection refused"}

      assert GitFailure.message(error) ==
               "could not connect to the repository host: connection refused"
    end

    test "a failed TLS handshake" do
      error =
        {:clone_failed, %Req.TransportError{reason: {:tls_alert, {:handshake_failure, ~c"no certificate"}}}}

      assert {:tls_failed, detail} = GitFailure.reason(error)

      assert GitFailure.message(error) ==
               "the TLS connection to the repository host failed: #{detail}"
    end
  end

  describe "a bound of ours" do
    test "the work timeout and the memory limit" do
      assert GitFailure.message(:resource_limit_exceeded) ==
               "reading the repository went over the time or memory limit. The repository may be too large"
    end

    test "a caller that waited too long" do
      assert GitFailure.message(:timeout) ==
               "the repository is still being read for another request. Try again in a few minutes"
    end

    test "the commit cap" do
      assert GitFailure.message(:too_many_commits) ==
               "the repository has more commits than the limit allows"
    end
  end

  test "anything else keeps a bounded description" do
    error = {:fetch_failed, {:filter_unsupported, List.duplicate("capability", 500)}}

    assert {:unrecognized, detail} = GitFailure.reason(error)
    assert String.length(detail) <= 201
    assert GitFailure.message(error) == "the repository could not be read: #{detail}"
  end
end
