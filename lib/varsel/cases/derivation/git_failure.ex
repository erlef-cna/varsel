# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Cases.Derivation.GitFailure do
  @moduledoc """
  Names why a `Varsel.Cases.Derivation.GitBackend` call failed, and says it in
  words for the person who entered the repository URL.
  """

  @type reason ::
          :not_found
          | :credentials_required
          | :forbidden
          | :redirected
          | :host_error
          | {:http_status, pos_integer()}
          | :not_git
          | :protocol_unsupported
          | :unresolvable
          | :private_address
          | :invalid_url
          | {:tls_failed, String.t()}
          | {:connection_failed, String.t()}
          | :resource_limit_exceeded
          | :timeout
          | :too_many_commits
          | :commit_not_found
          | :invalid_sha
          | {:unrecognized, String.t()}

  @detail_limit 200

  @doc "The reason behind an error a git backend returned."
  @spec reason(term()) :: reason()
  def reason({stage, error}) when stage in [:clone_failed, :fetch_failed], do: reason(error)

  # exgit answers discovery with `:discovery_failed` and every later request
  # with `:http_error`.
  def reason({:discovery_failed, status}) when is_integer(status), do: http_reason(status)
  def reason({:http_error, status, _body}) when is_integer(status), do: http_reason(status)

  def reason({:malformed_response, _detail}), do: :not_git
  def reason({:truncated, _detail}), do: :not_git
  def reason(:server_does_not_support_v2), do: :protocol_unsupported

  def reason(%Req.TransportError{reason: {:tls_alert, _alert}} = error), do: {:tls_failed, detail(error)}

  def reason(%Req.TransportError{} = error), do: {:connection_failed, detail(error)}
  def reason(%Req.HTTPError{} = error), do: {:connection_failed, detail(error)}

  def reason(known)
      when known in [
             :unresolvable,
             :private_address,
             :invalid_url,
             :resource_limit_exceeded,
             :timeout,
             :too_many_commits,
             :commit_not_found,
             :invalid_sha
           ], do: known

  def reason(other), do: {:unrecognized, detail(other)}

  @doc "What to tell the user about an error a git backend returned."
  @spec message(term()) :: String.t()
  def message(error), do: error |> reason() |> describe()

  defp http_reason(404), do: :not_found
  defp http_reason(401), do: :credentials_required
  defp http_reason(403), do: :forbidden
  defp http_reason(status) when status in 300..399, do: :redirected
  defp http_reason(status) when status in 500..599, do: :host_error
  defp http_reason(status), do: {:http_status, status}

  defp describe(:not_found), do: "the repository was not found at this URL (HTTP 404)"

  # A host such as GitHub asks for credentials for a repository that does not
  # exist too, so a 401 cannot tell the two cases apart.
  defp describe(:credentials_required),
    do: "the host asks for credentials (HTTP 401): the repository is not public, or it does not exist at this URL"

  defp describe(:forbidden), do: "the host refuses access to the repository (HTTP 403)"

  defp describe(:redirected),
    do: "the URL redirects to another address, and redirects are not followed. Enter the URL the repository has now"

  defp describe(:host_error), do: "the repository host had an error (HTTP 5xx). Try again later"
  defp describe({:http_status, status}), do: "the repository host answered HTTP #{status}"
  defp describe(:not_git), do: "the URL does not serve a git repository"

  defp describe(:protocol_unsupported),
    do: "the host does not offer git protocol version 2, which reading the repository needs"

  defp describe(:unresolvable), do: "the host name of the repository URL does not resolve"

  defp describe(:private_address), do: "the host of the repository URL resolves to a non-public address"

  defp describe(:invalid_url), do: "the repository URL is not an http(s) URL with a host"

  defp describe({:tls_failed, detail}), do: "the TLS connection to the repository host failed: #{detail}"

  defp describe({:connection_failed, detail}), do: "could not connect to the repository host: #{detail}"

  defp describe(:resource_limit_exceeded),
    do: "reading the repository went over the time or memory limit. The repository may be too large"

  defp describe(:timeout), do: "the repository is still being read for another request. Try again in a few minutes"

  defp describe(:too_many_commits), do: "the repository has more commits than the limit allows"
  defp describe(:commit_not_found), do: "the commit does not exist in the repository"
  defp describe(:invalid_sha), do: "the commit SHA is not a full hexadecimal SHA"
  defp describe({:unrecognized, detail}), do: "the repository could not be read: #{detail}"

  defp detail(%{__exception__: true} = error), do: error |> Exception.message() |> bound()
  defp detail(other), do: other |> inspect(limit: 10, printable_limit: @detail_limit) |> bound()

  defp bound(text) do
    if String.length(text) > @detail_limit,
      do: String.slice(text, 0, @detail_limit) <> "…",
      else: text
  end
end
