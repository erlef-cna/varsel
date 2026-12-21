# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Service do
  @moduledoc """
  The actor an internal system runs as.

  A system is an identity like any other, so it is passed to actions as one
  and checked by policies the way a user is. Each system's actor is built
  only by the subsystem it names, so holding it means that subsystem is the
  caller.

  It carries a `role` because the role checks written for users are not
  total: `actor_attribute_equals` raises on an actor it cannot `Map.fetch`,
  so an actor without one would break every policy that shares a block with
  a role check. `:system` matches none of them.
  """

  @enforce_keys [:system]
  defstruct [:system, role: :system]

  @typedoc """
  Which sending system the actor stands for. Policies authorize on it with
  `actor_attribute_equals(:system, ...)`.
  """
  @type system() ::
          system_case_roles()
          | system_github_comment_sync()
          | system_github_manual()
          | system_github_public_read()
          | system_hexpm_intake()
          | system_identity_claim()
          | system_release_console()

  @typedoc """
  Reads the global role of a user being assigned to a case, for
  `Varsel.Cases.CaseAssignment` to make a POC or supporter a coordinator
  rather than an observer. It reads nothing else.
  """
  @type system_case_roles() :: :case_roles

  @typedoc """
  The comment poll of `Varsel.Cases.GitHubAdvisoryLink`. It reads the
  comments on a linked advisory with the App's installation token and records
  the ones the case does not hold.
  """
  @type system_github_comment_sync() :: :github_comment_sync

  @typedoc """
  The `/api/github/manual` routes of `VarselWeb.GitHubManualController`. It
  finds a `Varsel.Cases.GitHubManualRequest` by its id, before the request's
  one-time token decides the step.
  """
  @type system_github_manual() :: :github_manual

  @typedoc """
  Finds the GitHub App's installation on the home organization and mints its
  token, for `Varsel.GitHub.Installation`'s `:public_read_token`, which
  anyone may call.
  """
  @type system_github_public_read() :: :github_public_read

  @typedoc """
  hex.pm's package-report intake, verified by `VarselWeb.Plugs.HexServiceAuth`.
  """
  @type system_hexpm_intake() :: :hexpm_intake

  @typedoc """
  Looks a provider handle up to find the account already holding it: for a
  participant an intake named, for the reporter of a forwarded report, and
  when someone is granted case access or credited.
  """
  @type system_identity_claim() :: :identity_claim

  @typedoc """
  Release tasks in `Varsel.Release`. What authorizes them is shell access to
  a fully configured server: someone who has that can already reach the
  database directly.
  """
  @type system_release_console() :: :release_console

  @type t() :: %__MODULE__{system: system(), role: :system}

  @doc "The actor that reads the global role of a user being assigned to a case."
  @spec case_roles() :: t()
  def case_roles, do: %__MODULE__{system: :case_roles}

  @doc "The actor the GitHub advisory comment poll runs as."
  @spec github_comment_sync() :: t()
  def github_comment_sync, do: %__MODULE__{system: :github_comment_sync}

  @doc "The actor that finds a manual GitHub request for its command's two steps."
  @spec github_manual() :: t()
  def github_manual, do: %__MODULE__{system: :github_manual}

  @doc "The actor that resolves and mints the home organization's installation token."
  @spec github_public_read() :: t()
  def github_public_read, do: %__MODULE__{system: :github_public_read}

  @doc "The actor for a verified hex.pm submission."
  @spec hexpm_intake() :: t()
  def hexpm_intake, do: %__MODULE__{system: :hexpm_intake}

  @doc "The actor the sign-in identity claim runs as."
  @spec identity_claim() :: t()
  def identity_claim, do: %__MODULE__{system: :identity_claim}

  @doc "The actor a release task runs as."
  @spec release_console() :: t()
  def release_console, do: %__MODULE__{system: :release_console}
end
