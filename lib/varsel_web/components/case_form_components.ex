# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule VarselWeb.CaseFormComponents do
  @moduledoc """
  The fields for each of a case's child rows — an affected package and its
  presets, a distribution channel, a version boundary, a reference, a credit,
  a CWE or CAPEC classification.

  Each takes an `AshPhoenix.Form` over its own resource and nothing else, so
  the page wraps them in whatever submits: the shared modal for most, the
  package's own card for the fields it edits in place.
  """
  use Phoenix.Component

  import VarselWeb.CoreComponents
  import VarselWeb.DisclosureComponents

  alias Phoenix.HTML.FormField
  alias Varsel.Cases.AffectedPackage.Preset
  alias Varsel.Cases.Case.Tlp
  alias Varsel.Cases.Case.Tlp.Label
  alias Varsel.Cases.CaseCredit
  alias Varsel.Cases.CaseReference
  alias Varsel.Cases.PackageChannel
  alias Varsel.Cases.VersionEvent

  @doc """
  Renders the line every child form grows while suggesting: why the change is
  being proposed, carried onto the suggestion for whoever reviews it.
  """
  attr :propose?, :boolean, required: true

  def propose_form_fields(assigns) do
    ~H"""
    <input
      :if={@propose?}
      type="text"
      name="reasoning"
      placeholder="Reasoning (attached to the suggestion, optional)"
      class="input input-bordered input-sm w-full mt-2"
    />
    """
  end

  @doc """
  Renders the form for an affected package: who ships it, where it lives,
  and which of its files carry the vulnerability.
  """
  attr :form, :any, required: true, doc: "an AshPhoenix.Form over the resource"
  attr :propose?, :boolean, default: false, doc: "commit as a suggestion rather than a change"

  attr :repo_url_locked?, :boolean,
    default: false,
    doc: "the repository URL changes only by a proposal, so the field is read-only"

  attr :rest, :global, include: ~w(id), doc: "the form element's id and phx- bindings"
  slot :actions, doc: "the row that submits or abandons the form"

  def affected_package_form(assigns) do
    ~H"""
    <.form for={@form} {@rest}>
      <div class="grid sm:grid-cols-2 gap-x-4">
        <.input field={@form[:vendor]} type="text">
          <:label>Vendor</:label>
        </.input>
        <.input field={@form[:product]} type="text">
          <:label>Product</:label>
        </.input>
      </div>
      <.input
        field={@form[:repo_url]}
        type="text"
        placeholder="https://github.com/owner/repo"
        disabled={@repo_url_locked?}
      >
        <:label>Repository URL (empty for services)</:label>
        <:description :if={!@repo_url_locked?}>
          Gets its own distribution channel, so the source is published alongside
          the registries.
        </:description>
        <:description :if={@repo_url_locked?}>
          The CNA clones this repository, so a Point of Contact or supporter sets it.
          Switch to suggesting to propose a different URL.
        </:description>
      </.input>
      <.program_files_field form={@form} />
      <.input
        field={@form[:cpe]}
        type="text"
        placeholder="derived from vendor/product when empty"
        class="w-full input font-mono"
      >
        <:label>CPE 2.3 (optional override)</:label>
      </.input>
      <.input field={@form[:allow_unreleased_fix]} type="checkbox">
        <:label>Allow publishing while a fix has no containing release</:label>
      </.input>
      <.input field={@form[:allow_unreleased_intro]} type="checkbox">
        <:label>Allow publishing while the introducing commit has no containing release</:label>
      </.input>
      <.input field={@form[:repo_unreachable]} type="checkbox">
        <:label>Repository is no longer reachable</:label>
        <:description>
          For a repository that was deleted or taken private. Versions derive from
          the boundary facts that name a version, and the commit links the record
          derives are tagged as broken.
        </:description>
      </.input>
      <.input field={@form[:include_prereleases]} type="checkbox">
        <:label>Include pre-release versions (rc/alpha/beta) in the affected ranges</:label>
      </.input>
      <.input
        field={@form[:default_status]}
        type="select"
        options={[
          {"Unaffected (known safe)", :unaffected},
          {"Unknown (not derivable or audited)", :unknown},
          {"Affected (only the fixed versions are safe)", :affected}
        ]}
      >
        <:label>Versions outside the derived ranges</:label>
        <:description>
          Unknown claims nothing about versions predating the introducing commit:
          history the repository does not capture, or code never audited that far back.
          Affected inverts the record, listing only the versions carrying the fix.
        </:description>
      </.input>
      <.propose_form_fields propose?={@propose?} />
      {render_slot(@actions)}
    </.form>
    """
  end

  # The preset forms: vendor/product/repo/CPE and channels are prefilled;
  # only the boundary facts and content lists remain.
  @doc """
  Renders the form for a package added from a preset — Erlang/OTP, Elixir or
  Gleam. Vendor, product, repository and channels come with the preset, so only
  the boundary facts and the affected files are asked for.
  """
  attr :form, :any, required: true, doc: "an AshPhoenix.Form over the resource"
  attr :propose?, :boolean, default: false, doc: "commit as a suggestion rather than a change"
  attr :preset, :atom, required: true, values: [:otp, :elixir, :gleam]
  attr :rest, :global, include: ~w(id), doc: "the form element's id and phx- bindings"
  slot :actions, doc: "the row that submits or abandons the form"

  def preset_package_form(assigns) do
    assigns =
      assign(
        assigns,
        :since_creation?,
        assigns.form[:introduced_commit].value == Preset.otp_root_commit()
      )

    ~H"""
    <.form for={@form} {@rest}>
      <.input
        :if={@preset != :gleam}
        field={@form[:applications]}
        type="text"
        value={list_value(@form[:applications])}
        placeholder={if @preset == :elixir, do: "e.g. elixir, mix", else: "e.g. ssh, stdlib"}
      >
        <:label>Affected applications (comma separated)</:label>
      </.input>
      <.input
        :if={@preset == :otp}
        id="otp-since-creation"
        type="checkbox"
        name="child[affected_since_creation]"
        value={@since_creation?}
      >
        <:label>Affected since the beginning of OTP's git history</:label>
        <:description>
          Stands for the erlang/otp root commit; the record reports everything
          below the first affected release as unknown.
        </:description>
      </.input>
      <.input
        field={@form[:introduced_commit]}
        type="text"
        readonly={@since_creation?}
        placeholder="40-char commit SHA"
        class="w-full input font-mono"
      >
        <:label>Introducing commit</:label>
      </.input>
      <.input
        field={@form[:fixed_commits]}
        type="text"
        value={list_value(@form[:fixed_commits])}
        class="w-full input font-mono"
      >
        <:label>Fix commits (comma separated, one per release branch)</:label>
      </.input>
      <.program_files_field form={@form} />
      <.propose_form_fields propose?={@propose?} />
      {render_slot(@actions)}
    </.form>
    """
  end

  @doc """
  Renders the form for a distribution channel: the purl that names the package
  on one registry, and the part of the repository it ships.
  """
  attr :form, :any, required: true, doc: "an AshPhoenix.Form over the resource"
  attr :propose?, :boolean, default: false, doc: "commit as a suggestion rather than a change"
  attr :rest, :global, include: ~w(id), doc: "the form element's id and phx- bindings"
  slot :actions, doc: "the row that submits or abandons the form"

  def channel_form(assigns) do
    assigns = assign(assigns, :service?, to_string(assigns.form[:kind].value) == "service")

    ~H"""
    <.form for={@form} {@rest}>
      <.input field={@form[:kind]} type="select" options={enum_options(PackageChannel.Kind)}>
        <:label>Kind</:label>
        <:description>
          A package is named by a purl; a service by the domain it answers on,
          and is always versioned by date.
        </:description>
      </.input>
      <.input :if={@service?} field={@form[:domain]} type="text" placeholder="e.g. hex.pm">
        <:label>Domain</:label>
        <:description>The host this service answers on. It has no purl.</:description>
      </.input>
      <div :if={not @service?}>
        <.input field={@form[:purl_type]} type="text" placeholder="e.g. hex, npm, oci, otp, cargo">
          <:label>Purl type (the repository's own channel is added automatically)</:label>
          <:description>
            Any purl type works. Well-known ones fill in their registry URL and
            version type on their own.
          </:description>
        </.input>
        <div class="grid sm:grid-cols-2 gap-x-4">
          <.input field={@form[:namespace]} type="text" placeholder="e.g. gleam.run">
            <:label>Namespace (optional)</:label>
          </.input>
          <.input field={@form[:name]} type="text" placeholder="e.g. my_package">
            <:label>Name</:label>
          </.input>
        </div>
        <.input
          type="text"
          name="child[qualifiers]"
          value={qualifiers_value(@form[:qualifiers])}
          placeholder="repository_url=ghcr.io/owner/image"
        >
          <:label>Qualifiers (key=value, comma separated)</:label>
          <:description>
            Rendered into the packageURL, e.g. repository_url for an OCI image's
            registry.
          </:description>
        </.input>
        <.input
          field={@form[:subpath]}
          type="text"
          placeholder="e.g. lib/ssh"
          class="w-full input font-mono"
        >
          <:label>Subpath (optional)</:label>
          <:description>
            Repository directory this channel distributes. Program files scope to
            it, paths relative to it — e.g. lib/ssh for pkg:otp/ssh. Empty
            distributes the whole repository.
          </:description>
        </.input>
      </div>
      <.input
        :if={not @service?}
        field={@form[:version_type]}
        type="select"
        options={[{"Default for the purl type", nil} | enum_options(PackageChannel.VersionType)]}
      >
        <:label>Version type (optional)</:label>
        <:description>
          Vocabulary the derived ranges are written in. Leave on default unless
          this channel disagrees with its ecosystem.
        </:description>
      </.input>
      <.input field={@form[:tag_prefix]} type="text" placeholder="e.g. v">
        <:label>Version prefix (optional)</:label>
        <:description>
          Prepended to every derived version: v for v1.2.3 tags. Empty for bare
          versions. On the repository channel of a monorepo, it picks the
          package's tags, e.g. ueberauth_apple-v.
        </:description>
      </.input>
      <.input field={@form[:tag_suffixes]} type="text" value={list_value(@form[:tag_suffixes])}>
        <:label>Version flavors (comma separated)</:label>
        <:description>
          One range per flavor, appended to the version. Use - for the bare
          version, e.g. -, special for 1.2.3 and 1.2.3-special.
        </:description>
      </.input>
      <.disclosure id="channel-overrides-disclosure" title="Advanced: version and entry overrides">
        <.input
          field={@form[:versions_override]}
          type="textarea"
          value={json_value(@form[:versions_override])}
          rows="4"
          class="w-full textarea font-mono text-sm"
        >
          <:label>Versions override (JSON array)</:label>
          <:description>
            Escape hatch: raw CVE-schema version objects, replacing the derived
            versions[] array wholesale — for a range derivation cannot express.
            Leave empty to keep the derived versions.
          </:description>
        </.input>
        <.input
          field={@form[:entry_override]}
          type="textarea"
          value={json_value(@form[:entry_override])}
          rows="4"
          class="w-full textarea font-mono text-sm"
        >
          <:label>Entry override (JSON Merge Patch)</:label>
          <:description>
            Escape hatch: an RFC 7396 JSON Merge Patch applied to this channel's
            rendered affected[] entry. Leave empty for none.
          </:description>
        </.input>
      </.disclosure>
      <.propose_form_fields propose?={@propose?} />
      {render_slot(@actions)}
    </.form>
    """
  end

  @doc """
  Renders the form for a version boundary: the commit or version where the
  vulnerability was introduced or fixed.
  """
  attr :form, :any, required: true, doc: "an AshPhoenix.Form over the resource"
  attr :propose?, :boolean, default: false, doc: "commit as a suggestion rather than a change"
  attr :channel_options, :list, default: [], doc: "channels the boundary can be scoped to"
  attr :rest, :global, include: ~w(id), doc: "the form element's id and phx- bindings"
  slot :actions, doc: "the row that submits or abandons the form"

  def version_event_form(assigns) do
    ~H"""
    <.form for={@form} {@rest}>
      <.input field={@form[:event]} type="select" options={enum_options(VersionEvent.Event)}>
        <:label>Boundary</:label>
      </.input>
      <.input
        :if={@form.source.type == :create and @channel_options != []}
        field={@form[:package_channel_id]}
        type="select"
        options={@channel_options}
        prompt="All channels (package-wide)"
      >
        <:label>Channel scope</:label>
        <:description>
          Scoping records an explicit boundary for that channel only — e.g. bounding
          the former application when functionality moved between applications.
        </:description>
      </.input>
      <.input
        field={@form[:commit_sha]}
        type="text"
        placeholder="40-char commit SHA"
        class="w-full input font-mono"
      >
        <:label>Commit SHA (preferred)</:label>
      </.input>
      <.input field={@form[:version]} type="text" placeholder={~s(e.g. "0", "1.4.2" or "2026-01-19")}>
        <:label>Explicit version (when no commit applies)</:label>
      </.input>
      <.input field={@form[:note]} type="text">
        <:label>Note (which release branch, why)</:label>
      </.input>
      <.propose_form_fields propose?={@propose?} />
      {render_slot(@actions)}
    </.form>
    """
  end

  @doc """
  Renders the form for a reference: a URL, the name it is shown under, and
  what it is — an advisory, a patch, a report.
  """
  attr :form, :any, required: true, doc: "an AshPhoenix.Form over the resource"
  attr :propose?, :boolean, default: false, doc: "commit as a suggestion rather than a change"
  attr :rest, :global, include: ~w(id), doc: "the form element's id and phx- bindings"
  slot :actions, doc: "the row that submits or abandons the form"

  def reference_form(assigns) do
    ~H"""
    <.form for={@form} {@rest}>
      <.input field={@form[:url]} type="text" class="w-full input font-mono">
        <:label>URL</:label>
      </.input>
      <.input field={@form[:name]} type="text" class="w-full input">
        <:label>Name (optional)</:label>
        <:description>What the link is shown as, often the page's title.</:description>
      </.input>

      <fieldset class="fieldset mb-2">
        <label class="label">Tags</label>
        <%!-- Sentinel so unchecking every box still submits (and clears) tags. --%>
        <input type="hidden" name="child[tags][]" value="" />
        <div class="grid grid-cols-2 gap-x-4 gap-y-1">
          <label
            :for={tag <- CaseReference.standard_tags()}
            class="flex items-center gap-2 text-sm cursor-pointer"
          >
            <input
              type="checkbox"
              name="child[tags][]"
              value={tag}
              checked={tag in selected_tags(@form)}
              class="checkbox checkbox-xs"
            />
            {tag}
          </label>
        </div>
      </fieldset>

      <.input
        type="text"
        name="child[custom_tags]"
        value={custom_tags_value(@form)}
        placeholder="x_version-scheme"
      >
        <:label>Custom tags (x_ prefixed, comma separated)</:label>
      </.input>
      <%!-- No position field: new references append; the list is drag-sortable. --%>
      <.propose_form_fields propose?={@propose?} />
      {render_slot(@actions)}
    </.form>
    """
  end

  @doc """
  Renders the form for a credit: who contributed, and how.
  """
  attr :form, :any, required: true, doc: "an AshPhoenix.Form over the resource"
  attr :propose?, :boolean, default: false, doc: "commit as a suggestion rather than a change"
  attr :rest, :global, include: ~w(id), doc: "the form element's id and phx- bindings"
  slot :actions, doc: "the row that submits or abandons the form"

  def credit_form(assigns) do
    ~H"""
    <.form for={@form} {@rest}>
      <.input field={@form[:name]} type="text">
        <:label>Name</:label>
      </.input>
      <.input field={@form[:organization]} type="text">
        <:label>Organization (optional)</:label>
      </.input>
      <.credit_types_input field={@form[:credit_types]} />
      <div class="grid sm:grid-cols-2 gap-x-4">
        <.input
          id={"#{@form.id}_github_username"}
          name={"#{@form.name}[github_username]"}
          value={handle_username(@form, :github)}
          type="text"
          placeholder="octocat"
          class="w-full input font-mono"
        >
          <:label>GitHub username (optional)</:label>
        </.input>
        <.input
          id={"#{@form.id}_hex_username"}
          name={"#{@form.name}[hex_username]"}
          value={handle_username(@form, :hex)}
          type="text"
          placeholder="alice"
          class="w-full input font-mono"
        >
          <:label>hex.pm username (optional)</:label>
        </.input>
      </div>
      <p :for={message <- translate_errors(@form.errors, :handles)} class="text-error text-sm mb-2">
        {message}
      </p>
      <.propose_form_fields propose?={@propose?} />
      {render_slot(@actions)}
    </.form>
    """
  end

  @doc """
  Renders one checkbox per credit type, for every role a person had.
  """
  attr :field, FormField,
    required: true,
    doc: "the credit_types field of a credit form"

  def credit_types_input(assigns) do
    errors = if used_input?(assigns.field), do: assigns.field.errors, else: []

    assigns =
      assigns
      |> assign(:errors, Enum.map(errors, &translate_error/1))
      |> assign(:selected, assigns.field.value |> List.wrap() |> Enum.map(&to_string/1))

    ~H"""
    <fieldset class="fieldset mb-2">
      <label class="label">Credit types</label>
      <%!-- Sentinel so unchecking every box still submits the field. --%>
      <input type="hidden" name={@field.name <> "[]"} value="" />
      <div class="grid grid-cols-2 gap-x-4 gap-y-1">
        <label
          :for={{label, value} <- enum_options(CaseCredit.CreditType)}
          class="flex items-center gap-2 text-sm cursor-pointer"
        >
          <input
            type="checkbox"
            name={@field.name <> "[]"}
            value={value}
            checked={to_string(value) in @selected}
            class="checkbox checkbox-xs"
          />
          {label}
        </label>
      </div>
      <p :for={message <- @errors} class="text-error text-sm">{message}</p>
    </fieldset>
    """
  end

  @doc """
  Renders the TLP marking of a case: one card per TLP 2.0 label, from the
  most to the least restricted, each with what it permits, and the optional
  caveat below.
  """
  attr :field, FormField, required: true, doc: "the tlp field of a case form"

  def tlp_input(assigns) do
    {label, caveat} = tlp_value(assigns.field.value)
    errors = if used_input?(assigns.field), do: assigns.field.errors, else: []

    assigns =
      assign(assigns,
        label: label,
        caveat: caveat,
        errors: Enum.map(errors, &translate_error/1)
      )

    ~H"""
    <fieldset class="fieldset mb-2">
      <legend class="label">TLP</legend>
      <div class="grid gap-1.5">
        <label
          :for={label <- Label.values()}
          class={[
            "flex cursor-pointer items-start gap-3 rounded-box border border-base-300 px-3 py-2",
            "hover:bg-base-200 has-checked:border-primary has-checked:bg-primary/5"
          ]}
        >
          <input
            type="radio"
            id={"#{@field.id}_label_#{label}"}
            name={"#{@field.name}[label]"}
            value={label}
            checked={to_string(label) == @label}
            class="radio radio-xs radio-primary mt-0.5"
          />
          <.tlp_chip label={label} info={false} class="w-36 shrink-0 justify-center" />
          <span class="text-sm">
            <span class="block text-base-content/90">{Label.description(label)}</span>
            <span class="mt-0.5 block text-xs text-base-content/60">{Label.guidance(label)}</span>
          </span>
        </label>
      </div>
      <label for={"#{@field.id}_caveat"} class="label mt-2">Caveat (optional)</label>
      <textarea
        id={"#{@field.id}_caveat"}
        name={"#{@field.name}[caveat]"}
        rows="2"
        class="textarea w-full"
        placeholder="Extra sharing limits on top of the label, e.g. who counts as the community."
      >{@caveat}</textarea>
      <p :for={message <- @errors} class="text-error text-sm">{message}</p>
    </fieldset>
    """
  end

  defp tlp_value(%Tlp{label: label, caveat: caveat}), do: {to_string(label), caveat}
  defp tlp_value(%{} = params), do: {to_string(params["label"]), params["caveat"]}
  defp tlp_value(nil), do: {"red", nil}

  # The typed value once the form has been validated, the stored handle before.
  defp handle_username(form, strategy) do
    case form.params do
      %{"handles" => %{} = handles} ->
        Enum.find_value(handles, fn {_index, handle} ->
          handle["strategy"] == to_string(strategy) && handle["username"]
        end)

      _untouched ->
        (form.data || %{})
        |> Map.get(:handles)
        |> List.wrap()
        |> Enum.find_value(fn handle ->
          handle.strategy == strategy && to_string(handle.username)
        end)
    end
  end

  @doc """
  Renders the form for a CWE classification, picked from the catalog.
  """
  attr :form, :any, required: true, doc: "an AshPhoenix.Form over the resource"
  attr :propose?, :boolean, default: false, doc: "commit as a suggestion rather than a change"
  attr :catalog_options, :any, required: true, doc: "%{cwe: [{id, name}]} for the picker"
  attr :rest, :global, include: ~w(id), doc: "the form element's id and phx- bindings"
  slot :actions, doc: "the row that submits or abandons the form"

  def weakness_form(assigns) do
    ~H"""
    <.form for={@form} {@rest}>
      <.input
        field={@form[:cwe_id]}
        type="text"
        list="cwe-options"
        placeholder="Type a CWE number or name…"
        autocomplete="off"
      >
        <:label>CWE</:label>
      </.input>
      <datalist id="cwe-options">
        <option :for={{id, name} <- @catalog_options.cwe} value={"CWE-#{id} #{name}"}></option>
      </datalist>
      <.propose_form_fields propose?={@propose?} />
      {render_slot(@actions)}
    </.form>
    """
  end

  @doc """
  Renders the form for a CVSS v4.0 score and the scenario it applies to.
  """
  attr :form, :any, required: true, doc: "an AshPhoenix.Form over the resource"
  attr :propose?, :boolean, default: false, doc: "commit as a suggestion rather than a change"
  attr :rest, :global, include: ~w(id), doc: "the form element's id and phx- bindings"
  slot :actions, doc: "the row that submits or abandons the form"

  def metric_form(assigns) do
    ~H"""
    <.form for={@form} {@rest}>
      <.input field={@form[:scenario]} type="textarea" rows="2" maxlength="4096">
        <:label>Scenario</:label>
        <:description>
          Plain text naming the conditions this score applies to. GENERAL is
          the score that applies when no more specific scenario matches. It
          sets the severity, and a case needs one to publish.
        </:description>
      </.input>
      <.live_component
        module={VarselWeb.CvssInput}
        id="metric-cvss-v4"
        field={@form[:cvss_v4]}
        label="CVSS v4.0"
      />
      <.propose_form_fields propose?={@propose?} />
      {render_slot(@actions)}
    </.form>
    """
  end

  @doc """
  Renders the form for a CAPEC classification, picked from the catalog.
  """
  attr :form, :any, required: true, doc: "an AshPhoenix.Form over the resource"
  attr :propose?, :boolean, default: false, doc: "commit as a suggestion rather than a change"
  attr :catalog_options, :any, required: true, doc: "%{capec: [{id, name}]} for the picker"
  attr :rest, :global, include: ~w(id), doc: "the form element's id and phx- bindings"
  slot :actions, doc: "the row that submits or abandons the form"

  def impact_form(assigns) do
    ~H"""
    <.form for={@form} {@rest}>
      <.input
        field={@form[:capec_id]}
        type="text"
        list="capec-options"
        placeholder="Type a CAPEC number or name…"
        autocomplete="off"
      >
        <:label>CAPEC</:label>
      </.input>
      <datalist id="capec-options">
        <option :for={{id, name} <- @catalog_options.capec} value={"CAPEC-#{id} #{name}"}></option>
      </datalist>
      <.live_component
        module={VarselWeb.MarkdownInput}
        id="impact-description-md"
        field={@form[:description_md]}
        label="Impact description (optional)"
        rows={4}
      />
      <.propose_form_fields propose?={@propose?} />
      {render_slot(@actions)}
    </.form>
    """
  end

  defp program_files_field(assigns) do
    ~H"""
    <fieldset class="fieldset mb-2">
      <span class="label mb-1">Program files</span>
      <p class="text-xs text-base-content/60 mb-1">
        Repository-root-relative paths plus the modules and routines each file
        contributes. Channels with a subpath render only the files under it,
        paths relative to it (e.g. lib/ssh/… only on the pkg:otp/ssh channel).
      </p>
      <.inputs_for :let={file_form} field={@form[:program_files]}>
        <div class="rounded-box border border-base-300 p-3 mb-2">
          <div class="flex items-end gap-2">
            <div class="grow">
              <.input
                field={file_form[:path]}
                type="text"
                placeholder="lib/ssh/src/ssh_sftpd.erl"
                class="w-full input input-sm font-mono"
              >
                <:label>Path</:label>
              </.input>
            </div>
            <button
              type="button"
              class="btn btn-ghost btn-xs text-error mb-2"
              phx-click="remove_program_file"
              phx-value-path={file_form.name}
            >
              Remove
            </button>
          </div>
          <div class="grid sm:grid-cols-2 gap-x-4">
            <.input
              field={file_form[:modules]}
              type="text"
              value={list_value(file_form[:modules])}
              placeholder="ssh_sftpd"
              class="w-full input input-sm font-mono"
            >
              <:label>Modules (comma separated)</:label>
            </.input>
            <.input
              field={file_form[:routines]}
              type="text"
              value={list_value(file_form[:routines])}
              placeholder="ssh_sftpd:handle_op/4"
              class="w-full input input-sm font-mono"
            >
              <:label>Routines (comma separated)</:label>
            </.input>
          </div>
        </div>
      </.inputs_for>
      <div>
        <button type="button" class="btn btn-ghost btn-xs" phx-click="add_program_file">
          Add file
        </button>
      </div>
    </fieldset>
    """
  end

  defp enum_options(enum) do
    Enum.map(enum.values(), &{&1 |> to_string() |> String.replace("_", " "), &1})
  end

  # An {:array, :string} attribute is edited as one comma-separated line.
  defp list_value(field) do
    case field.value do
      values when is_list(values) -> Enum.join(values, ", ")
      value -> value
    end
  end

  # A purl's qualifiers are a map, edited as `key=value` pairs on one line.
  defp qualifiers_value(field) do
    case field.value do
      %{} = qualifiers ->
        Enum.map_join(qualifiers, ", ", fn {key, value} -> "#{key}=#{value}" end)

      value ->
        value
    end
  end

  # A :map / {:array, :map} attribute is edited as pretty-printed JSON text.
  defp json_value(field) do
    case field.value do
      nil -> ""
      value when is_map(value) or is_list(value) -> Jason.encode!(value, pretty: true)
      value -> value
    end
  end

  defp selected_tags(form), do: List.wrap(form[:tags].value)

  # Custom (x_-prefixed) tags live in their own text input beside the
  # standard-vocabulary checkboxes.
  defp custom_tags_value(form) do
    form
    |> selected_tags()
    |> Enum.filter(&String.starts_with?(&1, "x_"))
    |> Enum.join(", ")
  end
end
