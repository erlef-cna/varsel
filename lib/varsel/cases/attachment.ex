# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Cases.Attachment do
  @moduledoc """
  A file attached to a comment or to a vulnerability report, with its bytes.

  An attachment arrives with the comment or report it belongs to and never
  changes after that. Whoever may read that comment or report may read the
  attachment. The web serves its bytes only as a download, through
  `VarselWeb.AttachmentController`. GraphQL hands them out in base64, MCP as
  resources (`Varsel.Cases.Attachment.McpContents`).
  """

  use Ash.Resource,
    otp_app: :varsel,
    domain: Varsel.Cases,
    authorizers: [Ash.Policy.Authorizer],
    data_layer: AshPostgres.DataLayer,
    extensions: [AshGraphql.Resource]

  alias Varsel.Cases.Attachment.Actions.ReadFiles
  alias Varsel.Cases.Comment
  alias Varsel.Cases.VulnerabilityReport

  @max_file_size 1_048_576
  @max_total_size 8_388_608

  @doc "The largest file an attachment holds, in bytes."
  @spec max_file_size() :: pos_integer()
  def max_file_size, do: @max_file_size

  @doc "The most bytes the attachments of one comment or one report hold together."
  @spec max_total_size() :: pos_integer()
  def max_total_size, do: @max_total_size

  graphql do
    type :attachment
  end

  postgres do
    table "attachments"
    repo Varsel.Repo

    references do
      reference :comment, on_delete: :delete
      reference :vulnerability_report, on_delete: :delete
    end

    check_constraints do
      check_constraint :comment_id, "attachments_one_owner",
        check: "num_nonnulls(comment_id, vulnerability_report_id) = 1",
        message: "belongs to exactly one comment or report"
    end

    custom_indexes do
      index [:comment_id]
      index [:vulnerability_report_id]
    end

    # The migration generator cannot express GENERATED ALWAYS.
    migration_ignore_attributes [:byte_size, :sha256]

    custom_statements do
      statement :add_byte_size do
        up """
        ALTER TABLE attachments
        ADD COLUMN byte_size bigint NOT NULL GENERATED ALWAYS AS (octet_length(data)) STORED,
        ADD CONSTRAINT attachments_max_file_size CHECK (byte_size <= #{@max_file_size})
        """

        down "ALTER TABLE attachments DROP COLUMN IF EXISTS byte_size"
      end

      statement :add_sha256 do
        up """
        ALTER TABLE attachments
        ADD COLUMN sha256 text NOT NULL GENERATED ALWAYS AS (encode(sha256(data), 'hex')) STORED
        """

        down "ALTER TABLE attachments DROP COLUMN IF EXISTS sha256"
      end

      # A CHECK sees one row, so the total per comment or report is a trigger.
      # A comment's or report's files are all written in the transaction that
      # writes it, so the sum at each row covers every file it has.
      statement :add_max_total_size do
        up """
        CREATE FUNCTION attachments_check_total_size() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
          IF (SELECT sum(byte_size) FROM attachments
              WHERE comment_id IS NOT DISTINCT FROM NEW.comment_id
                AND vulnerability_report_id IS NOT DISTINCT FROM NEW.vulnerability_report_id)
             > #{@max_total_size} THEN
            RAISE EXCEPTION 'attachments of one comment or report hold more than #{@max_total_size} bytes'
              USING ERRCODE = 'check_violation', CONSTRAINT = 'attachments_max_total_size';
          END IF;
          RETURN NULL;
        END;
        $$
        """

        down "DROP FUNCTION IF EXISTS attachments_check_total_size()"
      end

      statement :add_max_total_size_trigger do
        up """
        CREATE CONSTRAINT TRIGGER attachments_max_total_size
        AFTER INSERT OR UPDATE OF data, comment_id, vulnerability_report_id ON attachments
        FOR EACH ROW EXECUTE FUNCTION attachments_check_total_size()
        """

        down "DROP TRIGGER IF EXISTS attachments_max_total_size ON attachments"
      end
    end
  end

  # `:attach` is reached only through a comment's or a report's create, the
  # `:read_*` actions only as MCP resources.
  # credo:disable-for-next-line AshCredo.Check.Design.MissingCodeInterface
  actions do
    defaults [:read]

    read :for_comment do
      description "The files attached to a comment, oldest first."
      argument :comment_id, :uuid, allow_nil?: false
      filter expr(comment_id == ^arg(:comment_id))
      prepare build(sort: [inserted_at: :asc, id: :asc])
    end

    read :for_report do
      description "The files attached to a vulnerability report, oldest first."
      argument :vulnerability_report_id, :uuid, allow_nil?: false
      filter expr(vulnerability_report_id == ^arg(:vulnerability_report_id))
      prepare build(sort: [inserted_at: :asc, id: :asc])
    end

    action :read_file, {:array, :struct} do
      description "One attached file, with its bytes."
      constraints items: [instance_of: __MODULE__]
      allow_nil? true
      argument :id, :uuid, allow_nil?: false
      run {ReadFiles, subject: :attachment}
    end

    action :read_comment_files, {:array, :struct} do
      description "Every file attached to a comment, with their bytes."
      constraints items: [instance_of: __MODULE__]
      allow_nil? true
      argument :comment_id, :uuid, allow_nil?: false
      run {ReadFiles, subject: :comment}
    end

    action :read_report_files, {:array, :struct} do
      description "Every file attached to a vulnerability report, with their bytes."
      constraints items: [instance_of: __MODULE__]
      allow_nil? true
      argument :vulnerability_report_id, :uuid, allow_nil?: false
      run {ReadFiles, subject: :report}
    end

    create :attach do
      description "Internal: stores one file of a comment or report. Reached only through their creates."
      primary? true
      accept [:filename, :content_type, :data]
    end
  end

  policies do
    policy action_type(:read) do
      access_type :strict
      authorize_if actor_present()
    end

    policy action_type(:read) do
      authorize_if expr(comment.can_read(actor_id: ^actor(:id), actor_role: ^actor(:role)))

      authorize_if expr(
                     vulnerability_report.can_read(
                       actor_id: ^actor(:id),
                       actor_role: ^actor(:role)
                     )
                   )
    end

    # The read actions these run as the caller decide which files they get.
    policy action([:read_file, :read_comment_files, :read_report_files]) do
      access_type :strict
      authorize_if actor_present()
    end

    # The comment's or report's create decided who may write it.
    policy action(:attach) do
      authorize_if accessing_from(Comment, :attachments)
      authorize_if accessing_from(VulnerabilityReport, :attachments)
    end
  end

  # Immutable: an attachment is written once with its comment or report.
  # credo:disable-for-next-line AshCredo.Check.Design.MissingTimestamps
  attributes do
    uuid_primary_key :id

    attribute :filename, :string do
      description "The file's name, as the uploader gave it."
      allow_nil? false
      constraints max_length: 255
      public? true
    end

    attribute :content_type, :string do
      description "The media type the uploader declared. Nothing checks it against the bytes."
      allow_nil? false
      default "application/octet-stream"
      constraints max_length: 255
      public? true
    end

    attribute :byte_size, :integer do
      description "The file's size in bytes."
      writable? false
      generated? true
      public? true
    end

    attribute :sha256, :string do
      description "The SHA-256 of the file's bytes, in lowercase hex."
      writable? false
      generated? true
      constraints max_length: 64
      public? true
    end

    # Bounded by the `attachments_max_file_size` check.
    attribute :data, :binary do
      description "The file's bytes."
      allow_nil? false
      select_by_default? false
      sensitive? true
    end

    create_timestamp :inserted_at, public?: true
  end

  relationships do
    belongs_to :comment, Comment do
      description "The comment the file is attached to, for a comment's file."
      allow_nil? true
      public? true
    end

    belongs_to :vulnerability_report, VulnerabilityReport do
      description "The report the file is attached to, for a report's file."
      allow_nil? true
      public? true
    end
  end

  calculations do
    calculate :content_base64, :string, Varsel.Cases.Attachment.Calculations.ContentBase64 do
      description "The file's bytes, base64-encoded."
      public? true
    end

    calculate :mcp_uri, :string, expr("eef-cna://attachments/" <> type(id, :string)) do
      description "The URI of the MCP resource that holds the file."
      public? true
    end
  end
end
