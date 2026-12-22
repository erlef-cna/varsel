# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Cases.AttachmentTest do
  use Varsel.DataCase, async: true

  alias Ash.Error.Forbidden
  alias Ash.Error.Invalid
  alias Varsel.Cases
  alias Varsel.Cases.Attachment
  alias Varsel.Cases.Attachment.Upload
  alias Varsel.Fixtures

  defp upload(filename, data, content_type \\ "text/plain"),
    do: %Upload{filename: filename, content_type: content_type, data: data}

  defp report_input(overrides) do
    Enum.into(overrides, %{
      report_body: "It breaks.",
      summary: "a bug",
      confirms_criteria: true,
      confirms_in_scope: true
    })
  end

  defp run_read(action, arguments, actor) do
    Attachment
    |> Ash.ActionInput.for_action(action, arguments, actor: actor)
    |> Ash.run_action()
  end

  setup do
    poc = Fixtures.register_user("attachment_poc", :poc)
    %{poc: poc, case: Fixtures.open_case(poc)}
  end

  describe "on a comment" do
    test "stores each file with its size and SHA-256", %{poc: poc, case: case_record} do
      comment =
        Cases.post_case_comment!(
          %{
            case_id: case_record.id,
            body: "See the logs.",
            attachments: [upload("log.txt", "boom")]
          },
          actor: poc,
          load: [attachments: [:filename, :content_type, :byte_size, :sha256, :content_base64]]
        )

      assert [attachment] = comment.attachments

      assert %{
               filename: "log.txt",
               content_type: "text/plain",
               byte_size: 4,
               content_base64: "Ym9vbQ=="
             } =
               attachment

      assert attachment.sha256 == :sha256 |> :crypto.hash("boom") |> Base.encode16(case: :lower)
    end

    @tag :tmp_dir
    test "takes a file in base64 and a multipart upload", %{
      poc: poc,
      case: case_record,
      tmp_dir: tmp_dir
    } do
      path = Path.join(tmp_dir, "poc.bin")
      File.write!(path, <<0, 1, 2>>)

      comment =
        Cases.post_case_comment!(
          %{
            case_id: case_record.id,
            body: "Two files.",
            attachments: [
              %{"filename" => "a.txt", "content_base64" => Base.encode64("from mcp")},
              %Plug.Upload{path: path, filename: "poc.bin", content_type: ""}
            ]
          },
          actor: poc,
          load: [attachments: [:filename, :content_type, :byte_size]]
        )

      assert [
               %{filename: "a.txt", content_type: "application/octet-stream", byte_size: 8},
               %{filename: "poc.bin", content_type: "application/octet-stream", byte_size: 3}
             ] = Enum.sort_by(comment.attachments, & &1.filename)
    end

    test "refuses a file over the size limit", %{poc: poc, case: case_record} do
      big = :binary.copy("a", Attachment.max_file_size() + 1)

      assert {:error, %Invalid{}} =
               Cases.post_case_comment(
                 %{
                   case_id: case_record.id,
                   body: "Too big.",
                   attachments: [upload("big.txt", big)]
                 },
                 actor: poc
               )
    end

    test "refuses files over the total limit", %{poc: poc, case: case_record} do
      file = :binary.copy("a", Attachment.max_file_size())
      files = for n <- 1..9, do: upload("part#{n}.txt", file)

      assert {:error, %Invalid{errors: errors}} =
               Cases.post_case_comment(
                 %{case_id: case_record.id, body: "Too much.", attachments: files},
                 actor: poc
               )

      assert Enum.any?(errors, &match?(%{field: :attachments}, &1))
      assert Cases.list_case_comments!(case_record.id, actor: poc) == []
    end

    test "reads only for those who may read the case", %{poc: poc, case: case_record} do
      %{attachments: [attachment]} =
        Cases.post_case_comment!(
          %{case_id: case_record.id, body: "Secret.", attachments: [upload("s.txt", "x")]},
          actor: poc,
          load: [:attachments]
        )

      supporter = Fixtures.register_user("attachment_supporter", :supporter)

      assert {:ok, _attachment} = Cases.get_attachment(attachment.id, actor: poc)

      assert {:error, %Invalid{}} =
               Cases.get_attachment(attachment.id, actor: supporter)

      assert {:error, %Forbidden{}} = Cases.get_attachment(attachment.id, actor: nil)
    end

    test "the file reads give nothing to anyone who may not read the comment", %{
      poc: poc,
      case: case_record
    } do
      %{attachments: [attachment]} =
        comment =
        Cases.post_case_comment!(
          %{case_id: case_record.id, body: "Secret.", attachments: [upload("s.txt", "x")]},
          actor: poc,
          load: [:attachments]
        )

      supporter = Fixtures.register_user("attachment_supporter", :supporter)
      reporter = Fixtures.register_user("attachment_no_role")

      reads = [
        {:read_file, %{id: attachment.id}},
        {:read_comment_files, %{comment_id: comment.id}}
      ]

      for {action, arguments} <- reads do
        assert {:ok, [%{data: "x"}]} = run_read(action, arguments, poc)

        for actor <- [supporter, reporter] do
          assert {:ok, nil} = run_read(action, arguments, actor)
        end

        refute Ash.can?({Attachment, action, arguments}, nil)
        assert {:error, %Forbidden{}} = run_read(action, arguments, nil)
      end

      assert {:ok, nil} = run_read(:read_file, %{id: Ash.UUID.generate()}, poc)
    end
  end

  describe "on a report" do
    test "the reporter attaches files that the case's readers can read", %{poc: poc} do
      reporter = Fixtures.register_user("attachment_reporter")

      %{vulnerability_reports: [report]} =
        Cases.submit_vulnerability_report!(
          report_input(attachments: [upload("trace.txt", "stack")]),
          actor: reporter,
          load: [vulnerability_reports: [attachments: [:filename, :byte_size]]]
        )

      assert [%{filename: "trace.txt", byte_size: 5} = attachment] = report.attachments
      assert {:ok, _attachment} = Cases.get_attachment(attachment.id, actor: reporter)
      assert {:ok, _attachment} = Cases.get_attachment(attachment.id, actor: poc)

      other = Fixtures.register_user("attachment_other")
      assert {:error, %Invalid{}} = Cases.get_attachment(attachment.id, actor: other)
    end

    test "refuses files over the total limit" do
      reporter = Fixtures.register_user("attachment_reporter")
      file = :binary.copy("a", Attachment.max_file_size())

      assert {:error, %Invalid{}} =
               Cases.submit_vulnerability_report(
                 report_input(attachments: for(n <- 1..9, do: upload("part#{n}.txt", file))),
                 actor: reporter
               )
    end
  end

  describe "rate limits for users without a role" do
    setup do
      reporter = Fixtures.register_user("attachment_rate_reporter")
      case_record = Cases.submit_vulnerability_report!(report_input([]), actor: reporter)
      %{reporter: reporter, reported: case_record}
    end

    test "allow 10 comments with attachments per hour", %{
      reporter: reporter,
      reported: case_record
    } do
      post = fn ->
        Cases.post_case_comment(
          %{case_id: case_record.id, body: "More.", attachments: [upload("a.txt", "a")]},
          actor: reporter
        )
      end

      for _n <- 1..10, do: assert({:ok, _comment} = post.())
      assert {:error, %Forbidden{errors: [%AshRateLimiter.LimitExceeded{}]}} = post.()

      assert {:ok, _comment} =
               Cases.post_case_comment(%{case_id: case_record.id, body: "Text."}, actor: reporter)
    end

    test "allow 15 comments per 15 minutes", %{reporter: reporter, reported: case_record} do
      post = fn ->
        Cases.post_case_comment(%{case_id: case_record.id, body: "Again."}, actor: reporter)
      end

      for _n <- 1..15, do: assert({:ok, _comment} = post.())
      assert {:error, %Forbidden{errors: [%AshRateLimiter.LimitExceeded{}]}} = post.()
    end

    test "are reported as reached once used up, without counting the question", %{
      reporter: reporter,
      reported: case_record
    } do
      for _n <- 1..20 do
        assert %{comments: false, attachments: false} =
                 Cases.case_comment_limits_reached!(actor: reporter)
      end

      for _n <- 1..10 do
        Cases.post_case_comment!(
          %{case_id: case_record.id, body: "More.", attachments: [upload("a.txt", "a")]},
          actor: reporter
        )
      end

      assert %{comments: false, attachments: true} =
               Cases.case_comment_limits_reached!(actor: reporter)

      for _n <- 1..5 do
        Cases.post_case_comment!(%{case_id: case_record.id, body: "Text."}, actor: reporter)
      end

      assert %{comments: true, attachments: true} =
               Cases.case_comment_limits_reached!(actor: reporter)
    end

    test "are never reached for a POC, and refuse an anonymous question", %{poc: poc} do
      assert %{comments: false, attachments: false} =
               Cases.case_comment_limits_reached!(actor: poc)

      assert {:error, %Forbidden{}} = Cases.case_comment_limits_reached(actor: nil)
    end

    test "do not apply to a POC", %{poc: poc, case: case_record} do
      for _n <- 1..3 do
        assert {:ok, _comment} =
                 Cases.post_case_comment(
                   %{case_id: case_record.id, body: "File.", attachments: [upload("a.txt", "a")]},
                   actor: poc
                 )
      end
    end
  end

  describe "the database" do
    setup %{poc: poc, case: case_record} do
      comment = Cases.post_case_comment!(%{case_id: case_record.id, body: "Owner."}, actor: poc)
      {:ok, id} = Ecto.UUID.dump(comment.id)
      %{comment_id: id}
    end

    defp insert(comment_id, size) do
      Varsel.Repo.query(
        "INSERT INTO attachments (filename, data, comment_id) VALUES ('f', $1, $2)",
        [:binary.copy("a", size), comment_id]
      )
    end

    test "refuses a file over the size limit", %{comment_id: comment_id} do
      assert {:error, %Postgrex.Error{postgres: %{constraint: "attachments_max_file_size"}}} =
               insert(comment_id, Attachment.max_file_size() + 1)
    end

    test "refuses files over the total limit of their comment", %{comment_id: comment_id} do
      for _n <- 1..8, do: assert({:ok, _result} = insert(comment_id, Attachment.max_file_size()))

      assert {:error, %Postgrex.Error{postgres: %{constraint: "attachments_max_total_size"}}} =
               insert(comment_id, 1)
    end
  end
end
