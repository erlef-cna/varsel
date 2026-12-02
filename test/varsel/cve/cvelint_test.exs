# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.CVE.CvelintTest do
  use ExUnit.Case, async: true

  alias Varsel.CVE.Cvelint

  # Linting a well-formed record — the path that reaches the binary — is covered
  # by Varsel.CVE.CveValidationTest. What is left is the shapes that are
  # answered before it: a caller can send any JSON, so `cveMetadata` and
  # `assignerShortName` cannot be assumed to be an object and a string.
  describe "records rejected before linting" do
    test "a cveMetadata that is not an object" do
      for metadata <- ["a string", ["a", "list"], 42, true] do
        assert {:error, [{nil, message, "cveMetadata"}]} =
                 Cvelint.lint(%{"cveMetadata" => metadata})

        assert message =~ "must be an object"
      end
    end

    test "a missing cveMetadata" do
      assert {:error, [{nil, message, "cveMetadata"}]} = Cvelint.lint(%{})
      assert message =~ "is missing"
    end

    test "a missing, null or empty assignerShortName" do
      for metadata <- [%{}, %{"assignerShortName" => nil}, %{"assignerShortName" => ""}] do
        assert {:error, [{nil, message, "cveMetadata.assignerShortName"}]} =
                 Cvelint.lint(%{"cveMetadata" => metadata})

        assert message =~ "is missing"
      end
    end

    test "an assignerShortName of the wrong type" do
      for short_name <- [42, ["EEF"], %{"a" => 1}] do
        assert {:error, [{nil, message, "cveMetadata.assignerShortName"}]} =
                 Cvelint.lint(%{"cveMetadata" => %{"assignerShortName" => short_name}})

        assert message =~ "must be a string"
      end
    end
  end

  describe "a run that misbehaves" do
    @record %{"cveMetadata" => %{"assignerShortName" => "EEF"}}

    defp script(dir, body) do
      path = Path.join(dir, "cvelint")
      File.write!(path, "#!/bin/sh\n" <> body)
      File.chmod!(path, 0o755)
      path
    end

    # The program records its process id before it blocks. The watcher ends
    # when no process has that id any more.
    @tag :tmp_dir
    test "is stopped at the timeout, and the program is gone", %{tmp_dir: dir} do
      pid_file = Path.join(dir, "pid")
      bin = script(dir, ~s(echo $$ > "#{pid_file}"\nexec sleep 600\n))

      assert {:error, [{nil, message, nil}]} = Cvelint.lint(@record, bin: bin, timeout: 2_000)
      assert message == "cvelint did not finish within 2000 ms"

      os_pid = pid_file |> File.read!() |> String.trim()

      watcher =
        Port.open({:spawn_executable, System.find_executable("sh")}, [
          :exit_status,
          args: ["-c", ~s(while kill -0 "$0" 2>/dev/null; do sleep 0.05; done), os_pid]
        ])

      assert_receive {^watcher, {:exit_status, 0}}, 10_000
    end

    @tag :tmp_dir
    test "is refused when its report is larger than the limit", %{tmp_dir: dir} do
      bin = script(dir, "cat > /dev/null\nhead -c 4096 /dev/zero\n")

      assert {:error, [{nil, message, nil}]} =
               Cvelint.lint(@record, bin: bin, max_output_bytes: 1024)

      assert message == "cvelint produced a report larger than 1024 bytes"
    end

    @tag :tmp_dir
    test "is reported when its output is no report", %{tmp_dir: dir} do
      bin = script(dir, "cat > /dev/null\necho nonsense\n")

      assert {:error, [{nil, "cvelint produced no readable report", nil}]} =
               Cvelint.lint(@record, bin: bin)
    end
  end
end
