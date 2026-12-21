# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Cases.Attachment.Upload do
  @moduledoc """
  A file given as input to an action that takes attachments.

  Each surface hands a file over in its own shape: GraphQL as a multipart
  `Upload` (a `Plug.Upload`), MCP as an object with the content in base64,
  and the web forms as this struct, filled from a LiveView upload. All three
  cast to this struct, whose `data` holds the bytes.

  A file over `Varsel.Cases.Attachment.max_file_size/0` is refused before its
  bytes are read or decoded.
  """

  use Ash.Type.NewType,
    subtype_of: :map,
    constraints: [
      fields: [
        filename: [
          type: :string,
          allow_nil?: false,
          constraints: [max_length: 255],
          description: "The file's name."
        ],
        content_type: [
          type: :string,
          constraints: [max_length: 255],
          description: "The file's media type, such as `text/plain`."
        ],
        content_base64: [
          type: :string,
          allow_nil?: false,
          description: "The file's content, base64-encoded."
        ]
      ]
    ]

  alias Varsel.Cases.Attachment

  @enforce_keys [:filename, :data]
  defstruct [:filename, :data, content_type: nil]

  @type t :: %__MODULE__{filename: String.t(), content_type: String.t() | nil, data: binary()}

  @impl Ash.Type
  def cast_input(nil, _constraints), do: {:ok, nil}
  def cast_input(%__MODULE__{} = upload, _constraints), do: check(upload)

  # Only Plug's multipart parser builds a `Plug.Upload`, with a temp file it
  # wrote. No JSON input casts to one.
  # sobelow_skip ["Traversal.FileModule"]
  def cast_input(%Plug.Upload{path: path, filename: filename, content_type: content_type}, _constraints) do
    with {:ok, %{size: size}} <- File.stat(path),
         :ok <- fits(size),
         {:ok, data} <- File.read(path) do
      check(%__MODULE__{filename: filename, content_type: content_type, data: data})
    else
      {:error, reason} when is_atom(reason) -> {:error, message: "could not be read"}
      error -> error
    end
  end

  def cast_input(%{} = input, _constraints) do
    filename = field(input, :filename)
    encoded = field(input, :content_base64)

    with true <- is_binary(filename) and is_binary(encoded),
         :ok <- fits(div(byte_size(encoded), 2)),
         {:ok, data} <- Base.decode64(encoded, ignore: :whitespace) do
      check(%__MODULE__{
        filename: filename,
        content_type: field(input, :content_type),
        data: data
      })
    else
      false -> {:error, message: "needs a filename and content_base64"}
      :error -> {:error, message: "content_base64 is not valid base64"}
      error -> error
    end
  end

  def cast_input(_value, _constraints), do: :error

  # The fields describe the base64 input for MCP. `cast_input/2` checked it
  # and turned it into this struct, which holds none of them.
  @impl Ash.Type
  def apply_constraints(value, _constraints), do: {:ok, value}

  @impl Ash.Type
  def apply_constraints_array(value, _constraints), do: {:ok, value}

  @impl Ash.Type
  def cast_stored(_value, _constraints), do: :error

  @impl Ash.Type
  def dump_to_native(_value, _constraints), do: :error

  @doc false
  def graphql_input_type(_constraints), do: :upload

  @doc false
  def graphql_define_type?(_constraints), do: false

  @doc "The input of `Varsel.Cases.Attachment`'s `:attach` that stores this file."
  @spec attach_input(t()) :: map()
  def attach_input(%__MODULE__{} = upload) do
    %{
      filename: upload.filename,
      content_type: content_type(upload.content_type),
      data: upload.data
    }
  end

  defp content_type(type) when is_binary(type) do
    case String.trim(type) do
      "" -> "application/octet-stream"
      type -> type
    end
  end

  defp content_type(_none), do: "application/octet-stream"

  defp field(input, key), do: Map.get(input, key) || Map.get(input, Atom.to_string(key))

  defp check(%__MODULE__{filename: filename, content_type: content_type, data: data} = upload)
       when is_binary(filename) and is_binary(data) do
    cond do
      String.trim(filename) == "" ->
        {:error, message: "needs a filename"}

      String.length(filename) > 255 ->
        {:error, message: "has a filename longer than 255 characters"}

      is_binary(content_type) and String.length(content_type) > 255 ->
        {:error, message: "has a content type that is too long"}

      true ->
        with :ok <- fits(byte_size(data)), do: {:ok, upload}
    end
  end

  defp check(_upload), do: :error

  defp fits(size) do
    max = Attachment.max_file_size()

    if size > max,
      do: {:error, message: "is larger than %{max} bytes", max: max},
      else: :ok
  end
end
