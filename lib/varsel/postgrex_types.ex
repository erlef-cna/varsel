# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

# Ash's `:duration` type reads `interval` columns as `Duration`, which Postgrex
# decodes only when the types module asks for it.
Postgrex.Types.define(
  Varsel.PostgrexTypes,
  Ecto.Adapters.Postgres.extensions(),
  interval_decode_type: Duration
)
