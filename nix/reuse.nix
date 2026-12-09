# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation

# The Sphinx man builder fails to produce the "man" output.
{ reuse }:

reuse.overridePythonAttrs (old: {
  outputs = [ "out" ];
  dontUseSphinx = true;
})
